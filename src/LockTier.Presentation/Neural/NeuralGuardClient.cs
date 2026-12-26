// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Channels;
using LockTier.Contracts;
using LockTier.Contracts.Neural;

namespace LockTier.Presentation;

/// <summary>
/// Manages the opt-in <c>locktier-neurald</c> local CPU ONNX sidecar over strict loopback
/// (<c>127.0.0.1</c>) authenticated by a per-session random 256-bit token.
/// Dispatches background telemetry through a non-blocking bounded channel (512 DropOldest)
/// so UI and firewall protection are never delayed.
/// </summary>
public sealed class NeuralGuardClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private const int MaxEdgeResponseBytes = 16384;
    private static readonly TimeSpan EdgeJudgeTimeout = TimeSpan.FromMilliseconds(2500);
    private static readonly HttpClient WarmSidecarHttpClient = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseProxy = false,
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        ConnectTimeout = TimeSpan.FromMilliseconds(500),
    })
    {
        Timeout = Timeout.InfiniteTimeSpan,
    };

    private readonly object _sync = new();
    private readonly NeuralGuardSettingsStore _settingsStore;
    private readonly HttpClient _http;
    private readonly Channel<NormalizedBehaviorEvent> _queue;
    private readonly HashSet<string> _benignAllowlist = new(StringComparer.OrdinalIgnoreCase);

    private readonly SemaphoreSlim _lifecycleGate = new(1, 1);
    private Process? _sidecar;
    private int? _ownedEndpointPid;
    private nint _windowsJobHandle;
    private int _port;
    private string _sessionToken = string.Empty;
    private CancellationTokenSource? _workerCts;
    private bool _disposed;

    public NeuralGuardClient(NeuralGuardSettingsStore? settingsStore = null)
    {
        _settingsStore = settingsStore ?? new NeuralGuardSettingsStore();
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(2),
        };
        _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(3) };
        _queue = Channel.CreateBounded<NormalizedBehaviorEvent>(new BoundedChannelOptions(512)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false,
        });

        var saved = _settingsStore.Load();
        if (saved.AllowlistedAppFamilies is not null)
        {
            foreach (var app in saved.AllowlistedAppFamilies.Where(a => !string.IsNullOrWhiteSpace(a)))
            {
                _benignAllowlist.Add(app.Trim());
            }
        }
    }

    public event Action<NormalizedBehaviorEvent, NeuralScoreResult>? FindingRaised;

    public event Action<NormalizedBehaviorEvent, NeuralScoreResult>? EventScored;

    public bool IsRunning
    {
        get
        {
            lock (_sync)
            {
                return _sidecar is not null && !_sidecar.HasExited && _port > 0;
            }
        }
    }

    public string ResolveModelDirectory(NeuralGuardSettings? settings = null)
    {
        static bool HasManifest(string? dir) =>
            !string.IsNullOrWhiteSpace(dir) &&
            Directory.Exists(dir) &&
            File.Exists(Path.Combine(dir, "manifest.json"));

        var s = settings ?? _settingsStore.Load();
        if (HasManifest(s.ModelDirectory))
        {
            return s.ModelDirectory!;
        }

        var defaultDir = NeuralGuardSettingsStore.DefaultModelDirectory();
        if (HasManifest(defaultDir))
        {
            return defaultDir;
        }

        var envDir = Environment.GetEnvironmentVariable("LOCKTIER_NEURAL_BUNDLE_DIR");
        if (HasManifest(envDir))
        {
            return envDir!;
        }

        if (!string.IsNullOrWhiteSpace(s.ModelDirectory) && Directory.Exists(s.ModelDirectory))
        {
            return s.ModelDirectory;
        }

        return defaultDir;
    }

    public string? ResolveSidecarBinary(NeuralGuardSettings? settings = null)
    {
        var s = settings ?? _settingsStore.Load();
        var exeName = OperatingSystem.IsWindows() ? "locktier-neurald.exe" : "locktier-neurald";
        var candidates = new List<string?>
        {
            s.SidecarPath,
            Environment.GetEnvironmentVariable("LOCKTIER_NEURALD_PATH"),
            Path.Combine(AppContext.BaseDirectory, exeName),
            Path.Combine(ResolveModelDirectory(s), exeName),
        };

        foreach (var candidate in candidates)
        {
            if (!string.IsNullOrWhiteSpace(candidate) &&
                File.Exists(candidate) &&
                !StorageSafety.IsReparsePointInPath(candidate))
            {
                return Path.GetFullPath(candidate);
            }
        }

        return null;
    }

    public async Task<(bool Started, string Message)> StartAsync(CancellationToken ct = default)
    {
        if (_disposed)
        {
            return (false, "Neural Guard client is disposed.");
        }

        if (IsRunning)
        {
            return (true, "Local AI Behavioral Guard is already running.");
        }

        await _lifecycleGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_disposed)
            {
                return (false, "Neural Guard client is disposed.");
            }

            if (IsRunning)
            {
                return (true, "Local AI Behavioral Guard is already running.");
            }

            return await StartCoreAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    private async Task<(bool Started, string Message)> StartCoreAsync(CancellationToken ct)
    {

        var settings = _settingsStore.Load();
        var modelDir = ResolveModelDirectory(settings);
        var verification = NeuralModelVerifier.VerifyBundle(modelDir);
        if (!verification.IsValid)
        {
            return (false, verification.Summary);
        }

        var sidecarPath = ResolveSidecarBinary(settings);
        if (sidecarPath is null)
        {
            return (false, "locktier-neurald sidecar binary was not found alongside LockTier or the model bundle.");
        }

        // Remove any stale endpoint descriptor left behind by a previous boot or crash before starting.
        TryDeleteStaleEndpointDescriptor();

        var port = AllocateLoopbackPort();
        var token = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));

        var psi = new ProcessStartInfo
        {
            FileName = sidecarPath,
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        psi.ArgumentList.Add("--bundle");
        psi.ArgumentList.Add(modelDir);
        psi.ArgumentList.Add("--port");
        psi.ArgumentList.Add(port.ToString(System.Globalization.CultureInfo.InvariantCulture));
        psi.ArgumentList.Add("--threads");
        psi.ArgumentList.Add("2");
        psi.Environment["LOCKTIER_NEURAL_TOKEN"] = token;

        Process? proc;
        nint jobHandle = 0;
        try
        {
            proc = Process.Start(psi);
            if (proc is null)
            {
                return (false, "Failed to start locktier-neurald process.");
            }

            try
            {
                proc.PriorityClass = ProcessPriorityClass.BelowNormal;
            }
            catch
            {
            }

            // Drain stdout/stderr asynchronously from launch so OS pipe buffers (~4 KB on Windows)
            // can never stall locktier-neurald while keeping the last stderr lines for startup diagnostics.
            var startupStderr = new StringBuilder();
            proc.OutputDataReceived += (_, _) => { };
            proc.ErrorDataReceived += (_, e) =>
            {
                if (e.Data is not null)
                {
                    lock (startupStderr)
                    {
                        if (startupStderr.Length < 2048)
                        {
                            startupStderr.AppendLine(e.Data);
                        }
                    }
                }
            };
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            jobHandle = TryBindWindowsKillOnCloseJob(proc);
        }
        catch (Exception ex)
        {
            return (false, $"Could not start locktier-neurald: {ex.Message}");
        }

        lock (_sync)
        {
            CloseWindowsJobHandle(_windowsJobHandle);
            _windowsJobHandle = jobHandle;
            _sidecar = proc;
            _port = port;
            _sessionToken = token;
            _workerCts?.Cancel();
            _workerCts?.Dispose();
            _workerCts = new CancellationTokenSource();
        }

        // Wait up to 20s for loopback /health readiness (cold boot + AV scan of onnxruntime.dll can exceed 4s).
        for (var i = 0; i < 100; i++)
        {
            if (proc.HasExited)
            {
                var exitCode = -1;
                try
                {
                    exitCode = proc.ExitCode;
                }
                catch
                {
                }

                Stop();
                return (false, $"locktier-neurald exited ({exitCode}).");
            }

            var health = await GetHealthAsync(ct).ConfigureAwait(false);
            if (health.Running)
            {
                if (TryWriteEndpointDescriptor(port, token, proc.Id))
                {
                    lock (_sync)
                    {
                        _ownedEndpointPid = proc.Id;
                    }
                }
                _ = Task.Run(() => DrainQueueAsync(_workerCts!.Token), CancellationToken.None);
                var edgeLabel = settings.EdgeJudgeEnabled
                    ? "local CPU + opt-in zero-PII Edge Judge"
                    : "100% local CPU · Edge Judge OFF";
                return (true, $"LockTier Neural running (model v{health.ModelVersion}, {edgeLabel}).");
            }

            await Task.Delay(200, ct).ConfigureAwait(false);
        }

        Stop();
        return (false, "locktier-neurald did not become ready in time.");
    }

    public void Stop()
    {
        Process? proc;
        int? ownedEndpointPid;
        CancellationTokenSource? cts;
        nint jobHandle;
        lock (_sync)
        {
            proc = _sidecar;
            _sidecar = null;
            ownedEndpointPid = _ownedEndpointPid;
            _ownedEndpointPid = null;
            jobHandle = _windowsJobHandle;
            _windowsJobHandle = 0;
            _port = 0;
            _sessionToken = string.Empty;
            cts = _workerCts;
            _workerCts = null;
        }

        try { cts?.Cancel(); } catch { }
        try { cts?.Dispose(); } catch { }
        if (ownedEndpointPid.HasValue)
        {
            TryDeleteEndpointDescriptor(ownedEndpointPid.Value);
        }
        CloseWindowsJobHandle(jobHandle);
        if (proc is not null)
        {
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                    proc.WaitForExit(1500);
                }
            }
            catch
            {
            }
            finally
            {
                proc.Dispose();
            }
        }
    }

    public bool TryEnqueue(NormalizedBehaviorEvent ev)
    {
        if (_disposed || !IsRunning || ev is null)
        {
            return false;
        }

        lock (_sync)
        {
            if (_benignAllowlist.Contains(ev.AppFamily))
            {
                return false;
            }
        }

        return _queue.Writer.TryWrite(ev);
    }

    public bool IsAllowlisted(string appFamily)
    {
        if (string.IsNullOrWhiteSpace(appFamily)) return false;
        lock (_sync)
        {
            return _benignAllowlist.Contains(appFamily.Trim());
        }
    }

    public async Task MarkBenignAsync(string appFamily, string? entityId = null, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(appFamily)) return;
        var clean = appFamily.Trim();
        lock (_sync)
        {
            _benignAllowlist.Add(clean);
        }

        var current = _settingsStore.Load();
        var updatedList = (current.AllowlistedAppFamilies ?? Array.Empty<string>())
            .Append(clean)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        _settingsStore.Save(current with { AllowlistedAppFamilies = updatedList });

        if (!string.IsNullOrWhiteSpace(entityId) && IsRunning)
        {
            try
            {
                using var req = CreateRequest(HttpMethod.Post, "/reset-entity", BuildResetEntityPayloadJson(entityId));
                using var _ = await _http.SendAsync(req, ct).ConfigureAwait(false);
            }
            catch
            {
            }
        }
    }

    public IReadOnlyList<string> GetAllowlistedApps()
    {
        lock (_sync)
        {
            return _benignAllowlist.OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToArray();
        }
    }

    public void RemoveAllowlistEntry(string appFamily)
    {
        if (string.IsNullOrWhiteSpace(appFamily)) return;
        var clean = appFamily.Trim();
        lock (_sync)
        {
            _benignAllowlist.Remove(clean);
        }

        var current = _settingsStore.Load();
        var updatedList = (current.AllowlistedAppFamilies ?? Array.Empty<string>())
            .Where(s => !string.Equals(s, clean, StringComparison.OrdinalIgnoreCase))
            .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        _settingsStore.Save(current with { AllowlistedAppFamilies = updatedList });
    }

    public async Task<NeuralGuardHealth> GetHealthAsync(CancellationToken ct = default)
    {
        if (!IsRunning)
        {
            return new NeuralGuardHealth(false, "", 0, 0, 0f, "Stopped");
        }

        try
        {
            using var req = CreateRequest(HttpMethod.Get, "/health", null);
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return new NeuralGuardHealth(false, "", 0, 0, 0f, $"HTTP {(int)resp.StatusCode}");
            }

            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            return new NeuralGuardHealth(
                Running: true,
                ModelVersion: root.TryGetProperty("modelVersion", out var mv) ? (mv.GetString() ?? "1.0.0") : "1.0.0",
                EventsScored: root.TryGetProperty("eventsScored", out var es) ? es.GetInt64() : 0,
                TrackedEntities: root.TryGetProperty("trackedEntities", out var te) ? te.GetInt32() : 0,
                P50LatencyMs: root.TryGetProperty("p50LatencyMs", out var lat) ? lat.GetSingle() : 0f,
                StatusMessage: "Running (100% local CPU ONNX)");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return new NeuralGuardHealth(false, "", 0, 0, 0f, ex.Message);
        }
    }

    public async Task<NeuralScoreResult?> ScoreAsync(NormalizedBehaviorEvent ev, CancellationToken ct = default)
    {
        if (!IsRunning) return null;
        if (IsAllowlisted(ev.AppFamily)) return null;

        var payload = BuildScorePayloadJson(ev);

        try
        {
            using var req = CreateRequest(HttpMethod.Post, "/score", payload);
            using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return null;
            if (resp.Content.Headers.ContentLength is > EndpointScoreResponseMaxBytes) return null;

            var body = await ReadBoundedResponseTextAsync(resp.Content, EndpointScoreResponseMaxBytes, ct).ConfigureAwait(false);
            if (body is null || !TryParseLocalScoreResult(body, out var localScore) || localScore is null) return null;

            // Stage-2 Hybrid Bridge: only ~0.1% suspicious events include an anonymized numeric EscalationPayload.
            // Escalates strictly anonymized quantized behavioral signals (0 text, 0 paths, 0 PII) to
            // guard.opendkg.org/v1/neural/judge when enabled and not in Strict Offline Mode.
            var finalScore = localScore.EscalationPayload is not null
                ? await TryEscalateToEdgeJudgeAsync(localScore, ct: ct).ConfigureAwait(false)
                : localScore;

            EventScored?.Invoke(ev, finalScore);
            return finalScore;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return null;
        }
    }

    /// <summary>
    /// Fast bounded pre-execution scoring helper (~2 ms local + optional ~2 ms Edge Judge)
    /// used by Layer 10 Grey-Zone ClickFix escalation and in-process agent guards.
    /// Returns <c>null</c> cleanly on timeout or if the sidecar is not running.
    /// </summary>
    public async Task<NeuralScoreResult?> ScorePreExecutionAsync(
        NormalizedBehaviorEvent ev,
        int timeoutMs = 45,
        CancellationToken ct = default)
    {
        if (!IsRunning || ev is null) return null;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(Math.Clamp(timeoutMs, 10, 2000));
        try
        {
            return await ScoreAsync(ev, linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return null;
        }
    }

    public static string DefaultEndpointDescriptorPath()
    {
        var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(baseDir))
        {
            baseDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                ".local",
                "share");
        }

        return Path.Combine(baseDir, "LockTier", "neurald-endpoint.json");
    }

    /// <summary>
    /// Connects to an already-warm <c>locktier-neurald</c> loopback sidecar discovered via
    /// <c>neurald-endpoint.json</c> (verifying symlink safety and live PID) so headless
    /// <c>locktier mcp-wrap</c> and agent hooks share one warm ONNX runtime in ~2 ms.
    /// </summary>
    public static async Task<NeuralScoreResult?> TryScoreViaRunningSidecarAsync(
        NormalizedBehaviorEvent ev,
        int timeoutMs = 45,
        string? descriptorPath = null,
        CancellationToken ct = default)
    {
        if (ev is null) return null;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(Math.Clamp(timeoutMs, 10, 2000));
        if (linked.IsCancellationRequested)
        {
            return null;
        }

        string path;
        try
        {
            path = string.IsNullOrWhiteSpace(descriptorPath)
                ? DefaultEndpointDescriptorPath()
                : Path.GetFullPath(descriptorPath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }

        if (!File.Exists(path) || StorageSafety.IsReparsePointInPath(path))
        {
            return null;
        }

        if (!TryReadBoundedUtf8File(path, EndpointDescriptorMaxBytes, out var rawDescriptor) ||
            !TryParseEndpointDescriptor(rawDescriptor, out var desc) ||
            desc is null)
        {
            return null;
        }

        if (!TryValidateEndpointProcess(desc.ProcessId, desc.StartedUtc, DateTimeOffset.UtcNow))
        {
            return null;
        }

        var payload = BuildScorePayloadJson(ev);
        if (linked.IsCancellationRequested)
        {
            return null;
        }

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{desc.Port}/score")
            {
                Content = new StringContent(payload, Encoding.UTF8, "application/json"),
            };
            req.Headers.Add("X-LockTier-Neural-Token", desc.Token);
            using var resp = await WarmSidecarHttpClient.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, linked.Token).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return null;
            if (resp.Content.Headers.ContentLength is > EndpointScoreResponseMaxBytes) return null;

            var body = await ReadBoundedResponseTextAsync(resp.Content, EndpointScoreResponseMaxBytes, linked.Token).ConfigureAwait(false);
            if (body is null || !TryParseLocalScoreResult(body, out var localScore) || localScore is null) return null;

            // In a tight local pre-execution budget (<= 150ms), return localScore directly rather than
            // allocating a cold client and blocking on a remote TLS handshake to guard.opendkg.org.
            if (localScore.EscalationPayload is not null && timeoutMs >= 300)
            {
                using var helperClient = new NeuralGuardClient();
                return await helperClient.TryEscalateToEdgeJudgeAsync(localScore, ct: linked.Token).ConfigureAwait(false);
            }

            return localScore;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException or JsonException or IOException)
        {
            return null;
        }
    }

    private const int MaxEntityIdRunes = 96;
    private const int MaxSurfaceRunes = 32;
    private const int MaxScoreConcepts = 32;
    private const int MaxScoreFamilyLength = 64;
    private const int MaxScoreConceptLength = 128;

    internal const int EndpointMinimumPort = 1024;
    internal const int EndpointMaximumPort = 65535;
    internal const int EndpointTokenHexLength = 64;
    internal const int EndpointDescriptorMaxBytes = 2048;
    internal const int EndpointScoreResponseMaxBytes = 16384;
    internal static readonly TimeSpan EndpointDescriptorMaxAge = TimeSpan.FromHours(24);
    private static readonly Regex EndpointTokenRegex = new(
        "^[0-9a-fA-F]{64}$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    internal static bool IsValidEndpointToken(string? token) =>
        token is not null && EndpointTokenRegex.IsMatch(token);
    private static readonly TimeSpan EndpointFutureSkewTolerance = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan EndpointProcessStartTolerance = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan EndpointProcessStartMaxLag = TimeSpan.FromSeconds(30);

    internal static string BuildOpaqueEntityId(string? entityId)
    {
        var raw = (entityId ?? string.Empty).Trim();
        if (raw.Length == 0)
        {
            raw = "anonymous";
        }

        var digest = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        return "e:" + Convert.ToHexStringLower(digest.AsSpan(0, 16));
    }

    internal static string BuildResetEntityPayloadJson(string entityId) =>
        JsonSerializer.Serialize(new { entityId = BuildOpaqueEntityId(entityId) }, JsonOptions);

    private static string BuildScorePayloadJson(NormalizedBehaviorEvent ev)
    {
        // Sidecar entity IDs are opaque state-table keys: send a stable keyed digest instead of
        // raw caller/session identifiers, and bound the surface tag before feature extraction.
        var safeEvent = ev with
        {
            EntityId = BuildOpaqueEntityId(ev.EntityId),
            Surface = NeuralBehaviorFeatureExtractor.RedactText(ev.Surface, MaxSurfaceRunes),
        };
        var (canonical, features, deltaTNorm) = NeuralBehaviorFeatureExtractor.Extract(safeEvent);
        return JsonSerializer.Serialize(new
        {
            entityId = safeEvent.EntityId,
            canonicalText = canonical,
            features,
            deltaT = deltaTNorm,
        }, JsonOptions);
    }

    private static bool TryParseLocalScoreResult(string body, out NeuralScoreResult? score)
    {
        score = null;
        if (string.IsNullOrWhiteSpace(body) || body.Length > EndpointScoreResponseMaxBytes)
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(body, new JsonDocumentOptions
            {
                MaxDepth = 8,
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
            });
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            if (!TryGetRequiredNumber(root, "riskScore", out var riskScore) ||
                !double.IsFinite(riskScore) || riskScore < 0.0 || riskScore > 1.0 ||
                !TryGetRequiredBool(root, "advisory", out var advisory) ||
                !TryGetRequiredBool(root, "highConfidence", out var highConfidence) ||
                !TryGetRequiredString(root, "family", MaxScoreFamilyLength, out var family) ||
                family.Length == 0 ||
                !root.TryGetProperty("concepts", out var conceptsElement) ||
                conceptsElement.ValueKind != JsonValueKind.Array)
            {
                return false;
            }

            var concepts = new List<string>();
            foreach (var conceptElement in conceptsElement.EnumerateArray())
            {
                if (concepts.Count >= MaxScoreConcepts || conceptElement.ValueKind != JsonValueKind.String)
                {
                    return false;
                }

                var concept = conceptElement.GetString();
                if (concept is null || concept.Length > MaxScoreConceptLength)
                {
                    return false;
                }

                concepts.Add(concept);
            }

            if (!TryGetRequiredNumber(root, "latencyMs", out var latency) ||
                !double.IsFinite(latency) || latency < 0.0 || latency > 60000.0)
            {
                return false;
            }

            NeuralEscalationPayload? escalation = null;
            if (root.TryGetProperty("escalationPayload", out var escalationElement) &&
                escalationElement.ValueKind != JsonValueKind.Null)
            {
                if (escalationElement.ValueKind != JsonValueKind.Object ||
                    !TryGetRequiredString(escalationElement, "encoderVersion", 32, out var encoderVersion) ||
                    encoderVersion.Length == 0 ||
                    !TryGetRequiredString(escalationElement, "embeddingsBase64", 8192, out var embeddingsBase64) ||
                    embeddingsBase64.Length == 0 ||
                    !TryGetFloatArray(escalationElement, "scales", 1, 64, out var scales) ||
                    !TryGetFloatArray(escalationElement, "dts", scales.Count, scales.Count, out var dts))
                {
                    return false;
                }

                escalation = new NeuralEscalationPayload(encoderVersion, embeddingsBase64, scales, dts);
            }

            score = new NeuralScoreResult(
                RiskScore: (float)riskScore,
                Advisory: advisory,
                HighConfidence: highConfidence,
                Family: family,
                Concepts: concepts,
                LatencyMs: (float)latency,
                EscalationPayload: escalation);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool TryGetRequiredNumber(JsonElement element, string name, out double value)
    {
        value = 0;
        return element.TryGetProperty(name, out var property) &&
               property.ValueKind == JsonValueKind.Number &&
               property.TryGetDouble(out value);
    }

    private static bool TryGetRequiredBool(JsonElement element, string name, out bool value)
    {
        value = false;
        if (!element.TryGetProperty(name, out var property) ||
            property.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            return false;
        }

        value = property.GetBoolean();
        return true;
    }

    private static bool TryGetRequiredString(JsonElement element, string name, int maxLength, out string value)
    {
        value = string.Empty;
        if (!element.TryGetProperty(name, out var property) || property.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        var text = property.GetString();
        if (text is null || text.Length > maxLength)
        {
            return false;
        }

        value = text;
        return true;
    }

    private static bool TryGetFloatArray(JsonElement element, string name, int minCount, int maxCount, out List<float> values)
    {
        values = new List<float>();
        if (!element.TryGetProperty(name, out var property) ||
            property.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        var count = property.GetArrayLength();
        if (count < minCount || count > maxCount)
        {
            return false;
        }

        foreach (var item in property.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Number ||
                !item.TryGetSingle(out var value) ||
                !float.IsFinite(value))
            {
                values.Clear();
                return false;
            }

            values.Add(value);
        }

        return true;
    }

    private static bool TryReadBoundedUtf8File(string path, int maxBytes, out string text)
    {
        text = string.Empty;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length <= 0 || info.Length > maxBytes)
            {
                return false;
            }

            if (StorageSafety.IsReparsePointInPath(path) || !AreEndpointPermissionsStrict(path))
            {
                return false;
            }

            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.SequentialScan);
            if (stream.Length <= 0 || stream.Length > maxBytes)
            {
                return false;
            }

            if (StorageSafety.IsReparsePointInPath(path))
            {
                return false;
            }

            var length = (int)stream.Length;
            var buffer = new byte[length];
            stream.ReadExactly(buffer, 0, length);
            text = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(buffer);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or DecoderFallbackException or PathTooLongException)
        {
            return false;
        }
    }

    internal static bool IsStrictUnixEndpointFileMode(UnixFileMode mode) =>
        (mode & UnixFileMode.UserRead) != 0 &&
        (mode & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                 UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) == 0;

    internal static bool IsStrictUnixEndpointDirectoryMode(UnixFileMode mode) =>
        (mode & UnixFileMode.UserExecute) != 0 &&
        (mode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) == 0;

    internal static bool AreEndpointPermissionsStrict(string filePath)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                return AreWindowsEndpointPermissionsStrict(filePath);
            }

            if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS() || OperatingSystem.IsFreeBSD())
            {
                var fileMode = File.GetUnixFileMode(filePath);
                if (!IsStrictUnixEndpointFileMode(fileMode))
                {
                    return false;
                }

                var directory = Path.GetDirectoryName(Path.GetFullPath(filePath));
                if (string.IsNullOrWhiteSpace(directory) || !Directory.Exists(directory))
                {
                    return false;
                }

                return IsStrictUnixEndpointDirectoryMode(File.GetUnixFileMode(directory));
            }

            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or System.Security.SecurityException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool AreWindowsEndpointPermissionsStrict(string filePath)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var currentUser = identity.User;
        if (currentUser is null)
        {
            return false;
        }

        var fileInfo = new FileInfo(filePath);
        var fileSecurity = fileInfo.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        var owner = fileSecurity.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (!IsTrustedEndpointSid(owner, currentUser))
        {
            return false;
        }

        if (!AreEndpointAccessRulesRestricted(
                fileSecurity.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)),
                currentUser,
                denyAnyOtherPrincipal: true))
        {
            return false;
        }

        var directory = Path.GetDirectoryName(Path.GetFullPath(filePath));
        if (string.IsNullOrWhiteSpace(directory) || !Directory.Exists(directory))
        {
            return false;
        }

        var directorySecurity = new DirectoryInfo(directory).GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        var directoryOwner = directorySecurity.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (!IsTrustedEndpointSid(directoryOwner, currentUser))
        {
            return false;
        }

        return AreEndpointAccessRulesRestricted(
            directorySecurity.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)),
            currentUser,
            denyAnyOtherPrincipal: false);
    }

    [SupportedOSPlatform("windows")]
    private static bool IsTrustedEndpointSid(SecurityIdentifier? sid, SecurityIdentifier currentUser)
    {
        if (sid is null)
        {
            return false;
        }

        return sid.Equals(currentUser) ||
               sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
               sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);
    }

    [SupportedOSPlatform("windows")]
    private static bool AreEndpointAccessRulesRestricted(
        AuthorizationRuleCollection rules,
        SecurityIdentifier currentUser,
        bool denyAnyOtherPrincipal)
    {
        const FileSystemRights directoryMutationRights =
            FileSystemRights.WriteData |
            FileSystemRights.AppendData |
            FileSystemRights.WriteExtendedAttributes |
            FileSystemRights.WriteAttributes |
            FileSystemRights.Delete |
            FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions |
            FileSystemRights.TakeOwnership |
            FileSystemRights.Modify |
            FileSystemRights.FullControl;

        foreach (AuthorizationRule rule in rules)
        {
            if (rule is not FileSystemAccessRule fileRule ||
                fileRule.AccessControlType != AccessControlType.Allow)
            {
                continue;
            }

            var sid = fileRule.IdentityReference as SecurityIdentifier;
            if (IsTrustedEndpointSid(sid, currentUser))
            {
                continue;
            }

            if (denyAnyOtherPrincipal)
            {
                return false;
            }

            if ((fileRule.FileSystemRights & directoryMutationRights) != 0)
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryParseEndpointDescriptor(string raw, out NeuralEndpointDescriptor? descriptor)
    {
        descriptor = null;
        if (string.IsNullOrEmpty(raw) || raw.Length > EndpointDescriptorMaxBytes)
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(raw, new JsonDocumentOptions
            {
                MaxDepth = 8,
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
            });
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int? port = null;
            string? token = null;
            int? processId = null;
            string? startedUtc = null;
            foreach (var property in root.EnumerateObject())
            {
                if (!seen.Add(property.Name))
                {
                    return false;
                }

                var value = property.Value;
                if (string.Equals(property.Name, "port", StringComparison.OrdinalIgnoreCase))
                {
                    if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out var parsedPort))
                    {
                        return false;
                    }

                    port = parsedPort;
                }
                else if (string.Equals(property.Name, "token", StringComparison.OrdinalIgnoreCase))
                {
                    if (value.ValueKind != JsonValueKind.String)
                    {
                        return false;
                    }

                    token = value.GetString();
                }
                else if (string.Equals(property.Name, "processId", StringComparison.OrdinalIgnoreCase))
                {
                    if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out var parsedPid))
                    {
                        return false;
                    }

                    processId = parsedPid;
                }
                else if (string.Equals(property.Name, "startedUtc", StringComparison.OrdinalIgnoreCase))
                {
                    if (value.ValueKind != JsonValueKind.String)
                    {
                        return false;
                    }

                    startedUtc = value.GetString();
                }
                else
                {
                    return false;
                }
            }

            if (port is null || port < EndpointMinimumPort || port > EndpointMaximumPort ||
                !IsValidEndpointToken(token) ||
                processId is null || processId <= 0 ||
                string.IsNullOrWhiteSpace(startedUtc))
            {
                return false;
            }

            descriptor = new NeuralEndpointDescriptor(port.Value, token!, processId.Value, startedUtc!);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static async Task<string?> ReadBoundedResponseTextAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        try
        {
            await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            var buffer = new byte[Math.Min(maxBytes + 1, 8192)];
            using var ms = new MemoryStream();
            while (true)
            {
                var read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false);
                if (read <= 0)
                {
                    break;
                }

                if (ms.Length + read > maxBytes)
                {
                    return null;
                }

                ms.Write(buffer, 0, read);
            }

            return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
        }
        catch (Exception ex) when (ex is IOException or HttpRequestException or OperationCanceledException or ObjectDisposedException)
        {
            return null;
        }
    }

    /// <summary>
    /// Test-only seam for resolving the executable image name of a process ID without spawning
    /// the real sidecar binary. Production always reads the live OS process image.
    /// </summary>
    internal static Func<int, string?>? EndpointProcessImageResolverForTests { get; set; }

    private static bool TryValidateEndpointProcess(int processId, string? startedUtcRaw, DateTimeOffset nowUtc)
    {
        if (processId <= 0)
        {
            return false;
        }

        if (!DateTimeOffset.TryParse(
                startedUtcRaw,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out var startedUtc))
        {
            return false;
        }

        // Reject future-dated descriptors; live process StartTime binding below prevents PID reuse
        // without artificially expiring long-running desktop sessions after 24 hours.
        var age = nowUtc - startedUtc;
        if (age < -EndpointFutureSkewTolerance)
        {
            return false;
        }

        try
        {
            using var process = Process.GetProcessById(processId);
            if (process.HasExited)
            {
                return false;
            }

            DateTime processStartUtc;
            try
            {
                processStartUtc = process.StartTime.ToUniversalTime();
            }
            catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException)
            {
                return false;
            }

            // Bind the descriptor timestamp to this exact process instance so a stale PID reused
            // by an unrelated process cannot be adopted as the warm sidecar.
            var startedInstanceUtc = startedUtc.UtcDateTime;
            if (startedInstanceUtc < processStartUtc - EndpointProcessStartTolerance ||
                startedInstanceUtc > processStartUtc + EndpointProcessStartMaxLag)
            {
                return false;
            }

            var imageName = ResolveEndpointProcessImage(processId, process);
            return IsNeuraldProcessImageName(imageName);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception or NotSupportedException)
        {
            return false;
        }
    }

    private static string? ResolveEndpointProcessImage(int processId, Process process)
    {
        var resolver = EndpointProcessImageResolverForTests;
        if (resolver is not null)
        {
            return resolver(processId);
        }

        try
        {
            var mainModule = process.MainModule?.FileName;
            if (!string.IsNullOrWhiteSpace(mainModule))
            {
                return mainModule;
            }
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
        }

        try
        {
            return process.ProcessName;
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException)
        {
            return null;
        }
    }

    internal static bool IsNeuraldProcessImageName(string? imageNameOrPath)
    {
        if (string.IsNullOrWhiteSpace(imageNameOrPath))
        {
            return false;
        }

        var name = imageNameOrPath.Trim();
        var separator = name.LastIndexOfAny(['\\', '/']);
        if (separator >= 0)
        {
            name = name[(separator + 1)..];
        }

        if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            name = name[..^4];
        }

        // Linux /proc/<pid>/stat comm and .NET ProcessName truncate to 15 characters.
        return string.Equals(name, "locktier-neurald", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(name, "locktier-neura", StringComparison.OrdinalIgnoreCase);
    }

    private bool TryWriteEndpointDescriptor(int port, string token, int pid)
    {
        string? tmp = null;
        try
        {
            var path = DefaultEndpointDescriptorPath();
            var dir = Path.GetDirectoryName(path);
            if (string.IsNullOrWhiteSpace(dir) || StorageSafety.IsReparsePointInPath(dir))
            {
                return false;
            }

            Directory.CreateDirectory(dir);
            if (StorageSafety.IsReparsePointInPath(path))
            {
                return false;
            }

            var json = JsonSerializer.Serialize(
                new NeuralEndpointDescriptor(port, token, pid, DateTimeOffset.UtcNow.ToString("O")),
                JsonOptions);
            var tmpFile = $"{path}.{Guid.NewGuid():N}.tmp";
            tmp = tmpFile;
            File.WriteAllText(tmpFile, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(tmpFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                catch
                {
                }
            }

            for (var attempt = 0; attempt < 5; attempt++)
            {
                try
                {
                    File.Move(tmpFile, path, overwrite: true);
                    tmp = null;
                    return true;
                }
                catch (Exception ex) when (attempt < 4 && (ex is IOException or UnauthorizedAccessException))
                {
                    Thread.Sleep(20 * (attempt + 1));
                }
            }

            return false;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (tmp is not null)
            {
                try
                {
                    if (File.Exists(tmp))
                    {
                        File.Delete(tmp);
                    }
                }
                catch
                {
                }
            }
        }
    }

    internal static void TryDeleteEndpointDescriptor(int expectedPid, string? descriptorPath = null)
    {
        try
        {
            var path = string.IsNullOrWhiteSpace(descriptorPath)
                ? DefaultEndpointDescriptorPath()
                : Path.GetFullPath(descriptorPath);
            if (!File.Exists(path) || StorageSafety.IsReparsePointInPath(path))
            {
                return;
            }

            if (!TryReadBoundedUtf8File(path, EndpointDescriptorMaxBytes, out var raw) ||
                !TryParseEndpointDescriptor(raw, out var desc) ||
                desc is null ||
                desc.ProcessId != expectedPid)
            {
                return;
            }

            File.Delete(path);
        }
        catch
        {
        }
    }

    internal static void TryDeleteStaleEndpointDescriptor(string? descriptorPath = null)
    {
        try
        {
            var path = string.IsNullOrWhiteSpace(descriptorPath)
                ? DefaultEndpointDescriptorPath()
                : Path.GetFullPath(descriptorPath);
            if (!File.Exists(path) || StorageSafety.IsReparsePointInPath(path))
            {
                return;
            }

            if (!TryReadBoundedUtf8File(path, EndpointDescriptorMaxBytes, out var raw) ||
                !TryParseEndpointDescriptor(raw, out var desc) ||
                desc is null ||
                desc.ProcessId <= 0)
            {
                File.Delete(path);
                return;
            }

            var alive = false;
            try
            {
                using var existing = Process.GetProcessById(desc.ProcessId);
                alive = !existing.HasExited &&
                        existing.ProcessName.Contains("neurald", StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                alive = false;
            }

            if (!alive)
            {
                File.Delete(path);
            }
        }
        catch
        {
        }
    }

    public const string DefaultSignedBundleBaseUrl = "https://guard.opendkg.org/v1/neural/v1.1.0";
    public const string DefaultLatestCatalogUrl = "https://guard.opendkg.org/v1/neural/latest.json";
    public const string DefaultTelemetryEndpointUrl = "https://guard.opendkg.org/v1/neural/telemetry";
    public const string DefaultEdgeJudgeEndpointUrl = "https://guard.opendkg.org/v1/neural/judge";
    public const string DefaultObservatoryNeuralUrl = "https://guard.opendkg.org/?focus=neural";

    internal Func<HttpMessageHandler>? EdgeJudgeHandlerFactoryForTests { get; set; }

    public static bool CanUseEdgeJudge(NeuralGuardSettings? settings, out string reason)
    {
        if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
        {
            reason = "Strict Offline Mode is active; Edge Neural Judge escalation is blocked (local Stage-1 only).";
            return false;
        }

        if (settings is not null && !settings.EdgeJudgeEnabled)
        {
            reason = "Edge Neural Judge is turned OFF; scoring remains 100% local Stage-1.";
            return false;
        }

        reason = "Hybrid 2-Stage Bridge active: 99.9% stays local; ~0.1% suspicious sequences verify via zero-PII embeddings on guard.opendkg.org.";
        return true;
    }

    /// <summary>
    /// Stage-2 Hybrid Bridge escalation: sends ONLY anonymized quantized behavioral signals
    /// (zero file paths, zero commands, zero user data) to the stateless Edge Neural Judge.
    /// Fails safe to the local Stage-1 verdict on offline mode, rate-limit (429), timeout, or error.
    /// </summary>
    public async Task<NeuralScoreResult> TryEscalateToEdgeJudgeAsync(
        NeuralScoreResult localScore,
        string? endpointOverride = null,
        string? licenseKeyOverride = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(localScore);
        var esc = localScore.EscalationPayload;
        if (esc is null ||
            string.IsNullOrWhiteSpace(esc.EmbeddingsBase64) ||
            esc.Scales is null || esc.Scales.Count == 0 ||
            esc.Dts is null || esc.Dts.Count != esc.Scales.Count)
        {
            return localScore with { EscalationPayload = null };
        }

        var settings = _settingsStore.Load();
        if (!CanUseEdgeJudge(settings, out _))
        {
            return localScore with { EscalationPayload = null };
        }

        var targetUrl = string.IsNullOrWhiteSpace(endpointOverride)
            ? (Environment.GetEnvironmentVariable("LOCKTIER_NEURAL_EDGE_URL") ?? DefaultEdgeJudgeEndpointUrl)
            : endpointOverride.Trim();
        if (!Uri.TryCreate(targetUrl, UriKind.Absolute, out var uri) ||
            !(string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
              (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && uri.IsLoopback)))
        {
            return localScore with { EscalationPayload = null };
        }

        try
        {
            using var handler = EdgeJudgeHandlerFactoryForTests?.Invoke() ?? new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                ConnectTimeout = TimeSpan.FromMilliseconds(1500),
            };
            using var client = new HttpClient(handler, disposeHandler: true)
            {
                Timeout = EdgeJudgeTimeout,
            };
            client.DefaultRequestHeaders.UserAgent.ParseAdd("LockTier-NeuralGuard/1.3");
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(EdgeJudgeTimeout);

            var rawLicense = !string.IsNullOrWhiteSpace(licenseKeyOverride)
                ? licenseKeyOverride.Trim()
                : TryLoadRawEnterpriseLicenseKey();
            if (!string.IsNullOrWhiteSpace(rawLicense) &&
                rawLicense.StartsWith("islic1.", StringComparison.Ordinal) &&
                rawLicense.Length <= 8192)
            {
                client.DefaultRequestHeaders.TryAddWithoutValidation("X-LockTier-License", rawLicense);
            }

            var payloadJson = JsonSerializer.Serialize(new
            {
                encoderVersion = string.IsNullOrWhiteSpace(esc.EncoderVersion) ? "1.1.0" : esc.EncoderVersion.Trim(),
                embeddingsBase64 = esc.EmbeddingsBase64,
                scales = esc.Scales,
                dts = esc.Dts,
            }, JsonOptions);

            using var content = new StringContent(payloadJson, Encoding.UTF8, "application/json");
            using var request = new HttpRequestMessage(HttpMethod.Post, uri) { Content = content };
            using var resp = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return localScore with { EscalationPayload = null };
            }

            // Bound response reads to 16 KiB: an oversized or stalled edge response must never
            // buffer unbounded memory or hold the queue worker past the timeout.
            if (resp.Content.Headers.ContentLength is > MaxEdgeResponseBytes)
            {
                return localScore with { EscalationPayload = null };
            }

            var rawBytes = new byte[MaxEdgeResponseBytes + 1];
            var totalBytes = 0;
            await using (var responseStream = await resp.Content.ReadAsStreamAsync(timeoutCts.Token).ConfigureAwait(false))
            {
                while (totalBytes < rawBytes.Length)
                {
                    var read = await responseStream.ReadAsync(
                        rawBytes.AsMemory(totalBytes, rawBytes.Length - totalBytes),
                        timeoutCts.Token).ConfigureAwait(false);
                    if (read == 0)
                    {
                        break;
                    }

                    totalBytes += read;
                }
            }

            if (totalBytes > MaxEdgeResponseBytes)
            {
                return localScore with { EscalationPayload = null };
            }

            var rawResp = Encoding.UTF8.GetString(rawBytes, 0, totalBytes);
            using var doc = JsonDocument.Parse(rawResp, new JsonDocumentOptions { MaxDepth = 16 });
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("riskScore", out var riskEl) ||
                riskEl.ValueKind != JsonValueKind.Number ||
                !riskEl.TryGetDouble(out var riskDouble) ||
                !double.IsFinite(riskDouble) ||
                riskDouble < 0.0 ||
                riskDouble > 1.0)
            {
                return localScore with { EscalationPayload = null };
            }

            var edgeRisk = (float)riskDouble;
            var edgeAdv = root.TryGetProperty("advisory", out var advEl) && advEl.ValueKind == JsonValueKind.True;
            var edgeHigh = root.TryGetProperty("highConfidence", out var highEl) && highEl.ValueKind == JsonValueKind.True;
            var edgeFamily = root.TryGetProperty("family", out var famEl) && famEl.ValueKind == JsonValueKind.String
                ? (famEl.GetString() ?? localScore.Family)
                : localScore.Family;
            var edgeVer = root.TryGetProperty("judgeVersion", out var verEl) && verEl.ValueKind == JsonValueKind.String
                ? verEl.GetString()
                : "edge";
            var edgeTier = root.TryGetProperty("tier", out var tierEl) && tierEl.ValueKind == JsonValueKind.String
                ? tierEl.GetString()
                : "community";

            var edgeConcepts = new List<string>();
            if (root.TryGetProperty("concepts", out var concEl) && concEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in concEl.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String)
                    {
                        var val = item.GetString();
                        if (!string.IsNullOrWhiteSpace(val))
                        {
                            edgeConcepts.Add(val);
                            if (edgeConcepts.Count >= 12) break;
                        }
                    }
                }
            }

            return new NeuralScoreResult(
                RiskScore: edgeRisk,
                Advisory: edgeAdv,
                HighConfidence: edgeHigh,
                Family: edgeFamily,
                Concepts: edgeConcepts.Count > 0 ? edgeConcepts : localScore.Concepts,
                LatencyMs: localScore.LatencyMs,
                EscalationPayload: null,
                EdgeVerified: true,
                EdgeJudgeVersion: edgeVer,
                EdgeTier: edgeTier);
        }
        catch
        {
            return localScore with { EscalationPayload = null };
        }
    }

    private static string? TryLoadRawEnterpriseLicenseKey()
    {
        try
        {
            var machinePath = OperatingSystem.IsWindows()
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LockTier", "license.key")
                : "/etc/locktier/license.key";
            if (File.Exists(machinePath) && !StorageSafety.IsReparsePointInPath(machinePath))
            {
                var txt = File.ReadAllText(machinePath, Encoding.UTF8).Trim();
                if (txt.StartsWith("islic1.", StringComparison.Ordinal)) return txt;
            }

            var envKey = Environment.GetEnvironmentVariable("LOCKTIER_LICENSE_KEY")?.Trim();
            if (!string.IsNullOrWhiteSpace(envKey) && envKey.StartsWith("islic1.", StringComparison.Ordinal))
            {
                return envKey;
            }

            var localDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(localDir))
            {
                var userPath = Path.Combine(localDir, "LockTier", "license.key");
                if (File.Exists(userPath) && !StorageSafety.IsReparsePointInPath(userPath))
                {
                    var txt = File.ReadAllText(userPath, Encoding.UTF8).Trim();
                    if (txt.StartsWith("islic1.", StringComparison.Ordinal)) return txt;
                }
            }
        }
        catch
        {
        }

        return null;
    }

    /// <summary>
    /// Checks <c>guard.opendkg.org/v1/neural/latest.json</c> (300 B) for a newer ECDSA P-256
    /// signed model bundle when Auto-Sync is enabled. Respects Strict Offline Mode and MDM policy.
    /// </summary>
    public async Task<(bool UpdateAvailable, string? LatestVersion, string? BaseUrl)> CheckForModelUpdateAsync(
        string? currentVersion,
        string? catalogUrlOverride = null,
        CancellationToken ct = default)
    {
        if (!CanDownloadModelBundle(out _))
        {
            return (false, null, null);
        }

        var url = string.IsNullOrWhiteSpace(catalogUrlOverride) ? DefaultLatestCatalogUrl : catalogUrlOverride.Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            !(string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
              (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && uri.IsLoopback)))
        {
            return (false, null, null);
        }

        try
        {
            using var handler = new SocketsHttpHandler { AllowAutoRedirect = false, ConnectTimeout = TimeSpan.FromSeconds(5) };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(8) };
            client.DefaultRequestHeaders.UserAgent.ParseAdd("LockTier-NeuralGuard/1.3");
            using var resp = await client.GetAsync(uri, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return (false, null, null);

            var raw = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (raw.Length > 8192) return (false, null, null);

            using var doc = JsonDocument.Parse(raw);
            var root = doc.RootElement;
            var latest = root.TryGetProperty("latestVersion", out var lv) ? lv.GetString()?.Trim() : null;
            var baseUrl = root.TryGetProperty("baseUrl", out var bu) ? bu.GetString()?.Trim() : null;
            if (string.IsNullOrWhiteSpace(latest) || string.IsNullOrWhiteSpace(baseUrl))
            {
                return (false, null, null);
            }

            var curClean = (currentVersion ?? string.Empty).Trim().Split('-', '+')[0];
            var latClean = latest.Split('-', '+')[0];
            var isNewer = Version.TryParse(latClean, out var latVer) && Version.TryParse(curClean, out var curVer)
                ? latVer > curVer
                : !string.Equals(latest, (currentVersion ?? string.Empty).Trim(), StringComparison.OrdinalIgnoreCase);
            return (isNewer, latest, baseUrl);
        }
        catch
        {
            return (false, null, null);
        }
    }

    public static bool CanShareAnonymousTelemetry(NeuralGuardSettings? settings, out string reason)
    {
        if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
        {
            reason = "Strict Offline Mode is active; anonymous Neural pattern sharing is blocked.";
            return false;
        }

        if (settings is null || !settings.CommunitySharingEnabled)
        {
            reason = "Anonymous Neural pattern sharing is OFF (default).";
            return false;
        }

        reason = "Opt-in anonymous pattern sharing is active (enum family & concept counts only; 0 user data).";
        return true;
    }

    /// <summary>
    /// Sends a strict enum-only anonymous behavioral signal to guard.opendkg.org ONLY when
    /// the user has explicitly enabled Neural Community Sharing and Strict Offline is inactive.
    /// Zero paths, domains, IPs, commands, app names, secrets, or device IDs are ever transmitted.
    /// </summary>
    public async Task<bool> TryShareAnonymousFindingAsync(
        NormalizedBehaviorEvent ev,
        NeuralScoreResult score,
        string modelVersion,
        string? endpointOverride = null,
        CancellationToken ct = default)
    {
        if (ev is null || score is null || !score.HighConfidence)
        {
            return false;
        }

        var settings = _settingsStore.Load();
        if (!CanShareAnonymousTelemetry(settings, out _))
        {
            return false;
        }

        var signal = NeuralTelemetrySanitizer.TryCreateSanitized(
            score.Family,
            score.Concepts,
            ev.Surface,
            modelVersion,
            score.HighConfidence);
        if (signal is null)
        {
            return false;
        }

        var targetUrl = string.IsNullOrWhiteSpace(endpointOverride)
            ? (Environment.GetEnvironmentVariable("LOCKTIER_NEURAL_TELEMETRY_URL") ?? DefaultTelemetryEndpointUrl)
            : endpointOverride.Trim();
        if (!Uri.TryCreate(targetUrl, UriKind.Absolute, out var uri) ||
            !(string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
              (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && uri.IsLoopback)))
        {
            return false;
        }

        try
        {
            using var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                ConnectTimeout = TimeSpan.FromSeconds(4),
            };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
            client.DefaultRequestHeaders.UserAgent.ParseAdd("LockTier-NeuralGuard/1.3");
            var json = JsonSerializer.Serialize(new
            {
                family = signal.Family,
                concepts = signal.Concepts,
                surface = signal.Surface,
                model_version = signal.ModelVersion,
                confidence_bucket = signal.ConfidenceBucket,
            });
            using var content = new StringContent(json, Encoding.UTF8, "application/json");
            using var resp = await client.PostAsync(uri, content, ct).ConfigureAwait(false);
            return resp.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    private static readonly string[] SignedBundleArtifacts =
    [
        "manifest.json",
        "event_encoder_int8.onnx",
        "entity_state_int8.onnx",
        "tokenizer.json",
        "calibration.json",
    ];

    public static bool CanDownloadModelBundle(out string reason)
    {
        if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
        {
            reason = "Strict Offline Mode is active; model bundle download is blocked. Load a signed local bundle folder instead.";
            return false;
        }

        reason = "Ready to download the latest ECDSA P-256 signed Neural Guard bundle from guard.opendkg.org.";
        return true;
    }

    /// <summary>
    /// Downloads the ECDSA P-256 signed Neural Guard model bundle from guard.opendkg.org
    /// into a staging directory, verifies the cryptographic signature + expiry + SHA-256 of every file
    /// BEFORE promoting into the local bundle directory (fail-closed; respects Strict Offline Mode).
    /// </summary>
    public async Task<(bool Ok, string Message, string? BundleDirectory)> DownloadSignedBundleAsync(
        string? baseUrlOverride = null,
        string? destinationDirectory = null,
        CancellationToken ct = default)
    {
        if (!CanDownloadModelBundle(out var offlineReason))
        {
            return (false, offlineReason, null);
        }

        var rawBase = string.IsNullOrWhiteSpace(baseUrlOverride)
            ? (Environment.GetEnvironmentVariable("LOCKTIER_NEURAL_CDN_URL") ?? DefaultSignedBundleBaseUrl)
            : baseUrlOverride;
        rawBase = rawBase.Trim().TrimEnd('/');

        if (!Uri.TryCreate(rawBase, UriKind.Absolute, out var baseUri) ||
            !(string.Equals(baseUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
              (string.Equals(baseUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && baseUri.IsLoopback)))
        {
            return (false, "Neural Guard bundle download URL must use HTTPS.", null);
        }

        var targetDir = string.IsNullOrWhiteSpace(destinationDirectory)
            ? NeuralGuardSettingsStore.DefaultModelDirectory()
            : Path.GetFullPath(destinationDirectory);
        var stagingDir = Path.Combine(
            Path.GetDirectoryName(targetDir) ?? Path.GetTempPath(),
            $"neural-stage-{Guid.NewGuid():N}");

        Directory.CreateDirectory(stagingDir);
        try
        {
            using var dlHandler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                ConnectTimeout = TimeSpan.FromSeconds(10),
            };
            using var dlHttp = new HttpClient(dlHandler) { Timeout = TimeSpan.FromSeconds(60) };
            dlHttp.DefaultRequestHeaders.UserAgent.ParseAdd("LockTier-NeuralGuard/1.3");

            const long maxArtifactBytes = 16 * 1024 * 1024;
            foreach (var fileName in SignedBundleArtifacts)
            {
                var url = $"{rawBase}/{fileName}";
                using var resp = await dlHttp.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode)
                {
                    return (false, $"Failed to download {fileName} (HTTP {(int)resp.StatusCode}).", null);
                }

                if (resp.Content.Headers.ContentLength is > maxArtifactBytes)
                {
                    return (false, $"Refused oversized artifact {fileName}.", null);
                }

                var outPath = Path.Combine(stagingDir, fileName);
                await using var netStream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                await using var fs = new FileStream(outPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                var buffer = new byte[65536];
                long written = 0;
                int read;
                while ((read = await netStream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
                {
                    written += read;
                    if (written > maxArtifactBytes)
                    {
                        return (false, $"Artifact {fileName} exceeded maximum size limit.", null);
                    }

                    await fs.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                }
            }

            // Fail-closed ECDSA P-256 + expiresUtc + SHA-256 verification BEFORE touching targetDir.
            var verify = NeuralModelVerifier.VerifyBundle(stagingDir);
            if (!verify.IsValid)
            {
                return (false, $"Downloaded bundle rejected: {verify.Summary}", null);
            }

            Directory.CreateDirectory(targetDir);
            if (StorageSafety.IsReparsePointInPath(targetDir))
            {
                return (false, "Refused symlinked or junctioned model destination directory.", null);
            }

            // Stop the live sidecar before promoting verified artifacts so Windows mmap/file locks
            // on onnx/weights files never abort the update mid-copy.
            var wasRunning = IsRunning;
            if (wasRunning)
            {
                Stop();
            }

            foreach (var fileName in SignedBundleArtifacts)
            {
                File.Copy(Path.Combine(stagingDir, fileName), Path.Combine(targetDir, fileName), overwrite: true);
            }

            var current = _settingsStore.Load();
            _settingsStore.Save(current with { ModelDirectory = targetDir });
            return (true, $"Downloaded & verified {verify.Summary}", targetDir);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or UnauthorizedAccessException)
        {
            return (false, $"Neural Guard bundle download failed: {ex.Message}", null);
        }
        finally
        {
            try
            {
                if (Directory.Exists(stagingDir))
                {
                    Directory.Delete(stagingDir, recursive: true);
                }
            }
            catch
            {
            }
        }
    }

    private async Task DrainQueueAsync(CancellationToken ct)
    {
        try
        {
            await foreach (var ev in _queue.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                try
                {
                    var score = await ScoreAsync(ev, ct).ConfigureAwait(false);
                    if (score is not null && (score.Advisory || score.HighConfidence))
                    {
                        FindingRaised?.Invoke(ev, score);
                        if (score.HighConfidence)
                        {
                            _ = TryShareAnonymousFindingAsync(ev, score, "1.1.0", ct: CancellationToken.None);
                        }
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch
                {
                    // Keep the background reader alive on transient per-event scoring or handler errors.
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private HttpRequestMessage CreateRequest(HttpMethod method, string path, string? jsonBody)
    {
        int port;
        string token;
        lock (_sync)
        {
            port = _port;
            token = _sessionToken;
        }

        var req = new HttpRequestMessage(method, $"http://127.0.0.1:{port}{path}");
        req.Headers.TryAddWithoutValidation("X-LockTier-Neural-Token", token);
        if (jsonBody is not null)
        {
            req.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");
        }

        return req;
    }

    private static int AllocateLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static nint TryBindWindowsKillOnCloseJob(Process proc)
    {
        if (!OperatingSystem.IsWindows())
        {
            return 0;
        }

        nint job = 0;
        try
        {
            job = WindowsJobNative.CreateJobObjectW(0, null);
            if (job == 0) return 0;

            var info = new WindowsJobNative.JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            info.BasicLimitInformation.LimitFlags = WindowsJobNative.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            var len = Marshal.SizeOf<WindowsJobNative.JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
            var ptr = Marshal.AllocHGlobal(len);
            try
            {
                Marshal.StructureToPtr(info, ptr, fDeleteOld: false);
                if (!WindowsJobNative.SetInformationJobObject(job, WindowsJobNative.JobObjectExtendedLimitInformation, ptr, (uint)len))
                {
                    WindowsJobNative.CloseHandle(job);
                    return 0;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(ptr);
            }

            if (!WindowsJobNative.AssignProcessToJobObject(job, proc.Handle))
            {
                WindowsJobNative.CloseHandle(job);
                return 0;
            }

            return job;
        }
        catch
        {
            if (job != 0)
            {
                try { WindowsJobNative.CloseHandle(job); } catch { }
            }

            return 0;
        }
    }

    private static void CloseWindowsJobHandle(nint job)
    {
        if (job == 0 || !OperatingSystem.IsWindows()) return;
        try { WindowsJobNative.CloseHandle(job); } catch { }
    }

    private static class WindowsJobNative
    {
        public const int JobObjectExtendedLimitInformation = 9;
        public const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;

        [StructLayout(LayoutKind.Sequential)]
        public struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public nuint MinimumWorkingSetSize;
            public nuint MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public nint Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct IO_COUNTERS
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public nuint ProcessMemoryLimit;
            public nuint JobMemoryLimit;
            public nuint PeakProcessMemoryUsed;
            public nuint PeakJobMemoryUsed;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern nint CreateJobObjectW(nint lpJobAttributes, string? lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetInformationJobObject(nint hJob, int infoType, nint lpJobObjectInfo, uint cbJobObjectInfoLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool AssignProcessToJobObject(nint hJob, nint hProcess);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseHandle(nint hObject);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _queue.Writer.TryComplete();
        Stop();
        _http.Dispose();
    }
}
