// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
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

    private readonly object _sync = new();
    private readonly NeuralGuardSettingsStore _settingsStore;
    private readonly HttpClient _http;
    private readonly Channel<NormalizedBehaviorEvent> _queue;
    private readonly HashSet<string> _benignAllowlist = new(StringComparer.OrdinalIgnoreCase);

    private Process? _sidecar;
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
        }
        catch (Exception ex)
        {
            return (false, $"Could not start locktier-neurald: {ex.Message}");
        }

        lock (_sync)
        {
            _sidecar = proc;
            _port = port;
            _sessionToken = token;
            _workerCts?.Cancel();
            _workerCts?.Dispose();
            _workerCts = new CancellationTokenSource();
        }

        // Wait up to 4s for loopback /health readiness
        for (var i = 0; i < 20; i++)
        {
            if (proc.HasExited)
            {
                var err = await proc.StandardError.ReadToEndAsync(ct).ConfigureAwait(false);
                Stop();
                return (false, $"locktier-neurald exited ({proc.ExitCode}): {err.Trim()}");
            }

            var health = await GetHealthAsync(ct).ConfigureAwait(false);
            if (health.Running)
            {
                _ = Task.Run(() => DrainQueueAsync(_workerCts!.Token), CancellationToken.None);
                return (true, $"Local AI Behavioral Guard running (model v{health.ModelVersion}, CPU-only, 0 cloud calls).");
            }

            await Task.Delay(200, ct).ConfigureAwait(false);
        }

        Stop();
        return (false, "locktier-neurald did not become ready in time.");
    }

    public void Stop()
    {
        Process? proc;
        CancellationTokenSource? cts;
        lock (_sync)
        {
            proc = _sidecar;
            _sidecar = null;
            _port = 0;
            _sessionToken = string.Empty;
            cts = _workerCts;
            _workerCts = null;
        }

        try { cts?.Cancel(); } catch { }
        try { cts?.Dispose(); } catch { }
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
                using var req = CreateRequest(HttpMethod.Post, "/reset-entity", JsonSerializer.Serialize(new { entityId }, JsonOptions));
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

        var (canonical, features, deltaTNorm) = NeuralBehaviorFeatureExtractor.Extract(ev);
        var payload = JsonSerializer.Serialize(new
        {
            entityId = ev.EntityId,
            canonicalText = canonical,
            features,
            deltaT = deltaTNorm,
        }, JsonOptions);

        try
        {
            using var req = CreateRequest(HttpMethod.Post, "/score", payload);
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return null;

            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            return JsonSerializer.Deserialize<NeuralScoreResult>(body, JsonOptions);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return null;
        }
    }

    public const string DefaultSignedBundleBaseUrl = "https://guard.opendkg.org/v1/neural/v1.1.0";
    public const string DefaultLatestCatalogUrl = "https://guard.opendkg.org/v1/neural/latest.json";
    public const string DefaultTelemetryEndpointUrl = "https://guard.opendkg.org/v1/neural/telemetry";
    public const string DefaultObservatoryNeuralUrl = "https://guard.opendkg.org/?focus=neural";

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

            var isNewer = !string.Equals(latest, (currentVersion ?? string.Empty).Trim(), StringComparison.OrdinalIgnoreCase);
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

        reason = "Ready to download ECDSA P-256 signed Neural Guard v1.1.0 bundle (~4.7 MB) from guard.opendkg.org.";
        return true;
    }

    /// <summary>
    /// Downloads the ECDSA P-256 signed Neural Guard model bundle from Cloudflare R2 / guard.opendkg.org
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

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _queue.Writer.TryComplete();
        Stop();
        _http.Dispose();
    }
}
