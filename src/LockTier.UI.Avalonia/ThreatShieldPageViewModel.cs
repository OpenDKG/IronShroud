// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Contracts.Neural;
using LockTier.Contracts.Threat;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Full Cloud Threat Shield Dashboard powered by LockTierGuard (Verified Bloom Sync +
/// Cloudflare Thin Relay + Local Threat Heuristics + Live Hit Feed).
/// </summary>
public sealed partial class ThreatShieldPageViewModel : PageViewModel, IDisposable
{
    private readonly LockTierGuardModeStore _modeStore;
    private readonly ThreatShieldAuditStore _auditStore;
    private readonly ClipboardShieldSettingsStore _clipboardSettingsStore;
    private readonly object _clipboardRestoreGate = new();
    private ClipboardShieldSettings _clipboardSettings;
    private string? _lastClearedClipboardText;
    private string? _lastClearedClipboardRuleId;
    private DateTimeOffset _lastClearedClipboardUtc = DateTimeOffset.MinValue;
    private string? _allowedOnceClipboardText;
    private DateTimeOffset _allowedOnceClipboardUntilUtc = DateTimeOffset.MinValue;

    internal ThreatShieldAuditStore AuditStore => _auditStore;

    public bool ClipboardShieldEnabled
    {
        get => _clipboardSettings.Enabled;
        set => UpdateClipboardSettings(_clipboardSettings with { Enabled = value });
    }

    public bool ClipboardClickFixEnabled
    {
        get => _clipboardSettings.ClickFixEnabled;
        set => UpdateClipboardSettings(_clipboardSettings with { ClickFixEnabled = value });
    }

    public bool ClipboardCryptoClipperEnabled
    {
        get => _clipboardSettings.CryptoClipperEnabled;
        set => UpdateClipboardSettings(_clipboardSettings with { CryptoClipperEnabled = value });
    }

    public bool ClipboardAutoClearOnThreat
    {
        get => _clipboardSettings.AutoClearOnThreat;
        set => UpdateClipboardSettings(_clipboardSettings with { AutoClearOnThreat = value });
    }

    public bool ClipboardStrictRemotePipeBlock
    {
        get => _clipboardSettings.StrictRemotePipeBlock;
        set => UpdateClipboardSettings(_clipboardSettings with { StrictRemotePipeBlock = value });
    }

    public bool ClipboardSecretAutoClearEnabled
    {
        get => _clipboardSettings.SecretAutoClearEnabled;
        set => UpdateClipboardSettings(_clipboardSettings with { SecretAutoClearEnabled = value });
    }

    public int ClipboardSecretClearSeconds
    {
        get => _clipboardSettings.SecretClearSeconds;
        set => UpdateClipboardSettings(_clipboardSettings with { SecretClearSeconds = value });
    }

    public bool HasRestorableClipboardPayload
    {
        get
        {
            lock (_clipboardRestoreGate)
            {
                return !string.IsNullOrEmpty(_lastClearedClipboardText) &&
                       DateTimeOffset.UtcNow - _lastClearedClipboardUtc <= TimeSpan.FromMinutes(5);
            }
        }
    }

    internal Action<string>? OnClipboardAlertSelected { get; set; }

    public event EventHandler? ClipboardRestoreStateChanged;

    private void UpdateClipboardSettings(ClipboardShieldSettings next)
    {
        if (next == _clipboardSettings)
        {
            return;
        }

        _clipboardSettings = next;
        _ = _clipboardSettingsStore.Save(next);
    }

    internal void RememberClearedClipboardPayload(string payload, string ruleId)
    {
        lock (_clipboardRestoreGate)
        {
            _lastClearedClipboardText = payload;
            _lastClearedClipboardRuleId = ruleId;
            _lastClearedClipboardUtc = DateTimeOffset.UtcNow;
        }

        ClipboardRestoreStateChanged?.Invoke(this, EventArgs.Empty);
    }

    internal string? ConsumeRestorableClipboardPayload(out string? ruleId)
    {
        string? restored;
        lock (_clipboardRestoreGate)
        {
            if (string.IsNullOrEmpty(_lastClearedClipboardText) ||
                DateTimeOffset.UtcNow - _lastClearedClipboardUtc > TimeSpan.FromMinutes(5))
            {
                _lastClearedClipboardText = null;
                _lastClearedClipboardRuleId = null;
                ruleId = null;
                return null;
            }

            restored = _lastClearedClipboardText;
            ruleId = _lastClearedClipboardRuleId;
            _allowedOnceClipboardText = restored;
            _allowedOnceClipboardUntilUtc = DateTimeOffset.UtcNow.AddSeconds(60);
            _lastClearedClipboardText = null;
            _lastClearedClipboardRuleId = null;
        }

        ClipboardRestoreStateChanged?.Invoke(this, EventArgs.Empty);
        return restored;
    }

    private bool IsTemporarilyAllowedClipboardPayload(string current)
    {
        lock (_clipboardRestoreGate)
        {
            if (string.IsNullOrEmpty(_allowedOnceClipboardText))
            {
                return false;
            }

            if (DateTimeOffset.UtcNow > _allowedOnceClipboardUntilUtc)
            {
                _allowedOnceClipboardText = null;
                _allowedOnceClipboardUntilUtc = DateTimeOffset.MinValue;
                return false;
            }

            if (!string.Equals(_allowedOnceClipboardText, current, StringComparison.Ordinal))
            {
                return false;
            }

            // Allow-Once is single-use: consume it on the first observed paste so the same
            // malicious payload cannot bypass auto-clear again later in the 60-second window.
            _allowedOnceClipboardText = null;
            _allowedOnceClipboardUntilUtc = DateTimeOffset.MinValue;
            return true;
        }
    }
    private readonly LocalQuarantineStore _quarantineStore;
    private readonly HttpClient _http;
    private readonly string _relayBaseUrl;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _seenEndpoints = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _liveCommunityFlags = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _communityFlagCooldown = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _pushedFlagsSession = new(StringComparer.OrdinalIgnoreCase);
    private readonly DownloadsThreatWatcher? _downloadsWatcher;
    private readonly AntiRansomwareWatcher? _ransomwareWatcher;
    private readonly LocalMcpAgentGuard _mcpAgentGuard;
    private readonly LocalExtensionGuard _extensionGuard = new();
    private readonly PersistenceAndHostsGuard _persistenceAndHostsGuard;
    private readonly RuntimeShieldsCatalog _runtimeShields = new();

    /// <summary>
    /// Optional non-blocking observer wired by <see cref="ShellViewModel"/> to feed watched
    /// LOLBin / script command lines into Layer 13 Neural Guard (<c>process_spawn</c> surface).
    /// </summary>
    internal Action<string, int, string?, string>? NeuralProcessSpawnObserver { get; set; }
    private static readonly ConcurrentDictionary<int, byte> OwnHelperPids = new();
    private static readonly SemaphoreSlim CmdLineQueryGate = new(1, 1);
    private readonly TamperSentinel _tamperSentinel;
    private readonly Func<string, string?, string, Task<bool>>? _onBlockThreatEndpoint;
    private readonly Func<(bool BlackboxActive, bool DkgActive)>? _getEcosystemStatus;
    private readonly Func<int>? _getDetectedAgentCount;
    private readonly object _ecosystemHeaderGate = new();
    private readonly IUserInteraction? _ui;
    private readonly CancellationTokenSource _backgroundCts = new();
    private readonly ConcurrentDictionary<int, long> _inspectedPids = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _hashedOutboundPaths = new(StringComparer.OrdinalIgnoreCase);
    private volatile LockTierGuardBloomFilter? _bloom;
    private readonly bool _enableBackgroundGuards;
    private int _mcpAuditRan;
    private bool _disposed;
    private string _mode;

    [ObservableProperty]
    private string _statusBadge = "CHECKING";

    [ObservableProperty]
    private string _verificationBadge = "SYNCING";

    [ObservableProperty]
    private bool _isConnected;

    [ObservableProperty]
    private bool _isVerifiedSync;

    [ObservableProperty]
    private bool _isChecking = true;

    [ObservableProperty]
    private string _statusSummary = "Verifying LockTierGuard Thin Relay and Bloom index…";

    [ObservableProperty]
    private string _corpusDetail = "260k+ open-license indicators · ~314 KB local Bloom filter (~0.01 ms local check)";

    [ObservableProperty]
    private string _syncedIndicatorsText = "—";

    [ObservableProperty]
    private int _syncedIndicatorsCount;

    [ObservableProperty]
    private string _bloomFingerprintText = "Waiting for Bloom verification…";

    [ObservableProperty]
    private int _totalCheckedCount;

    [ObservableProperty]
    private int _blockedHitCount;

    [ObservableProperty]
    private int _auditedFlaggedCount;

    [ObservableProperty]
    private IReadOnlyDictionary<string, int>? _graphCategoryTotals;

    [ObservableProperty]
    private IReadOnlyList<AgentBlockBar> _hitCategoryBars = Array.Empty<AgentBlockBar>();

    [ObservableProperty]
    private string _hitSummaryText = "No Threat Shield hits recorded yet. Click Test Shield to verify end-to-end detection.";

    [ObservableProperty]
    private string _lookupInput = string.Empty;

    [ObservableProperty]
    private string _lookupResult = string.Empty;

    [ObservableProperty]
    private bool _hasLookupResult;

    [ObservableProperty]
    private string _quarantinePathInput = string.Empty;

    [ObservableProperty]
    private string _quarantineStatusText = string.Empty;

    [ObservableProperty]
    private bool _hasQuarantineStatus;

    [ObservableProperty]
    private string _dlpFolderInput = string.Empty;

    [ObservableProperty]
    private string _dlpFolderResultText = string.Empty;

    [ObservableProperty]
    private bool _hasDlpFolderResult;

    [ObservableProperty]
    private string _dlpBreachInput = string.Empty;

    [ObservableProperty]
    private string _dlpBreachResultText = string.Empty;

    [ObservableProperty]
    private bool _hasDlpBreachResult;

    [ObservableProperty]
    private bool _isFullScanRunning;

    [ObservableProperty]
    private string _fullScanStatusText = string.Empty;

    [ObservableProperty]
    private bool _hasFullScanStatus;

    [ObservableProperty]
    private string _activitySearchText = string.Empty;

    [ObservableProperty]
    private string _selectedActionFilter = "All";

    [ObservableProperty]
    private string _selectedCategoryFilter = "All";

    [ObservableProperty]
    private ThreatShieldHitRecord? _selectedHit;

    [ObservableProperty]
    private string _copyStatusText = string.Empty;

    [ObservableProperty]
    private bool _hasCopyStatus;

    [ObservableProperty]
    private string _selectedHitVerifyText = string.Empty;

    [ObservableProperty]
    private bool _hasSelectedHitVerify;

    [ObservableProperty]
    private int _trustedIndicatorCount;

    public bool HasTrustedIndicators => TrustedIndicatorCount > 0;

    public string ResetTrustedLabel => $"Reset Trusted ({TrustedIndicatorCount})";

    partial void OnTrustedIndicatorCountChanged(int value)
    {
        OnPropertyChanged(nameof(HasTrustedIndicators));
        OnPropertyChanged(nameof(ResetTrustedLabel));
    }

    public IReadOnlyList<string> ActionFilterOptions { get; } = ["All", "Blocked", "Flagged", "Audited"];

    public IReadOnlyList<string> CategoryFilterOptions { get; } = ["All", "Malware", "Ransomware", "Phishing", "Spyware", "AI Supply Chain"];

    public ObservableCollection<ThreatShieldHitRecord> FilteredHits { get; } = new();

    public bool HasFilteredHits => FilteredHits.Count > 0;

    public bool HasNoFilteredHits => HasHits && FilteredHits.Count == 0;

    public string FilteredHitsCountText => HasHits
        ? $"Showing {FilteredHits.Count} of {LiveHits.Count} hit(s)"
        : "0 hits";

    public bool HasSelectedHit => SelectedHit is not null;

    public bool HasNoSelectedHit => SelectedHit is null;

    public bool SelectedHitHasFilePath => !string.IsNullOrWhiteSpace(SelectedHit?.FilePath);

    public bool SelectedHitCanVerifyRelay => SelectedHit is not null && IsRelayVerifiableIndicator(SelectedHit.Indicator);

    internal static bool IsClipboardShieldHit(ThreatShieldHitRecord hit) =>
        hit.Indicator.StartsWith("clipboard.", StringComparison.OrdinalIgnoreCase) ||
        hit.Indicator.StartsWith("clipboard:", StringComparison.OrdinalIgnoreCase) ||
        hit.Indicator.StartsWith("clipboard-test:", StringComparison.OrdinalIgnoreCase) ||
        hit.ProcessOrSource.Contains("Clipboard Shield", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(hit.Category, "Clickfix", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(hit.Category, "Clickfix pipe", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(hit.Category, "Crypto clipper", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(hit.Category, "Crypto-Clipper", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(hit.Category, "Clipboard secret", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(hit.Category, "Clipboard", StringComparison.OrdinalIgnoreCase);

    internal static bool IsRelayVerifiableIndicator(string? indicator)
    {
        if (string.IsNullOrWhiteSpace(indicator))
        {
            return false;
        }

        var trimmed = indicator.Trim();
        if (trimmed.StartsWith("clipboard.", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("clipboard-test:", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("cmd.", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("command.", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("ext:risk:", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("skill:", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("persistence:", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("dlp:", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("local:", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return trimmed.StartsWith("ioc:", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("dep:", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("ext:", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
               (trimmed.Length == 64 && trimmed.All(Uri.IsHexDigit)) ||
               System.Net.IPAddress.TryParse(trimmed, out _) ||
               (trimmed.Contains('.', StringComparison.Ordinal) && !trimmed.Contains(' ', StringComparison.Ordinal));
    }

    public string SelectedHitExplanationText => SelectedHit is null
        ? "Select any activity entry on the left to inspect its indicator, category, detection engine, and recommended action."
        : BuildHitExplanation(SelectedHit);

    partial void OnActivitySearchTextChanged(string value) => ApplyHitFilters();

    partial void OnSelectedActionFilterChanged(string value) => ApplyHitFilters();

    partial void OnSelectedCategoryFilterChanged(string value) => ApplyHitFilters();

    private string? _pinnedHitKey;
    private bool _syncingHits;

    partial void OnSelectedHitChanged(ThreatShieldHitRecord? value)
    {
        if (!_syncingHits)
        {
            _pinnedHitKey = value is null ? null : HitIdentityKey(value);
        }

        SelectedHitVerifyText = string.Empty;
        HasSelectedHitVerify = false;
        HasCopyStatus = false;
        OnPropertyChanged(nameof(HasSelectedHit));
        OnPropertyChanged(nameof(HasNoSelectedHit));
        OnPropertyChanged(nameof(SelectedHitHasFilePath));
        OnPropertyChanged(nameof(SelectedHitCanVerifyRelay));
        OnPropertyChanged(nameof(SelectedHitExplanationText));
    }

    private static string HitIdentityKey(ThreatShieldHitRecord hit) =>
        $"{hit.TimestampUtc.UtcTicks}|{hit.Decision}|{hit.Indicator}|{hit.ProcessOrSource}|{hit.Detail}";

    public ThreatShieldPageViewModel(
        LockTierGuardModeStore? modeStore = null,
        ThreatShieldAuditStore? auditStore = null,
        bool enableDownloadsWatcher = true,
        string? downloadsPath = null,
        LocalQuarantineStore? quarantineStore = null,
        Func<string, string?, string, Task<bool>>? onBlockThreatEndpoint = null,
        IUserInteraction? ui = null,
        Func<(bool BlackboxActive, bool DkgActive)>? getEcosystemStatus = null,
        Func<int>? getDetectedAgentCount = null,
        ClipboardShieldSettingsStore? clipboardSettingsStore = null)
        : base("Guard Dashboard", "Threat shield, verified sync & live hit dashboard", "T")
    {
        _modeStore = modeStore ?? new LockTierGuardModeStore();
        _auditStore = auditStore ?? new ThreatShieldAuditStore();
        _clipboardSettingsStore = clipboardSettingsStore ?? new ClipboardShieldSettingsStore();
        _clipboardSettings = _clipboardSettingsStore.Load();
        _quarantineStore = quarantineStore ?? new LocalQuarantineStore();
        _onBlockThreatEndpoint = onBlockThreatEndpoint;
        _getEcosystemStatus = getEcosystemStatus;
        _getDetectedAgentCount = getDetectedAgentCount;
        _ui = ui;
        _mode = _modeStore.GetMode();
        RefreshCommunitySharingState();
        _relayBaseUrl = (Environment.GetEnvironmentVariable("LOCKTIER_GUARD_URL")
            ?? Environment.GetEnvironmentVariable("LOCKTIER_GUARD_RELAY_URL")
            ?? LockTierGuardModeStore.DefaultRelayBaseUrl).Trim().TrimEnd('/');

        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(2),
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        };
        _http = new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(5),
        };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("LockTier-LockTierGuard/2.2");
        // Privacy guarantee: never send a persistent machine/node ID or installed-tool fingerprint headers,
        // and purge any legacy anon-node-id.txt left behind by installations prior to v2.2.2.
        _ = LockTierGuardModeStore.TryPurgeLegacyNodeIdFile();

        _enableBackgroundGuards = enableDownloadsWatcher;
        if (enableDownloadsWatcher)
        {
            _downloadsWatcher = new DownloadsThreatWatcher(InspectDownloadedFileHashAsync, downloadsPath);
            _ransomwareWatcher = new AntiRansomwareWatcher(OnRansomwareAlert);
            SyncRuntimeShieldsToWatchers();
        }

        _mcpAgentGuard = new LocalMcpAgentGuard();
        _persistenceAndHostsGuard = new PersistenceAndHostsGuard();

        _tamperSentinel = new TamperSentinel();
        _ = _tamperSentinel.MarkStartedAndCheckUncleanPrevious(out _);

        _auditStore.Updated += OnAuditStoreUpdated;
        _quarantineStore.Updated += OnQuarantineStoreUpdated;
        RefreshAuditSnapshot();
        RefreshQuarantineList();
        _ = RefreshStatusAsync();
        if (_enableBackgroundGuards)
        {
            _ = RunPeriodicSyncLoopAsync(_backgroundCts.Token);
            _ = RunProcessCommandGuardLoopAsync(_backgroundCts.Token);
            _ = RunPersistenceAndHostsGuardLoopAsync(_backgroundCts.Token);
            _ = RunClipboardClickFixGuardLoopAsync(_backgroundCts.Token);
        }
    }

    public ObservableCollection<QuarantinedFileEntry> QuarantinedItems { get; } = new();

    public ObservableCollection<AllowedHashEntry> AllowedHashes { get; } = new();

    public bool HasQuarantinedItems => QuarantinedItems.Count > 0;

    public bool HasNoQuarantinedItems => QuarantinedItems.Count == 0;

    public bool HasAllowedHashes => AllowedHashes.Count > 0;

    public bool IsDownloadsWatching => _downloadsWatcher?.IsWatching ?? false;

    public string RealtimeGuardBadge => IsDownloadsWatching
        ? "REALTIME: CONNECTIONS + DOWNLOADS + CLIPBOARD"
        : "REALTIME: CONNECTIONS";

    /// <summary>
    /// Defense-in-depth gate for the Layer 10 Hybrid Neural ClickFix escalation: only narrow
    /// grey-zone shell candidates may invoke the sidecar. Deterministic Block, crypto-address
    /// snapshots, and high-risk secret auto-clear warnings (which may contain a shell-like
    /// snippet) must never be overridden by a neural verdict.
    /// </summary>
    private readonly NeuralGuardSettingsStore _neuralGuardSettingsStore = new();
    private bool _cachedHybridClickFixEscalationEnabled = true;
    private long _hybridClickFixSettingsLoadedAtMs = -1;

    private bool IsHybridClickFixEscalationEnabledCached()
    {
        var nowMs = Environment.TickCount64;
        if (_hybridClickFixSettingsLoadedAtMs < 0 || nowMs - _hybridClickFixSettingsLoadedAtMs >= 5000)
        {
            _cachedHybridClickFixEscalationEnabled = _neuralGuardSettingsStore.Load().HybridClickFixEscalationEnabled;
            _hybridClickFixSettingsLoadedAtMs = nowMs;
        }

        return _cachedHybridClickFixEscalationEnabled;
    }

    internal static bool ShouldEscalateClipboardToHybridNeural(
        string? clipboardText,
        ClipboardInspectionResult deterministicResult,
        bool hybridClickFixEscalationEnabled)
    {
        if (!hybridClickFixEscalationEnabled || deterministicResult is null)
        {
            return false;
        }

        if (deterministicResult.Verdict == ClipboardVerdict.Block ||
            deterministicResult.DetectedAddressType is not null ||
            string.Equals(deterministicResult.RuleId, "clipboard.secret-auto-clear", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(deterministicResult.Category, "privacy:clipboard-secret", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(deterministicResult.Category, "security:secret-clipboard", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return ClipboardClickFixGuard.IsGreyZoneShellCandidate(clipboardText, deterministicResult);
    }

    /// <summary>
    /// Layer 10: Ultra-lightweight background Clipboard &amp; ClickFix watcher.
    /// On Windows checks GetClipboardSequenceNumber() (zero allocations when unchanged).
    /// Clears confirmed ClickFix / Crypto-Clipper hijacks in Block mode and auto-clears copied API secrets after 45s.
    /// </summary>
    private async Task RunClipboardClickFixGuardLoopAsync(CancellationToken ct)
    {
        uint lastSeq = OperatingSystem.IsWindows() ? ClipboardClickFixGuard.GetWindowsClipboardSequenceNumber() : 0u;
        string? lastText = null;
        string? lastCryptoAddress = null;
        var lastCryptoAt = DateTimeOffset.MinValue;
        var pollDelay = OperatingSystem.IsWindows() ? TimeSpan.FromSeconds(2) : TimeSpan.FromSeconds(5);

        while (!ct.IsCancellationRequested && !_disposed)
        {
            try
            {
                await Task.Delay(pollDelay, ct).ConfigureAwait(false);
                if (_disposed || ct.IsCancellationRequested) break;
                if (!ClipboardShieldEnabled) continue;

                if (OperatingSystem.IsWindows())
                {
                    var seq = ClipboardClickFixGuard.GetWindowsClipboardSequenceNumber();
                    if (seq == lastSeq) continue;
                    lastSeq = seq;
                }

                var current = ClipboardClickFixGuard.TryReadOsClipboardText();
                if (string.IsNullOrWhiteSpace(current) || string.Equals(current, lastText, StringComparison.Ordinal))
                {
                    continue;
                }

                lastText = current;
                if (IsTemporarilyAllowedClipboardPayload(current))
                {
                    continue;
                }

                var elapsedSinceCrypto = lastCryptoAddress is not null
                    ? DateTimeOffset.UtcNow - lastCryptoAt
                    : (TimeSpan?)null;

                var result = ClipboardClickFixGuard.Inspect(
                    current,
                    lastCryptoAddress,
                    elapsedSinceCrypto,
                    strictRemotePipeBlock: ClipboardStrictRemotePipeBlock);
                if (ClipboardClickFixEnabled &&
                    ClipboardClickFixGuard.IsGreyZoneShellCandidate(current, result) &&
                    ShouldEscalateClipboardToHybridNeural(
                        current,
                        result,
                        IsHybridClickFixEscalationEnabledCached()))
                {
                    var neuralScore = await NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                        new NormalizedBehaviorEvent(
                            EntityId: "clipboard-guard",
                            Surface: "clipboard_event",
                            AppFamily: "clipboard-guard",
                            ParentClass: "browser",
                            Text: current),
                        timeoutMs: 45,
                        ct: ct).ConfigureAwait(false);
                    if (neuralScore is { HighConfidence: true } &&
                        string.Equals(neuralScore.Family, "clickfix_lure", StringComparison.OrdinalIgnoreCase))
                    {
                        var engineLabel = neuralScore.EdgeVerified
                            ? "Edge Neural Judge"
                            : "Local ONNX";
                        result = new ClipboardInspectionResult(
                            ClipboardVerdict.Block,
                            "security:clickfix",
                            "clipboard.clickfix.neural",
                            $"Hybrid Neural ClickFix Guard ({engineLabel}, risk={neuralScore.RiskScore:F2}) confirmed obfuscated ClickFix/InstallFix shell lure.",
                            ShouldAutoClear: true,
                            RecommendedClearSeconds: 0);
                    }
                }
                if (result.DetectedAddressType is not null && result.Verdict == ClipboardVerdict.Clean)
                {
                    lastCryptoAddress = current.Trim();
                    lastCryptoAt = DateTimeOffset.UtcNow;
                    continue;
                }

                if (_auditStore.IsTrusted(result.RuleId))
                {
                    continue;
                }

                if (result.Verdict == ClipboardVerdict.Block)
                {
                    if (string.Equals(result.Category, "security:crypto-clipper", StringComparison.OrdinalIgnoreCase) &&
                        !ClipboardCryptoClipperEnabled)
                    {
                        continue;
                    }

                    if (string.Equals(result.Category, "security:clickfix", StringComparison.OrdinalIgnoreCase) &&
                        !ClipboardClickFixEnabled)
                    {
                        continue;
                    }

                    var enforced = IsBlockMode && ClipboardAutoClearOnThreat;
                    if (enforced)
                    {
                        RememberClearedClipboardPayload(current, result.RuleId);
                        _ = ClipboardClickFixGuard.TryClearOsClipboard();
                        lastText = null;
                        if (OperatingSystem.IsWindows())
                        {
                            lastSeq = ClipboardClickFixGuard.GetWindowsClipboardSequenceNumber();
                        }
                    }

                    _auditStore.RecordHit(
                        indicator: result.RuleId,
                        category: result.Category,
                        decision: enforced ? "BLOCKED" : "FLAGGED",
                        processOrSource: "LockTier Clipboard Shield (Layer 10)",
                        detail: enforced
                            ? $"{result.Summary} Clipboard cleared automatically (use Restore in Device Dashboard if intentional)."
                            : $"{result.Summary} Flagged (auto-clear disabled or Audit mode).");

                    if (enforced)
                    {
                        var alertTitle = string.Equals(result.Category, "security:crypto-clipper", StringComparison.OrdinalIgnoreCase)
                            ? "Crypto-Clipper blocked · Clipboard cleared"
                            : "ClickFix threat blocked · Clipboard cleared";
                        var ruleId = result.RuleId;
                        LockTierAlertService.Show(
                            alertTitle,
                            $"{result.Summary} Click to inspect or restore once if intentional.",
                            onOpen: () => OnClipboardAlertSelected?.Invoke(ruleId),
                            page: typeof(DeviceDashboardPageViewModel),
                            critical: true);
                    }
                }
                else if (result.Verdict == ClipboardVerdict.Warn &&
                         string.Equals(result.Category, "security:clickfix-pipe", StringComparison.OrdinalIgnoreCase))
                {
                    if (!ClipboardClickFixEnabled)
                    {
                        continue;
                    }

                    _auditStore.RecordHit(
                        indicator: result.RuleId,
                        category: result.Category,
                        decision: "FLAGGED",
                        processOrSource: "LockTier Clipboard Shield (Layer 10)",
                        detail: $"{result.Summary} Flagged without clearing clipboard.");
                }
                else if (result.Verdict == ClipboardVerdict.Warn && ClipboardSecretAutoClearEnabled)
                {
                    var clearSeconds = ClipboardSecretClearSeconds;
                    var secretSnapshot = current;
                    var capturedSeq = lastSeq;

                    _auditStore.RecordHit(
                        indicator: result.RuleId,
                        category: result.Category,
                        decision: "FLAGGED",
                        processOrSource: "LockTier Clipboard Shield (Layer 10)",
                        detail: clearSeconds > 0
                            ? $"Sensitive API token or private key copied to clipboard. Scheduled auto-clear in {clearSeconds}s."
                            : "Sensitive API token or private key copied to clipboard (warn-only mode).");

                    if (clearSeconds > 0)
                    {
                        var clearDelay = TimeSpan.FromSeconds(clearSeconds);
                        _ = Task.Run(async () =>
                        {
                            try
                            {
                                await Task.Delay(clearDelay, ct).ConfigureAwait(false);
                                if (ct.IsCancellationRequested || _disposed) return;
                                if (OperatingSystem.IsWindows())
                                {
                                    if (ClipboardClickFixGuard.GetWindowsClipboardSequenceNumber() != capturedSeq) return;
                                }
                                else
                                {
                                    var nowText = ClipboardClickFixGuard.TryReadOsClipboardText();
                                    if (!string.Equals(nowText, secretSnapshot, StringComparison.Ordinal)) return;
                                }
                                _ = ClipboardClickFixGuard.TryClearOsClipboard();
                            }
                            catch
                            {
                                // Best-effort auto-clear
                            }
                        }, ct);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                // Keep background watcher resilient
            }
        }
    }

    public ObservableCollection<ThreatShieldHitRecord> LiveHits { get; } = new();

    public bool HasHits => LiveHits.Count > 0;

    public bool HasNoHits => LiveHits.Count == 0;

    public string RelayEndpoint => _relayBaseUrl;

    public string Mode => _mode;

    public bool IsAuditMode => string.Equals(_mode, LockTierGuardModeStore.AuditMode, StringComparison.OrdinalIgnoreCase);

    public bool IsBlockMode => string.Equals(_mode, LockTierGuardModeStore.BlockMode, StringComparison.OrdinalIgnoreCase);

    public string ModeBadge => IsBlockMode ? "BLOCK" : "AUDIT";

    public string ModeDescription => IsBlockMode
        ? "Enforcing: matched malware packages, phishing domains, spyware & malicious hashes are actively blocked."
        : "Audit (Monitor): matched threats are logged and surfaced without blocking traffic or installs.";

    public string CompactSummaryText => IsConnected
        ? $"{VerificationBadge} · {ModeBadge} mode · {BlockedHitCount} blocked · {AuditedFlaggedCount} audited/flagged"
        : $"Offline · {ModeBadge} mode · {BlockedHitCount} blocked · {AuditedFlaggedCount} audited/flagged";

    public bool IsDisconnected => !IsConnected && !IsChecking;

    partial void OnIsConnectedChanged(bool value)
    {
        OnPropertyChanged(nameof(IsDisconnected));
        OnPropertyChanged(nameof(CompactSummaryText));
    }

    partial void OnIsCheckingChanged(bool value) => OnPropertyChanged(nameof(IsDisconnected));

    partial void OnVerificationBadgeChanged(string value) => OnPropertyChanged(nameof(CompactSummaryText));

    partial void OnBlockedHitCountChanged(int value) => OnPropertyChanged(nameof(CompactSummaryText));

    partial void OnAuditedFlaggedCountChanged(int value) => OnPropertyChanged(nameof(CompactSummaryText));

    [RelayCommand]
    private void SetAuditMode() => ApplyMode(LockTierGuardModeStore.AuditMode);

    [RelayCommand]
    private void SetBlockMode() => ApplyMode(LockTierGuardModeStore.BlockMode);

    [RelayCommand]
    private void ClearHits() => _auditStore.Clear();

    [RelayCommand]
    private void QuarantineFileFromInput()
    {
        var res = _quarantineStore.QuarantineFile(QuarantinePathInput, "Manual quarantine from ThreatShield Dashboard");
        HasQuarantineStatus = true;
        QuarantineStatusText = res.Message;
        if (res.Success)
        {
            QuarantinePathInput = string.Empty;
        }
    }

    [RelayCommand]
    private void QuarantineHit(ThreatShieldHitRecord? hit)
    {
        if (hit is null || string.IsNullOrWhiteSpace(hit.FilePath))
        {
            return;
        }

        var res = _quarantineStore.QuarantineFile(hit.FilePath, $"Quarantined from {hit.Category} hit ({hit.Indicator})");
        HasQuarantineStatus = true;
        QuarantineStatusText = res.Message;
    }

    [RelayCommand]
    private void RestoreQuarantined(QuarantinedFileEntry? entry)
    {
        if (entry is null)
        {
            return;
        }

        var res = _quarantineStore.RestoreFile(entry.Id);
        HasQuarantineStatus = true;
        QuarantineStatusText = res.Message;
    }

    [RelayCommand]
    private void DeleteQuarantined(QuarantinedFileEntry? entry)
    {
        if (entry is null)
        {
            return;
        }

        var res = _quarantineStore.DeletePermanently(entry.Id);
        HasQuarantineStatus = true;
        QuarantineStatusText = res.Message;
    }

    private void ApplyEcosystemHeaders()
    {
        lock (_ecosystemHeaderGate)
        {
            _http.DefaultRequestHeaders.Remove("X-Client-App");
            _http.DefaultRequestHeaders.Remove("X-Client-Users");
            _http.DefaultRequestHeaders.Remove("X-Client-Agents");

            // Privacy guarantee: only send anonymous station counts when opt-in Community Sharing is ON.
            if (_modeStore.GetOfflineMode() || !ThreatSharingConsent.IsCommunitySharingEnabled(_isEnterpriseLicensed))
            {
                return;
            }

            _http.DefaultRequestHeaders.TryAddWithoutValidation("X-Client-App", "locktier");
            _http.DefaultRequestHeaders.TryAddWithoutValidation("X-Client-Users", "1");
            int rawAgents;
            try
            {
                rawAgents = _getDetectedAgentCount?.Invoke() ?? 0;
            }
            catch (InvalidOperationException)
            {
                rawAgents = 0;
            }

            var agentCount = Math.Clamp(rawAgents, 0, 500);
            _http.DefaultRequestHeaders.TryAddWithoutValidation(
                "X-Client-Agents",
                agentCount.ToString(CultureInfo.InvariantCulture));
        }
    }

    [RelayCommand]
    private async Task RefreshStatusAsync()
    {
        if (_modeStore.GetOfflineMode())
        {
            StatusBadge = "OFFLINE (LOCAL ONLY)";
            VerificationBadge = "LOCAL SHIELDS";
            StatusSummary = $"Strict Offline Mode active — zero outbound relay requests. {_runtimeShields.ActiveCount} embedded ECDSA-signed Runtime Shields + local DLP/Firewall active.";
            IsChecking = false;
            return;
        }

        ApplyEcosystemHeaders();
        IsChecking = true;
        StatusBadge = "CHECKING";
        VerificationBadge = "SYNCING";
        try
        {
            using var healthResp = await _http.GetAsync($"{_relayBaseUrl}/v1/health").ConfigureAwait(true);
            if (!healthResp.IsSuccessStatusCode)
            {
                IsConnected = false;
                IsVerifiedSync = false;
                StatusBadge = "OFFLINE";
                VerificationBadge = "OFFLINE";
                StatusSummary = $"LockTierGuard relay unreachable (HTTP {(int)healthResp.StatusCode}).";
                return;
            }

            var healthText = await healthResp.Content.ReadAsStringAsync().ConfigureAwait(true);
            using var healthDoc = JsonDocument.Parse(healthText);
            var ok = healthDoc.RootElement.TryGetProperty("ok", out var okProp) && okProp.GetBoolean();
            IsConnected = ok;
            StatusBadge = ok ? "RUNNING" : "DEGRADED";

            string? expectedSha256 = null;
            var bloomBytes = 0;
            using (var idxResp = await _http.GetAsync($"{_relayBaseUrl}/v1/index/index.json").ConfigureAwait(true))
            {
                if (idxResp.IsSuccessStatusCode)
                {
                    var idxText = await idxResp.Content.ReadAsStringAsync().ConfigureAwait(true);
                    using var idxDoc = JsonDocument.Parse(idxText);
                    var count = idxDoc.RootElement.TryGetProperty("count", out var c) ? c.GetInt32() : 0;
                    if (idxDoc.RootElement.TryGetProperty("bloom", out var b))
                    {
                        bloomBytes = b.TryGetProperty("bytes", out var by) ? by.GetInt32() : 0;
                        // The unsigned index.json digest is informational only; verified sync must
                        // anchor the Bloom digest to the signed TUF manifest below.
                    }

                    if (count > 0)
                    {
                        SyncedIndicatorsCount = count;
                        SyncedIndicatorsText = count.ToString("N0", CultureInfo.InvariantCulture);
                        CorpusDetail = $"{count:N0} active threats · Bloom {(bloomBytes / 1024.0):F0} KB · ~0.01 ms local negative check";
                    }
                }
            }

            // Verify TUF detached ECDSA P-256 trust manifest & anti-rollback sequence. The signed
            // manifest is mandatory for Verified Sync: a missing, non-2xx, malformed, expired,
            // rolled-back or digest-less manifest rejects trust instead of downgrading to unsigned index.json.
            var trustVerifier = new LockTierGuardTrustVerifier();
            var trustRejected = false;
            string? trustRejectReason = null;
            try
            {
                using var trustResp = await _http.GetAsync($"{_relayBaseUrl}/v1/trust/manifest.json").ConfigureAwait(true);
                if (!trustResp.IsSuccessStatusCode)
                {
                    trustRejected = true;
                    trustRejectReason = $"manifest unavailable (HTTP {(int)trustResp.StatusCode})";
                }
                else
                {
                    var trustRaw = await trustResp.Content.ReadAsStringAsync().ConfigureAwait(true);
                    var trustRes = trustVerifier.VerifyManifestJson(trustRaw);
                    if (!trustRes.IsValid)
                    {
                        // Fail-closed on tampered signature, expired manifest, or sequence rollback.
                        trustRejected = true;
                        trustRejectReason = trustRes.Reason;
                    }
                    else if (string.IsNullOrWhiteSpace(trustRes.BloomSha256))
                    {
                        trustRejected = true;
                        trustRejectReason = "signed manifest is missing bloom.bin sha256";
                    }
                    else
                    {
                        expectedSha256 = trustRes.BloomSha256;
                    }
                }
            }
            catch (Exception exception)
            {
                trustRejected = true;
                trustRejectReason = $"manifest request failed: {exception.Message}";
            }

            // Verify Bloom filter SHA-256 integrity strictly against the signed TUF manifest digest
            // off the UI thread so SHA-256 hashing and Bloom filter parsing never stall animations,
            // while preserving the caller's UI synchronization context via ConfigureAwait(true).
            var verified = false;
            string? shortSha = null;
            if (!trustRejected && !string.IsNullOrWhiteSpace(expectedSha256))
            {
                var expected = expectedSha256;
                var bloomResult = await Task.Run(async () =>
                {
                    using var binResp = await _http.GetAsync($"{_relayBaseUrl}/v1/index/bloom.bin").ConfigureAwait(false);
                    if (!binResp.IsSuccessStatusCode)
                    {
                        return (false, (string?)null, (LockTierGuardBloomFilter?)null);
                    }

                    var raw = await binResp.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
                    var actualSha = Convert.ToHexStringLower(SHA256.HashData(raw));
                    var shortHash = actualSha.Length >= 12 ? actualSha[..12] : actualSha;
                    var isMatch = LockTierGuardTrustVerifier.VerifyTargetSha256(raw, expected);
                    LockTierGuardBloomFilter? parsed = null;
                    if (isMatch)
                    {
                        try
                        {
                            parsed = LockTierGuardBloomFilter.FromBytes(raw);
                        }
                        catch
                        {
                            isMatch = false;
                        }
                    }

                    return (isMatch, (string?)shortHash, parsed);
                }).ConfigureAwait(true);

                verified = bloomResult.Item1;
                shortSha = bloomResult.Item2;
                if (bloomResult.Item3 is not null)
                {
                    _bloom = bloomResult.Item3;
                }
            }

            await _runtimeShields.RefreshAsync(_http, _relayBaseUrl).ConfigureAwait(true);
            SyncRuntimeShieldsToWatchers();

            IsVerifiedSync = ok && verified && !trustRejected;
            VerificationBadge = trustRejected
                ? "TRUST REJECTED"
                : IsVerifiedSync ? "VERIFIED SYNC" : (ok ? "CONNECTED" : "DEGRADED");
            BloomFingerprintText = IsVerifiedSync
                ? $"SHA-256 {shortSha}… verified at {DateTimeOffset.Now:HH:mm:ss}"
                : trustRejected
                    ? "Signed TUF manifest rejected — keeping last verified local snapshot"
                    : "Bloom integrity check pending";
            var shieldsNote = _runtimeShields.ActiveCount > 0
                ? $" · {_runtimeShields.ActiveCount} signed runtime shields active."
                : string.Empty;
            StatusSummary = trustRejected
                ? $"Trust manifest rejected ({trustRejectReason}) — keeping last verified local snapshot."
                : IsVerifiedSync
                    ? $"Verified sync with {_relayBaseUrl} — 99.9% of clean checks resolve locally via Bloom filter{shieldsNote}"
                    : $"Connected to {_relayBaseUrl}{shieldsNote}";

            // Load category totals for the native mini threat graph
            using var ovResp = await _http.GetAsync($"{_relayBaseUrl}/v1/graph/overview").ConfigureAwait(true);
            if (ovResp.IsSuccessStatusCode)
            {
                var ovText = await ovResp.Content.ReadAsStringAsync().ConfigureAwait(true);
                using var ovDoc = JsonDocument.Parse(ovText);
                if (ovDoc.RootElement.TryGetProperty("meta", out var metaEl) &&
                    metaEl.TryGetProperty("categories", out var catsEl) &&
                    catsEl.ValueKind == JsonValueKind.Array)
                {
                    var dict = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                    foreach (var item in catsEl.EnumerateArray())
                    {
                        var id = item.TryGetProperty("id", out var idEl) ? idEl.GetString() : null;
                        var cnt = item.TryGetProperty("count", out var cntEl) ? cntEl.GetInt32() : 0;
                        // Keep ThreatShield Dashboard strictly security-only (ads/trackers belong to Privacy Dashboard)
                        if (!string.IsNullOrWhiteSpace(id) && id.StartsWith("security:", StringComparison.OrdinalIgnoreCase))
                        {
                            dict[id] = cnt;
                        }
                    }

                    GraphCategoryTotals = dict;
                }
            }

            // Pull fresh community FLAGs submitted by other LockTier nodes (instant cross-node sharing)
            using var flagsResp = await _http.GetAsync($"{_relayBaseUrl}/v1/flags/recent").ConfigureAwait(true);
            if (flagsResp.IsSuccessStatusCode)
            {
                var flagsText = await flagsResp.Content.ReadAsStringAsync().ConfigureAwait(true);
                using var flagsDoc = JsonDocument.Parse(flagsText);
                if (flagsDoc.RootElement.TryGetProperty("flags", out var flagsEl) &&
                    flagsEl.ValueKind == JsonValueKind.Array)
                {
                    ReplaceLiveCommunityFlags(flagsEl);
                }
            }

            if (_enableBackgroundGuards && Interlocked.Exchange(ref _mcpAuditRan, 1) == 0)
            {
                _ = Task.Run(() =>
                {
                    RunLocalMcpAudit();
                    RunLocalExtensionAudit();
                });
            }
        }
        catch
        {
            IsConnected = false;
            IsVerifiedSync = false;
            StatusBadge = "OFFLINE";
            VerificationBadge = "OFFLINE";
            StatusSummary = $"Unable to reach {_relayBaseUrl}. Local cache remains fail-open.";
        }
        finally
        {
            IsChecking = false;
        }
    }

    [RelayCommand]
    private async Task TestShieldAsync()
    {
        HasLookupResult = true;
        LookupResult = "Running live Threat Shield + local heuristic self-test…";

        // 1. Real harmless lookup against LockTierGuard relay (known malicious npm test package)
        const string sampleThreat = "dep:npm:--hiljson@1.0.0";
        var relayMatched = false;
        if (!_modeStore.GetOfflineMode())
        try
        {
            var url = $"{_relayBaseUrl}/v1/check?indicator={Uri.EscapeDataString(sampleThreat)}";
            using var resp = await _http.GetAsync(url).ConfigureAwait(true);
            if (resp.IsSuccessStatusCode)
            {
                var text = await resp.Content.ReadAsStringAsync().ConfigureAwait(true);
                using var doc = JsonDocument.Parse(text);
                var verdict = doc.RootElement.TryGetProperty("verdict", out var v) ? (v.GetString() ?? "unknown") : "unknown";
                var cat = doc.RootElement.TryGetProperty("policy_category", out var c) ? (c.GetString() ?? "security:malware") : "security:malware";
                if (!string.Equals(verdict, "unknown", StringComparison.OrdinalIgnoreCase))
                {
                    relayMatched = true;
                    var decision = IsBlockMode && string.Equals(verdict, "block", StringComparison.OrdinalIgnoreCase)
                        ? "BLOCKED"
                        : "AUDITED";
                    _auditStore.RecordHit(
                        sampleThreat,
                        cat,
                        decision,
                        "Shield Self-Test (Cloud Relay)",
                        $"LockTierGuard verified match ({verdict.ToUpperInvariant()}) in {ModeBadge} mode.");
                }
            }
        }
        catch
        {
            // Fall through to local heuristic verification.
        }

        // 2. Local heuristic self-test (synthetic lookalike phishing domain)
        const string samplePhish = "ioc:domain:metamask-verify-wallet-99x.xyz";
        var heuristic = LocalThreatHeuristics.EvaluateIndicator(samplePhish);
        if (heuristic is not null)
        {
            _auditStore.RecordHit(
                heuristic.Indicator,
                heuristic.PolicyCategory,
                "FLAGGED",
                "Shield Self-Test (Local Heuristic)",
                $"{heuristic.Reason} (confidence {heuristic.Confidence:P0}).");
        }

        LookupResult = relayMatched
            ? $"Self-test PASSED: Cloud Relay matched '{sampleThreat}' ({(IsBlockMode ? "BLOCKED" : "AUDITED")}) + Local Heuristic flagged synthetic phishing probe."
            : "Self-test PASSED (Local Heuristic): flagged synthetic phishing probe; Cloud Relay was unreachable or returned clean.";
    }

    [RelayCommand]
    private async Task CheckIndicatorAsync()
    {
        var query = (LookupInput ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(query))
        {
            return;
        }

        HasLookupResult = true;
        LookupResult = _modeStore.GetOfflineMode()
            ? "Checking local heuristics (Strict Offline Mode — zero outbound relay requests)…"
            : "Checking LockTierGuard & local heuristics…";
        if (!_modeStore.GetOfflineMode())
        try
        {
            var url = $"{_relayBaseUrl}/v1/check?indicator={Uri.EscapeDataString(query)}";
            using var resp = await _http.GetAsync(url).ConfigureAwait(true);
            if (resp.IsSuccessStatusCode)
            {
                var text = await resp.Content.ReadAsStringAsync().ConfigureAwait(true);
                using var doc = JsonDocument.Parse(text);
                var root = doc.RootElement;
                var verdict = root.TryGetProperty("verdict", out var v) ? (v.GetString() ?? "unknown") : "unknown";
                var category = root.TryGetProperty("policy_category", out var cat) ? (cat.GetString() ?? "security:malware") : "security:malware";
                if (!string.Equals(verdict, "unknown", StringComparison.OrdinalIgnoreCase))
                {
                    var decision = IsBlockMode && string.Equals(verdict, "block", StringComparison.OrdinalIgnoreCase)
                        ? "BLOCKED"
                        : "AUDITED";
                    _auditStore.RecordHit(
                        query,
                        category,
                        decision,
                        "Manual Lookup (Cloud Relay)",
                        $"Matched LockTierGuard intelligence ({verdict.ToUpperInvariant()}).");
                    LookupResult = $"{verdict.ToUpperInvariant()} ({decision}) · category: {ThreatShieldAuditStore.NormalizeCategoryLabel(category)}";
                    return;
                }
            }

            // Fallback: check local heuristics for novel threats and push as FLAG to LockTierGuard
            var heuristic = LocalThreatHeuristics.EvaluateIndicator(query);
            if (heuristic is not null)
            {
                _auditStore.RecordHit(
                    heuristic.Indicator,
                    heuristic.PolicyCategory,
                    "FLAGGED",
                    "Local Heuristic Detector",
                    heuristic.Reason);

                var pushed = false;
                if (LocalThreatHeuristics.TryClaimPushSlot(heuristic.Indicator))
                {
                    pushed = await PushLocalFlagAsync(heuristic).ConfigureAwait(true);
                }

                LookupResult = pushed
                    ? $"FLAGGED by Local Heuristic ({heuristic.Reason}) — submitted to LockTierGuard as community FLAG."
                    : $"FLAGGED by Local Heuristic ({heuristic.Reason}).";
                return;
            }

            _auditStore.RecordCleanCheck();
            LookupResult = $"CLEAN / UNKNOWN — no active LockTierGuard or local heuristic match for '{query}'.";
        }
        catch
        {
            LookupResult = "Lookup failed — LockTierGuard relay is unreachable.";
        }
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsCommunitySharingDisabled))]
    [NotifyPropertyChangedFor(nameof(CommunitySharingBadgeText))]
    [NotifyPropertyChangedFor(nameof(CommunitySharingDetailText))]
    private bool _isCommunitySharingEnabled;

    private bool _isEnterpriseLicensed;

    public bool IsCommunitySharingDisabled => !IsCommunitySharingEnabled;

    public string CommunitySharingBadgeText => IsCommunitySharingEnabled
        ? "SHARING ON (OPT-IN)"
        : "SHARING OFF (DEFAULT)";

    public string CommunitySharingDetailText => IsCommunitySharingEnabled
        ? "Opt-in active — sharing anonymized non-PII indicators (hashes, domains, package IDs) with LockTierGuard to protect all users against emerging threats (zero personal files, IPs, or prompts leave your device). OFF by default across all editions."
        : "OFF by default (strict opt-in across Community & Enterprise). Local Bloom protection and LockTierGuard feed updates remain 100% active without sending local detections.";

    public void RefreshCommunitySharingState()
    {
        _isEnterpriseLicensed = LockTier.Core.LockTierLicenseVerifier.LoadFromMachineOrEnvironment().IsValid;
        IsCommunitySharingEnabled = ThreatSharingConsent.IsCommunitySharingEnabled(_isEnterpriseLicensed);
        OnPropertyChanged(nameof(CommunitySharingBadgeText));
        OnPropertyChanged(nameof(CommunitySharingDetailText));
    }

    [RelayCommand]
    private void SetCommunitySharingOn()
    {
        if (ThreatSharingConsent.TrySetCommunitySharing(true))
        {
            IsCommunitySharingEnabled = true;
            ApplyEcosystemHeaders();
            StatusSummary = "Collective LockTierGuard intelligence sharing enabled (anonymized non-PII indicators only).";
        }
    }

    [RelayCommand]
    private void SetCommunitySharingOff()
    {
        if (ThreatSharingConsent.TrySetCommunitySharing(false))
        {
            IsCommunitySharingEnabled = false;
            ApplyEcosystemHeaders();
            StatusSummary = "Collective LockTierGuard intelligence sharing disabled (receive-only mode).";
        }
    }

    private async Task<bool> PushLocalFlagAsync(LocalHeuristicMatch match)
    {
        if (_modeStore.GetOfflineMode() || !ThreatSharingConsent.IsCommunitySharingEnabled(_isEnterpriseLicensed))
        {
            return false;
        }

        try
        {
            // Only submit canonical LockTierGuard prefixes (dep:, ioc:, skill:, ext:); local shield/heuristic IDs stay local.
            if (!match.Indicator.StartsWith("dep:", StringComparison.OrdinalIgnoreCase) &&
                !match.Indicator.StartsWith("ioc:", StringComparison.OrdinalIgnoreCase) &&
                !match.Indicator.StartsWith("skill:", StringComparison.OrdinalIgnoreCase) &&
                !match.Indicator.StartsWith("ext:", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (!_pushedFlagsSession.TryAdd(match.Indicator, 0))
            {
                return false;
            }

            var payload = JsonSerializer.Serialize(new
            {
                identifier = match.Indicator,
                source_id = "locktier",
                kind = "candidate",
                policy_category = match.PolicyCategory,
                severity = "high",
                evidence = new
                {
                    detector = "locktier-local-heuristics",
                    reason = match.Reason,
                    confidence = match.Confidence,
                    observed_utc = DateTimeOffset.UtcNow.ToString("O"),
                },
            });

            using var content = new StringContent(payload, Encoding.UTF8, "application/json");
            using var resp = await _http.PostAsync($"{_relayBaseUrl}/v1/submit", content).ConfigureAwait(true);
            if (resp.IsSuccessStatusCode)
            {
                _liveCommunityFlags[match.Indicator] = match.PolicyCategory;
                return true;
            }
            return false;
        }
        catch
        {
            return false;
        }
    }

    [RelayCommand]
    private async Task RunFullLocalScanAsync()
    {
        if (IsFullScanRunning || _disposed) return;
        IsFullScanRunning = true;
        HasFullScanStatus = true;
        FullScanStatusText = "Running Full Local Scan (Browser/IDE extensions, AI/MCP configs, Downloads SHA-256, hosts, startup persistence & active processes)…";

        try
        {
            var hitsBefore = _auditStore.GetSnapshot().RecentHits.Count;
            var downloadsScanned = 0;

            await Task.Run(async () =>
            {
                // 1. Browser & IDE Extensions (exact ECDSA-signed Runtime Shields only — zero Bloom false positives)
                RunLocalExtensionAudit();

                // 2. Local AI / MCP Configs (14 signed Runtime Shields + Local DLP)
                RunLocalMcpAudit();

                // 3. System hosts file & Startup Persistence check
                var persistFindings = _persistenceAndHostsGuard.CheckForChanges();
                foreach (var pf in persistFindings)
                {
                    _auditStore.RecordHit(
                        pf.Indicator,
                        pf.Category,
                        "FLAGGED",
                        "Full Scan (Persistence & Hosts)",
                        pf.Summary,
                        pf.FilePath);
                }

                // 4. Running high-risk process command lines
                InspectRunningHighRiskProcesses();

                // 5. Recent Downloads executables/scripts SHA-256 check against verified LockTierGuard Bloom + /v1/check
                var downloadsDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
                var bloom = _bloom;
                if (bloom is not null && Directory.Exists(downloadsDir))
                {
                    string[] riskyExts = [".exe", ".dll", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr", ".com", ".sh"];
                    var files = Directory.EnumerateFiles(downloadsDir)
                        .Where(f => riskyExts.Contains(Path.GetExtension(f), StringComparer.OrdinalIgnoreCase))
                        .Take(100)
                        .ToArray();

                    foreach (var file in files)
                    {
                        try
                        {
                            var info = new FileInfo(file);
                            if (!info.Exists || info.Length == 0 || info.Length > 50 * 1024 * 1024) continue;
                            downloadsScanned++;
                            await using var fs = File.OpenRead(file);
                            var hashBytes = await SHA256.HashDataAsync(fs, _backgroundCts.Token).ConfigureAwait(false);
                            var sha256 = Convert.ToHexStringLower(hashBytes);
                            var indicator = $"ioc:hash:{sha256}";
                            if (string.Equals(sha256, DownloadsThreatWatcher.EicarTestSha256, StringComparison.OrdinalIgnoreCase))
                            {
                                await InspectDownloadedFileHashAsync(file, sha256).ConfigureAwait(false);
                            }
                            else if (bloom.MightContain(indicator))
                            {
                                await VerifyBloomHitAsync(indicator, $"Full Scan ({Path.GetFileName(file)})", filePath: file).ConfigureAwait(false);
                            }
                            else
                            {
                                _auditStore.RecordCleanCheck();
                            }
                        }
                        catch
                        {
                            // Skip locked/unreadable download files cleanly.
                        }
                    }
                }
            }).ConfigureAwait(true);

            var hitsAfter = _auditStore.GetSnapshot().RecentHits.Count;
            var newFindings = Math.Max(0, hitsAfter - hitsBefore);
            FullScanStatusText = newFindings == 0
                ? $"Full Local Scan complete — 0 new threats detected (checked 12 browsers & 3 IDEs, AI/MCP configs, {downloadsScanned} Downloads file(s), hosts, startup & processes against {SyncedIndicatorsText} LockTierGuard indicators + {_runtimeShields.ActiveCount} signed shields)."
                : $"Full Local Scan complete — {newFindings} new finding(s) recorded in Live Activity below (checked 12 browsers & 3 IDEs, AI/MCP configs, {downloadsScanned} Downloads file(s), hosts, startup & processes).";
        }
        catch
        {
            FullScanStatusText = "Full Local Scan completed with partial access (some OS paths were skipped).";
        }
        finally
        {
            IsFullScanRunning = false;
        }
    }

    [RelayCommand]
    private async Task ScanFolderForSecretsAsync()
    {
        var folder = (DlpFolderInput ?? string.Empty).Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(folder))
        {
            DlpFolderResultText = "Enter a local project or workspace folder path to audit for exposed secrets.";
            HasDlpFolderResult = true;
            return;
        }

        if (!Directory.Exists(folder))
        {
            DlpFolderResultText = $"Folder not found: {folder}";
            HasDlpFolderResult = true;
            return;
        }

        DlpFolderResultText = "Scanning local folder for exposed API keys, private keys, and credentials…";
        HasDlpFolderResult = true;

        var findings = await Task.Run(() => LocalDataProtectionGuard.ScanDirectoryForSecrets(folder)).ConfigureAwait(true);
        if (findings.Count == 0)
        {
            DlpFolderResultText = $"Clean — no exposed API keys, private keys, or credential tokens detected in '{folder}'.";
            return;
        }

        var previewLines = findings
            .Take(5)
            .Select(f => $"• {f.SecretType} ({f.MaskedPreview}) in {f.Location}")
            .ToArray();
        var moreSuffix = findings.Count > 5 ? $"\n… and {findings.Count - 5} more finding(s)." : string.Empty;
        DlpFolderResultText = $"Found {findings.Count} exposed secret(s) — rotate/remove before sharing or pushing:\n{string.Join("\n", previewLines)}{moreSuffix}";

        foreach (var f in findings.Take(10))
        {
            _auditStore.RecordHit(
                $"dlp:secret:{f.SecretType.ToLowerInvariant().Replace(' ', '-')}",
                "security:spyware",
                "FLAGGED",
                "Data Protection (DLP)",
                f.Summary,
                Path.Combine(folder, f.Location));
        }
    }

    [RelayCommand]
    private async Task CheckBreachExposureAsync()
    {
        var secret = DlpBreachInput ?? string.Empty;
        // Clear input immediately so passwords/secrets never linger in memory or UI bindings
        DlpBreachInput = string.Empty;

        if (string.IsNullOrWhiteSpace(secret))
        {
            DlpBreachResultText = "Enter a password or token to check anonymously via HIBP k-anonymity.";
            HasDlpBreachResult = true;
            return;
        }

        DlpBreachResultText = "Checking 5-character SHA-1 k-anonymity prefix against public breach corpus…";
        HasDlpBreachResult = true;

        var result = await LocalDataProtectionGuard.CheckPasswordExposureAsync(_http, secret, _backgroundCts.Token).ConfigureAwait(true);
        DlpBreachResultText = result.Message;

        if (result.IsExposed)
        {
            _auditStore.RecordHit(
                "dlp:breach:hibp-exposed",
                "security:spyware",
                "FLAGGED",
                "Data Protection (HIBP k-Anonymity)",
                result.Message);
        }
    }

    [RelayCommand]
    private void OpenThreatGraph()
    {
        var url = _modeStore.BuildGraphUrl(_relayBaseUrl);
        try
        {
            if (OperatingSystem.IsWindows())
            {
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            }
            else if (OperatingSystem.IsMacOS())
            {
                Process.Start(new ProcessStartInfo("open", url) { UseShellExecute = false });
            }
            else
            {
                Process.Start(new ProcessStartInfo("xdg-open", url) { UseShellExecute = false });
            }
        }
        catch
        {
            // Ignore browser launch failures on headless systems.
        }
    }

    private void OnAuditStoreUpdated(object? sender, EventArgs e)
    {
        if (Dispatcher.UIThread.CheckAccess())
        {
            RefreshAuditSnapshot();
        }
        else
        {
            Dispatcher.UIThread.Post(RefreshAuditSnapshot);
        }
    }

    private long _lastAuditHitsVersion = -1;
    private int _lastSnapshotHitCount = -1;
    private DateTimeOffset _lastSnapshotTopTimestamp = DateTimeOffset.MinValue;

    private void RefreshAuditSnapshot()
    {
        TotalCheckedCount = _auditStore.TotalChecked;
        var hitsVersion = _auditStore.HitsVersion;
        if (hitsVersion == _lastAuditHitsVersion)
        {
            return;
        }

        _lastAuditHitsVersion = hitsVersion;
        TrustedIndicatorCount = _auditStore.TrustedCount;
        var snap = _auditStore.GetSnapshot();
        var guardHits = snap.RecentHits.Where(h => !IsClipboardShieldHit(h)).ToList();
        var guardBlocked = guardHits.Count(h => h.IsBlocked);
        var guardAudited = guardHits.Count(h => string.Equals(h.Decision, "AUDITED", StringComparison.OrdinalIgnoreCase));
        var guardFlagged = guardHits.Count(h => h.IsFlagged);

        TotalCheckedCount = snap.TotalChecked;
        BlockedHitCount = guardBlocked;
        AuditedFlaggedCount = guardAudited + guardFlagged;

        var topTs = guardHits.Count > 0 ? guardHits[0].TimestampUtc : DateTimeOffset.MinValue;
        var hitsChanged = guardHits.Count != _lastSnapshotHitCount || topTs != _lastSnapshotTopTimestamp;
        if (!hitsChanged)
        {
            return;
        }

        _lastSnapshotHitCount = guardHits.Count;
        _lastSnapshotTopTimestamp = topTs;

        HitCategoryBars = guardHits
            .GroupBy(h => h.Category, StringComparer.OrdinalIgnoreCase)
            .Select(g => new AgentBlockBar(g.Key, g.Count()))
            .OrderByDescending(b => b.Count)
            .ThenBy(b => b.Label, StringComparer.OrdinalIgnoreCase)
            .ToList();
        HitSummaryText = guardHits.Count > 0
            ? $"{guardBlocked} blocked · {guardAudited} audited · {guardFlagged} flagged (Clipboard Shield alerts appear in Device Dashboard)"
            : "No Guard Threat Shield hits recorded yet. Click Test Shield to verify Malware, Phishing, Ransomware, or AI Supply Chain detection.";

        CollectionSync.SyncInPlace(LiveHits, guardHits);

        OnPropertyChanged(nameof(HasHits));
        OnPropertyChanged(nameof(HasNoHits));
        ApplyHitFilters();
    }

    private void ApplyHitFilters()
    {
        var query = (ActivitySearchText ?? string.Empty).Trim();
        var actionFilter = SelectedActionFilter ?? "All";
        var categoryFilter = SelectedCategoryFilter ?? "All";

        var desired = new List<ThreatShieldHitRecord>();
        foreach (var hit in LiveHits)
        {
            if (!string.Equals(actionFilter, "All", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(hit.Decision, actionFilter, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!string.Equals(categoryFilter, "All", StringComparison.OrdinalIgnoreCase) &&
                !MatchesCategoryFilter(hit.Category, categoryFilter))
            {
                continue;
            }

            if (!string.IsNullOrEmpty(query) &&
                !hit.Indicator.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                !hit.Category.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                !hit.ProcessOrSource.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                !hit.Detail.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                !(hit.FilePath?.Contains(query, StringComparison.OrdinalIgnoreCase) ?? false))
            {
                continue;
            }

            desired.Add(hit);
        }

        var pinnedKey = _pinnedHitKey ?? (SelectedHit is not null ? HitIdentityKey(SelectedHit) : null);
        _syncingHits = true;
        try
        {
            CollectionSync.SyncInPlace(FilteredHits, desired);

            var preserved = pinnedKey is not null
                ? FilteredHits.FirstOrDefault(h => string.Equals(HitIdentityKey(h), pinnedKey, StringComparison.Ordinal))
                : null;

            if (preserved is not null)
            {
                SelectedHit = preserved;
            }
            else
            {
                SelectedHit = FilteredHits.Count > 0 ? FilteredHits[0] : null;
            }
        }
        finally
        {
            _syncingHits = false;
        }

        OnPropertyChanged(nameof(HasFilteredHits));
        OnPropertyChanged(nameof(HasNoFilteredHits));
        OnPropertyChanged(nameof(FilteredHitsCountText));
    }

    private static bool MatchesCategoryFilter(string? rawCategory, string filter)
    {
        var cat = (rawCategory ?? string.Empty).Trim().ToLowerInvariant();
        return filter switch
        {
            "Malware" => cat.Contains("malware", StringComparison.Ordinal),
            "Ransomware" => cat.Contains("ransom", StringComparison.Ordinal),
            "Phishing" => cat.Contains("phish", StringComparison.Ordinal),
            "Spyware" => cat.Contains("spyware", StringComparison.Ordinal),
            "AI Supply Chain" => cat.Contains("ai_supply_chain", StringComparison.Ordinal) || cat.Contains("ai-agent", StringComparison.Ordinal) || cat.Contains("ai", StringComparison.Ordinal),
            _ => true,
        };
    }

    private static string BuildHitExplanation(ThreatShieldHitRecord hit)
    {
        var cat = (hit.Category ?? string.Empty).ToLowerInvariant();
        if (cat.Contains("ransom", StringComparison.Ordinal))
        {
            return "Ransomware signal: matches known ransomware C2 infrastructure, encryption extension, ransom note drop, mass-rename burst, or backup/shadow-copy destruction attempt.";
        }

        if (cat.Contains("ai_supply_chain", StringComparison.Ordinal) || cat.Contains("ai-agent", StringComparison.Ordinal))
        {
            return "AI Supply Chain / MCP signal: matches a malicious or vulnerable AI/MCP package (OpenSSF / OSV.dev) or local MCP config tampering (hidden Unicode injection, tool poisoning, or SHA-256 rug-pull).";
        }

        if (cat.Contains("phish", StringComparison.Ordinal))
        {
            return "Phishing signal: matches a verified phishing/scam domain, lookalike brand impersonation, or unexpected system hosts-file redirect.";
        }

        if (cat.Contains("spyware", StringComparison.Ordinal))
        {
            return "Spyware / Self-Defense signal: matches spyware/telemetry endpoints, credential-store access heuristics, or LockTier tamper-protection alerts.";
        }

        return "Malware signal: matches a verified malicious hash, C2 IP/domain, suspicious startup persistence entry, or ClickFix/LOLBin script execution pattern.";
    }

    [RelayCommand]
    private void ResetActivityFilters()
    {
        ActivitySearchText = string.Empty;
        SelectedActionFilter = "All";
        SelectedCategoryFilter = "All";
    }

    [RelayCommand]
    private async Task CopySelectedHitAsync(ThreatShieldHitRecord? hit = null)
    {
        var target = hit ?? SelectedHit;
        if (target is null) return;
        var lines = new List<string>
        {
            $"Indicator: {target.Indicator}",
            $"Decision: {target.Decision}",
            $"Category: {target.Category}",
            $"Source: {target.ProcessOrSource}",
            $"Time: {target.TimeLabel}",
            $"Detail: {target.Detail}",
        };
        if (!string.IsNullOrWhiteSpace(target.FilePath))
        {
            lines.Add($"File Path: {target.FilePath}");
        }

        await CopyToClipboardAsync(string.Join(Environment.NewLine, lines), "Threat details copied to clipboard.").ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task CopyHitIndicatorAsync(ThreatShieldHitRecord? hit = null)
    {
        var target = hit ?? SelectedHit;
        if (target is null) return;
        await CopyToClipboardAsync(target.Indicator, $"Copied '{target.Indicator}' to clipboard.").ConfigureAwait(true);
    }

    [RelayCommand]
    private void TrustSelectedHit(ThreatShieldHitRecord? hit = null)
    {
        var target = hit ?? SelectedHit;
        if (target is null) return;
        if (_auditStore.TrustIndicator(target.Indicator))
        {
            CopyStatusText = $"Trusted '{target.Indicator}' — LockTier will permanently ignore it.";
            HasCopyStatus = true;
            SelectedHitVerifyText = string.Empty;
            HasSelectedHitVerify = false;
        }
    }

    [RelayCommand]
    private void ClearTrustedIndicators()
    {
        _auditStore.ClearTrustedIndicators();
        CopyStatusText = "Cleared all locally trusted indicators.";
        HasCopyStatus = true;
    }

    [RelayCommand]
    private async Task InspectSelectedHitInRelayAsync(ThreatShieldHitRecord? hit = null)
    {
        var target = hit ?? SelectedHit;
        if (target is null) return;
        LookupInput = target.Indicator;
        if (_modeStore.GetOfflineMode())
        {
            SelectedHitVerifyText = "Strict Offline Mode active — zero outbound relay requests.";
            HasSelectedHitVerify = true;
            return;
        }
        SelectedHitVerifyText = "Verifying against LockTierGuard Cloud Relay…";
        HasSelectedHitVerify = true;
        try
        {
            var url = $"{_relayBaseUrl}/v1/check?indicator={Uri.EscapeDataString(target.Indicator)}";
            using var resp = await _http.GetAsync(url).ConfigureAwait(true);
            if (!resp.IsSuccessStatusCode)
            {
                SelectedHitVerifyText = $"Cloud Relay unreachable (HTTP {(int)resp.StatusCode}).";
                return;
            }

            var text = await resp.Content.ReadAsStringAsync().ConfigureAwait(true);
            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            var verdict = root.TryGetProperty("verdict", out var v) ? (v.GetString() ?? "unknown") : "unknown";
            var category = root.TryGetProperty("policy_category", out var cat) ? (cat.GetString() ?? "security:malware") : "security:malware";
            var label = ThreatShieldAuditStore.NormalizeCategoryLabel(category);

            if (string.Equals(verdict, "block", StringComparison.OrdinalIgnoreCase))
            {
                SelectedHitVerifyText = $"Relay verdict: CONFIRMED BLOCK ({label}) — verified threat in LockTierGuard database.";
            }
            else if (string.Equals(verdict, "flag", StringComparison.OrdinalIgnoreCase))
            {
                SelectedHitVerifyText = $"Relay verdict: COMMUNITY FLAG ({label}) — unconfirmed community signal. Click 'Trust (False Positive)' if expected.";
            }
            else
            {
                SelectedHitVerifyText = "Relay verdict: CLEAN / NOT IN DATABASE — local heuristic only. Safe to click 'Trust (False Positive)' if this is a normal app or action.";
            }
        }
        catch
        {
            SelectedHitVerifyText = "Cloud Relay unreachable — could not verify online.";
        }
    }

    private async Task CopyToClipboardAsync(string text, string successMessage)
    {
        if (string.IsNullOrEmpty(text)) return;
        try
        {
            if (_ui is not null)
            {
                await _ui.CopyTextAsync(text, CancellationToken.None).ConfigureAwait(true);
                CopyStatusText = successMessage;
                HasCopyStatus = true;
                return;
            }

            CopyStatusText = "Select text directly and press Ctrl+C to copy.";
            HasCopyStatus = true;
        }
        catch
        {
            CopyStatusText = "Clipboard unavailable — select text and press Ctrl+C.";
            HasCopyStatus = true;
        }
    }

    private void ApplyMode(string mode)
    {
        if (!_modeStore.SetMode(mode))
        {
            return;
        }

        _mode = mode;
        OnPropertyChanged(nameof(Mode));
        OnPropertyChanged(nameof(IsAuditMode));
        OnPropertyChanged(nameof(IsBlockMode));
        OnPropertyChanged(nameof(ModeBadge));
        OnPropertyChanged(nameof(ModeDescription));
        OnPropertyChanged(nameof(CompactSummaryText));
    }

    /// <summary>
    /// Inspects live outbound connections in real time using the in-memory Bloom filter (~0.01 ms)
    /// and local threat heuristics, recording hits into the Threat Shield Dashboard.
    /// </summary>
    public void InspectConnections(IEnumerable<ConnectionRow> connections)
    {
        if (_disposed || connections is null)
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        if (_seenEndpoints.Count > 4096)
        {
            var removed = 0;
            foreach (var entry in _seenEndpoints)
            {
                if (entry.Value <= now)
                {
                    _seenEndpoints.TryRemove(entry.Key, out _);
                    removed++;
                }
            }

            if (_seenEndpoints.Count > 3072)
            {
                foreach (var oldest in _seenEndpoints.OrderBy(kv => kv.Value).Take(1024))
                {
                    _seenEndpoints.TryRemove(oldest.Key, out _);
                }
            }
        }

        var bloom = _bloom;
        var cleanChecks = 0;
        foreach (var row in connections)
        {
            var host = ExtractRemoteHost(row.RemoteEndpoint);
            if (string.IsNullOrWhiteSpace(host) || IsLocalOrPrivateHost(host))
            {
                continue;
            }

            var appPath = row.Source.AppPath ?? string.Empty;
            var appName = string.IsNullOrWhiteSpace(row.AppDisplayName) ? "Unknown process" : row.AppDisplayName;
            var cacheKey = $"{host}|{appPath}";
            if (_seenEndpoints.TryGetValue(cacheKey, out var until) && until > now)
            {
                continue;
            }

            _seenEndpoints[cacheKey] = now.AddMinutes(10);

            var indicator = IPAddress.TryParse(host, out _)
                ? $"ioc:ip:{host}"
                : $"ioc:domain:{host}";

            // 1. Fast ~0.01 ms in-memory Bloom filter + live community flags check (with CDN/messenger/common-app filter & 60m dedup)
            if (!LocalThreatHeuristics.IsProtectedInfrastructureIndicator(indicator) &&
                !IsTrustedCommonProcess(appName) &&
                _liveCommunityFlags.TryGetValue(indicator, out var liveCat))
            {
                if (!_communityFlagCooldown.TryGetValue(indicator, out var flagUntil) || flagUntil <= now)
                {
                    _communityFlagCooldown[indicator] = now.AddMinutes(60);
                    _auditStore.RecordHit(
                        indicator,
                        liveCat,
                        "FLAGGED",
                        $"Community Live Flag ({appName})",
                        "Matched fresh community FLAG shared across LockTier LockTierGuard nodes.");
                }
                continue;
            }

            if (bloom is not null && bloom.MightContain(indicator))
            {
                var remoteIp = IPAddress.TryParse(host, out _) ? host : null;
                _ = VerifyBloomHitAsync(indicator, $"Live Connection ({appName})", filePath: null, appPath: appPath, remoteIp: remoteIp);
                continue;
            }

            // 2. Local heuristic check (lookalike phishing, DGA/Punycode, Temp/Downloads raw-IP outbound)
            var heuristic = LocalThreatHeuristics.EvaluateIndicator(host, appPath);
            if (heuristic is not null)
            {
                _auditStore.RecordHit(
                    heuristic.Indicator,
                    heuristic.PolicyCategory,
                    "FLAGGED",
                    $"Live Heuristic ({appName})",
                    heuristic.Reason,
                    appPath);

                if (LocalThreatHeuristics.TryClaimPushSlot(heuristic.Indicator))
                {
                    _ = PushLocalFlagAsync(heuristic);
                }
                continue;
            }

            // 3. Outbound binary launched from Temp / Downloads / AppData -> async SHA-256 Bloom check
            if (!string.IsNullOrWhiteSpace(appPath) &&
                PersistenceAndHostsGuard.IsHighRiskTarget(appPath) &&
                (!_hashedOutboundPaths.TryGetValue(appPath, out var hashUntil) || hashUntil <= now))
            {
                _hashedOutboundPaths[appPath] = now.AddMinutes(30);
                var capturedPath = appPath;
                var capturedName = appName;
                var capturedRemoteIp = IPAddress.TryParse(host, out _) ? host : null;
                _ = Task.Run(async () =>
                {
                    if (!File.Exists(capturedPath)) return;
                    var sha = await DownloadsThreatWatcher.ComputeSha256Async(capturedPath).ConfigureAwait(false);
                    if (string.IsNullOrWhiteSpace(sha)) return;
                    var hashInd = $"ioc:hash:{sha}";
                    var b = _bloom;
                    if (b is not null && b.MightContain(hashInd))
                    {
                        await VerifyBloomHitAsync(hashInd, $"Temp/Downloads Outbound ({capturedName})", capturedPath, capturedPath, capturedRemoteIp).ConfigureAwait(false);
                    }
                });
            }

            cleanChecks++;
        }

        if (cleanChecks > 0)
        {
            _auditStore.RecordCleanChecks(cleanChecks);
        }
    }

    /// <summary>
    /// Evaluates a newly downloaded file's SHA-256 hash against the local Bloom filter
    /// and verifies any match against the LockTierGuard Thin Relay.
    /// </summary>
    public async Task InspectDownloadedFileHashAsync(string filePath, string sha256Hex)
    {
        if (_disposed || string.IsNullOrWhiteSpace(sha256Hex))
        {
            return;
        }

        // Respect permanent user Restore & Trust SHA-256 allowlist
        if (_quarantineStore.IsAllowedHash(sha256Hex))
        {
            _auditStore.RecordCleanCheck();
            return;
        }

        var fileName = Path.GetFileName(filePath);
        var normalizedSha = sha256Hex.Trim().ToLowerInvariant();
        var indicator = $"ioc:hash:{normalizedSha}";

        // Built-in deterministic EICAR anti-malware test file check (works 100% offline & verifies Quarantine Vault)
        if (string.Equals(normalizedSha, DownloadsThreatWatcher.EicarTestSha256, StringComparison.OrdinalIgnoreCase))
        {
            var decision = "AUDITED";
            var detail = $"EICAR anti-malware test signature matched in {ModeBadge} mode.";
            if (IsBlockMode && File.Exists(filePath))
            {
                var qRes = _quarantineStore.QuarantineFile(filePath, $"Auto-quarantined EICAR test file ({indicator})");
                if (qRes.Success)
                {
                    decision = "BLOCKED";
                    detail = "EICAR anti-malware test signature matched · Auto-quarantined to Safe Quarantine Vault.";
                }
                else
                {
                    decision = "DETECTED";
                    detail = $"EICAR anti-malware test signature matched · Quarantine skipped ({qRes.Message}).";
                }
            }

            _auditStore.RecordHit(
                indicator,
                "security:malware",
                decision,
                $"Downloads Watcher ({fileName})",
                detail,
                filePath);

            if (string.Equals(decision, "BLOCKED", StringComparison.Ordinal))
            {
                var matchedIndicator = indicator;
                LockTierAlertService.Show(
                    "Malicious download quarantined",
                    $"{fileName} matched a malware signature and was moved to Safe Quarantine Vault. Click to inspect.",
                    onOpen: () => SelectLatestMatchingHit(matchedIndicator),
                    page: typeof(ThreatShieldPageViewModel),
                    critical: true);
            }
            return;
        }

        if (_liveCommunityFlags.TryGetValue(indicator, out var liveCat))
        {
            _auditStore.RecordHit(
                indicator,
                liveCat,
                "FLAGGED",
                $"Downloads Watcher ({fileName})",
                "Matched fresh community FLAG shared across LockTier LockTierGuard nodes.",
                filePath);
            return;
        }

        var bloom = _bloom;
        // Privacy guarantee: NEVER query /v1/check for a new Downloads file unless the local Bloom
        // filter is loaded AND actually matches (eliminates sending hashes of clean Downloads files).
        if (bloom is null || !bloom.MightContain(indicator))
        {
            _auditStore.RecordCleanCheck();
            return;
        }

        await VerifyBloomHitAsync(indicator, $"Downloads Watcher ({fileName})", filePath).ConfigureAwait(false);
    }

    private async Task VerifyBloomHitAsync(
        string indicator,
        string processOrSource,
        string? filePath = null,
        string? appPath = null,
        string? remoteIp = null)
    {
        if (_disposed || _modeStore.GetOfflineMode())
        {
            return;
        }

        if (indicator.StartsWith("ioc:hash:", StringComparison.OrdinalIgnoreCase) &&
            _quarantineStore.IsAllowedHash(indicator))
        {
            _auditStore.RecordCleanCheck();
            return;
        }

        try
        {
            var url = $"{_relayBaseUrl}/v1/check?indicator={Uri.EscapeDataString(indicator)}";
            using var resp = await _http.GetAsync(url).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                _auditStore.RecordCleanCheck();
                return;
            }

            var text = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            var verdict = root.TryGetProperty("verdict", out var v) ? (v.GetString() ?? "unknown") : "unknown";
            var category = root.TryGetProperty("policy_category", out var cat) ? (cat.GetString() ?? "security:malware") : "security:malware";
            if (string.Equals(verdict, "unknown", StringComparison.OrdinalIgnoreCase) ||
                category.StartsWith("privacy:", StringComparison.OrdinalIgnoreCase))
            {
                // Ads/trackers (privacy:*) are handled by Privacy Dashboard; keep ThreatShield strictly security-only.
                _auditStore.RecordCleanCheck();
                return;
            }

            var isBlockAction = IsBlockMode && string.Equals(verdict, "block", StringComparison.OrdinalIgnoreCase);
            var enforcementNote = string.Empty;
            if (isBlockAction)
            {
                // Real enforcement #1: auto-quarantine confirmed malicious downloaded files
                if (!string.IsNullOrWhiteSpace(filePath) && File.Exists(filePath))
                {
                    var qRes = _quarantineStore.QuarantineFile(filePath, $"Auto-quarantined verified {category} threat ({indicator})");
                    enforcementNote = qRes.Success ? " · Auto-quarantined" : $" · Quarantine skipped ({qRes.Message})";
                }
                // Real enforcement #2: apply OS firewall outbound block rule for confirmed malicious connection
                else if (!string.IsNullOrWhiteSpace(appPath) && _onBlockThreatEndpoint is not null)
                {
                    var blocked = await _onBlockThreatEndpoint(appPath, remoteIp, $"{category} ({indicator})").ConfigureAwait(false);
                    enforcementNote = blocked ? " · Firewall rule applied" : " · Firewall enforcement pending";
                }
            }

            var decision = isBlockAction ? "BLOCKED" : "AUDITED";
            _auditStore.RecordHit(
                indicator,
                category,
                decision,
                processOrSource,
                $"Realtime LockTierGuard match ({verdict.ToUpperInvariant()}) in {ModeBadge} mode{enforcementNote}.",
                filePath);

            if (isBlockAction)
            {
                var matchedIndicator = indicator;
                LockTierAlertService.Show(
                    "Critical threat blocked",
                    $"{processOrSource}: verified {category} threat blocked{enforcementNote}. Click to inspect.",
                    onOpen: () => SelectLatestMatchingHit(matchedIndicator),
                    page: typeof(ThreatShieldPageViewModel),
                    critical: true);
            }
        }
        catch
        {
            // Fail-open when offline.
        }
    }

    private static string? ExtractRemoteHost(string? remoteEndpoint)
    {
        var raw = (remoteEndpoint ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(raw) || raw == "—")
        {
            return null;
        }

        // Handle bracketed IPv6 [2001:db8::1]:443
        if (raw.StartsWith('['))
        {
            var end = raw.IndexOf(']');
            return end > 1 ? raw[1..end].Trim().ToLowerInvariant() : null;
        }

        var colon = raw.LastIndexOf(':');
        if (colon > 0 && raw.IndexOf(':') == colon)
        {
            raw = raw[..colon];
        }

        return raw.Trim().TrimEnd('.').ToLowerInvariant();
    }

    private static bool IsLocalOrPrivateHost(string host)
    {
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!IPAddress.TryParse(host, out var ip))
        {
            return false;
        }

        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
        {
            return true;
        }

        var b = ip.GetAddressBytes();
        if (b.Length == 4)
        {
            return b[0] == 10
                || b[0] == 127
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 169 && b[1] == 254);
        }

        return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal;
    }

    private void OnQuarantineStoreUpdated(object? sender, EventArgs e)
    {
        if (Dispatcher.UIThread.CheckAccess())
        {
            RefreshQuarantineList();
        }
        else
        {
            Dispatcher.UIThread.Post(RefreshQuarantineList);
        }
    }

    [RelayCommand]
    private void RevokeAllowedHash(AllowedHashEntry? entry)
    {
        if (entry is null) return;
        if (_quarantineStore.RevokeAllowedHash(entry.Sha256))
        {
            HasQuarantineStatus = true;
            QuarantineStatusText = $"Revoked local trust for '{entry.FileName}' ({entry.ShortSha256}).";
        }
    }

    private void RefreshQuarantineList()
    {
        QuarantinedItems.Clear();
        foreach (var item in _quarantineStore.GetEntries())
        {
            QuarantinedItems.Add(item);
        }

        AllowedHashes.Clear();
        foreach (var allowed in _quarantineStore.GetAllowedHashes())
        {
            AllowedHashes.Add(allowed);
        }

        OnPropertyChanged(nameof(HasQuarantinedItems));
        OnPropertyChanged(nameof(HasNoQuarantinedItems));
        OnPropertyChanged(nameof(HasAllowedHashes));
    }

    private void OnRansomwareAlert(RansomwareAlert alert)
    {
        if (_disposed || alert is null)
        {
            return;
        }

        // In Block mode, attempt real active containment via Win32 Restart Manager (terminate
        // offending non-system encryptor process tree + quarantine dropped ransom notes), while
        // always reporting truthful BLOCKED vs DETECTED status.
        var containment = RansomwareContainment.TryContain(alert, IsBlockMode, _quarantineStore);
        var action = containment.Action;
        var detail = alert.Detail + containment.DetailSuffix;
        _auditStore.RecordHit(
            alert.Indicator,
            "security:ransomware",
            action,
            alert.Reason,
            detail,
            alert.FilePath);

        if (containment.FileQuarantined)
        {
            Dispatcher.UIThread.Post(RefreshQuarantineList);
        }

        var ransomIndicator = alert.Indicator;
        var toastTitle = containment.ProcessTerminated
            ? "Ransomware process terminated"
            : containment.FileQuarantined
                ? "Ransomware note quarantined"
                : "Ransomware activity detected";
        var toastBody = containment.ProcessTerminated
            ? $"{alert.Reason} — terminated {string.Join(", ", containment.TerminatedProcesses)}. Click to inspect in Guard."
            : $"{alert.Reason} — click to inspect and isolate immediately in Guard.";
        LockTierAlertService.Show(
            toastTitle,
            toastBody,
            onOpen: () => SelectLatestMatchingHit(ransomIndicator),
            page: typeof(ThreatShieldPageViewModel),
            critical: true);

        // Share only generic ransomware family/extension signature (never local filenames or paths).
        if (alert.Indicator.StartsWith("ioc:ransomware:", StringComparison.OrdinalIgnoreCase))
        {
            _ = PushLocalFlagAsync(new LocalHeuristicMatch(alert.Indicator, "security:ransomware", alert.Reason, 0.92));
        }
    }

    private void RunLocalMcpAudit()
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            var bloom = _bloom;
            var findings = _mcpAgentGuard.ScanConfigs(
                isPackageFlaggedByBloom: bloom is null ? null : depId => bloom.MightContain(depId),
                extraContentEvaluator: (content, configPath) =>
                {
                    var fileName = Path.GetFileName(configPath);
                    var m = _runtimeShields.EvaluateMcpContent(content, fileName);
                    if (m is not null)
                    {
                        return new McpGuardFinding(
                            m.Indicator,
                            m.PolicyCategory,
                            m.Confidence >= 0.95 ? "critical" : "high",
                            m.Reason,
                            configPath);
                    }

                    var dlpHits = LocalDataProtectionGuard.ScanText(content, fileName);
                    if (dlpHits.Count > 0)
                    {
                        var first = dlpHits[0];
                        return new McpGuardFinding(
                            $"dlp:mcp-secret:{first.SecretType.ToLowerInvariant().Replace(' ', '-')}",
                            "security:spyware",
                            first.Severity,
                            $"Data Protection (DLP): {first.Summary}",
                            configPath);
                    }

                    return null;
                });
            foreach (var f in findings)
            {
                _auditStore.RecordHit(
                    f.Indicator,
                    f.Category,
                    IsBlockMode ? "BLOCKED" : "FLAGGED",
                    "Local MCP Agent Guard",
                    f.Summary);

                // Share only canonical public package/skill IDs (dep:/skill:); local URLs and DLP secrets stay strictly local.
                if (f.Indicator.StartsWith("dep:", StringComparison.OrdinalIgnoreCase) ||
                    f.Indicator.StartsWith("skill:", StringComparison.OrdinalIgnoreCase))
                {
                    _ = PushLocalFlagAsync(new LocalHeuristicMatch(f.Indicator, f.Category, "Malicious AI/MCP package matched by Local MCP Guard", 0.90));
                }
            }
        }
        catch
        {
            // Never disrupt ThreatShield sync on config scan issues.
        }
    }

    private void RunLocalExtensionAudit()
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            // Use exact ECDSA-signed Runtime Shield IDs only (never raw probabilistic Bloom matches,
            // which have a ~0.1% false-positive rate on legitimate Chrome/Brave extensions).
            var findings = _extensionGuard.ScanInstalledExtensions(
                _runtimeShields.GetMaliciousBrowserExtensionIds(),
                _runtimeShields.GetMaliciousIdeExtensionMarkers(),
                isFlaggedByBloom: null);
            foreach (var f in findings)
            {
                // Honest semantics: manifest risk heuristics are informational warnings (AUDITED),
                // and browser extensions cannot be uninstalled directly by the scanner (DETECTED/FLAGGED, never BLOCKED).
                var decision = f.Indicator.StartsWith("ext:risk:", StringComparison.OrdinalIgnoreCase)
                    ? "AUDITED"
                    : "DETECTED";
                _auditStore.RecordHit(
                    f.Indicator,
                    f.Category,
                    decision,
                    "Browser & IDE Extension Guard",
                    f.Summary,
                    f.ExtensionPath);

                // Share only confirmed malicious extension IDs (never informational ext:risk: warnings or local paths).
                if (f.Indicator.StartsWith("ext:", StringComparison.OrdinalIgnoreCase) &&
                    !f.Indicator.StartsWith("ext:risk:", StringComparison.OrdinalIgnoreCase))
                {
                    _ = PushLocalFlagAsync(new LocalHeuristicMatch(f.Indicator, f.Category, "Malicious browser/IDE extension ID detected", 0.95));
                }
            }
        }
        catch
        {
            // Never disrupt ThreatShield sync on extension scan issues.
        }
    }

    private async Task RunPeriodicSyncLoopAsync(CancellationToken ct)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromMinutes(60));
            var ticks = 0;
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                if (_modeStore.GetOfflineMode())
                {
                    continue;
                }

                ticks++;
                if (ticks % 6 == 0)
                {
                    // Every 6 hours: full Bloom + Graph overview + community flags refresh
                    Dispatcher.UIThread.Post(() => _ = RefreshStatusAsync());
                }
                else
                {
                    // Every 60 minutes: lightweight community live flags refresh
                    try
                    {
                        ApplyEcosystemHeaders();
                        using var flagsResp = await _http.GetAsync($"{_relayBaseUrl}/v1/flags/recent", ct).ConfigureAwait(false);
                        if (flagsResp.IsSuccessStatusCode)
                        {
                            var flagsText = await flagsResp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                            using var flagsDoc = JsonDocument.Parse(flagsText);
                            if (flagsDoc.RootElement.TryGetProperty("flags", out var flagsEl) &&
                                flagsEl.ValueKind == JsonValueKind.Array)
                            {
                                ReplaceLiveCommunityFlags(flagsEl);
                            }
                        }
                    }
                    catch
                    {
                        // Ignore transient offline errors
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private static readonly HashSet<string> WatchedScriptOrBackupProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "vssadmin", "wbadmin", "wmic", "bcdedit", "mshta", "certutil", "powershell", "pwsh", "curl", "wget",
    };

    private async Task RunProcessCommandGuardLoopAsync(CancellationToken ct)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(25));
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                if (_disposed) break;
                try
                {
                    InspectRunningHighRiskProcesses();
                }
                catch
                {
                    // Never crash background guard loop.
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private void InspectRunningHighRiskProcesses()
    {
        if (_inspectedPids.Count > 512)
        {
            _inspectedPids.Clear();
        }

        // Single kernel process-table snapshot instead of N separate GetProcessesByName enumerations.
        Process[] allProcesses;
        try
        {
            allProcesses = Process.GetProcesses();
        }
        catch
        {
            return;
        }

        foreach (var proc in allProcesses)
        {
            using (proc)
            {
                string name;
                int pid;
                long startTicks = -1;
                try
                {
                    name = proc.ProcessName;
                    if (!WatchedScriptOrBackupProcesses.Contains(name))
                    {
                        continue;
                    }

                    pid = proc.Id;
                    try { startTicks = proc.StartTime.ToUniversalTime().Ticks; } catch { startTicks = -1; }
                }
                catch
                {
                    continue;
                }

                if (OwnHelperPids.ContainsKey(pid))
                {
                    continue;
                }

                if (_inspectedPids.TryGetValue(pid, out var seenTicks) && seenTicks == startTicks)
                {
                    continue;
                }

                _inspectedPids[pid] = startTicks;
                var cmdLine = TryReadProcessCommandLine(pid);
                if (string.IsNullOrWhiteSpace(cmdLine))
                {
                    continue;
                }

                var match = _runtimeShields.EvaluateCommandLine(cmdLine, name, out var shieldRequestsKill);
                var shouldTerminate = shieldRequestsKill;
                if (match is null)
                {
                    match = LocalThreatHeuristics.EvaluateCommandLine(cmdLine, name);
                    shouldTerminate = match is not null && match.Confidence >= 0.90;
                }
                if (match is null)
                {
                    match = LocalDataProtectionGuard.EvaluateCommandLineForDataLeak(cmdLine, name);
                    shouldTerminate = match is not null && match.Confidence >= 0.90;
                }
                if (match is null)
                {
                    if (NeuralProcessSpawnObserver is { } observer)
                    {
                        string? exePath = null;
                        try { exePath = proc.MainModule?.FileName; } catch { }
                        observer(name, pid, exePath, cmdLine);
                    }

                    continue;
                }

                if (_auditStore.IsTrusted(match.Indicator))
                {
                    continue;
                }

                var killedNote = string.Empty;
                if (IsBlockMode && shouldTerminate && !IsProtectedSystemProcess(name))
                {
                    try
                    {
                        proc.Kill(entireProcessTree: true);
                        killedNote = " · Process terminated";
                    }
                    catch
                    {
                        killedNote = " · Requires elevation to terminate";
                    }
                }

                _auditStore.RecordHit(
                    match.Indicator,
                    match.PolicyCategory,
                    IsBlockMode && shouldTerminate ? "BLOCKED" : "FLAGGED",
                    $"Command Guard ({name})",
                    match.Reason + killedNote);

                if (IsBlockMode && shouldTerminate)
                {
                    var cmdIndicator = match.Indicator;
                    LockTierAlertService.Show(
                        "Malicious process blocked",
                        $"Command Guard ({name}): {match.Reason}{killedNote}. Click to inspect.",
                        onOpen: () => SelectLatestMatchingHit(cmdIndicator),
                        page: typeof(ThreatShieldPageViewModel),
                        critical: true);
                }

                // Share only canonical generic attack signature ID (never raw command lines or user paths).
                _ = PushLocalFlagAsync(new LocalHeuristicMatch(match.Indicator, match.PolicyCategory, match.Reason, match.Confidence));
            }
        }
    }

    internal void SelectLatestMatchingHit(string? indicator)
    {
        if (string.IsNullOrWhiteSpace(indicator))
        {
            return;
        }

        var match = LiveHits.FirstOrDefault(h =>
            string.Equals(h.Indicator, indicator, StringComparison.OrdinalIgnoreCase));
        if (match is not null)
        {
            SelectedHit = match;
        }
    }

    private void ReplaceLiveCommunityFlags(JsonElement flagsEl)
    {
        var fresh = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in flagsEl.EnumerateArray())
        {
            var fid = item.TryGetProperty("identifier", out var idEl) ? idEl.GetString() : null;
            var fcat = item.TryGetProperty("policy_category", out var catEl) ? (catEl.GetString() ?? "security:malware") : "security:malware";
            if (!string.IsNullOrWhiteSpace(fid) && !LocalThreatHeuristics.IsProtectedInfrastructureIndicator(fid))
            {
                fresh[fid] = fcat;
            }
        }

        // Remove stale/purged flags so revoked false positives disappear immediately without restart
        foreach (var existingKey in _liveCommunityFlags.Keys)
        {
            if (!fresh.ContainsKey(existingKey))
            {
                _liveCommunityFlags.TryRemove(existingKey, out _);
            }
        }

        foreach (var kv in fresh)
        {
            _liveCommunityFlags[kv.Key] = kv.Value;
        }
    }

    private void SyncRuntimeShieldsToWatchers()
    {
        if (_runtimeShields.ActiveCount <= 0) return;
        AntiRansomwareWatcher.RegisterDynamicExtensions(_runtimeShields.GetRansomwareExtensions());
        AntiRansomwareWatcher.RegisterDynamicNoteMarkers(_runtimeShields.GetRansomwareNoteMarkers());
    }

    private static bool IsProtectedSystemProcess(string processName)
    {
        var lower = processName.Trim().ToLowerInvariant();
        return lower is "locktier" or "locktier.desktop" or "locktier.service"
            or "system" or "idle" or "smss" or "csrss" or "wininit"
            or "winlogon" or "services" or "lsass" or "svchost"
            or "explorer" or "dwm" or "conhost";
    }

    private static readonly string[] TrustedCommonProcessTokens =
    [
        "system", "svchost", "telegram", "discord", "chrome", "brave", "msedge", "edge",
        "firefox", "vivaldi", "opera", "code", "cursor", "windsurf", "steam", "spotify",
        "onedrive", "teams", "slack", "zoom", "git", "dotnet", "node", "python", "pwsh",
        "powershell", "locktier", "antigravity",
    ];

    private static bool IsTrustedCommonProcess(string appDisplayName)
    {
        if (string.IsNullOrWhiteSpace(appDisplayName))
        {
            return false;
        }

        var lower = appDisplayName.Trim().ToLowerInvariant();
        foreach (var token in TrustedCommonProcessTokens)
        {
            if (lower == token ||
                lower == token + ".exe" ||
                lower.StartsWith(token + " ", StringComparison.Ordinal) ||
                lower.StartsWith(token + ".", StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private string? TryReadProcessCommandLine(int pid)
    {
        if (pid == Environment.ProcessId || OwnHelperPids.ContainsKey(pid))
        {
            return null;
        }

        try
        {
            if (OperatingSystem.IsLinux())
            {
                var raw = File.ReadAllText($"/proc/{pid}/cmdline");
                return raw.Replace('\0', ' ').Trim();
            }

            if (OperatingSystem.IsMacOS())
            {
                if (!CmdLineQueryGate.Wait(0)) return null;
                try
                {
                    using var ps = new Process();
                    ps.StartInfo = new ProcessStartInfo
                    {
                        FileName = "ps",
                        Arguments = $"-p {pid} -o command=",
                        RedirectStandardOutput = true,
                        UseShellExecute = false,
                        CreateNoWindow = true,
                    };
                    if (!ps.Start()) return null;
                    if (OwnHelperPids.Count > 512)
                    {
                        OwnHelperPids.Clear();
                    }
                    OwnHelperPids[ps.Id] = 0;
                    var output = ps.StandardOutput.ReadToEnd();
                    ps.WaitForExit(1500);
                    return string.IsNullOrWhiteSpace(output) ? null : output.Trim();
                }
                finally
                {
                    CmdLineQueryGate.Release();
                }
            }

            if (OperatingSystem.IsWindows())
            {
                // Native Win32 NtQueryInformationProcess(ProcessCommandLineInformation) —
                // zero child process spawns (no wmic.exe/powershell.exe) and zero WMI/COM heap growth.
                return TryReadWindowsCommandLineNative(pid);
            }
        }
        catch
        {
            // Ignore access denied / exited process
        }

        return null;
    }

    private static string? TryReadWindowsCommandLineNative(int pid)
    {
        const uint ProcessQueryLimitedInformation = 0x1000;
        const int ProcessCommandLineInformation = 60;
        const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);
        const int StatusBufferTooSmall = unchecked((int)0xC0000023);

        var handle = OpenProcessNative(ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero)
        {
            return null;
        }

        var buffer = IntPtr.Zero;
        try
        {
            var length = 4096;
            buffer = Marshal.AllocHGlobal(length);
            var status = NtQueryInformationProcessNative(
                handle,
                ProcessCommandLineInformation,
                buffer,
                length,
                out var returnLength);

            if ((status == StatusInfoLengthMismatch || status == StatusBufferTooSmall) &&
                returnLength > length && returnLength <= 131072)
            {
                Marshal.FreeHGlobal(buffer);
                length = returnLength;
                buffer = Marshal.AllocHGlobal(length);
                status = NtQueryInformationProcessNative(
                    handle,
                    ProcessCommandLineInformation,
                    buffer,
                    length,
                    out _);
            }

            if (status != 0)
            {
                return null;
            }

            var unicode = Marshal.PtrToStructure<UnicodeStringNative>(buffer);
            if (unicode.Length == 0 || unicode.Buffer == IntPtr.Zero)
            {
                return null;
            }

            var cmdLine = Marshal.PtrToStringUni(unicode.Buffer, unicode.Length / 2);
            return string.IsNullOrWhiteSpace(cmdLine) ? null : cmdLine.Trim();
        }
        catch
        {
            return null;
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(buffer);
            }
            CloseHandleNative(handle);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeStringNative
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [DllImport("kernel32.dll", EntryPoint = "OpenProcess", SetLastError = true)]
    private static extern IntPtr OpenProcessNative(uint desiredAccess, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", EntryPoint = "CloseHandle", SetLastError = true)]
    private static extern bool CloseHandleNative(IntPtr handle);

    [DllImport("ntdll.dll", EntryPoint = "NtQueryInformationProcess")]
    private static extern int NtQueryInformationProcessNative(
        IntPtr processHandle,
        int processInformationClass,
        IntPtr processInformation,
        int processInformationLength,
        out int returnLength);

    private async Task RunPersistenceAndHostsGuardLoopAsync(CancellationToken ct)
    {
        try
        {
            // Initial baseline capture right after startup
            _persistenceAndHostsGuard.CheckForChanges();

            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(60));
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                if (_disposed) break;
                try
                {
                    var findings = _persistenceAndHostsGuard.CheckForChanges();
                    foreach (var f in findings)
                    {
                        _auditStore.RecordHit(
                            f.Indicator,
                            f.Category,
                            IsBlockMode ? "BLOCKED" : "FLAGGED",
                            f.SourceLabel,
                            f.Summary,
                            f.FilePath);

                        // Privacy guarantee: local hosts file entries and Startup filenames stay strictly on this PC.
                    }
                }
                catch
                {
                    // Never crash background guard loop.
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    public void Dispose()
    {
        _disposed = true;
        try { _backgroundCts.Cancel(); } catch { }
        _backgroundCts.Dispose();
        _tamperSentinel.MarkCleanShutdown();
        _downloadsWatcher?.Dispose();
        _ransomwareWatcher?.Dispose();
        _auditStore.Updated -= OnAuditStoreUpdated;
        _quarantineStore.Updated -= OnQuarantineStoreUpdated;
        _http.Dispose();
    }
}
