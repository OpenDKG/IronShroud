// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Text.Json;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using LockTier.Contracts;
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Community;
using LockTier.Contracts.Files;
using LockTier.Contracts.Firewall;
using LockTier.Contracts.Modules;
using LockTier.Contracts.Reputation;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>One loopback probe sample for the activity strip.</summary>
public sealed record ModuleActivity(DateTimeOffset At, bool DkgConnected, bool BlackboxConnected);

/// <summary>One square in the module health strip; placeholders keep the 30-check window visible.</summary>
public sealed record ModuleHealthSlot(bool HasSample, bool DkgConnected, bool BlackboxConnected)
{
    public bool DkgOn => HasSample && DkgConnected;

    public bool DkgOff => HasSample && !DkgConnected;

    public bool BlackboxOn => HasSample && BlackboxConnected;

    public bool BlackboxOff => HasSample && !BlackboxConnected;

    public bool IsPlaceholder => !HasSample;
}

/// <summary>Status of one optional security or intelligence module.</summary>
public sealed record SecurityModule(
    string Name,
    string Status,
    string Detail,
    string Glyph,
    bool IsConnected = false,
    bool CanAct = false,
    string ActionLabel = "Install",
    bool CanUninstall = false,
    bool CanSetMode = false,
    bool CanRepair = false)
{
    public bool IsAgentModule => Name is "Blackbox" or "OriginTrail DKG";

    public bool IsSecurityModule => Name is "Reputation provider" or "Community feed" or "File scanning";

    /// <summary>
    /// The Segoe MDL2 glyph on Windows. Other platforms have no font with those private-use code
    /// points (they render as boxes), so they show the module's initial instead.
    /// </summary>
    public string DisplayGlyph =>
        OperatingSystem.IsWindows() || Glyph.Length == 0 || Glyph[0] < '\uE000' || Glyph[0] > '\uF8FF'
            ? Glyph
            : Name.Length > 0 ? Name[..1] : string.Empty;

    public bool IsBlackbox => Name == "Blackbox";

    public bool IsChecking => string.Equals(Status, "CHECKING", StringComparison.OrdinalIgnoreCase);

    public bool IsDisconnected => !IsConnected && !IsChecking && !string.Equals(Status, "CONFIGURED", StringComparison.OrdinalIgnoreCase);
}

public sealed partial class FileScanRow : ObservableObject
{
    public FileScanRow(FileScanEntry entry)
    {
        Path = entry.Path;
        Name = System.IO.Path.GetFileName(entry.Path);
        SizeBytes = entry.SizeBytes;
        Sha256 = entry.Sha256;
        SkippedReason = entry.SkippedReason;
        _verdictText = entry.Sha256 is null ? "Skipped" : "VT: Not checked";
    }

    public string Path { get; }

    public string Name { get; }

    public long SizeBytes { get; }

    public string? Sha256 { get; }

    public string? SkippedReason { get; }

    public bool HasHash => Sha256 is not null;

    public string SizeText => $"{SizeBytes:N0} B";

    public string HashText => Sha256 ?? SkippedReason ?? "—";

    public string StatusText => Sha256 is null ? "SKIPPED" : "HASHED";

    [ObservableProperty]
    private string _verdictText;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanBlockFromCommunity))]
    private bool _isCommunityMatch;

    [ObservableProperty]
    private string _communityText = string.Empty;

    public bool CanBlockFromCommunity =>
        IsCommunityMatch &&
        (OperatingSystem.IsWindows()
            ? Path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            : System.IO.Path.IsPathRooted(Path));
}

public sealed record CommunityFeedRow(string Sha256, string Name, string Verdict, string Source);

/// <summary>One Hermes/OpenClaw workspace reported by the local Blackbox dashboard.</summary>
public sealed record ProtectedAgent(string Kind, string Target, string Status, string Detail)
{
    public string KindText => Kind.ToLowerInvariant() switch
    {
        "hermes" => "Hermes",
        "openclaw" => "OpenClaw",
        "opencode" => "OpenCode",
        "openchamber" => "OpenChamber",
        "codex" => "Codex",
        "claude" => "Claude Code",
        "antigravity" => "Antigravity",
        "cursor" => "Cursor",
        "copilot" => "GitHub Copilot CLI",
        "gemini" => "Gemini CLI",
        "windsurf" => "Windsurf Cascade",
        "cline" => "Cline",
        "zcode" => "ZCode",
        "deepseek" => "DeepSeek Harness",
        _ => Kind,
    };

    public string TargetText => string.IsNullOrWhiteSpace(Target) ? "No workspace detected" : Target;

    /// <summary>
    /// Human-readable state. A configured hook is "HOOKED" until runtime evidence proves that it
    /// reached the local guard; it then becomes "CONNECTED". Blackbox-attached Hermes/OpenClaw
    /// workspaces keep the stronger "PROTECTED" label.
    /// </summary>
    public string DisplayStatus => Status switch
    {
        "HOOK INSTALLED" => "HOOKED",
        "HOOK LOADED" => "CONNECTED",
        "VERIFIED BLOCKING" => "VERIFIED",
        _ => Status,
    };

    public bool IsProtected => Status == "PROTECTED";

    /// <summary>
    /// Traffic-light tone for the status badge. Green means the hook is loaded or verified,
    /// orange means it is installed but still needs trust or a test, red means the guard failed.
    /// </summary>
    public bool ToneOk => Status is "PROTECTED" or "VERIFIED BLOCKING" or "HOOK LOADED" or "HOOK INSTALLED";

    public bool ToneWarn => Status is "DEGRADED" or "TRUST REQUIRED" or "DETECTED" or "AUDIT ONLY" or "TESTING";

    public bool ToneFail => Status is "OFFLINE" or "FAIL" or "NOT CONNECTED";

    public bool ToneIdle => !ToneOk && !ToneWarn && !ToneFail;

    public string ToneHint => Status switch
    {
        "PROTECTED" or "VERIFIED BLOCKING" or "HOOK LOADED" => "Hooked and reachable; the guard answered the canary test.",
        "HOOK INSTALLED" => "Hook installed but not proven. Run Test hook; a passing test turns this green.",
        "TRUST REQUIRED" => "Installed but not trusted by the host yet. Trust it, then test.",
        "DETECTED" => "Agent detected without an LockTier hook. Install/repair hooks.",
        "AUDIT ONLY" => "The hook answered but nothing was blocked. Use block mode, then test again.",
        "DEGRADED" => "The hook reached the guard but the guard failed. Fail-open means no protection.",
        "OFFLINE" => "Blackbox is offline, so the hook cannot answer.",
        "TESTING" => "Hook test is running.",
        _ => "Not detected on this machine.",
    };

    public bool CanTest => Kind is "opencode" or "openchamber" or "codex" or "claude" or "antigravity" or "cursor" or "copilot" or "gemini" or "windsurf" or "cline" or "zcode" or "deepseek";

    public string TestResult { get; init; } = string.Empty;

    public bool ProcessRunning { get; init; }

    public bool TrustRequired { get; init; }
}

/// <summary>
/// Security page. Optional modules are read-only status probes; install buttons launch the official
/// third-party installer only after an explicit warning. LockTier does not stop or control a module.
/// </summary>
public sealed partial class SecurityPageViewModel : PageViewModel, IDisposable
{
    private readonly OptionalModuleProbe _probe;

    private bool _blackboxRelayEnabled = LoadRelayEnabled("blackbox", defaultValue: true) && !IsStrictOfflineActive();

    private bool _dkgRelayEnabled = LoadRelayEnabled("dkg", defaultValue: true) && !IsStrictOfflineActive();

    private readonly OptionalModuleInstaller _installer = new();

    private readonly OptionalModuleUninstaller _uninstaller = new();

    private readonly BlackboxModeStore _blackboxMode = new();

    private readonly BoundedHistory<ModuleActivity> _activityHistory = new(30);

    private readonly ReputationSettingsStore _reputationStore;

    private readonly VirusTotalClient _virusTotal = new();

    private readonly CommunityFeedSettingsStore _communityStore;

    private readonly CommunityFeedClient _communityClient = new();

    private readonly HttpClient _blackboxClient = OptionalModuleProbe.CreateLoopbackHttpClient(TimeSpan.FromSeconds(4));

    private readonly OpenCodeProtection _openCodeProtection = new();

    private readonly CodexProtection _codexProtection = new();

    private readonly ClaudeProtection _claudeProtection = new();

    private readonly AntigravityProtection _antigravityProtection = new();

    private readonly CursorProtection _cursorProtection = new();

    private readonly CopilotProtection _copilotProtection = new();

    private readonly GeminiProtection _geminiProtection = new();

    private readonly WindsurfProtection _windsurfProtection = new();

    private readonly ClineProtection _clineProtection = new();

    private readonly ZCodeProtection _zCodeProtection = new();

    private readonly DeepSeekProtection _deepSeekProtection = new();

    private readonly AgentHookProbe _agentHookProbe = new();

    private readonly UserStateProtection _userStateProtection = new();

    private readonly AgentEvidenceStore _agentEvidence = new();

    private static readonly TimeSpan EvidenceLifetime = TimeSpan.FromMinutes(5);

    private readonly HashSet<string> _verifiedBlockingAgents = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Agents whose last manual hook test did not run or failed; kept red until a test passes.</summary>
    private readonly HashSet<string> _failedHookTests = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Agents whose test proved the hook reaches the guard; kept green as CONNECTED.</summary>
    private readonly HashSet<string> _loadedHookAgents = new(StringComparer.OrdinalIgnoreCase);

    private bool IsAuditOnly => string.Equals(BlackboxModeText, "audit", StringComparison.OrdinalIgnoreCase);

    private bool IsGuardOff => string.Equals(BlackboxModeText, "off", StringComparison.OrdinalIgnoreCase);

    /// <summary>True when the DKG CLI exists and its <c>config.json</c> has been initialized.</summary>
    private bool IsDkgRuntimeReady => _installer.IsDkgAvailable && _installer.IsDkgInitialized();

    private ReputationSettings _reputationSettings = new(false, string.Empty);

    private CommunityFeedSettings _communitySettings = new(false, string.Empty, string.Empty);

    private bool _communityConnected;
    private Task? _communityLoadTask;
    private readonly HashSet<string> _notifiedCommunityHashes = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>How often a module that is installed but down is started again this session.</summary>
    private static readonly TimeSpan AutoStartRetryInterval = TimeSpan.FromMinutes(3);

    private const int MaxAutoStartAttempts = 5;

    private DateTimeOffset _lastDkgStartAttempt = DateTimeOffset.MinValue;
    private DateTimeOffset _lastBlackboxStartAttempt = DateTimeOffset.MinValue;
    private int _dkgStartAttempts;
    private int _blackboxStartAttempts;
    private const string StartingDkg = "Starting the installed DKG node...";
    private const string StartingBlackbox = "Starting the installed Blackbox dashboard...";
    private readonly CancellationTokenSource _lifetime = new();
    private readonly IUiTimer _moduleTimer;
    private bool _presentationVisible = true;
    private bool _disposed;
    private readonly IUserInteraction _ui;
    private readonly ISecurityDialogService _dialogs;
    private readonly IShellActions _shell;
    private readonly ConnectionActionService _actions;

    public SecurityPageViewModel(
        IUserInteraction ui,
        ISecurityDialogService dialogs,
        IApiKeyProtector protector,
        IUiTimerFactory timers,
        IShellActions shell,
        IServiceRequestClient? serviceClient = null,
        ILoopbackListenerInspector? listenerInspector = null)
        : base("Integrations", "Optional modules, API keys and integration health", "\uE8D7")
    {
        ArgumentNullException.ThrowIfNull(ui);
        ArgumentNullException.ThrowIfNull(dialogs);
        ArgumentNullException.ThrowIfNull(protector);
        ArgumentNullException.ThrowIfNull(timers);
        ArgumentNullException.ThrowIfNull(shell);
        _ui = ui;
        _dialogs = dialogs;
        _shell = shell;
        _actions = new ConnectionActionService(serviceClient, _ui, new UnsupportedProcessActions());
        _probe = new OptionalModuleProbe(listenerInspector: listenerInspector);
        _reputationStore = new ReputationSettingsStore(protector);
        _communityStore = new CommunityFeedSettingsStore(protector);

        _reputationSettings = _reputationStore.Load();
        _communitySettings = _communityStore.Load();
        _communityConnected = IsBundledStarterAvailable();
        _blackboxModeText = ResolveEffectiveGuardMode(legacyBlackboxConnected: false);
        Modules = [];
        SeedCheckingState();

        if (_communitySettings.Enabled && !string.IsNullOrWhiteSpace(_communitySettings.Url))
        {
            _ = RefreshCommunityAsync();
        }

        _moduleTimer = timers.Create(TimeSpan.FromSeconds(15));
        _moduleTimer.Tick += (_, _) => _ = RefreshCoreAsync(includeAgentDetails: _presentationVisible);
        if (!DistributionContext.IsStorePackage)
        {
            _moduleTimer.Start();
        }

        SyncModuleHealth();
        _ = RefreshAsync();
    }

    /// <summary>Fixed window of module health squares, oldest on the left.</summary>
    public const int ModuleHealthWindow = 30;

    public ObservableCollection<ModuleHealthSlot> ModuleHealthSlots { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DkgChecking))]
    [NotifyPropertyChangedFor(nameof(DkgDisconnected))]
    private string _dkgBrandLabel = "OriginTrail DKG · checking";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(BlackboxChecking))]
    [NotifyPropertyChangedFor(nameof(BlackboxDisconnected))]
    private string _blackboxBrandLabel = "Umanitek Blackbox · checking";

    private const int ModuleTransientFailureThreshold = 3;
    private int _consecutiveDkgFailures;
    private int _consecutiveBlackboxFailures;
    private OptionalModuleStatus? _lastConnectedDkg;
    private OptionalModuleStatus? _lastConnectedBlackbox;
    private bool _blackboxLegacyConnected;
    private bool _dkgLegacyConnected;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DkgHealthLabel))]
    [NotifyPropertyChangedFor(nameof(DkgChecking))]
    [NotifyPropertyChangedFor(nameof(DkgDisconnected))]
    private bool _dkgConnected;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(BlackboxHealthLabel))]
    [NotifyPropertyChangedFor(nameof(BlackboxChecking))]
    [NotifyPropertyChangedFor(nameof(BlackboxDisconnected))]
    private bool _blackboxConnected;

    [ObservableProperty]
    private string _moduleActivitySummary = "No health samples yet.";

    public string DkgHealthLabel => DkgConnected ? "CONNECTED" : "NOT CONNECTED";

    public string BlackboxHealthLabel => BlackboxConnected ? "CONNECTED" : "NOT CONNECTED";

    public bool DkgChecking => !DkgConnected && DkgBrandLabel.Contains("checking", StringComparison.OrdinalIgnoreCase);

    public bool DkgDisconnected => !DkgConnected && !DkgChecking;

    public bool BlackboxChecking => !BlackboxConnected && BlackboxBrandLabel.Contains("checking", StringComparison.OrdinalIgnoreCase);

    public bool BlackboxDisconnected => !BlackboxConnected && !BlackboxChecking;

    public ObservableCollection<SecurityModule> Modules { get; }

    public ObservableCollection<ModuleActivity> Activity { get; } = [];

    public ObservableCollection<FileScanRow> FileScanResults { get; } = [];

    public ObservableCollection<CommunityFeedRow> CommunityEntries { get; } = [];

    public ObservableCollection<ProtectedAgent> ProtectedAgents { get; } = [];

    public TraderShieldSectionViewModel TraderShield { get; } = new();

    public bool IsAgentProtectionAvailable => !DistributionContext.IsStorePackage;

    [ObservableProperty]
    private string _fileScanStatus = "No folder scanned.";

    [ObservableProperty]
    private bool _hasCommunityMatches;

    [ObservableProperty]
    private bool _hasScanCommunityNotice;

    [ObservableProperty]
    private string _communityMatchesText = "No community feed matches in the scanned files.";

    [ObservableProperty]
    private string _communityStatusText = "Not configured.";

    [ObservableProperty]
    private string _agentsStatusText = "Blackbox is not connected; no agent protection status is available.";

    [ObservableProperty]
    private bool _isScanning;

    [ObservableProperty]
    private bool _isFetchingCommunity;

    [ObservableProperty]
    private bool _isCheckingHash;

    public bool IsReputationConfigured =>
        _reputationSettings.Enabled && !string.IsNullOrWhiteSpace(_reputationSettings.ApiKey);

    public string ReputationDropHint => IsReputationConfigured
        ? "Drop a file or folder here — SHA-256 hashed locally and auto-checked on VirusTotal & Community feed (zero files uploaded)."
        : "Drop a file or folder here — SHA-256 hashed locally and checked on Community feed (zero files uploaded; add a free VirusTotal API key above for online lookup).";

    private string ReputationStatus => IsReputationConfigured
        ? "CONFIGURED"
        : "NOT CONFIGURED";

    private string ReputationDetail => IsReputationConfigured
        ? $"Hash-only VirusTotal lookups enabled; the API key is stored with {PlatformText.SecretStore}."
        : "Optional hash-only VirusTotal lookups. You can get a free personal API key at virustotal.com and paste it via Configure.";

    private bool IsCommunityConfigured =>
        _communitySettings.Enabled && !string.IsNullOrWhiteSpace(_communitySettings.Url);

    private bool IsStarterFeed =>
        string.Equals(_communitySettings.Url, CommunityFeedSettingsStore.StarterFeedUrl, StringComparison.OrdinalIgnoreCase);

    private bool IsBundledStarterAvailable() =>
        IsCommunityConfigured &&
        IsStarterFeed &&
        File.Exists(Path.Combine(AppContext.BaseDirectory, "community", "feed.json"));

    private string CommunityStatus => IsCommunityConfigured && _communityConnected
        ? "CONNECTED"
        : IsCommunityConfigured ? "CONFIGURED" : "NOT CONFIGURED";

    private string CommunityDetail => IsCommunityConfigured && _communityConnected
        ? IsStarterFeed
            ? "Bundled starter feed loaded; entries are evidence, not a verdict."
            : "HTTPS feed loaded; entries are evidence, not a verdict."
        : IsCommunityConfigured
            ? IsStarterFeed
                ? "Bundled starter feed configured; waiting for the first refresh."
                : "HTTPS feed configured; entries are evidence, not a verdict."
            : "No community report is fetched, verified or published.";

    [ObservableProperty]
    private bool _isBusy;

    /// <summary>One install/repair/start flow at a time, so module port checks stay meaningful.</summary>
    private bool _moduleActionRunning;

    [ObservableProperty]
    private string _lastCheckedText = "Not checked yet";

    [ObservableProperty]
    private string _installStatusText = string.Empty;

    [ObservableProperty]
    private string _blackboxModeText = "audit";

    /// <summary>Block is the only mode that refuses an action; the card shows it as the active one.</summary>
    public bool BlackboxModeIsBlock => !IsAuditOnly && !IsGuardOff;

    public bool BlackboxModeIsAudit => IsAuditOnly;

    public bool BlackboxModeIsOff => IsGuardOff;

    public string BlackboxModeExplanation => IsGuardOff
        ? "Agent Guard is paused (Off). Native hooks and Neural Pre-Exec pass tool calls through without blocking until you switch back to Block or Audit."
        : IsAuditOnly
            ? "Audit records every guarded action but blocks nothing. Switch to Block before you rely on agent protection."
            : "Block refuses proven prompt injection, tool escalation and protected credential/file reads. Local blocking works without the DKG node.";

    public string ModuleDependencyNote =>
        "Blackbox blocks locally on its own. The DKG node adds shared-graph evidence: indicators corroborated " +
        "by other nodes, and publishing your signed, redacted sightings. If DKG is down, local blocking keeps " +
        "working but the graph stays offline and new verified indicators are not received.";

    partial void OnBlackboxModeTextChanged(string value)
    {
        OnPropertyChanged(nameof(BlackboxModeIsBlock));
        OnPropertyChanged(nameof(BlackboxModeIsAudit));
        OnPropertyChanged(nameof(BlackboxModeIsOff));
        OnPropertyChanged(nameof(BlackboxModeExplanation));
    }

    public string StatusTitle
    {
        get
        {
            var connected = Modules.Count(module => module.IsConnected);
            return connected switch
            {
                0 => "Optional modules are off by design",
                1 => "1 optional module connected",
                _ => $"{connected} optional modules connected",
            };
        }
    }

    public string StatusBadge => Modules.Any(module => module.IsConnected) ? "CONNECTED" : "OFFLINE";

    public string StatusText => DistributionContext.IsStorePackage
        ? "Microsoft Store build: optional third-party modules and agent hooks are not included. Core local security features remain available."
        : Modules.Any(module => module.IsConnected)
            ? "LockTier reads loopback status. Install buttons open the official third-party installer only after confirmation."
            : "The standard build is local and offline. Use Install to open the official third-party installer after confirmation.";

    public string AgentStatusTitle
    {
        get
        {
            if (DistributionContext.IsStorePackage)
            {
                return "Agent protection is not included";
            }

            var connected = Modules.Count(module => module.IsAgentModule && module.IsConnected);
            return connected switch
            {
                0 => "No agents connected",
                1 => "1 agent connected",
                _ => $"{connected} agents connected",
            };
        }
    }

    public bool IsAgentConnected => Modules.Any(module => module.IsAgentModule && module.IsConnected);

    public string AgentStatusBadge => DistributionContext.IsStorePackage
        ? "NOT INCLUDED"
        : IsAgentConnected
            ? "CONNECTED"
            : "OFFLINE";

    public string AgentStatusText => DistributionContext.IsStorePackage
        ? "Microsoft Store build: optional DKG/Blackbox modules and agent hooks are excluded."
        : "DKG and Blackbox status, install actions and the workspaces they report. " +
          "OpenCode, OpenChamber, Codex, Claude Code, Cursor, GitHub Copilot CLI, Gemini CLI, Windsurf Cascade, Cline, ZCode, DeepSeek Harness and Hermes are listed below; an installed hook is not proof of runtime blocking.";

    public string AgentHookInstallHint => DistributionContext.IsStorePackage
        ? "Agent hook installation is not available in the Microsoft Store build."
        : "Status refresh is read-only. LockTier provisions LockTier-managed hooks for detected harnesses at startup; " +
          "Install/Repair hooks can force a repair. Partial installation leaves all agent hook files unchanged.";

    public string SecurityStatusTitle
    {
        get
        {
            var configured = Modules.Count(module => module.IsSecurityModule && module.IsConnected);
            return configured switch
            {
                0 => "Security modules are not configured",
                1 => "1 security module configured",
                _ => $"{configured} security modules configured",
            };
        }
    }

    public bool IsSecurityConnected => Modules.Any(module => module.IsSecurityModule && module.IsConnected);

    public string SecurityStatusBadge => IsSecurityConnected
        ? "CONFIGURED"
        : "OFFLINE";

    public string SecurityStatusText => DistributionContext.IsStorePackage
        ? "Reputation, community feed and local file scan. Agent protection is not included in the Microsoft Store build."
        : "Reputation, community feed and local file scan. Agent protection lives on the Agents page.";

    public void Dispose()
    {
        _disposed = true;
        _moduleTimer.StopTimer();
        _moduleTimer.Dispose();
        _lifetime.Cancel();
        _lifetime.Dispose();
        _probe.Dispose();
        _virusTotal.Dispose();
        _communityClient.Dispose();
        _blackboxClient.Dispose();
    }

    internal void SetPresentationVisible(bool visible)
    {
        if (_presentationVisible == visible || _disposed)
        {
            return;
        }

        _presentationVisible = visible;
        _moduleTimer.Interval = TimeSpan.FromSeconds(visible ? 15 : 60);
        if (visible)
        {
            _ = RefreshAsync();
        }
    }

    [RelayCommand]
    private Task RefreshAsync() => RefreshCoreAsync(includeAgentDetails: true);

    private async Task RefreshCoreAsync(bool includeAgentDetails)
    {
        if (IsBusy || _disposed)
        {
            return;
        }

        var cancellationToken = _lifetime.Token;
        IsBusy = true;

        try
        {
            if (IsStrictOfflineActive())
            {
                _blackboxRelayEnabled = false;
                _dkgRelayEnabled = false;
            }

            if (DistributionContext.IsStorePackage)
            {
                Rebuild(
                    StoreModule("DKG is not included in the Microsoft Store build."),
                    StoreModule("Blackbox is not included in the Microsoft Store build."));
                ProtectedAgents.Clear();
                AgentsStatusText = AgentStatusText;
                LastCheckedText = $"Checked {DateTimeOffset.Now:HH:mm:ss}";
                Activity.Clear();
                return;
            }

            // Avoid blind TCP SynSent loops to 127.0.0.1:9200/9320/9700 when heavy local nodes are not installed.
            var dkgTask = _installer.IsDkgAvailable
                ? _probe.ProbeDkgAsync(cancellationToken)
                : Task.FromResult(new OptionalModuleStatus
                {
                    Status = "NOT RUNNING",
                    Detail = "Local heavy DKG node is not installed.",
                    IsConnected = false,
                });
            var blackboxDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "LockTier",
                "modules",
                "blackbox",
                "agent-blackbox");
            var blackboxTask = Directory.Exists(blackboxDir)
                ? _probe.ProbeBlackboxAsync(cancellationToken)
                : Task.FromResult(new OptionalModuleStatus
                {
                    Status = "NOT RUNNING",
                    Detail = "Local heavy Blackbox node is not installed.",
                    IsConnected = false,
                });

            await Task.WhenAll(dkgTask, blackboxTask).ConfigureAwait(true);

            cancellationToken.ThrowIfCancellationRequested();
            var dkg = dkgTask.Result;
            var blackbox = blackboxTask.Result;

            var legacyBlackboxConnected = blackbox.IsConnected;
            var legacyDkgConnected = dkg.IsConnected;
            _blackboxLegacyConnected = legacyBlackboxConnected;
            _dkgLegacyConnected = legacyDkgConnected;
            if (!_blackboxRelayEnabled)
            {
                _consecutiveBlackboxFailures = 0;
                _lastConnectedBlackbox = null;
                blackbox = new OptionalModuleStatus
                {
                    Status = "Disconnected",
                    Detail = "Blackbox Light Relay disconnected. Click Connect to reconnect.",
                    IsConnected = false,
                };
            }
            else if (!legacyBlackboxConnected)
            {
                blackbox = ResolveNativeGuardModuleStatus(blackbox);
            }

            if (_blackboxRelayEnabled)
            {
                if (blackbox.IsConnected)
                {
                    _consecutiveBlackboxFailures = 0;
                    _lastConnectedBlackbox = blackbox;
                }
                else if (_lastConnectedBlackbox is not null && ++_consecutiveBlackboxFailures < ModuleTransientFailureThreshold)
                {
                    blackbox = _lastConnectedBlackbox;
                }
                else if (!blackbox.IsConnected)
                {
                    _lastConnectedBlackbox = null;
                }
            }

            BlackboxModeText = ResolveEffectiveGuardMode(legacyBlackboxConnected);

            if (!_dkgRelayEnabled)
            {
                _consecutiveDkgFailures = 0;
                _lastConnectedDkg = null;
                dkg = new OptionalModuleStatus
                {
                    Status = "Disconnected",
                    Detail = "DKG Light Relay disconnected. Click Connect to reconnect.",
                    IsConnected = false,
                };
            }
            else if (!dkg.IsConnected)
            {
                dkg = await ResolveLightweightDkgModuleStatusAsync(dkg, cancellationToken).ConfigureAwait(true);
            }

            if (_dkgRelayEnabled)
            {
                if (dkg.IsConnected)
                {
                    _consecutiveDkgFailures = 0;
                    _lastConnectedDkg = dkg;
                }
                else if (_lastConnectedDkg is not null && ++_consecutiveDkgFailures < ModuleTransientFailureThreshold)
                {
                    dkg = _lastConnectedDkg;
                }
                else if (!dkg.IsConnected)
                {
                    _lastConnectedDkg = null;
                }
            }

            Rebuild(dkg, blackbox);
            if ((dkg.IsConnected && InstallStatusText == StartingDkg) ||
                (blackbox.IsConnected && InstallStatusText == StartingBlackbox))
            {
                InstallStatusText = string.Empty;
            }

            if (!_moduleActionRunning)
            {
                await TryStartInstalledDkgOnLaunchAsync(dkg).ConfigureAwait(true);
                cancellationToken.ThrowIfCancellationRequested();
            }

            if (!_moduleActionRunning)
            {
                await TryStartInstalledBlackboxOnLaunchAsync(blackbox).ConfigureAwait(true);
                cancellationToken.ThrowIfCancellationRequested();
            }

            LastCheckedText = $"Checked {DateTimeOffset.Now:HH:mm:ss}";
            if (includeAgentDetails)
            {
                await RefreshAgentsAsync(blackbox.IsConnected, cancellationToken).ConfigureAwait(true);
                ApplyHookTestStates();
            }

            AppendHealthSample(dkg.IsConnected, blackbox.IsConnected);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        finally
        {
            IsBusy = false;
            if (!_disposed)
            {
                NotifyStatusProperties();
            }
        }
    }

    private static OptionalModuleStatus ResolveNativeGuardModuleStatus(OptionalModuleStatus fallback)
    {
        var mcpGuard = LiteModuleRuntime.FindMcpGuardExecutable();
        if (!string.IsNullOrWhiteSpace(mcpGuard))
        {
            LiteModuleRuntime.EnsureLocalGuardModeInitialized();
            var mode = LiteModuleRuntime.GetLocalGuardMode();
            return new OptionalModuleStatus
            {
                Status = "Connected",
                Detail = $"Native Agent Guard ({mode}) & LockTier MCP Guard active (lightweight mode — no legacy Python node needed).",
                IsConnected = true,
                Endpoint = "local (native)",
            };
        }

        if (LiteModuleRuntime.IsNativeAgentGuardAvailable())
        {
            LiteModuleRuntime.EnsureLocalGuardModeInitialized();
            var mode = LiteModuleRuntime.GetLocalGuardMode();
            return new OptionalModuleStatus
            {
                Status = "Connected",
                Detail = $"Native Agent Guard ({mode}), Layer 13 Neural Pre-Execution & Blackbox Light Relay active (zero heavy local server needed).",
                IsConnected = true,
                Endpoint = "local (native relay)",
            };
        }

        return fallback;
    }

    private static async Task<OptionalModuleStatus> ResolveLightweightDkgModuleStatusAsync(
        OptionalModuleStatus fallback,
        CancellationToken cancellationToken)
    {
        var offline = LiteModuleRuntime.IsStrictOfflineActive();
        var membridgeUp = await LocalModuleRuntime
            .IsPortListeningAsync(LiteModuleRuntime.DefaultMembridgePort, timeoutMilliseconds: 500, cancellationToken)
            .ConfigureAwait(false);
        if (!membridgeUp && !offline)
        {
            _ = await Task.Run(() => LiteModuleRuntime.TryEnsureMembridgedStarted(), cancellationToken).ConfigureAwait(false);
            membridgeUp = await LocalModuleRuntime
                .IsPortListeningAsync(LiteModuleRuntime.DefaultMembridgePort, timeoutMilliseconds: 500, cancellationToken)
                .ConfigureAwait(false);
        }

        if (offline)
        {
            return membridgeUp
                ? new OptionalModuleStatus
                {
                    Status = "Connected",
                    Detail = $"DKG Edge Lite (membridged) running locally on port {LiteModuleRuntime.DefaultMembridgePort}. Strict Offline Mode is active; relay checks are disabled.",
                    IsConnected = true,
                    Endpoint = $"http://127.0.0.1:{LiteModuleRuntime.DefaultMembridgePort}",
                }
                : fallback;
        }

        try
        {
            using var relay = new LockTier.Contracts.Dkg.OpenDkgRelayClient();
            var health = await relay.GetHealthAsync(cancellationToken).ConfigureAwait(false);
            if (health.Ok)
            {
                var detail = membridgeUp
                    ? $"DKG Edge Lite (port {LiteModuleRuntime.DefaultMembridgePort}) + OpenDKG Relay connected ({health.FindingsCount} shared finding(s))."
                    : $"OpenDKG Relay connected ({health.FindingsCount} shared finding(s); lightweight mode — no local Node.js node needed).";
                return new OptionalModuleStatus
                {
                    Status = "Connected",
                    Detail = detail,
                    IsConnected = true,
                    Endpoint = LockTier.Contracts.Dkg.OpenDkgRelayClient.DefaultRelayUrl,
                };
            }
        }
        catch (Exception exception) when (exception is
                     HttpRequestException or TaskCanceledException or OperationCanceledException or IOException or System.Text.Json.JsonException)
        {
        }

        if (membridgeUp)
        {
            return new OptionalModuleStatus
            {
                Status = "Connected",
                Detail = $"DKG Edge Lite (membridged) running locally on port {LiteModuleRuntime.DefaultMembridgePort}.",
                IsConnected = true,
                Endpoint = $"http://127.0.0.1:{LiteModuleRuntime.DefaultMembridgePort}",
            };
        }

        return fallback;
    }

    /// <summary>
    /// Starts an installed local DKG node once per session so the verified graph does not stay
    /// offline after LockTier restarts. A node that already answers is left untouched.
    /// </summary>
    private async Task TryStartInstalledDkgOnLaunchAsync(OptionalModuleStatus dkg)
    {
        if (IsStrictOfflineActive())
        {
            _dkgRelayEnabled = false;
            return;
        }

        if (dkg.IsConnected || DistributionContext.IsStorePackage || !IsDkgRuntimeReady)
        {
            return;
        }

        if (_dkgStartAttempts >= MaxAutoStartAttempts ||
            DateTimeOffset.UtcNow - _lastDkgStartAttempt < AutoStartRetryInterval)
        {
            return;
        }

        _lastDkgStartAttempt = DateTimeOffset.UtcNow;
        _dkgStartAttempts++;
        if (await Task.Run(_installer.StartDkg).ConfigureAwait(true) && !_disposed && !_moduleActionRunning)
        {
            InstallStatusText = StartingDkg;
            DkgBrandLabel = "OriginTrail DKG – starting";
        }
    }

    /// <summary>
    /// Starts an installed local Blackbox dashboard silently once per retry window so agent graph
    /// status does not stay offline after a restart, a crash or a power loss. A dashboard that
    /// already answers, or a port that is still binding, is left untouched.
    /// </summary>
    private async Task TryStartInstalledBlackboxOnLaunchAsync(OptionalModuleStatus blackbox)
    {
        if (IsStrictOfflineActive())
        {
            _blackboxRelayEnabled = false;
            return;
        }

        if (blackbox.IsConnected || DistributionContext.IsStorePackage ||
            !_uninstaller.IsBlackboxRuntimeInstalled)
        {
            return;
        }

        // Do not auto-spawn a half-installed legacy Blackbox/Hermes venv (which lacks DKG config
        // and immediately crashes with a flashing console window) when lightweight native guard is available.
        var blackboxDkgConfig = Path.Combine(_installer.BlackboxRoot, "agent-blackbox", ".dkg", "config.json");
        if (LiteModuleRuntime.IsNativeAgentGuardAvailable() && !File.Exists(blackboxDkgConfig))
        {
            return;
        }

        if (_blackboxStartAttempts >= MaxAutoStartAttempts ||
            DateTimeOffset.UtcNow - _lastBlackboxStartAttempt < AutoStartRetryInterval)
        {
            return;
        }

        _lastBlackboxStartAttempt = DateTimeOffset.UtcNow;
        _blackboxStartAttempts++;
        if (await Task.Run(_installer.StartBlackboxDashboard).ConfigureAwait(true) && !_disposed && !_moduleActionRunning)
        {
            InstallStatusText = StartingBlackbox;
            BlackboxBrandLabel = "Umanitek Blackbox – starting";
        }
    }

    public async Task<bool> TryEnsureBlackboxDashboardRunningAsync(CancellationToken cancellationToken = default)
    {
        if (IsStrictOfflineActive())
        {
            _blackboxRelayEnabled = false;
            return false;
        }

        if (await LocalModuleRuntime
                .IsPortListeningAsync(LocalModuleRuntime.BlackboxPort, timeoutMilliseconds: 500, cancellationToken)
                .ConfigureAwait(true))
        {
            return true;
        }

        var started = await Task.Run(_installer.StartBlackboxDashboard, cancellationToken).ConfigureAwait(true);
        if (!started)
        {
            return false;
        }

        for (var i = 0; i < 15 && !cancellationToken.IsCancellationRequested; i++)
        {
            await Task.Delay(250, cancellationToken).ConfigureAwait(true);
            if (await LocalModuleRuntime
                    .IsPortListeningAsync(LocalModuleRuntime.BlackboxPort, timeoutMilliseconds: 500, cancellationToken)
                    .ConfigureAwait(true))
            {
                return true;
            }
        }

        return await LocalModuleRuntime
            .IsPortListeningAsync(LocalModuleRuntime.BlackboxPort, timeoutMilliseconds: 500, cancellationToken)
            .ConfigureAwait(true);
    }

    private void AppendHealthSample(bool dkgConnected, bool blackboxConnected)
    {
        // Manual refreshes can arrive between timer ticks without adding a second nearby sample.
        if (_activityHistory.Count > 0 &&
            DateTimeOffset.Now - _activityHistory.Items[^1].At < TimeSpan.FromSeconds(3))
        {
            return;
        }

        _activityHistory.Add(new ModuleActivity(DateTimeOffset.Now, dkgConnected, blackboxConnected));
        SyncModuleHealth();
    }

    private void SyncModuleHealth()
    {
        Activity.Clear();
        foreach (var sample in _activityHistory.Items)
        {
            Activity.Add(sample);
        }

        ModuleHealthSlots.Clear();
        foreach (var sample in _activityHistory.Items)
        {
            ModuleHealthSlots.Add(new ModuleHealthSlot(true, sample.DkgConnected, sample.BlackboxConnected));
        }

        for (var index = _activityHistory.Count; index < ModuleHealthWindow; index++)
        {
            ModuleHealthSlots.Add(new ModuleHealthSlot(false, false, false));
        }

        ModuleActivitySummary = Activity.Count == 0
            ? $"0/{ModuleHealthWindow} checks · waiting for the first probe"
            : $"{Activity.Count}/{ModuleHealthWindow} checks · DKG up {Activity.Count(sample => sample.DkgConnected)} · " +
              $"Blackbox up {Activity.Count(sample => sample.BlackboxConnected)} · " +
              $"last {Activity[^1].At.ToLocalTime():HH:mm:ss}";
    }

    private void ApplyBrandLabels(bool dkgConnected, bool blackboxConnected)
    {
        DkgConnected = dkgConnected;
        BlackboxConnected = blackboxConnected;
        DkgBrandLabel = dkgConnected
            ? (_dkgLegacyConnected
                ? "Powered by OriginTrail · DKG connected"
                : "OriginTrail DKG · Light Relay connected")
            : "OriginTrail DKG · not connected";
        BlackboxBrandLabel = blackboxConnected
            ? (_blackboxLegacyConnected
                ? "Blackbox by Umanitek · dashboard connected"
                : "Blackbox Light Relay · Native Guard connected")
            : "Umanitek Blackbox · not connected";
    }

    private void SetModuleActionLabel(string moduleName, string label)
    {
        for (var index = 0; index < Modules.Count; index++)
        {
            if (Modules[index].Name == moduleName)
            {
                Modules[index] = Modules[index] with { ActionLabel = label };
                return;
            }
        }
    }

    private async Task<bool> WaitForModuleStartAsync(string moduleName, int attempts = 12)
    {
        var token = _disposed ? CancellationToken.None : _lifetime.Token;
        for (var attempt = 0; attempt < attempts && !_disposed; attempt++)
        {
            try
            {
                await Task.Delay(2000, token).ConfigureAwait(true);
            }
            catch (OperationCanceledException)
            {
                return false;
            }

            if (_disposed)
            {
                return false;
            }

            await RefreshAsync().ConfigureAwait(true);

            var module = Modules.FirstOrDefault(item => item.Name == moduleName);
            if (module?.IsConnected == true)
            {
                return true;
            }

            // RefreshAsync rebuilds the module list, so keep the visible action label honest
            // while the external process is still starting.
            SetModuleActionLabel(moduleName, "Starting...");
        }

        SetModuleActionLabel(moduleName, "Start");
        return false;
    }

    private async Task<bool> EnsureModulePrerequisitesAsync(bool includeVcRedist, string moduleName)
    {
        var report = ModulePrerequisites.Probe();
        var missingVc = includeVcRedist && !OptionalModuleInstaller.HasVcRuntime();
        if (report.IsSatisfied && !missingVc)
        {
            return true;
        }

        var missingParts = new List<string>();
        if (!string.IsNullOrWhiteSpace(report.MissingSummary))
        {
            missingParts.Add(report.MissingSummary);
        }

        if (missingVc)
        {
            missingParts.Add("Visual C++ 2015-2022 Redistributable");
        }

        var summary = string.Join(", ", missingParts);
        InstallStatusText = $"Missing prerequisites: {summary}.";

        var rejectedPython = report.RejectedPythonVersions.Count == 0
            ? string.Empty
            : $"\n\nFound Python {string.Join(", ", report.RejectedPythonVersions)}, but Blackbox supports 3.11-3.13 only. " +
              "LockTier installs Python 3.12 and puts it first on the installer PATH.";

        var installNow = await _ui.ConfirmAsync(
            "Install prerequisites",
            $"The optional module installers need: {summary}.{rejectedPython}\n\n" +
            (OperatingSystem.IsWindows()
                ? $"Install them automatically now? LockTier uses winget when available and falls back to pinned, SHA-256 verified official installers (Node.js, Python 3.12, Git, VC++), then continues setting up {moduleName}."
                : $"Install them automatically now? LockTier installs pinned Node.js LTS (SHA-256 verified) and missing system tools via your package manager or official installers, then continues setting up {moduleName}."),
            "Install automatically",
            destructive: false,
            CancellationToken.None).ConfigureAwait(true);
        if (!installNow || _disposed)
        {
            if (!_disposed)
            {
                InstallStatusText = $"Prerequisites required before installing {moduleName}: {summary}.";
            }

            return false;
        }

        var fallbackLabel = moduleName.Equals("Blackbox", StringComparison.Ordinal)
            ? (_uninstaller.HasBlackboxFiles ? "Repair" : "Install")
            : (_uninstaller.HasDkgFiles ? "Repair" : "Install");
        SetModuleActionLabel(moduleName, "Installing tools...");
        InstallStatusText = $"Installing prerequisites ({summary})...";

        IProgress<string> progress = new Progress<string>(line =>
        {
            if (!_disposed && !string.IsNullOrWhiteSpace(line))
            {
                InstallStatusText = line;
            }
        });

        await Task.Run(
            () => _installer.InstallPrerequisitesAndWait(report, missingVc, line => progress.Report(line)),
            CancellationToken.None).ConfigureAwait(true);

        if (_disposed)
        {
            return false;
        }

        var refreshed = ModulePrerequisites.Probe();
        if (refreshed.IsSatisfied)
        {
            SetModuleActionLabel(moduleName, fallbackLabel);
            InstallStatusText = "Prerequisites installed. Continuing module setup...";
            return true;
        }

        SetModuleActionLabel(moduleName, fallbackLabel);
        InstallStatusText = _installer.LastError
            ?? $"Prerequisites still missing: {refreshed.MissingSummary}. Check internet access and try again.";
        return false;
    }

    [RelayCommand]
    private async Task SetBlackboxRelayAsync(string? state)
    {
        var enable = string.Equals(state, "on", StringComparison.OrdinalIgnoreCase);
        if (DistributionContext.IsStorePackage)
        {
            InstallStatusText = "This optional third-party module is not included in the Microsoft Store build.";
            return;
        }

        if (enable && IsStrictOfflineActive())
        {
            _blackboxRelayEnabled = false;
            InstallStatusText = "Strict Offline Mode is active — Blackbox Light Relay stays off and cannot be enabled.";
            return;
        }

        if (_blackboxRelayEnabled == enable && BlackboxConnected == enable)
        {
            return;
        }

        _blackboxRelayEnabled = enable;
        SaveRelayPreferences(_blackboxRelayEnabled, _dkgRelayEnabled);
        InstallStatusText = _blackboxRelayEnabled
            ? "Connecting Blackbox Light Relay..."
            : "Blackbox Light Relay disconnected.";
        await RefreshAsync().ConfigureAwait(true);
        if (_blackboxRelayEnabled)
        {
            InstallStatusText = BlackboxConnected
                ? "Blackbox Light Relay connected."
                : "Blackbox Light Relay enabled (checking connectivity).";
        }
    }

    [RelayCommand]
    private async Task SetDkgRelayAsync(string? state)
    {
        var enable = string.Equals(state, "on", StringComparison.OrdinalIgnoreCase);
        if (DistributionContext.IsStorePackage)
        {
            InstallStatusText = "This optional third-party module is not included in the Microsoft Store build.";
            return;
        }

        if (enable && IsStrictOfflineActive())
        {
            _dkgRelayEnabled = false;
            InstallStatusText = "Strict Offline Mode is active — OriginTrail DKG Light Relay stays off and cannot be enabled.";
            return;
        }

        if (_dkgRelayEnabled == enable && DkgConnected == enable)
        {
            return;
        }

        _dkgRelayEnabled = enable;
        SaveRelayPreferences(_blackboxRelayEnabled, _dkgRelayEnabled);
        InstallStatusText = _dkgRelayEnabled
            ? "Connecting OriginTrail DKG Light Relay..."
            : "OriginTrail DKG Light Relay disconnected.";
        await RefreshAsync().ConfigureAwait(true);
        if (_dkgRelayEnabled)
        {
            InstallStatusText = DkgConnected
                ? "OriginTrail DKG Light Relay connected."
                : "OriginTrail DKG Light Relay enabled (checking connectivity).";
        }
    }

    [RelayCommand]
    private async Task ActOnModuleAsync(string? module)
    {
        if (string.IsNullOrWhiteSpace(module))
        {
            return;
        }

        if (DistributionContext.IsStorePackage &&
            (module.Equals("Blackbox", StringComparison.Ordinal) ||
             module.StartsWith("OriginTrail", StringComparison.Ordinal)))
        {
            InstallStatusText = "This optional third-party module is not included in the Microsoft Store build.";
            return;
        }

        if (module.Equals("File scanning", StringComparison.Ordinal))
        {
            await ScanFilesAsync().ConfigureAwait(true);
            return;
        }

        if (module.Equals("Reputation provider", StringComparison.Ordinal))
        {
            await SetupReputationAsync().ConfigureAwait(true);
            return;
        }

        if (module.Equals("Community feed", StringComparison.Ordinal))
        {
            await SetupCommunityAsync().ConfigureAwait(true);
            return;
        }

        if (module.Equals("Blackbox", StringComparison.Ordinal))
        {
            if (IsStrictOfflineActive())
            {
                _blackboxRelayEnabled = false;
                InstallStatusText = "Strict Offline Mode is active — Blackbox Light Relay stays off and cannot be enabled.";
                return;
            }

            _blackboxRelayEnabled = !_blackboxRelayEnabled;
            SaveRelayPreferences(_blackboxRelayEnabled, _dkgRelayEnabled);
            InstallStatusText = _blackboxRelayEnabled
                ? "Connecting Blackbox Light Relay..."
                : "Blackbox Light Relay disconnected.";
            await RefreshAsync().ConfigureAwait(true);
            if (_blackboxRelayEnabled)
            {
                InstallStatusText = BlackboxConnected
                    ? "Blackbox Light Relay connected."
                    : "Blackbox Light Relay enabled (checking connectivity).";
            }
            return;
        }

        if (module.Equals("OriginTrail DKG", StringComparison.Ordinal))
        {
            if (IsStrictOfflineActive())
            {
                _dkgRelayEnabled = false;
                InstallStatusText = "Strict Offline Mode is active — OriginTrail DKG Light Relay stays off and cannot be enabled.";
                return;
            }

            _dkgRelayEnabled = !_dkgRelayEnabled;
            SaveRelayPreferences(_blackboxRelayEnabled, _dkgRelayEnabled);
            InstallStatusText = _dkgRelayEnabled
                ? "Connecting OriginTrail DKG Light Relay..."
                : "OriginTrail DKG Light Relay disconnected.";
            await RefreshAsync().ConfigureAwait(true);
            if (_dkgRelayEnabled)
            {
                InstallStatusText = DkgConnected
                    ? "OriginTrail DKG Light Relay connected."
                    : "OriginTrail DKG Light Relay enabled (checking connectivity).";
            }
            return;
        }

        if (_moduleActionRunning)
        {
            return;
        }

        _moduleActionRunning = true;
        try
        {
            await StartOrInstallModuleAsync(module).ConfigureAwait(true);
        }
        finally
        {
            _moduleActionRunning = false;
        }
    }

    private async Task StartOrInstallModuleAsync(string module)
    {
        if (IsStrictOfflineActive() &&
            (module.Equals("Blackbox", StringComparison.Ordinal) ||
             module.StartsWith("OriginTrail", StringComparison.Ordinal)))
        {
            InstallStatusText = "Strict Offline Mode is active — optional DKG/Blackbox modules cannot be installed or started.";
            return;
        }

        if (module.Equals("Blackbox", StringComparison.Ordinal))
        {
            if (_uninstaller.IsBlackboxRuntimeInstalled)
            {
                SetModuleActionLabel(module, "Starting...");
                InstallStatusText = "Starting the Blackbox dashboard...";
                var started = await Task.Run(_installer.StartBlackboxDashboard).ConfigureAwait(true);
                if (!started)
                {
                    SetModuleActionLabel(module, _uninstaller.HasBlackboxFiles ? "Repair" : "Install");
                    InstallStatusText = "Blackbox venv is missing. Click Repair to reinstall it.";
                    return;
                }

                InstallStatusText = "Waiting for the Blackbox dashboard to answer...";
                if (!await WaitForModuleStartAsync(module).ConfigureAwait(true))
                {
                    InstallStatusText = "Blackbox did not answer after 24 seconds. Check its local log or start it manually.";
                }

                return;
            }

            if (!OptionalModuleInstaller.IsInstallSupported)
            {
                InstallStatusText = OptionalModuleInstaller.UnsupportedInstallMessage;
                return;
            }

            if (!await EnsureModulePrerequisitesAsync(includeVcRedist: true, module).ConfigureAwait(true))
            {
                return;
            }

            var isRepair = _uninstaller.HasBlackboxFiles;
            var confirmed = await _ui.ConfirmAsync(
                isRepair ? "Repair Blackbox" : "Install Blackbox",
                (OperatingSystem.IsWindows()
                    ? "This downloads and runs Umanitek's official Windows installer with the Oxigraph backend (no Docker).\n\n"
                    : $"This clones and configures Umanitek's pinned agent-blackbox runtime for {BlackboxPlatformSupport.CurrentOsName} with the Oxigraph backend (no Docker).\n\n") +
                "It installs Python packages and sets up the local guard/dashboard. Continue?",
                isRepair ? "Repair" : "Install",
                destructive: true,
                CancellationToken.None).ConfigureAwait(true);

            if (!confirmed || _disposed)
            {
                return;
            }

            SetModuleActionLabel(module, isRepair ? "Repairing..." : "Installing...");
            InstallStatusText = isRepair ? "Reinstalling the pinned Blackbox runtime..." : "Installing Blackbox runtime...";
            string? lastOutput = null;
            IProgress<string> blackboxProgress = new Progress<string>(line =>
            {
                if (_disposed || string.IsNullOrWhiteSpace(line))
                {
                    return;
                }

                lastOutput = line;
                InstallStatusText = line;
            });

            var installed = await Task.Run(
                () => _installer.InstallBlackboxAndWait(line => blackboxProgress.Report(line), forceReinstall: isRepair),
                CancellationToken.None).ConfigureAwait(true);
            if (_disposed)
            {
                return;
            }

            if (!installed)
            {
                SetModuleActionLabel(module, isRepair ? "Repair" : "Install");
                InstallStatusText = _installer.LastError
                    ?? lastOutput
                    ?? "Blackbox installation did not complete. Click Repair to try again.";
                return;
            }

            InstallStatusText = "Waiting for the Blackbox dashboard to answer...";
            if (!await WaitForModuleStartAsync(module, attempts: 15).ConfigureAwait(true) && !_disposed)
            {
                SetModuleActionLabel(module, "Start");
                InstallStatusText = "Blackbox installed, but did not answer within 30 seconds. Review %LOCALAPPDATA%\\LockTier\\logs\\blackbox-dashboard.log or click Repair.";
            }

            return;
        }

        if (module.StartsWith("OriginTrail", StringComparison.Ordinal))
        {
            if (IsDkgRuntimeReady)
            {
                SetModuleActionLabel(module, "Starting...");
                InstallStatusText = "Starting the DKG node...";
                var started = await Task.Run(_installer.StartDkg).ConfigureAwait(true);
                if (!started)
                {
                    SetModuleActionLabel(module, _uninstaller.HasDkgFiles ? "Repair" : "Install");
                    InstallStatusText = "DKG CLI is missing. Click Repair to reinstall it.";
                    return;
                }

                InstallStatusText = "Waiting for the DKG node to become ready...";
                if (!await WaitForModuleStartAsync(module, attempts: 45).ConfigureAwait(true))
                {
                    InstallStatusText = "DKG did not answer after 90 seconds. Check its local log or start it manually.";
                }

                return;
            }

            if (!OptionalModuleInstaller.IsInstallSupported)
            {
                InstallStatusText = OptionalModuleInstaller.UnsupportedInstallMessage;
                return;
            }

            if (!await EnsureModulePrerequisitesAsync(includeVcRedist: false, module).ConfigureAwait(true))
            {
                return;
            }

            var isRepair = _uninstaller.HasDkgFiles;
            var dkgTarget = OperatingSystem.IsWindows()
                ? @"%LOCALAPPDATA%\LockTier\modules"
                : OperatingSystem.IsMacOS()
                    ? "~/Library/Application Support/LockTier/modules"
                    : "~/.local/share/LockTier/modules";
            var confirmed = await _ui.ConfirmAsync(
                isRepair ? "Repair OriginTrail DKG" : "Install OriginTrail DKG",
                $"This installs @origintrail-official/dkg into {dkgTarget}, " +
                "configures testnet and starts the node.\n\nIt needs Node.js/npm. Continue?",
                isRepair ? "Repair" : "Install",
                destructive: true,
                CancellationToken.None).ConfigureAwait(true);

            if (!confirmed || _disposed)
            {
                return;
            }

            SetModuleActionLabel(module, isRepair ? "Repairing..." : "Installing...");
            InstallStatusText = isRepair ? "Reinstalling the pinned DKG runtime..." : "Installing OriginTrail DKG node...";
            string? lastDkgOutput = null;
            IProgress<string> dkgProgress = new Progress<string>(line =>
            {
                if (_disposed || string.IsNullOrWhiteSpace(line))
                {
                    return;
                }

                lastDkgOutput = line;
                InstallStatusText = line;
            });

            var installed = await Task.Run(
                () => _installer.InstallDkgAndWait(line => dkgProgress.Report(line)),
                CancellationToken.None).ConfigureAwait(true);
            if (_disposed)
            {
                return;
            }

            if (!installed)
            {
                SetModuleActionLabel(module, isRepair ? "Repair" : "Install");
                InstallStatusText = _installer.LastError
                    ?? lastDkgOutput
                    ?? "DKG installation did not complete. Click Repair to try again.";
                return;
            }

            InstallStatusText = "Waiting for the DKG node to become ready...";
            if (!await WaitForModuleStartAsync(module, attempts: 45).ConfigureAwait(true) && !_disposed)
            {
                SetModuleActionLabel(module, "Start");
                InstallStatusText = "DKG installed, but did not answer within 90 seconds. Check View DKG log or click Repair.";
            }
        }
    }

    /// <summary>
    /// Runs the full installer when the DKG CLI is present but its config.json is missing, so
    /// Repair cannot loop on dkg start for an uninitialized home.
    /// </summary>
    private async Task RepairDkgRuntimeAsync(string module)
    {
        _moduleActionRunning = true;
        try
        {
            if (!await EnsureModulePrerequisitesAsync(includeVcRedist: false, module).ConfigureAwait(true))
            {
                return;
            }

            var isRepair = _uninstaller.HasDkgFiles;
            var dkgTarget = OperatingSystem.IsWindows()
                ? @"%LOCALAPPDATA%\LockTier\modules"
                : OperatingSystem.IsMacOS()
                    ? "~/Library/Application Support/LockTier/modules"
                    : "~/.local/share/LockTier/modules";
            var confirmed = await _ui.ConfirmAsync(
                isRepair ? "Repair OriginTrail DKG" : "Install OriginTrail DKG",
                $"The DKG CLI is present but its config.json is missing. " +
                $"This installs @origintrail-official/dkg into {dkgTarget}, configures testnet and starts the node.\n\n" +
                "It needs Node.js/npm. Continue?",
                isRepair ? "Repair" : "Open installer",
                destructive: true,
                CancellationToken.None).ConfigureAwait(true);
            if (!confirmed)
            {
                return;
            }

            SetModuleActionLabel(module, "Repairing...");
            InstallStatusText = "Installing the pinned DKG runtime and writing config.json...";
            var installed = await Task.Run(
                () => _installer.InstallDkgAndWait(),
                CancellationToken.None).ConfigureAwait(true);
            if (!installed)
            {
                SetModuleActionLabel(module, "Repair");
                InstallStatusText = _installer.LastError
                    ?? "The DKG runtime could not be installed. Check the local log, then try Repair again.";
                return;
            }

            InstallStatusText = "Waiting for the DKG node to become ready...";
            if (!await WaitForModuleStartAsync(module, attempts: 45).ConfigureAwait(true))
            {
                InstallStatusText = "DKG did not answer after 90 seconds. Check its local log or start it manually.";
            }
        }
        finally
        {
            _moduleActionRunning = false;
            if (!_disposed)
            {
                await RefreshAsync().ConfigureAwait(true);
            }
        }
    }

    /// <summary>
    /// Repairs an installed local service without reinstalling it: one clean runtime, one port.
    /// A module that has no runtime yet falls through to the normal Install/Repair path.
    /// </summary>
    [RelayCommand]
    private async Task RepairModuleAsync(string? module)
    {
        if (string.IsNullOrWhiteSpace(module) || _moduleActionRunning ||
            module is not ("Blackbox" or "OriginTrail DKG"))
        {
            return;
        }

        if (DistributionContext.IsStorePackage)
        {
            InstallStatusText = "This optional third-party module is not included in the Microsoft Store build.";
            return;
        }

        if (IsStrictOfflineActive())
        {
            _blackboxRelayEnabled = false;
            _dkgRelayEnabled = false;
            InstallStatusText = "Strict Offline Mode is active — DKG and Blackbox modules cannot be repaired or started.";
            return;
        }

        if (!OptionalModuleInstaller.IsInstallSupported)
        {
            InstallStatusText = OptionalModuleInstaller.UnsupportedInstallMessage;
            return;
        }

        var isBlackbox = module.Equals("Blackbox", StringComparison.Ordinal);
        if (isBlackbox)
        {
            _blackboxRelayEnabled = true;
        }
        else
        {
            _dkgRelayEnabled = true;
        }

        SaveRelayPreferences(_blackboxRelayEnabled, _dkgRelayEnabled);
        InstallStatusText = $"Reconnecting {module} Light Relay...";
        await RefreshAsync().ConfigureAwait(true);
        InstallStatusText = (isBlackbox ? BlackboxConnected : DkgConnected)
            ? $"{module} Light Relay connected."
            : $"{module} Light Relay enabled (relay unreachable right now).";
    }

    /// <summary>
    /// Starts both local modules in dependency order. Blackbox can block on its own; DKG adds the
    /// shared verified graph, so it is started first and its failure does not stop Blackbox.
    /// </summary>
    [RelayCommand]
    private async Task StartAllModulesAsync()
    {
        if (DistributionContext.IsStorePackage || _moduleActionRunning)
        {
            return;
        }

        if (IsStrictOfflineActive())
        {
            _blackboxRelayEnabled = false;
            _dkgRelayEnabled = false;
            InstallStatusText = "Strict Offline Mode is active — DKG and Blackbox modules stay off.";
            return;
        }

        _moduleActionRunning = true;
        try
        {
            _blackboxRelayEnabled = true;
            _dkgRelayEnabled = true;
            SaveRelayPreferences(_blackboxRelayEnabled, _dkgRelayEnabled);
            SetModuleActionLabel("OriginTrail DKG", "Connecting...");
            SetModuleActionLabel("Blackbox", "Connecting...");
            InstallStatusText = "Reconnecting Blackbox and OriginTrail DKG light relays...";

            await RefreshAsync().ConfigureAwait(true);
            InstallStatusText = DkgConnected && BlackboxConnected
                ? "Blackbox and OriginTrail DKG light relays connected."
                : StartLocalModulesResultText(DkgConnected, BlackboxConnected);
        }
        catch (OperationCanceledException) when (_disposed)
        {
        }
        finally
        {
            _moduleActionRunning = false;
            if (!_disposed)
            {
                await RefreshAsync().ConfigureAwait(true);
            }
        }
    }

    /// <summary>
    /// Result line of "Start local modules". Unix Complete setup runs from the terminal.
    /// </summary>
    internal static string StartLocalModulesResultText(bool dkgUp, bool blackboxUp) => (dkgUp, blackboxUp) switch
    {
        (true, true) => "Local modules are up: DKG node and Blackbox dashboard connected.",
        (false, true) when !OptionalModuleInstaller.IsInstallSupported =>
            "The Blackbox dashboard is up. DKG is offline, and blocking in the agent host remains unverified.",
        (false, true) => "Blackbox is up. DKG is still offline, so local blocking works but shared-graph evidence is unavailable.",
        (true, false) when !OptionalModuleInstaller.IsInstallSupported =>
            "DKG is up. Blackbox is still offline. Run the LockTier installer with --complete or start an existing Blackbox installation manually, then click Check again.",
        (true, false) => "DKG is up. Blackbox is still offline, so agent protection is not enforcing; use Repair on its card.",
        _ when !OptionalModuleInstaller.IsInstallSupported =>
            "Neither local module answered. Run the LockTier installer with --complete or start existing modules manually, then click Check again.",
        _ => "Neither local module answered. Install or Repair each card, then try Start local modules again.",
    };

    [RelayCommand]
    private async Task CopyAgentDetailsAsync(ProtectedAgent? agent)
    {
        if (agent is null)
        {
            return;
        }

        var text = string.Join(
            Environment.NewLine,
            $"Agent: {agent.KindText}",
            $"Workspace: {agent.TargetText}",
            $"Status: {agent.DisplayStatus}",
            $"Process running: {(agent.ProcessRunning ? "yes" : "no")}",
            $"Trust required: {(agent.TrustRequired ? "yes" : "no")}",
            $"Detail: {agent.Detail}",
            $"Test: {agent.TestResult}");
        try
        {
            await _ui.CopyTextAsync(text, CancellationToken.None).ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is
                     InvalidOperationException or NotSupportedException or System.Runtime.InteropServices.ExternalException)
        {
            InstallStatusText = "Clipboard is unavailable.";
        }
    }

    [RelayCommand]
    private async Task TestAgentAsync(ProtectedAgent? agent)
    {
        if (agent is null || !agent.CanTest)
        {
            return;
        }

        var index = ProtectedAgents.IndexOf(agent);
        if (index < 0)
        {
            return;
        }

        ProtectedAgents[index] = agent with { TestResult = "Testing hook adapter…", Status = "TESTING" };
        var result = await _agentHookProbe.TestAsync(agent.Kind, CancellationToken.None).ConfigureAwait(true);
        index = ProtectedAgents.IndexOf(ProtectedAgents.FirstOrDefault(item =>
            item.Kind == agent.Kind && item.Target == agent.Target) ?? agent);

        var blocked = string.Equals(result.Status, "BLOCKED", StringComparison.OrdinalIgnoreCase);
        var reachedGuard = !blocked &&
                           (result.Status.Contains("HOOK RAN", StringComparison.OrdinalIgnoreCase) ||
                            result.Status.Contains("ALLOWED", StringComparison.OrdinalIgnoreCase));

        if (blocked)
        {
            _verifiedBlockingAgents.Add(agent.Kind);
            _loadedHookAgents.Remove(agent.Kind);
            _failedHookTests.Remove(agent.Kind);
        }
        else if (reachedGuard)
        {
            _verifiedBlockingAgents.Remove(agent.Kind);
            _loadedHookAgents.Add(agent.Kind);
            _failedHookTests.Remove(agent.Kind);
        }
        else
        {
            _verifiedBlockingAgents.Remove(agent.Kind);
            _loadedHookAgents.Remove(agent.Kind);
            _failedHookTests.Add(agent.Kind);
        }

        if (index >= 0)
        {
            ProtectedAgents[index] = ProtectedAgents[index] with
            {
                TestResult = $"{result.Status}: {result.Detail}",
                Status = blocked ? "VERIFIED BLOCKING" : reachedGuard ? "HOOK LOADED" : "DEGRADED",
            };
        }

        AgentsStatusText = blocked
            ? $"{agent.KindText}: test blocked the canary call; marked verified."
            : reachedGuard
                ? $"{agent.KindText}: hook reached the guard; marked connected."
                : $"{agent.KindText}: test did not run or failed; marked degraded.";
    }

    /// <summary>
    /// Re-applies manual test outcomes after a status refresh so a passed test stays green and a
    /// failed one stays red instead of silently reverting to the file-presence state.
    /// </summary>
    private void ApplyHookTestStates()
    {
        for (var index = 0; index < ProtectedAgents.Count; index++)
        {
            var agent = ProtectedAgents[index];

            if (_failedHookTests.Contains(agent.Kind))
            {
                if (agent.Status is not "DEGRADED")
                {
                    ProtectedAgents[index] = agent with
                    {
                        Status = "DEGRADED",
                        Detail = "The last hook test did not run or failed. Fail-open means protection is not proven; run Test hook again after fixing the guard.",
                    };
                }

                continue;
            }

            if (_loadedHookAgents.Contains(agent.Kind))
            {
                if (agent.Status is not ("HOOK LOADED" or "VERIFIED BLOCKING"))
                {
                    ProtectedAgents[index] = agent with
                    {
                        Status = "HOOK LOADED",
                        Detail = "Hook test passed: the hook ran and the local guard answered. Blocking still depends on the guard policy.",
                    };
                }

                continue;
            }

            if (_verifiedBlockingAgents.Contains(agent.Kind) &&
                agent.Status is not ("VERIFIED BLOCKING" or "PROTECTED"))
            {
                ProtectedAgents[index] = agent with { Status = "VERIFIED BLOCKING" };
            }
        }
    }

    private void ApplyCommunityMatches()
    {
        var byHash = new Dictionary<string, CommunityFeedRow>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in CommunityEntries)
        {
            byHash[entry.Sha256] = entry;
        }

        var matches = 0;
        var matchedHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var newlyMatched = new List<FileScanRow>();
        foreach (var row in FileScanResults)
        {
            if (row.Sha256 is { Length: 64 } hash && byHash.TryGetValue(hash, out var entry))
            {
                var verdict = string.IsNullOrWhiteSpace(entry.Verdict) || entry.Verdict == "—"
                    ? "listed"
                    : entry.Verdict;
                var source = string.IsNullOrWhiteSpace(entry.Source) || entry.Source == "—"
                    ? "community feed"
                    : entry.Source;
                row.CommunityText = $"COMMUNITY MATCH: {verdict} · {source}";
                row.IsCommunityMatch = true;
                matches++;
                matchedHashes.Add(hash);
                if (_notifiedCommunityHashes.Add(hash))
                {
                    newlyMatched.Add(row);
                }
            }
            else
            {
                row.CommunityText = string.Empty;
                row.IsCommunityMatch = false;
            }
        }

        _notifiedCommunityHashes.IntersectWith(matchedHashes);

        var hashedCount = FileScanResults.Count(row => row.HasHash);
        if (FileScanResults.Count == 0)
        {
            HasCommunityMatches = false;
            HasScanCommunityNotice = false;
            CommunityMatchesText = "No community feed matches in the scanned files.";
        }
        else if (matches > 0)
        {
            HasCommunityMatches = true;
            HasScanCommunityNotice = false;
            CommunityMatchesText =
                $"{matches} of {hashedCount} hashed file(s) match the community feed ({CommunityEntries.Count} hashes loaded). " +
                "Review before running; blocking is optional and never automatic.";
            FileScanStatus =
                $"{FileScanResults.Count} file(s) scanned · {matches} match(es) in {CommunityEntries.Count} community hashes. Hashes are not uploaded.";
        }
        else if (CommunityEntries.Count > 0)
        {
            HasCommunityMatches = false;
            HasScanCommunityNotice = true;
            CommunityMatchesText =
                $"Checked {hashedCount} hashed file(s) locally against {CommunityEntries.Count} community feed hashes: 0 matches. " +
                "Use VT Check on a row only if you want an online VirusTotal lookup (API key required).";
            FileScanStatus =
                $"{FileScanResults.Count} file(s) scanned · 0 matches in {CommunityEntries.Count} community hashes. Hashes are not uploaded.";
        }
        else if (IsCommunityConfigured)
        {
            HasCommunityMatches = false;
            HasScanCommunityNotice = true;
            CommunityMatchesText =
                "Community feed is enabled, but 0 hashes are loaded. Click Refresh feed below to download hashes and re-check these files.";
            FileScanStatus =
                $"{FileScanResults.Count} file(s) scanned locally · community feed not loaded. Hashes are not uploaded.";
        }
        else
        {
            HasCommunityMatches = false;
            HasScanCommunityNotice = true;
            CommunityMatchesText =
                "Community feed is off, so files were only hashed locally (0 lookups). " +
                "Enable Community feed (no API key needed) or click VT Check with a VirusTotal API key.";
            FileScanStatus =
                $"{FileScanResults.Count} file(s) scanned locally · community feed off. Hashes are not uploaded.";
        }

        if (newlyMatched.Count > 0)
        {
            var names = string.Join(", ", newlyMatched.Take(3).Select(row => row.Name));
            var suffix = newlyMatched.Count > 3 ? $" (+{newlyMatched.Count - 3} more)" : string.Empty;
            LockTierAlertService.Show(
                "Community feed alert",
                $"{newlyMatched.Count} scanned file(s) match the community feed: {names}{suffix}. " +
                "Open Security to review; blocking is optional.",
                page: typeof(SecurityPageViewModel));
        }
    }

    [RelayCommand]
    private async Task BlockCommunityMatchAsync(FileScanRow? row)
    {
        if (row is null || !row.CanBlockFromCommunity)
        {
            return;
        }

        FileScanStatus = await _actions
            .BlockAsync(row.Name, row.Path, FirewallDirection.Outbound)
            .ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task CheckHashAsync(FileScanRow? row)
    {
        if (row?.Sha256 is null)
        {
            return;
        }

        if (IsStrictOfflineActive())
        {
            row.VerdictText = "VT: Strict Offline";
            FileScanStatus = "Strict Offline Mode is active - VirusTotal lookup was not sent.";
            return;
        }

        if (!_reputationSettings.Enabled || string.IsNullOrWhiteSpace(_reputationSettings.ApiKey))
        {
            await SetupReputationAsync().ConfigureAwait(true);
            if (IsStrictOfflineActive())
        {
            row.VerdictText = "VT: Strict Offline";
            FileScanStatus = "Strict Offline Mode is active - VirusTotal lookup was not sent.";
            return;
        }

        if (!_reputationSettings.Enabled || string.IsNullOrWhiteSpace(_reputationSettings.ApiKey))
            {
                return;
            }
        }

        IsCheckingHash = true;
        row.VerdictText = "VT: Checking…";

        try
        {
            var report = await _virusTotal
                .LookupHashAsync(row.Sha256, _reputationSettings.ApiKey, CancellationToken.None)
                .ConfigureAwait(true);

            row.VerdictText = report.Summary;
        }
        catch (Exception exception) when (exception is HttpRequestException or InvalidOperationException or TaskCanceledException or System.Text.Json.JsonException)
        {
            row.VerdictText = $"Lookup failed: {exception.Message}";
        }
        finally
        {
            IsCheckingHash = false;
        }
    }

    private async Task SetupReputationAsync()
    {
        var settings = await _dialogs
            .EditReputationAsync(_reputationSettings, CancellationToken.None)
            .ConfigureAwait(true);
        if (settings is null)
        {
            return;
        }

        _reputationSettings = settings;
        OnPropertyChanged(nameof(IsReputationConfigured));
        OnPropertyChanged(nameof(ReputationDropHint));
        try
        {
            _reputationStore.Save(_reputationSettings);
        }
        catch (NotSupportedException)
        {
            InstallStatusText = "This host cannot protect the API key at rest; settings were not saved.";
            return;
        }

        await RefreshAsync().ConfigureAwait(true);
    }

    private async Task SetupCommunityAsync()
    {
        var settings = await _dialogs
            .EditCommunityAsync(_communitySettings, CancellationToken.None)
            .ConfigureAwait(true);
        if (settings is null)
        {
            return;
        }

        _communitySettings = settings;
        _communityConnected = false;
        try
        {
            _communityStore.Save(_communitySettings);
        }
        catch (NotSupportedException)
        {
            InstallStatusText = "This host cannot protect the feed token at rest; settings were not saved.";
            return;
        }

        await RefreshCommunityAsync().ConfigureAwait(true);
    }

    [RelayCommand]
    private Task RefreshCommunityAsync()
    {
        if (_communityLoadTask is { IsCompleted: false } inFlight)
        {
            return inFlight;
        }

        _communityLoadTask = LoadCommunityAsync(updateEntries: true);
        return _communityLoadTask;
    }

    [RelayCommand]
    private Task TestCommunityAsync() => LoadCommunityAsync(updateEntries: false);

    private async Task LoadCommunityAsync(bool updateEntries)
    {
        if (LockTierGuardModeStore.IsStrictOfflineActive())
        {
            _communityConnected = false;
            ReplaceCommunityModule();
            CommunityStatusText = "Strict Offline Mode is active - community feed fetch blocked.";
            return;
        }

        if (!IsCommunityConfigured)
        {
            _communityConnected = false;
            ReplaceCommunityModule();
            CommunityStatusText = "Community feed is not configured — click Configure on the Community Feed module above to set a feed URL first (read-only fetch; never uploads local data).";
            return;
        }

        IsFetchingCommunity = true;
        CommunityStatusText = updateEntries ? "Fetching feed…" : "Testing feed…";

        try
        {
            var result = await _communityClient
                .FetchAsync(_communitySettings.Url, _communitySettings.Token, CancellationToken.None)
                .ConfigureAwait(true);

            if (updateEntries)
            {
                CommunityEntries.Clear();
                foreach (var entry in result.Entries)
                {
                    CommunityEntries.Add(new CommunityFeedRow(
                        entry.Sha256,
                        entry.Name ?? "—",
                        entry.Verdict ?? "—",
                        entry.Source ?? "—"));
                }
            }

            ApplyCommunityMatches();

            _communityConnected = true;
            ReplaceCommunityModule();
            CommunityStatusText = updateEntries
                ? $"Feed refreshed (read-only): {result.Entries.Count} entries loaded at {result.FetchedUtc:HH:mm:ss}."
                : $"Feed test passed (read-only connectivity check): {result.Entries.Count} entries reachable at {result.FetchedUtc:HH:mm:ss}.";
        }
        catch (Exception exception) when (exception is
            HttpRequestException or InvalidDataException or System.Text.Json.JsonException or
            TaskCanceledException or ArgumentException or FileNotFoundException)
        {
            _communityConnected = false;
            ReplaceCommunityModule();
            CommunityStatusText = updateEntries
                ? $"Feed failed: {exception.Message}"
                : $"Feed test failed: {exception.Message}";
        }
        finally
        {
            IsFetchingCommunity = false;
        }
    }

    private const int MaxAutoVirusTotalDropLookups = 4;

    private static bool IsStrictOfflineActive() =>
        StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive();

    [RelayCommand]
    private async Task ScanSingleFileAsync()
    {
        var file = await _ui
            .PickOpenFileAsync("Select a file to hash locally (SHA-256 only)", "*", "All files", CancellationToken.None)
            .ConfigureAwait(true);
        if (string.IsNullOrWhiteSpace(file))
        {
            return;
        }

        await ScanDroppedPathsAsync([file]).ConfigureAwait(true);
    }

    public async Task ScanDroppedPathsAsync(IReadOnlyList<string> rawPaths)
    {
        if (rawPaths is null || rawPaths.Count == 0 || IsScanning)
        {
            return;
        }

        var paths = rawPaths
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => p.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(FileScanner.DefaultMaxFiles)
            .ToArray();
        if (paths.Length == 0)
        {
            return;
        }

        IsScanning = true;
        FileScanStatus = paths.Length == 1
            ? $"Hashing {Path.GetFileName(paths[0])} locally…"
            : $"Hashing {paths.Length} dropped item(s) locally…";
        FileScanResults.Clear();

        try
        {
            if (IsCommunityConfigured && CommunityEntries.Count == 0)
            {
                if (_communityLoadTask is { IsCompleted: false } inFlight)
                {
                    await inFlight.ConfigureAwait(true);
                }
                else if (!IsFetchingCommunity)
                {
                    await RefreshCommunityAsync().ConfigureAwait(true);
                }
            }

            var addedRows = new List<FileScanRow>();
            foreach (var itemPath in paths)
            {
                if (addedRows.Count >= FileScanner.DefaultMaxFiles)
                {
                    break;
                }

                if (!FileScanner.IsSafeLocalPath(itemPath, out var rejectedReason))
                {
                    var rejectedEntry = new FileScanEntry(itemPath, 0, null, "path rejected: " + rejectedReason);
                    var rejectedRow = new FileScanRow(rejectedEntry);
                    FileScanResults.Add(rejectedRow);
                    addedRows.Add(rejectedRow);
                    continue;
                }

                if (Directory.Exists(itemPath))
                {
                    var folderEntries = await FileScanner
                        .ScanAsync(itemPath, maxFiles: FileScanner.DefaultMaxFiles - addedRows.Count)
                        .ConfigureAwait(true);
                    foreach (var entry in folderEntries)
                    {
                        var row = new FileScanRow(entry);
                        FileScanResults.Add(row);
                        addedRows.Add(row);
                    }
                }
                else if (File.Exists(itemPath))
                {
                    var entry = await HashSingleFileSafeAsync(itemPath).ConfigureAwait(true);
                    var row = new FileScanRow(entry);
                    FileScanResults.Add(row);
                    addedRows.Add(row);
                }
            }

            ApplyCommunityMatches();

            var hashedRows = addedRows.Where(r => r.HasHash).ToList();
            if (hashedRows.Count == 0)
            {
                FileScanStatus = "0 file(s) hashed locally (skipped or unreadable). Hashes are not uploaded.";
                return;
            }

            // Auto-query VirusTotal (hash-only) for small drops/single files when an API key is configured.
            // Larger folder drops stay manual per-row to respect VirusTotal free-tier rate limits (4 req/min).
            if (IsReputationConfigured && IsStrictOfflineActive())
            {
                foreach (var row in hashedRows)
                {
                    row.VerdictText = "VT: Strict Offline";
                }

                FileScanStatus = hashedRows.Count == 1
                    ? $"Hashed {hashedRows[0].Name} locally. Strict Offline Mode is active; VirusTotal lookup skipped."
                    : $"Hashed {hashedRows.Count} file(s) locally. Strict Offline Mode is active; VirusTotal lookups skipped.";
                return;
            }

            if (IsReputationConfigured && hashedRows.Count <= MaxAutoVirusTotalDropLookups)
            {
                IsCheckingHash = true;
                try
                {
                    foreach (var row in hashedRows)
                    {
                        row.VerdictText = "VT: Checking…";
                        try
                        {
                            var report = await _virusTotal
                                .LookupHashAsync(row.Sha256!, _reputationSettings.ApiKey, CancellationToken.None)
                                .ConfigureAwait(true);
                            row.VerdictText = report.Summary;
                        }
                        catch (Exception exception) when (exception is HttpRequestException or InvalidOperationException or TaskCanceledException or System.Text.Json.JsonException)
                        {
                            row.VerdictText = $"Lookup failed: {exception.Message}";
                        }
                    }

                    FileScanStatus = hashedRows.Count == 1
                        ? $"Checked {hashedRows[0].Name} (SHA-256 only): {hashedRows[0].VerdictText}"
                        : $"Checked {hashedRows.Count} file(s) on VirusTotal (SHA-256 only; zero files uploaded).";
                }
                finally
                {
                    IsCheckingHash = false;
                }
            }
            else if (IsReputationConfigured && hashedRows.Count > MaxAutoVirusTotalDropLookups)
            {
                FileScanStatus = $"{hashedRows.Count} file(s) hashed locally. Click VT Check on any row to query VirusTotal (respects free-tier rate limit).";
            }
        }
#pragma warning disable CA1031 // The UI must show a scan failure instead of crashing.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            FileScanStatus = $"Scan failed: {exception.Message}";
        }
        finally
        {
            IsScanning = false;
        }
    }

    private static async Task<FileScanEntry> HashSingleFileSafeAsync(string filePath)
    {
        if (!FileScanner.IsSafeLocalPath(filePath, out var rejectionReason))
        {
            return new FileScanEntry(filePath, 0, null, "path rejected: " + rejectionReason);
        }

        try
        {
            var attrs = File.GetAttributes(filePath);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                return new FileScanEntry(filePath, 0, null, "symlink/reparse skipped");
            }

            var info = new FileInfo(filePath);
            if (info.Length > FileHasher.DefaultMaxFileBytes)
            {
                return new FileScanEntry(filePath, info.Length, null, "larger than limit");
            }

            var hash = await FileHasher.ComputeSha256Async(filePath).ConfigureAwait(false);
            return new FileScanEntry(filePath, info.Length, hash, null);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return new FileScanEntry(filePath, 0, null, "unreadable");
        }
    }

    [RelayCommand]
    private async Task ScanFilesAsync()
    {
        var folder = await _ui
            .PickFolderAsync("Select a folder to hash locally", CancellationToken.None)
            .ConfigureAwait(true);
        if (folder is null)
        {
            return;
        }

        IsScanning = true;
        FileScanStatus = "Scanning selected folder…";
        FileScanResults.Clear();

        try
        {
            if (IsCommunityConfigured && CommunityEntries.Count == 0)
            {
                if (_communityLoadTask is { IsCompleted: false } inFlight)
                {
                    await inFlight.ConfigureAwait(true);
                }
                else if (!IsFetchingCommunity)
                {
                    await RefreshCommunityAsync().ConfigureAwait(true);
                }
            }

            var entries = await FileScanner.ScanAsync(folder).ConfigureAwait(true);
            foreach (var entry in entries)
            {
                FileScanResults.Add(new FileScanRow(entry));
            }

            ApplyCommunityMatches();
            if (entries.Count == 0)
            {
                FileScanStatus = "0 file(s) scanned locally. Hashes are not uploaded.";
            }
        }
#pragma warning disable CA1031 // The UI must show a scan failure instead of crashing.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            FileScanStatus = $"Scan failed: {exception.Message}";
        }
        finally
        {
            IsScanning = false;
        }
    }

    [RelayCommand]
    private async Task UninstallModuleAsync(string? module)
    {
        if (string.IsNullOrWhiteSpace(module))
        {
            return;
        }

        if (DistributionContext.IsStorePackage &&
            (module.Equals("Blackbox", StringComparison.Ordinal) ||
             module.Equals("OriginTrail DKG", StringComparison.Ordinal)))
        {
            InstallStatusText = "This optional third-party module is not included in the Microsoft Store build.";
            return;
        }

        var message = module switch
        {
            "Blackbox" =>
                "Remove LockTier's Blackbox runtime, its command, the managed Hermes plugin, .hermes\\blackbox and the Blackbox login tasks? Other Hermes data and global packages are kept.",
            "OriginTrail DKG" =>
                "Remove the local DKG package and its testnet home? No global npm package is removed.",
            "Reputation provider" =>
                "Delete the stored VirusTotal API key and disable the provider?",
            "Community feed" =>
                "Delete the stored community feed URL and token?",
            _ => null,
        };

        if (message is null)
        {
            return;
        }

        var confirmed = await _ui.ConfirmAsync(
            "Uninstall optional module",
            message,
            "Remove",
            destructive: true,
            CancellationToken.None).ConfigureAwait(true);

        if (!confirmed)
        {
            return;
        }

        var protectedBefore = await Task.Run(() => _userStateProtection.Capture()).ConfigureAwait(true);
        var allowedChanges = new List<string>();
        var uninstallSucceeded = true;

        switch (module)
        {
            case "Blackbox":
                allowedChanges.AddRange(_codexProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_claudeProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_antigravityProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_cursorProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_copilotProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_geminiProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_windsurfProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_clineProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_zCodeProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_deepSeekProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_openCodeProtection.AllAllowedHookPaths);
                allowedChanges.Add(_uninstaller.OpenCodePlugin);
                allowedChanges.Add(_uninstaller.OpenCodeV1Plugin);
                allowedChanges.Add(_uninstaller.OpenCodeLegacyPlugin);
                uninstallSucceeded = await Task.Run(
                    () => _uninstaller.UninstallBlackboxAndWait()).ConfigureAwait(true);
                InstallStatusText = uninstallSucceeded
                    ? "Blackbox uninstall finished."
                    : "Blackbox uninstall failed: " + (_uninstaller.LastError ?? "check the local log.");
                break;
            case "OriginTrail DKG":
                uninstallSucceeded = await Task.Run(
                    () => _uninstaller.UninstallDkgAndWait()).ConfigureAwait(true);
                InstallStatusText = uninstallSucceeded
                    ? "DKG uninstall finished."
                    : "DKG uninstall failed: " + (_uninstaller.LastError ?? "check the local log.");
                break;
            case "Reputation provider":
                allowedChanges.Add(_uninstaller.ReputationSettingsPath);
                await Task.Run(_uninstaller.RemoveReputationSettings).ConfigureAwait(true);
                _reputationSettings = new ReputationSettings(false, string.Empty);
                OnPropertyChanged(nameof(IsReputationConfigured));
                OnPropertyChanged(nameof(ReputationDropHint));
                _reputationSettings = new ReputationSettings(false, string.Empty);
                InstallStatusText = "VirusTotal key removed.";
                break;
            case "Community feed":
                allowedChanges.Add(_uninstaller.CommunitySettingsPath);
                await Task.Run(_uninstaller.RemoveCommunitySettings).ConfigureAwait(true);
                _communitySettings = new CommunityFeedSettings(false, string.Empty, string.Empty);
                _communityConnected = false;
                CommunityEntries.Clear();
                _notifiedCommunityHashes.Clear();
                ApplyCommunityMatches();
                InstallStatusText = "Community feed settings removed.";
                break;
        }

        var unexpectedChanges = await Task.Run(
            () => _userStateProtection.Verify(protectedBefore, allowedChanges)).ConfigureAwait(true);
        if (unexpectedChanges.Count > 0)
        {
            var restoreFailures = await Task.Run(
                () => _userStateProtection.Restore(protectedBefore, unexpectedChanges)).ConfigureAwait(true);
            InstallStatusText = restoreFailures.Count == 0
                ? $"Uninstall detected {unexpectedChanges.Count} protected user-state change(s) and restored them."
                : $"Uninstall detected {unexpectedChanges.Count} protected user-state change(s); " +
                  $"{restoreFailures.Count} could not be restored. Review agent sessions, projects, credentials and Antigravity history.";
        }

        await Task.Delay(500).ConfigureAwait(true);
        await RefreshAsync().ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task InstallAgentHooksAsync()
    {
        if (!IsAgentProtectionAvailable)
        {
            InstallStatusText = "Agent hook installation is not available in the Microsoft Store build.";
            return;
        }

        var choice = await _dialogs
            .ChooseAgentHookInstallationAsync(CancellationToken.None)
            .ConfigureAwait(true);
        if (choice is null)
        {
            InstallStatusText = "Agent hook installation cancelled. No agent files were changed.";
            return;
        }

        if (choice == false)
        {
            InstallStatusText = "Partial installation selected. No OpenCode, OpenChamber, Codex, Claude Code, Antigravity, Cursor, Copilot, Gemini, Windsurf, Cline, ZCode or DeepSeek Harness hook files were changed.";
            return;
        }

        var snapshot = await Task.Run(() => _userStateProtection.Capture()).ConfigureAwait(true);
        var openCode = _openCodeProtection.EnsureInstalled();
        var codex = _codexProtection.EnsureInstalled();
        var claude = _claudeProtection.EnsureInstalled();
        var antigravity = _antigravityProtection.EnsureInstalled();
        var cursor = _cursorProtection.EnsureInstalled();
        var copilot = _copilotProtection.EnsureInstalled();
        var gemini = _geminiProtection.EnsureInstalled();
        var windsurf = _windsurfProtection.EnsureInstalled();
        var cline = _clineProtection.EnsureInstalled();
        var zCode = _zCodeProtection.EnsureInstalled();
        var deepSeek = _deepSeekProtection.EnsureInstalled();

        var allowedHookChanges = _openCodeProtection.AllAllowedHookPaths
            .Concat(_codexProtection.AllAllowedHookPaths)
            .Concat(_claudeProtection.AllAllowedHookPaths)
            .Concat(_antigravityProtection.AllAllowedHookPaths)
            .Concat(_cursorProtection.AllAllowedHookPaths)
            .Concat(_copilotProtection.AllAllowedHookPaths)
            .Concat(_geminiProtection.AllAllowedHookPaths)
            .Concat(_windsurfProtection.AllAllowedHookPaths)
            .Concat(_clineProtection.AllAllowedHookPaths)
            .Concat(_zCodeProtection.AllAllowedHookPaths)
            .Concat(_deepSeekProtection.AllAllowedHookPaths)
            .ToArray();
        var unexpectedChanges = await Task.Run(
            () => _userStateProtection.Verify(snapshot, allowedHookChanges)).ConfigureAwait(true);
        if (unexpectedChanges.Count > 0)
        {
            var restoreFailures = await Task.Run(
                () => _userStateProtection.Restore(snapshot, unexpectedChanges)).ConfigureAwait(true);
            InstallStatusText = restoreFailures.Count == 0
                ? $"Hook installation aborted: {unexpectedChanges.Count} protected user-state file(s) changed unexpectedly and were restored."
                : $"Hook installation aborted: {unexpectedChanges.Count} protected user-state change(s) detected; " +
                  $"{restoreFailures.Count} could not be restored. Review MCP, model, favorite, session and Antigravity history files.";
            await RefreshAsync().ConfigureAwait(true);
            return;
        }

        InstallStatusText =
            $"Hook install result: OpenCode/OpenChamber {(openCode ? "installed" : "skipped")}, " +
            $"Codex {(codex ? "installed" : "skipped")}, Claude Code {(claude ? "installed" : "skipped")}, " +
            $"Antigravity {(antigravity ? "installed" : "skipped")}, " +
            $"Cursor {(cursor ? "installed" : "skipped")}, GitHub Copilot CLI {(copilot ? "installed" : "skipped")}, " +
            $"Gemini CLI {(gemini ? "installed" : "skipped")}, Windsurf Cascade {(windsurf ? "installed" : "skipped")}, " +
            $"Cline {(cline ? "installed" : "skipped")}, ZCode {(zCode ? "installed" : "skipped")}, " +
            $"DeepSeek Harness {(deepSeek ? "installed" : "skipped")}. " +
            "Existing managed hook files are backed up beside the originals. " +
            "MCP server definitions, selected models, favorites, sessions and Antigravity history were not changed.";
        await RefreshAsync().ConfigureAwait(true);
    }

    public event Action<string>? GuardModeChanged;

    private string ResolveEffectiveGuardMode(bool legacyBlackboxConnected)
    {
        var nativeMode = LiteModuleRuntime.GetLocalGuardMode();
        if (string.Equals(nativeMode, "off", StringComparison.OrdinalIgnoreCase))
        {
            return "off";
        }

        if (legacyBlackboxConnected && _blackboxMode.IsAvailable)
        {
            var legacyMode = _blackboxMode.GetMode();
            if (string.Equals(nativeMode, "audit", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(legacyMode, "audit", StringComparison.OrdinalIgnoreCase))
            {
                return "audit";
            }

            return "block";
        }

        return nativeMode;
    }

    [RelayCommand]
    private async Task SetBlackboxModeAsync(string? mode)
    {
        if (mode is not ("audit" or "block" or "off"))
        {
            return;
        }

        if (mode == "off" && LiteModuleRuntime.IsProtectionLockedByManagedPolicy())
        {
            InstallStatusText = "AI Agent Guard cannot be turned off because Managed Policy locks protection on.";
            return;
        }

        var localSaved = LiteModuleRuntime.SetLocalGuardMode(mode);
        if (_blackboxMode.IsAvailable && mode is "audit" or "block")
        {
            var success = _blackboxMode.SetMode(mode);
            BlackboxModeText = mode;
            InstallStatusText = success
                ? $"Agent Guard mode set to {mode}."
                : localSaved
                    ? $"Native Agent Guard mode set to {mode} (legacy Blackbox config could not be updated)."
                    : "Could not update the Blackbox mode. Is the Blackbox venv present?";
        }
        else
        {
            BlackboxModeText = mode;
            InstallStatusText = localSaved
                ? (mode == "off"
                    ? "AI Agent Guard paused (Off). Hooks will pass tool calls through until re-enabled."
                    : $"Native Agent Guard mode set to {mode}.")
                : "Could not save the local Agent Guard mode.";
        }

        GuardModeChanged?.Invoke(mode);
        await RefreshAsync().ConfigureAwait(true);
    }

    [RelayCommand]
    private void Restart() => _shell.Restart();

    [RelayCommand]
    private Task CopyScanHashAsync(FileScanRow? row) => CopyTextSafeAsync(row?.Sha256);

    [RelayCommand]
    private Task CopyScanPathAsync(FileScanRow? row) => CopyTextSafeAsync(row?.Path);

    [RelayCommand]
    private Task CopyCommunityHashAsync(CommunityFeedRow? row) => CopyTextSafeAsync(row?.Sha256);

    private async Task CopyTextSafeAsync(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value == "—")
        {
            return;
        }

        try
        {
            await _ui.CopyTextAsync(value, CancellationToken.None).ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is
                     InvalidOperationException or NotSupportedException or System.Runtime.InteropServices.ExternalException)
        {
        }
    }

    private static OptionalModuleStatus StoreModule(string detail) => new()
    {
        Status = "NOT INCLUDED",
        Detail = detail,
        IsConnected = false,
    };

    private void SeedCheckingState()
    {
        Modules.Add(CreateReputationModule());
        if (!DistributionContext.IsStorePackage)
        {
            var blackboxRuntime = _uninstaller.IsBlackboxRuntimeInstalled;
            var blackboxFiles = _uninstaller.HasBlackboxFiles;
            Modules.Add(new SecurityModule(
                "Blackbox",
                "CHECKING",
                "Checking Native Agent Guard & local Blackbox...",
                "\uE7BA",
                false,
                true,
                blackboxRuntime ? "Start" : blackboxFiles ? "Repair" : "Install",
                blackboxRuntime,
                _blackboxMode.IsAvailable || LiteModuleRuntime.IsMcpGuardAvailable,
                blackboxRuntime));
            var dkgAvailable = _installer.IsDkgAvailable;
            var dkgRuntime = _uninstaller.IsDkgRuntimeInstalled;
            var dkgFiles = _uninstaller.HasDkgFiles;
            Modules.Add(new SecurityModule(
                "OriginTrail DKG",
                "CHECKING",
                "Checking DKG Edge Lite & OpenDKG Relay...",
                "\uE968",
                false,
                true,
                dkgAvailable && _installer.IsDkgInitialized() ? "Start" : dkgFiles ? "Repair" : "Install",
                dkgRuntime,
                false,
                dkgAvailable));
        }

        Modules.Add(CreateCommunityModule());
        Modules.Add(CreateFileScanningModule());
    }

    private SecurityModule CreateReputationModule()
    {
        var configured = _reputationSettings.Enabled && !string.IsNullOrWhiteSpace(_reputationSettings.ApiKey);
        return new SecurityModule(
            "Reputation provider",
            ReputationStatus,
            ReputationDetail,
            "\uE9D9",
            configured,
            true,
            "Setup",
            _reputationSettings.Enabled || !string.IsNullOrWhiteSpace(_reputationSettings.ApiKey));
    }

    private SecurityModule CreateFileScanningModule() => new(
        "File scanning",
        "ON DEMAND",
        "Hashes folders locally (SHA-256) and checks them against your Community feed; VirusTotal VT Check is optional.",
        "\uE8A5",
        false,
        true,
        "Scan");

    private SecurityModule CreateCommunityModule() => new(
        "Community feed",
        CommunityStatus,
        CommunityDetail,
        "\uE774",
        _communityConnected,
        true,
        "Setup",
        IsCommunityConfigured);

    private async Task RefreshAgentsAsync(bool blackboxConnected, CancellationToken cancellationToken)
    {
        await RefreshAgentsCoreAsync(blackboxConnected, cancellationToken).ConfigureAwait(true);

        // Show Unix installation availability separately from host-level blocking verification.
        if (IsAgentProtectionAvailable)
        {
            AgentsStatusText = BlackboxPlatformSupport.WithUnsupportedNote(
                AgentsStatusText,
                AgentPlatform.IsWindows,
                BlackboxPlatformSupport.CurrentOsName);
        }
    }

    private async Task RefreshAgentsCoreAsync(bool blackboxConnected, CancellationToken cancellationToken)
    {
        ProtectedAgents.Clear();

        if (!IsAgentProtectionAvailable)
        {
            AgentsStatusText = AgentStatusText;
            return;
        }

        var continuity = BlackboxLocalState.EvaluateContinuity();
        var nativeHooksActive = !IsGuardOff &&
                                (_openCodeProtection.IsInstalled ||
                                 _claudeProtection.IsInstalled ||
                                 _codexProtection.IsInstalled ||
                                 _cursorProtection.IsInstalled ||
                                 _windsurfProtection.IsInstalled ||
                                 _copilotProtection.IsInstalled ||
                                 _geminiProtection.IsInstalled ||
                                 _antigravityProtection.IsInstalled ||
                                 _clineProtection.IsInstalled ||
                                 _zCodeProtection.IsInstalled ||
                                 _deepSeekProtection.IsConfigured);
        var guardAndRulesetAvailable = !IsGuardOff &&
                                       (blackboxConnected ||
                                        nativeHooksActive ||
                                        (continuity.GuardAvailable && continuity.RulesetAvailable));

        // Status refresh is read-only. Startup provisioning handles LockTier-managed hooks separately.
        AddCodexAgents(guardAndRulesetAvailable);
        AddClaudeAgents(guardAndRulesetAvailable);
        AddAntigravityAgents(guardAndRulesetAvailable);
        AddCursorAgents(guardAndRulesetAvailable);
        AddCopilotAgents(guardAndRulesetAvailable);
        AddGeminiAgents(guardAndRulesetAvailable);
        AddWindsurfAgents(guardAndRulesetAvailable);
        AddClineAgents(guardAndRulesetAvailable);
        AddZCodeAgents(guardAndRulesetAvailable);
        AddDeepSeekAgents(guardAndRulesetAvailable);
        AddOpenCodeAgents(guardAndRulesetAvailable);

        if (!blackboxConnected)
        {
            if (guardAndRulesetAvailable)
            {
                AgentsStatusText = ProtectedAgents.Count == 0
                    ? $"Blackbox dashboard is offline; {continuity.Summary} No agent workspaces were detected."
                    : $"Blackbox dashboard is offline; local guard and cached ruleset remain active for hooked agents. " +
                      $"{continuity.Summary} Installed hooks alone are not proof of runtime blocking.";
            }
            else
            {
                AgentsStatusText = ProtectedAgents.Count == 0
                    ? $"Blackbox is not connected; no agent protection status is available. {continuity.Summary}"
                    : $"Blackbox local guard or ruleset is unavailable; detected agents are not protected by graph rules. {continuity.Summary}";
            }

            return;
        }

        if (!LocalModuleRuntime.IsPortListening(LocalModuleRuntime.BlackboxPort, timeoutMilliseconds: 200))
        {
            var hooked = ProtectedAgents.Count(agent =>
                agent.Status is "VERIFIED BLOCKING" or "HOOK LOADED" or "HOOK INSTALLED" or "AUDIT ONLY");
            AgentsStatusText = ProtectedAgents.Count == 0
                ? $"Native Agent Guard ({BlackboxModeText} mode) active. No local AI coding agent workspaces detected yet."
                : $"Native Agent Guard ({BlackboxModeText} mode) active · {hooked} of {ProtectedAgents.Count} detected agent(s) hooked.";
            return;
        }

        try
        {
            using var response = await _blackboxClient
                .GetAsync("http://127.0.0.1:9700/api/attach-targets", cancellationToken)
                .ConfigureAwait(true);
            response.EnsureSuccessStatusCode();

            await using var stream = await response.Content
                .ReadAsStreamAsync(cancellationToken)
                .ConfigureAwait(true);
            using var document = await JsonDocument
                .ParseAsync(stream, cancellationToken: cancellationToken)
                .ConfigureAwait(true);

            cancellationToken.ThrowIfCancellationRequested();
            if (!document.RootElement.TryGetProperty("targets", out var targets) ||
                targets.ValueKind != JsonValueKind.Array)
            {
                AgentsStatusText = "Blackbox did not return an agent target list.";
                return;
            }

            foreach (var target in targets.EnumerateArray())
            {
                var kind = ReadString(target, "kind") ?? "agent";
                var path = ReadString(target, "target") ?? string.Empty;
                var isProtected = target.TryGetProperty("protected", out var protectedElement) &&
                                  protectedElement.ValueKind == JsonValueKind.True;
                var available = !target.TryGetProperty("available", out var availableElement) ||
                                availableElement.ValueKind != JsonValueKind.False;
                var reason = ReadString(target, "disabled_reason");

                // "protected" from the dashboard means "workspace attached". Where the guard runtime
                // is not verified (macOS, Linux) that is the installed-not-proven state, not PROTECTED.
                var status = isProtected
                    ? BlackboxPlatformSupport.AttachedWorkspaceStatus(AgentPlatform.IsWindows)
                    : available ? "DETECTED" : "NOT DETECTED";
                var detail = reason ?? (isProtected
                    ? BlackboxPlatformSupport.AttachedWorkspaceDetail(AgentPlatform.IsWindows, BlackboxPlatformSupport.CurrentOsName)
                    : available ? "Workspace detected; not attached" : "Not detected on this machine");

                ProtectedAgents.Add(new ProtectedAgent(kind, path, status, detail));
            }

            var runtimeObserved = ProtectedAgents.Count(agent =>
                agent.Status is "VERIFIED BLOCKING" or "HOOK LOADED" or "AUDIT ONLY");
            AgentsStatusText = ProtectedAgents.Count == 0
                ? "No agent workspace was reported."
                : $"Hook activity observed in {runtimeObserved} of {ProtectedAgents.Count} recognized agent workspaces. " +
                  "Installed hooks alone are not proof of runtime blocking.";
        }
        catch (Exception exception) when (!cancellationToken.IsCancellationRequested && exception is
            HttpRequestException or TaskCanceledException or JsonException or InvalidOperationException)
        {
            AgentsStatusText = $"Could not read Blackbox agent targets: {exception.Message}";
        }
    }

    private void AddOpenCodeAgents(bool blackboxConnected)
    {
        if (!_openCodeProtection.IsOpenCodeOrOpenChamberDetected)
        {
            return;
        }

        var installed = _openCodeProtection.IsInstalled;
        var openCodeRunning = AgentProcessProbe.IsRunning("opencode");
        var openChamberRunning = AgentProcessProbe.IsRunning("openchamber");
        var openCodeEvidence = _agentEvidence.Latest("opencode", EvidenceLifetime);
        var openChamberEvidence = _agentEvidence.Latest("openchamber", EvidenceLifetime);

        if (_openCodeProtection.IsOpenCodeDetected)
        {
            var effectiveEvidence = openCodeEvidence ?? openChamberEvidence;
            var status = AgentProtectionClassifier.Classify(
                detected: true,
                hookConfigured: installed,
                runtimeObserved: effectiveEvidence is not null,
                failureObserved: effectiveEvidence?.IsFailure == true,
                blackboxAvailable: blackboxConnected,
                auditOnly: IsAuditOnly,
                verifiedBlocking: _verifiedBlockingAgents.Contains("opencode"));
            var detail = !installed
                ? "OpenCode detected; guard plugin not installed or a user plugin occupies the path. Click 'Install / repair hooks'."
                : _verifiedBlockingAgents.Contains("opencode")
                    ? "Guard-level canary test blocked the benign read. The real OpenCode process was not exercised."
                    : effectiveEvidence is null
                        ? (openCodeRunning
                            ? "OpenCode is running; LockTier native plugin is installed (restart OpenCode if it was already open before install)."
                            : "LockTier native guard plugin installed; start OpenCode to observe runtime hook calls.")
                        : effectiveEvidence.IsFailure
                            ? FormatHookFailureDetail(effectiveEvidence)
                            : $"Runtime observed: {effectiveEvidence.EventType} · {effectiveEvidence.Tool} · {effectiveEvidence.Timestamp.ToLocalTime():HH:mm:ss}.";

            ProtectedAgents.Add(new ProtectedAgent(
                "opencode",
                _openCodeProtection.ConfigDirectory,
                status,
                detail)
            {
                ProcessRunning = openCodeRunning,
            });
        }

        if (_openCodeProtection.IsOpenChamberDetected)
        {
            var effectiveChamberEvidence = openChamberEvidence ?? openCodeEvidence;
            var openChamberStatus = AgentProtectionClassifier.Classify(
                detected: true,
                hookConfigured: installed,
                runtimeObserved: effectiveChamberEvidence is not null,
                failureObserved: effectiveChamberEvidence?.IsFailure == true,
                blackboxAvailable: blackboxConnected,
                auditOnly: IsAuditOnly,
                verifiedBlocking: _verifiedBlockingAgents.Contains("openchamber"));
            var chamberDetail = !installed
                ? "OpenChamber detected; LockTier OpenCode/OpenChamber guard plugin is not installed. Click 'Install / repair hooks'."
                : _verifiedBlockingAgents.Contains("openchamber")
                    ? "Guard-level canary test blocked the benign read via the shared OpenCode/OpenChamber plugin."
                    : openChamberEvidence is not null
                        ? (openChamberEvidence.IsFailure
                            ? FormatHookFailureDetail(openChamberEvidence)
                            : $"Runtime observed: {openChamberEvidence.EventType} · {openChamberEvidence.Tool} · {openChamberEvidence.Timestamp.ToLocalTime():HH:mm:ss}.")
                        : openCodeEvidence is not null
                            ? $"Shared OpenCode engine runtime observed ({openCodeEvidence.EventType} · {openCodeEvidence.Timestamp.ToLocalTime():HH:mm:ss})."
                            : (openChamberRunning || openCodeRunning
                                ? "OpenChamber is running; LockTier native plugin is installed (restart OpenChamber if it started before LockTier installed hooks)."
                                : "OpenChamber detected; shared LockTier OpenCode plugin is installed and ready.");

            ProtectedAgents.Add(new ProtectedAgent(
                "openchamber",
                _openCodeProtection.OpenChamberTargetPath,
                openChamberStatus,
                chamberDetail)
            {
                ProcessRunning = openChamberRunning || openCodeRunning,
            });
        }
    }

    private void AddCodexAgents(bool blackboxConnected)
    {
        if (!_codexProtection.IsCodexDetected)
        {
            return;
        }

        var installed = _codexProtection.IsInstalled;
        var trust = _codexProtection.TrustState;
        var processRunning = AgentProcessProbe.IsRunning("codex");
        var evidence = _agentEvidence.Latest("codex", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected,
            auditOnly: IsAuditOnly,
            trustRequired: trust.TrustRequired,
            verifiedBlocking: _verifiedBlockingAgents.Contains("codex"));
        var detail = !installed
            ? "Codex config detected; lifecycle hooks are missing or malformed."
            : trust.TrustRequired
                ? "Lifecycle hooks are installed, but Codex has not trusted these exact definitions. Open Codex, run /hooks and trust the LockTier hooks."
                : _verifiedBlockingAgents.Contains("codex")
                    ? "Guard-level canary test blocked the benign read. The real Codex process was not exercised."
                    : evidence is null
                        ? (processRunning
                            ? "Codex is running; the hooks are installed and trusted, but no runtime invocation has been observed yet."
                            : "Hooks are installed and trusted; start Codex to verify runtime loading.")
                        : evidence.IsFailure
                            ? FormatHookFailureDetail(evidence)
                            : $"Runtime observed: {evidence.EventType} at {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end host blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "codex",
            _codexProtection.HooksPath,
            status,
            detail)
        {
            ProcessRunning = processRunning,
            TrustRequired = trust.TrustRequired,
        });
    }

    private void AddAntigravityAgents(bool blackboxConnected)
    {
        if (!_antigravityProtection.IsAntigravityDetected)
        {
            return;
        }

        var installed = _antigravityProtection.IsInstalled;
        var processRunning = AgentProcessProbe.IsRunning("antigravity");
        var evidence = _agentEvidence.Latest("antigravity", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected,
            auditOnly: IsAuditOnly);
        var detail = !installed
            ? "Antigravity config detected; the LockTier PreToolUse hook is missing or malformed."
            : evidence is null
                ? (processRunning
                    ? "Antigravity is running; the hook is installed but no invocation has been observed. Restart Antigravity if it was started before the hook."
                    : "Hook is installed; start Antigravity to verify runtime loading.")
                : evidence.IsFailure
                    ? FormatHookFailureDetail(evidence)
                    : $"Runtime observed: {evidence.EventType} · {evidence.Tool} · {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "antigravity",
            _antigravityProtection.HooksPath,
            status,
            detail)
        {
            ProcessRunning = processRunning,
        });
    }

    private void AddClaudeAgents(bool blackboxConnected)
    {
        if (!_claudeProtection.IsClaudeDetected)
        {
            return;
        }

        var installed = _claudeProtection.IsInstalled;
        var processRunning = AgentProcessProbe.IsRunning("claude");
        var evidence = _agentEvidence.Latest("claude", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected, auditOnly: IsAuditOnly, verifiedBlocking: _verifiedBlockingAgents.Contains("claude"));
        var detail = !installed
            ? "Claude Code config detected; lifecycle hooks are missing or malformed."
            : _verifiedBlockingAgents.Contains("claude")
                ? "Guard-level canary test blocked the benign read. The real Claude Code process was not exercised."
                : evidence is null
                    ? (processRunning
                        ? "Claude Code is running; hooks are installed, but no runtime invocation has been observed yet."
                        : "Hooks are installed; start Claude Code to verify runtime loading.")
                    : evidence.IsFailure
                        ? FormatHookFailureDetail(evidence)
                        : $"Runtime observed: {evidence.EventType} at {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end host blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "claude",
            _claudeProtection.SettingsPath,
            status,
            detail)
        {
            ProcessRunning = processRunning,
        });
    }

    private void AddCursorAgents(bool blackboxConnected)
    {
        if (!_cursorProtection.IsCursorDetected)
        {
            return;
        }

        var installed = _cursorProtection.IsInstalled;
        var evidence = _agentEvidence.Latest("cursor", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected, auditOnly: IsAuditOnly);
        var detail = !installed
            ? "Cursor config detected; preToolUse hook is missing or malformed."
            : evidence is null
                ? "Hook configuration detected; runtime not verified. Restart Cursor if it was already running."
                : evidence.IsFailure
                    ? FormatHookFailureDetail(evidence)
                    : $"Runtime observed: {evidence.EventType} · {evidence.Tool} · {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "cursor",
            _cursorProtection.HooksPath,
            status,
            detail));
    }

    private void AddCopilotAgents(bool blackboxConnected)
    {
        if (!_copilotProtection.IsCopilotDetected)
        {
            return;
        }

        var installed = _copilotProtection.IsInstalled;
        var evidence = _agentEvidence.Latest("copilot", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected, auditOnly: IsAuditOnly);
        var detail = !installed
            ? "GitHub Copilot CLI config detected; preToolUse hook is missing or malformed."
            : evidence is null
                ? "Hook configuration detected; runtime not verified. Restart Copilot CLI if it was already running."
                : evidence.IsFailure
                    ? $"Hook observed but guard failed ({evidence.ErrorCode}); Copilot preToolUse is fail-closed, so check the hook."
                    : $"Runtime observed: {evidence.EventType} · {evidence.Tool} · {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "copilot",
            _copilotProtection.HooksPath,
            status,
            detail));
    }

    private void AddGeminiAgents(bool blackboxConnected)
    {
        if (!_geminiProtection.IsGeminiDetected)
        {
            return;
        }

        var installed = _geminiProtection.IsInstalled;
        var evidence = _agentEvidence.Latest("gemini", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected, auditOnly: IsAuditOnly);
        var detail = !installed
            ? "Gemini settings detected; BeforeTool hook is missing or malformed. Antigravity CLI may use a different hook surface."
            : evidence is null
                ? "Gemini hook configuration detected; runtime not verified. Antigravity CLI is not assumed to share this surface."
                : evidence.IsFailure
                    ? FormatHookFailureDetail(evidence)
                    : $"Runtime observed: {evidence.EventType} · {evidence.Tool} · {evidence.Timestamp.ToLocalTime():HH:mm:ss}. Antigravity history/MCP files were not modified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "gemini",
            _geminiProtection.SettingsPath,
            status,
            detail));
    }

    private void AddWindsurfAgents(bool blackboxConnected)
    {
        if (!_windsurfProtection.IsWindsurfDetected)
        {
            return;
        }

        var installed = _windsurfProtection.IsInstalled;
        var evidence = _agentEvidence.Latest("windsurf", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected, auditOnly: IsAuditOnly);
        var detail = !installed
            ? "Windsurf config detected; Cascade pre-hooks are missing or malformed."
            : evidence is null
                ? "Hook configuration detected; runtime not verified. Restart Cascade if it was already running."
                : evidence.IsFailure
                    ? $"Hook observed but guard failed ({evidence.ErrorCode}); Cascade blocks only on exit code 2."
                    : $"Runtime observed: {evidence.EventType} · {evidence.Tool} · {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "windsurf",
            _windsurfProtection.HooksPath,
            status,
            detail));
    }

    private void AddClineAgents(bool blackboxConnected)
    {
        if (!_clineProtection.IsClineDetected)
        {
            return;
        }

        var installed = _clineProtection.IsInstalled;
        var evidence = _agentEvidence.Latest("cline", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected, auditOnly: IsAuditOnly);
        var detail = !installed
            ? "Cline directory detected; global PreToolUse.py hook is missing or user-authored."
            : evidence is null
                ? "Hook file detected; runtime not verified. Cline must have hooks enabled and may need a restart."
                : evidence.IsFailure
                    ? FormatHookFailureDetail(evidence)
                    : $"Runtime observed: {evidence.EventType} · {evidence.Tool} · {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "cline",
            _clineProtection.HookPath,
            status,
            detail));
    }

    private void AddZCodeAgents(bool blackboxConnected)
    {
        if (!_zCodeProtection.IsZCodeDetected)
        {
            return;
        }

        var installed = _zCodeProtection.IsInstalled;
        var evidence = _agentEvidence.Latest("zcode", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected, auditOnly: IsAuditOnly);
        var detail = !installed
            ? "ZCode config detected; the user-scope LockTier hook entries are missing or malformed."
            : evidence is null
                ? "Hook config detected; runtime not verified. ZCode snapshots hooks at session start, so restart it or start a new session."
                : evidence.IsFailure
                    ? FormatHookFailureDetail(evidence)
                    : $"Runtime observed: {evidence.EventType} · {evidence.Tool} · {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "zcode",
            _zCodeProtection.ConfigPath,
            status,
            detail));
    }

    private void AddDeepSeekAgents(bool blackboxConnected)
    {
        if (!_deepSeekProtection.IsDeepSeekDetected)
        {
            return;
        }

        var configured = _deepSeekProtection.IsConfigured;
        var installed = _deepSeekProtection.IsInstalled;
        var evidence = _agentEvidence.Latest("deepseek", EvidenceLifetime);
        var status = AgentProtectionClassifier.Classify(
            detected: true,
            hookConfigured: installed,
            runtimeObserved: evidence is not null,
            failureObserved: evidence?.IsFailure == true,
            blackboxAvailable: blackboxConnected, auditOnly: IsAuditOnly);
        var detail = !configured
            ? "DeepSeek Harness home detected; the LockTier hook file or bridge mount is missing."
            : !_deepSeekProtection.IsBridgeInstalled
                ? "LockTier hooks are prepared, but DeepSeek's dsh-hooks-claude-code bridge is not installed in a DSH profile."
                : _deepSeekProtection.BridgeVersionMismatch is { } bridgeMismatch
                    ? $"LockTier hooks are prepared, but the hook bridge does not match the DSH runtime ({bridgeMismatch}). Install @deepseek-ai/dsh-hooks-claude-code at the runtime's version."
                    : !_deepSeekProtection.NodeRequirementMet
                        ? $"Hook bridge installed, but Node {_deepSeekProtection.NodeVersion} is below the DSH engine requirement ({_deepSeekProtection.NodeRequirement}); dsh may refuse to start."
                        : evidence is null
                            ? "Hook config and bridge mount detected; runtime not verified. Restart DSH."
                            : evidence.IsFailure
                                ? FormatHookFailureDetail(evidence)
                                : $"Runtime observed: {evidence.EventType} · {evidence.Tool} · {evidence.Timestamp.ToLocalTime():HH:mm:ss}. End-to-end blocking is not verified.";

        ProtectedAgents.Add(new ProtectedAgent(
            "deepseek",
            _deepSeekProtection.HooksPath,
            status,
            detail));
    }

    private static string FormatHookFailureDetail(AgentEvidenceEvent evidence) =>
        string.Equals(evidence.EffectiveChannel, "FAILED_CLOSED", StringComparison.OrdinalIgnoreCase)
            ? $"Hook observed, guard failed ({evidence.ErrorCode}); Fail-closed strict mode denied the tool call."
            : $"Hook observed but guard failed ({evidence.ErrorCode}); built-in local fallback checks protected paths before failing open.";

    private static string? ReadString(JsonElement element, string propertyName) =>
        element.TryGetProperty(propertyName, out var property) && property.ValueKind == JsonValueKind.String
            ? property.GetString()
            : null;

    private void ReplaceCommunityModule()
    {
        for (var index = 0; index < Modules.Count; index++)
        {
            if (Modules[index].Name == "Community feed")
            {
                Modules[index] = CreateCommunityModule();
                break;
            }
        }

        NotifyStatusProperties();
    }

    private void NotifyStatusProperties()
    {
        OnPropertyChanged(nameof(StatusTitle));
        OnPropertyChanged(nameof(StatusBadge));
        OnPropertyChanged(nameof(StatusText));
        OnPropertyChanged(nameof(AgentStatusTitle));
        OnPropertyChanged(nameof(IsAgentConnected));
        OnPropertyChanged(nameof(AgentStatusBadge));
        OnPropertyChanged(nameof(AgentStatusText));
        OnPropertyChanged(nameof(SecurityStatusTitle));
        OnPropertyChanged(nameof(IsSecurityConnected));
        OnPropertyChanged(nameof(SecurityStatusBadge));
        OnPropertyChanged(nameof(SecurityStatusText));
    }

    private void Rebuild(OptionalModuleStatus dkg, OptionalModuleStatus blackbox)
    {
        ApplyBrandLabels(dkg.IsConnected, blackbox.IsConnected);
        Modules.Clear();
        Modules.Add(CreateReputationModule());
        if (!DistributionContext.IsStorePackage)
        {
            var blackboxFullNodeInstalled = _uninstaller.IsBlackboxRuntimeInstalled;
            Modules.Add(new SecurityModule(
                "Blackbox",
                blackbox.Status,
                blackbox.Detail,
                "\uE7BA",
                blackbox.IsConnected,
                true,
                _blackboxRelayEnabled && blackbox.IsConnected ? "Disconnect" : "Connect",
                blackboxFullNodeInstalled,
                _blackboxMode.IsAvailable || LiteModuleRuntime.IsNativeAgentGuardAvailable(),
                false));
            var dkgFullNodeInstalled = _uninstaller.IsDkgRuntimeInstalled;
            Modules.Add(new SecurityModule(
                "OriginTrail DKG",
                dkg.Status,
                dkg.Detail,
                "\uE968",
                dkg.IsConnected,
                true,
                _dkgRelayEnabled && dkg.IsConnected ? "Disconnect" : "Connect",
                dkgFullNodeInstalled,
                false,
                false));
        }

        Modules.Add(CreateCommunityModule());
        Modules.Add(CreateFileScanningModule());
    }

    private static string RelayPrefsPath() =>
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "LockTier",
            "relay-modules.json");

    private static bool LoadRelayEnabled(string key, bool defaultValue)
    {
        try
        {
            var path = RelayPrefsPath();
            if (!File.Exists(path))
            {
                return defaultValue;
            }

            using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(path));
            if (doc.RootElement.TryGetProperty(key, out var prop) &&
                prop.ValueKind is System.Text.Json.JsonValueKind.True or System.Text.Json.JsonValueKind.False)
            {
                return prop.GetBoolean();
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
        }

        return defaultValue;
    }

    private static void SaveRelayPreferences(bool blackboxEnabled, bool dkgEnabled)
    {
        try
        {
            var path = RelayPrefsPath();
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var json = System.Text.Json.JsonSerializer.Serialize(new { blackbox = blackboxEnabled, dkg = dkgEnabled });
            File.WriteAllText(path, json);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    // --- Layers 10-12: Clipboard Shield, Agent Secret Vault & OS Posture Hardening ---
    public sealed record OsPostureCheckRow(
        string Id,
        string Title,
        string Status,
        bool IsPass,
        string Detail,
        string Remediation,
        bool CanApplyFix,
        string? RollbackCommand,
        bool HasRollback);

    [ObservableProperty]
    private string _osPostureSummaryText = "Click 'Audit OS Posture' to score Defender/CFA/LSA, firewall, and hardening posture locally.";

    [ObservableProperty]
    private string _agentVaultSummaryText = RefreshVaultSummaryLabel();

    public ObservableCollection<OsPostureCheckRow> OsPostureChecks { get; } = [];

    [ObservableProperty]
    private bool _hasOsPostureChecks;

    [ObservableProperty]
    private string _osPostureActionStatusText = string.Empty;

    [ObservableProperty]
    private bool _hasOsPostureActionStatus;

    private static string RefreshVaultSummaryLabel()
    {
        try
        {
            var count = new AgentSecretVault().ListSecrets().Count;
            return count == 0
                ? "0 encrypted placeholders stored (use `locktier vault set <alias>`)"
                : $"{count} encrypted placeholder(s) active for Zero-Knowledge Gateway proxy";
        }
        catch
        {
            return "Ready (AES-256-GCM local vault)";
        }
    }

    [RelayCommand]
    private async Task RunOsPostureAuditAsync()
    {
        OsPostureSummaryText = "Running local OS security posture audit…";
        AgentVaultSummaryText = RefreshVaultSummaryLabel();
        var summary = await Task.Run(OsHardeningAuditor.RunAuditWithScore).ConfigureAwait(true);

        OsPostureChecks.Clear();
        foreach (var check in summary.Checks)
        {
            var isPass = string.Equals(check.Status, "PASS", StringComparison.OrdinalIgnoreCase);
            OsPostureChecks.Add(new OsPostureCheckRow(
                check.Id,
                check.Title,
                check.Status,
                isPass,
                check.Detail,
                check.Remediation,
                check.CanAutoRemediate && !isPass,
                check.RollbackCommand,
                !string.IsNullOrWhiteSpace(check.RollbackCommand)));
        }

        HasOsPostureChecks = OsPostureChecks.Count > 0;
        var warnings = summary.Checks
            .Where(c => !string.Equals(c.Status, "PASS", StringComparison.OrdinalIgnoreCase))
            .Select(c => c.Title)
            .ToList();
        OsPostureSummaryText = warnings.Count == 0
            ? $"Score: {summary.ScorePercent}% ({summary.PassedCount}/{summary.TotalCount} passed) — All checked OS hardening controls active."
            : $"Score: {summary.ScorePercent}% ({summary.PassedCount}/{summary.TotalCount} passed) — Review: {string.Join(", ", warnings)}.";
    }

    [RelayCommand]
    private async Task ApplyOsPostureFixAsync(OsPostureCheckRow? check)
    {
        if (check is null || !check.CanApplyFix)
        {
            return;
        }

        OsPostureActionStatusText = $"Applying safe hardening fix for {check.Title}…";
        HasOsPostureActionStatus = true;

        var result = await Task.Run(() => OsHardeningAuditor.ApplySafeRemediation(check.Id)).ConfigureAwait(true);
        OsPostureActionStatusText = result.Applied
            ? $"{result.Message}" + (string.IsNullOrWhiteSpace(result.RollbackCommand) ? string.Empty : $" Rollback: {result.RollbackCommand}")
            : $"Could not apply fix for {check.Title}: {result.Message}";
        HasOsPostureActionStatus = true;

        await RunOsPostureAuditAsync().ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task CopyOsPostureTextAsync(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return;
        }

        await _ui.CopyTextAsync(text, CancellationToken.None).ConfigureAwait(true);
        OsPostureActionStatusText = "Copied command/instructions to clipboard.";
        HasOsPostureActionStatus = true;
    }
}
