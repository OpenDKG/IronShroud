// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Contracts;
using LockTier.Contracts.Agents;
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Modules;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Threat;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Agent protection page. It owns the focused Blackbox control-center reads (settings, health,
/// audit) and keeps the existing SecurityViewModel probe/timer for module installation state.
/// Polling is active only while this page is selected.
/// </summary>
public sealed partial class AgentsPageViewModel : PageViewModel, IActivatablePage, IDisposable
{
    private const int ActivityPageSize = 500;

    private const int ActivityMax = 20_000;

    private const int VerifiedGraphPageSize = 80;

    private const int VerifiedGraphPreviewSize = 12;

    private static readonly TimeSpan ActivityRefreshInterval = TimeSpan.FromSeconds(15);

    private static readonly TimeSpan VerifiedGraphRefreshInterval = TimeSpan.FromSeconds(60);

    private static readonly Regex SecretPattern = new(
        @"(?i)\b(token|secret|password|passwd|api[_-]?key|authorization)\b\s*[:=]\s*(""[^""]*""|'[^']*'|[^\s,}\]]+)",
        RegexOptions.Compiled);

    private static readonly Regex BearerPattern = new(
        @"(?i)\bBearer\s+[A-Za-z0-9._~+/\-]+=*",
        RegexOptions.Compiled);

    private static readonly Regex LongHexPattern = new(
        @"\b[A-Fa-f0-9]{32,}\b",
        RegexOptions.Compiled);

    private readonly BlackboxDashboardClient _client;

    private readonly BlackboxAutoSyncStore _autoSyncStore;

    private readonly AgentEvidenceStore _agentEvidence = new();

    private readonly VerifiedGraphPeerRelay _peerRelay = new();

    private readonly IAgentSessionSource? _agentSessions;

    private DateTimeOffset _lastSessionRefresh = DateTimeOffset.MinValue;

    private readonly IUiTimer _timer;
    private readonly IUserInteraction _ui;
    private readonly IBlackboxDialogService _dialogs;
    private readonly IServiceRequestClient? _serviceClient;
    private readonly ThreatShareCli _cli;
    private const string ThreatShareOfflineMessage =
        "Strict Offline Mode is active — ThreatShare reporting and retraction are disabled and nothing was sent.";
    private ThreatShareQueueStatus? _threatShareStatus;
    private bool _threatShareSubmitting;

    private readonly List<BlackboxAuditEntry> _allActivity = [];

    private readonly AgentBlockAlertPolicy _blockAlerts = new();

    private readonly List<BlackboxFinding> _allFindings = [];

    private bool _refreshing;

    private bool _preservingActivitySelection;

    private bool _preservingFindingSelection;

    private bool _preservingHookEvidenceSelection;

    private string? _selectedActivityIdentity;

    private bool _activityInitialized;

    private int _activityTotal;

    private DateTimeOffset _lastActivityRefresh = DateTimeOffset.MinValue;

    private DateTimeOffset _lastVerifiedGraphRefresh = DateTimeOffset.MinValue;

    private bool _verifiedGraphInitialized;

    private readonly CancellationTokenSource _lifetime = new();
    private bool _pageActive;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSetupSection))]
    [NotifyPropertyChangedFor(nameof(IsGraphSection))]
    [NotifyPropertyChangedFor(nameof(IsSharingSection))]
    private int _selectedSectionIndex;

    public bool IsSetupSection => SelectedSectionIndex == 0;
    public bool IsGraphSection => SelectedSectionIndex == 1;
    public bool IsSharingSection => SelectedSectionIndex == 2;

    [RelayCommand]
    private void SelectSetupSection() => SelectedSectionIndex = 0;

    [RelayCommand]
    private void SelectGraphSection() => SelectedSectionIndex = 1;

    [RelayCommand]
    private void SelectSharingSection() => SelectedSectionIndex = 2;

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
        ? "Opt-in active — sharing anonymized non-PII AI agent & MCP threat sightings with LockTierGuard/OpenDKG Relay (zero prompts, code, or private files ever leave your device). OFF by default across all editions."
        : "OFF by default (strict opt-in across Community & Enterprise). Local agent hooks and MCP Guard remain 100% active.";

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
            UpdateThreatSharingPermission();
        }
    }

    [RelayCommand]
    private void SetCommunitySharingOff()
    {
        if (ThreatSharingConsent.TrySetCommunitySharing(false))
        {
            IsCommunitySharingEnabled = false;
            UpdateThreatSharingPermission();
        }
    }
    private bool _trayMonitoring;
    private bool _disposed;

    private bool _autoSyncRunning;

    private DateTimeOffset _lastAutoSyncAttempt = DateTimeOffset.MinValue;

    private DateTimeOffset? _latestEvidenceUtc;

    private DateTimeOffset? _latestSessionUtc;

    private bool _hasLiveSession;

    private readonly bool _useLightweightFallback;

    public AgentsPageViewModel(
        SecurityPageViewModel security,
        IAgentSessionSource? agentSessions,
        IUserInteraction ui,
        IBlackboxDialogService dialogs,
        IUiTimerFactory timers,
        IServiceRequestClient? serviceClient = null,
        BlackboxDashboardClient? blackboxClient = null,
        ILoopbackListenerInspector? listenerInspector = null,
        ThreatShareCli? threatShareCli = null,
        BlackboxAutoSyncStore? autoSyncStore = null)
        : base("Agent Protection", "Hooks, DKG and Blackbox protection for local AI agents", "\uE99A")
    {
        _autoSyncStore = autoSyncStore ?? new BlackboxAutoSyncStore();
        _cli = threatShareCli ?? new ThreatShareCli();
        Security = security ?? throw new ArgumentNullException(nameof(security));
        Security.GuardModeChanged += OnSecurityGuardModeChanged;
        ArgumentNullException.ThrowIfNull(ui);
        ArgumentNullException.ThrowIfNull(dialogs);
        ArgumentNullException.ThrowIfNull(timers);
        _agentSessions = agentSessions;
        _ui = ui;
        _dialogs = dialogs;
        _serviceClient = serviceClient;
        _useLightweightFallback = blackboxClient is null;
        _client = blackboxClient ?? new BlackboxDashboardClient(listenerInspector: listenerInspector);
        if (!IsAvailable)
        {
            _threatShareQueueText = "Indicator preview is unavailable in Store builds.";
        }

        var autoSync = _autoSyncStore.Load();
        _isAutoSyncEnabled = autoSync.Enabled;
        _lastAutoSyncAttempt = autoSync.LastAttemptUtc;
        _autoSyncStatusText = autoSync.Enabled
            ? BlackboxAutoSyncSchedule.EnabledStatusAfterLoad(autoSync.LastStatus)
            : "Auto-sync is off.";

        _timer = timers.Create(TimeSpan.FromSeconds(8));
        _timer.Tick += async (_, _) =>
        {
            if (_disposed)
            {
                return;
            }

            try
            {
                if (_pageActive)
                {
                    await RefreshAsync().ConfigureAwait(true);
                }
                else if (_trayMonitoring)
                {
                    await RefreshTrayActivityAsync().ConfigureAwait(true);
                }

                await MaybeAutoSyncAsync().ConfigureAwait(true);
            }
            catch (Exception exception) when (_disposed && exception is OperationCanceledException or ObjectDisposedException)
            {
            }
            catch (Exception)
            {
                // Never allow a transient polling fault in an async void timer tick to terminate the desktop UI.
            }
        };
    }

    public SecurityPageViewModel Security { get; }

    public bool IsAvailable => !DistributionContext.IsStorePackage;

    /// <summary>Truthful enforcement status shown above the host list.</summary>
    [ObservableProperty]
    private EnforcementSurfaceState _enforcement = EnforcementSurfaceState.Current;

    [ObservableProperty]
    private bool _isFailClosedMode = AgentGuardFailurePolicyStore.IsFailClosed();

    public string GuardFailurePolicyStatusText => IsFailClosedMode
        ? "Fail-closed (Strict) · Local Fallback Active"
        : "Fail-open (Default) · Local Fallback Active";

    public string GuardFailurePolicyButtonText => IsFailClosedMode
        ? "Switch to Fail-open"
        : "Enable Fail-closed (Strict)";

    public string GuardFailurePolicyDetailText => IsFailClosedMode
        ? "Strict mode active: if Blackbox is offline or times out, hooks enforce LockTier's built-in local rules first and refuse unverified tool calls."
        : "Default mode: if Blackbox is offline or times out, LockTier's built-in local rules still block protected secrets, SSH keys, crypto wallets and dangerous commands before failing open.";

    partial void OnIsFailClosedModeChanged(bool value)
    {
        OnPropertyChanged(nameof(GuardFailurePolicyStatusText));
        OnPropertyChanged(nameof(GuardFailurePolicyButtonText));
        OnPropertyChanged(nameof(GuardFailurePolicyDetailText));
    }

    [RelayCommand]
    private void ToggleGuardFailurePolicy()
    {
        var target = !IsFailClosedMode;
        if (AgentGuardFailurePolicyStore.SetFailClosed(target))
        {
            IsFailClosedMode = target;
        }
    }

    private bool _enforcementReported;

    private bool _blackboxSharingKnown;

    public IReadOnlyList<string> ActivityFilters { get; } =
        ["All Activity", "Sessions", "API calls", "Tool calls", "Installs", "File access", "Threats"];

    public IReadOnlyList<string> AgentFilters { get; } =
        ["All agents", "Hermes", "OpenClaw", "OpenCode", "Codex", "Claude", "Antigravity", "Cursor", "Copilot", "Gemini", "Windsurf", "Cline", "ZCode", "DeepSeek", "Unknown"];

    public IReadOnlyList<string> SeverityFilters { get; } =
        ["All severities", "Info", "Low", "Medium", "High", "Critical"];

    public ObservableCollection<BlackboxAuditEntry> Activity { get; } = [];

    public ObservableCollection<BlackboxFinding> Findings { get; } = [];

    public ObservableCollection<AgentEvidenceEvent> HookEvidence { get; } = [];

    public ObservableCollection<AgentSessionGroup> SessionGroups { get; } = [];

    public ObservableCollection<ActivityDetailRow> SelectedActivityDetails { get; } = [];

    public ObservableCollection<ActivityDetailRow> SelectedHookEvidenceDetails { get; } = [];

    [ObservableProperty]
    private BlackboxAuditEntry? _selectedActivity;

    [ObservableProperty]
    private BlackboxFinding? _selectedFinding;

    [ObservableProperty]
    private bool _hasSelectedFinding;

    [ObservableProperty]
    private AgentEvidenceEvent? _selectedHookEvidence;

    [ObservableProperty]
    private bool _hasSelectedHookEvidence;

    [ObservableProperty]
    private string _selectedHookEvidenceTitle = "Select a hook evidence row to see what was evaluated or blocked.";

    [ObservableProperty]
    private bool _isSelectedHookEvidenceBlocked;

    [ObservableProperty]
    private bool _isSelectedHookEvidenceAllowed;

    [ObservableProperty]
    private string _selectedActivityTitle = "Select an activity row to see details.";

    [ObservableProperty]
    private string _selectedActivityRawText = string.Empty;

    [ObservableProperty]
    private bool _hasSelectedActivity;

    [ObservableProperty]
    private bool _canLoadMoreActivity;

    [ObservableProperty]
    private string _activityBreakdownText = "No activity loaded.";

    [ObservableProperty]
    private int _sessionCount;

    [ObservableProperty]
    private int _apiCallCount;

    [ObservableProperty]
    private int _toolCallCount;

    [ObservableProperty]
    private int _installCount;

    [ObservableProperty]
    private int _fileAccessCount;

    [ObservableProperty]
    private int _threatCount;

    /// <summary>Blocked guard decisions by agent, built from the local evidence store.</summary>
    [ObservableProperty]
    private AgentBlockSummary _blockSummary = AgentBlockSummary.Empty;

    public string BlockSummaryText => BlockSummary.HasBlocks
        ? $"{BlockSummary.Blocked:N0} blocked tool calls of {BlockSummary.TotalEvents:N0} guard decisions across {BlockSummary.HarnessCount} agent(s)"
        : "No blocked guard decisions recorded yet.";

    partial void OnBlockSummaryChanged(AgentBlockSummary value) =>
        OnPropertyChanged(nameof(BlockSummaryText));

    [ObservableProperty]
    private int _findingCount;

    [ObservableProperty]
    private int _blockedFindingCount;

    [ObservableProperty]
    private int _flaggedFindingCount;

    [ObservableProperty]
    private string _selectedActivityFilter = "All Activity";

    [ObservableProperty]
    private string _selectedAgentFilter = "All agents";

    [ObservableProperty]
    private string _selectedSeverityFilter = "All severities";

    [ObservableProperty]
    private string _activityStatusText = "Select the Agents page to load local Blackbox activity.";

    [ObservableProperty]
    private bool _hasStaleAgentActivity;

    [ObservableProperty]
    private string _activityFreshnessText = string.Empty;

    [ObservableProperty]
    private string _healthStatusText = "Blackbox health is not loaded yet.";

    [ObservableProperty]
    private string _blackboxHealthText = "Dashboard: unknown";

    [ObservableProperty]
    private string _threatSharingStatusText = "checking…";

    [ObservableProperty]
    private bool _threatSharingEnabled;

    [ObservableProperty]
    private bool _canToggleThreatSharing = !DistributionContext.IsStorePackage;

    [ObservableProperty]
    private bool _blackboxAutomaticSharing;

    [ObservableProperty]
    private bool _canDisableBlackboxAutomaticSharing;

    [ObservableProperty]
    private bool _canToggleBlackboxAutomaticSharing;

    public string BlackboxAutomaticSharingButtonText =>
        BlackboxAutomaticSharing
            ? "Turn off Blackbox automatic sharing"
            : "Turn on Blackbox automatic sharing";

    public string BlackboxAutomaticSharingStatusText =>
        BlackboxAutomaticSharing
            ? "Blackbox automatic sharing is active. Blackbox can publish eligible sightings and weekly digests independently of the LockTier queue (local custom rules and secrets never leave the machine)."
            : "Blackbox automatic sharing is off. Turn it back on here for automatic Blackbox reports, or use LockTier manual reporting below.";

    partial void OnBlackboxAutomaticSharingChanged(bool value)
    {
        OnPropertyChanged(nameof(BlackboxAutomaticSharingButtonText));
        OnPropertyChanged(nameof(BlackboxAutomaticSharingStatusText));
    }

    public string ThreatSharingButtonText =>
        ThreatSharingEnabled ? "Turn off manual reporting" : "Allow manual reports";

    partial void OnThreatSharingEnabledChanged(bool value) =>
        OnPropertyChanged(nameof(ThreatSharingButtonText));

    /// <summary>Indicators LockTier proposes to share; nothing is sent until sharing is on.</summary>
    public ObservableCollection<ThreatShareItem> ThreatShareCandidates { get; } = [];

    /// <summary>Recently shared reports that the operator may explicitly retract.</summary>
    public ObservableCollection<ThreatShareItem> SubmittedThreatShares { get; } = [];

    [ObservableProperty]
    private string _threatShareQueueText = "Loading the indicator preview...";

    [ObservableProperty]
    private string _threatShareReporterText = string.Empty;

    [ObservableProperty]
    private bool _hasThreatShareCandidates;

    [ObservableProperty]
    private bool _hasSubmittedThreatShares;

    [ObservableProperty]
    private bool _canSubmitThreatShare;

    [ObservableProperty]
    private bool _canAddThreatShareIndicator;

    /// <summary>Per-row action availability; an unverified row must still be retryable on purpose.</summary>
    [ObservableProperty]
    private bool _canShareThreatShareItem;

    [ObservableProperty]
    private string _threatShareActionText = string.Empty;

    [ObservableProperty]
    private string _dkgHealthText = "DKG: unknown";

    [ObservableProperty]
    private bool _isBlackboxDkgReachable;

    [ObservableProperty]
    private string _lockTierDkgHealthText = "LockTier DKG: unknown";

    [ObservableProperty]
    private string _graphHealthText = "Verified graph: unknown";

    [ObservableProperty]
    private string _verifiedSyncState = "Unknown";

    [ObservableProperty]
    private string _verifiedSyncStateDetail = "Verified graph sync has not been loaded yet.";

    [ObservableProperty]
    private double _verifiedSyncPercent;

    [ObservableProperty]
    private string _verifiedSyncProgressText = "—";

    [ObservableProperty]
    private string _verifiedSyncCountsText = "Downloaded — · compiled — · verified rules —";

    [ObservableProperty]
    private string _verifiedSyncLookupText = "Verified-answer lookups: unknown";

    [ObservableProperty]
    private string _verifiedGraphListStatus = "No verified threats loaded.";

    [ObservableProperty]
    private IReadOnlyList<BlackboxGraphThreat> _verifiedGraphThreats = [];

    [ObservableProperty]
    private IReadOnlyList<BlackboxGraphThreat> _verifiedGraphPreview = [];

    [ObservableProperty]
    private IReadOnlyDictionary<string, int> _verifiedGraphCategoryTotals =
        new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

    [ObservableProperty]
    private int _verifiedGraphTotal;

    [ObservableProperty]
    private BlackboxGraphThreat? _selectedThreat;

    [ObservableProperty]
    private string _selectedThreatTitle = "Select a verified threat to see details.";

    [ObservableProperty]
    private string _selectedThreatDetail = string.Empty;

    partial void OnSelectedThreatChanged(BlackboxGraphThreat? value)
    {
        if (value is null)
        {
            SelectedThreatTitle = "Select a verified threat to see details.";
            SelectedThreatDetail = string.Empty;
            return;
        }

        SelectedThreatTitle = value.DisplayName;
        SelectedThreatDetail =
            $"Identifier: {value.Identifier}\n" +
            $"Category: {value.CategoryLabel}\n" +
            $"Severity: {value.SeverityLabel}\n" +
            $"Ecosystems: {(string.IsNullOrWhiteSpace(value.Ecosystems) ? "unknown" : value.Ecosystems)}\n" +
            $"Source: {(string.IsNullOrWhiteSpace(value.Source) ? "unknown" : value.Source)}";
    }

    [ObservableProperty]
    private bool _isVerifiedSyncRunning;

    [ObservableProperty]
    private bool _isAutoSyncEnabled;

    [ObservableProperty]
    private string _autoSyncStatusText = "Auto-sync is off.";

    [ObservableProperty]
    private string _summaryText = "No activity has been loaded.";

    [ObservableProperty]
    private string _lastBlockedText = "No blocked action observed.";

    [ObservableProperty]
    private string _protectedPathViolationsText = "0 protected-path findings";

    [ObservableProperty]
    private string _unresolvedText = "0 unresolved findings";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasProtectionTestResult))]
    private string _protectionTestText = "Protection test has not run.";

    public bool HasProtectionTestResult =>
        !string.IsNullOrWhiteSpace(ProtectionTestText) &&
        !string.Equals(ProtectionTestText, "Protection test has not run.", StringComparison.Ordinal);

    [ObservableProperty]
    private string _sessionStatusText = "No host session data loaded.";

    [ObservableProperty]
    private string _activeRulesCountText = "—";

    [ObservableProperty]
    private string _syncedIndicatorsSubtext = "synced Blackbox rules";

    public void Activate()
    {
        if (!IsAvailable || _disposed)
        {
            return;
        }

        _pageActive = true;
        RefreshCommunitySharingState();
        UpdatePollTimer();
        _lastSessionRefresh = DateTimeOffset.MinValue;
        _lastActivityRefresh = DateTimeOffset.MinValue;
        _ = RefreshAsync();
    }

    public void Deactivate()
    {
        _pageActive = false;
        UpdatePollTimer();
    }

    internal void SetTrayMonitoring(bool enabled)
    {
        _trayMonitoring = enabled && IsAvailable && !_disposed;
        UpdatePollTimer();
    }

    private void UpdatePollTimer()
    {
        if (!_disposed && IsAvailable && (_pageActive || _trayMonitoring || IsAutoSyncEnabled))
        {
            _timer.Interval = TimeSpan.FromSeconds(_pageActive ? 8 : 30);
            _timer.Start();
        }
        else
        {
            _timer.StopTimer();
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        Security.GuardModeChanged -= OnSecurityGuardModeChanged;
        _pageActive = false;
        _trayMonitoring = false;
        _timer.StopTimer();
        _timer.Dispose();
        _lifetime.Cancel();
        _lifetime.Dispose();
        _client.Dispose();
        _peerRelay.Dispose();
    }

    [RelayCommand]
    private async Task RefreshAsync()
    {
        if (_disposed)
        {
            return;
        }

        IsFailClosedMode = AgentGuardFailurePolicyStore.IsFailClosed();

        if (!IsAvailable)
        {
            ThreatShareQueueText = "Indicator preview is unavailable in Store builds.";
            _threatShareStatus = null;
            HasThreatShareCandidates = false;
            UpdateThreatShareActions();
            return;
        }

        if (_refreshing)
        {
            return;
        }

        _refreshing = true;
        var token = _lifetime.Token;
        var now = DateTimeOffset.UtcNow;
        try
        {
            try
            {
                var shouldRefreshActivity = !_activityInitialized ||
                                           now - _lastActivityRefresh >= ActivityRefreshInterval;
                var shouldRefreshVerifiedGraph = !_verifiedGraphInitialized ||
                                                now - _lastVerifiedGraphRefresh >= VerifiedGraphRefreshInterval;
                var settingsTask = _client.GetSettingsAsync(token);
                var graphTask = _client.GetGraphStatusAsync(token);
                var verifiedSyncTask = TryGetVerifiedSyncAsync(token);
                var verifiedGraphTask = shouldRefreshVerifiedGraph
                    ? TryGetVerifiedGraphAsync(token)
                    : Task.FromResult<BlackboxGraphPage?>(null);
                var auditTask = shouldRefreshActivity
                    ? LoadActivityAsync(full: !_activityInitialized, token)
                    : Task.FromResult<BlackboxAuditPage?>(null);
                var findingsTask = _client.GetFindingsAsync(100, 0, token);

                // These two are optional dashboard reads. Apply them independently so a slow audit
                // history or a missing endpoint cannot hide the verified-graph state.
                var verifiedSync = await verifiedSyncTask.ConfigureAwait(true);
                var graphPage = await verifiedGraphTask.ConfigureAwait(true);
                if (_disposed)
                {
                    return;
                }

                var localRules = verifiedSync?.VerifiedRules ?? 0;
                if (localRules > 0 && graphPage is { Threats.Count: > 0 })
                {
                    _peerRelay.PublishInMemory(verifiedSync!, graphPage);
                }

                if (localRules == 0 ||
                    (shouldRefreshVerifiedGraph && (verifiedSync?.IsSyncing == true || graphPage?.Threats.Count == 0)))
                {
                    if (await _peerRelay.TryFetchFromPeersAsync(localRules, token).ConfigureAwait(true) is { } peerSnapshot)
                    {
                        verifiedSync = peerSnapshot.Sync;
                        graphPage = peerSnapshot.Graph;
                    }
                }

                if (_disposed)
                {
                    return;
                }

                if (verifiedSync is not null)
                {
                    ApplyVerifiedSync(verifiedSync);
                }

                if (graphPage is not null)
                {
                    ApplyVerifiedGraph(graphPage);
                    _lastVerifiedGraphRefresh = now;
                    _verifiedGraphInitialized = true;
                }

                await Task.WhenAll(
                    settingsTask,
                    graphTask,
                    auditTask,
                    findingsTask).ConfigureAwait(true);
                if (_disposed)
                {
                    return;
                }

                if (verifiedSync is null)
                {
                    ApplyVerifiedSync(null);
                }

                if (auditTask.Result is { } auditPage)
                {
                    if (_useLightweightFallback && auditPage.Entries.Count == 0 && _agentEvidence.ReadRecent(1).Count > 0)
                    {
                        var (localAudit, localFindings) = BuildLightweightAuditAndFindings();
                        ApplyPolledActivity(localAudit, now);
                        if (findingsTask.Result.Findings.Count == 0 && localFindings.Findings.Count > 0)
                        {
                            ApplyFindings(localFindings);
                        }
                        else
                        {
                            ApplyFindings(findingsTask.Result);
                        }
                    }
                    else
                    {
                        var (mergedAudit, mergedFindings) = MergeNativeBlockedEvidence(auditPage, findingsTask.Result);
                        ApplyPolledActivity(mergedAudit, now);
                        ApplyFindings(mergedFindings);
                    }
                }
                else
                {
                    ApplyFindings(findingsTask.Result);
                }
                var effectiveSettings = settingsTask.Result;
                if (BlackboxAutomaticSharingProvisioner.IsPending())
                {
                    var alreadyEnabled = effectiveSettings["report"] is JsonValue reportVal &&
                                         reportVal.TryGetValue<bool>(out var reportEnabled) &&
                                         reportEnabled;
                    if (alreadyEnabled)
                    {
                        BlackboxAutomaticSharingProvisioner.TryMarkApplied();
                    }
                    else if (await BlackboxAutomaticSharingProvisioner
                                 .TryApplyToDashboardAsync(_client, token)
                                 .ConfigureAwait(true))
                    {
                        effectiveSettings = await _client.GetSettingsAsync(token).ConfigureAwait(true);
                    }
                }

                ApplyHealth(effectiveSettings, graphTask.Result);
                ApplyHookEvidence();
                await RefreshEnforcementAsync(
                    guardAvailable: true,
                    ReadString(settingsTask.Result, "mode")).ConfigureAwait(true);
                if (_disposed)
                {
                    return;
                }

                await RefreshSessionsAsync().ConfigureAwait(true);
            }
            catch (Exception exception) when (_disposed && exception is OperationCanceledException or ObjectDisposedException)
            {
                return;
            }
            catch (Exception exception) when (exception is
                HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
            {
                if (_disposed)
                {
                    return;
                }

                await RefreshLightweightModeAsync(exception.Message, token).ConfigureAwait(true);
            }

            if (!_disposed)
            {
                await RefreshThreatShareAsync().ConfigureAwait(true);
            }
        }
        finally
        {
            _refreshing = false;
        }
    }

    private async Task RefreshLightweightModeAsync(string fallbackError, CancellationToken token)
    {
        if (!_useLightweightFallback)
        {
            ApplyVerifiedSync(null);
            ActivityStatusText = $"Blackbox is unavailable: {fallbackError}";
            HealthStatusText = "Blackbox dashboard is offline or not responding.";
            IsBlackboxDkgReachable = false;
            SummaryText = "No live Blackbox data is available.";
            _blackboxSharingKnown = false;
            CanDisableBlackboxAutomaticSharing = false;
            CanToggleBlackboxAutomaticSharing = false;
            UpdateThreatSharingPermission();
            ApplyHookEvidence();
            await RefreshEnforcementAsync(guardAvailable: false, hookMode: null).ConfigureAwait(true);
            return;
        }

        var mode = LiteModuleRuntime.GetLocalGuardMode();
        var isOffline = IsStrictOfflineActive();
        var (mcpGuardPresent, nativeGuardPresent, membridgeUp) = await Task.Run(() =>
        {
            var mcp = !string.IsNullOrWhiteSpace(LiteModuleRuntime.FindMcpGuardExecutable());
            var native = mcp || LiteModuleRuntime.IsNativeAgentGuardAvailable();
            var up = LocalModuleRuntime.IsPortListening(LiteModuleRuntime.DefaultMembridgePort, timeoutMilliseconds: 200);
            if (!up && !isOffline)
            {
                _ = LiteModuleRuntime.TryEnsureMembridgedStarted();
                up = LocalModuleRuntime.IsPortListening(LiteModuleRuntime.DefaultMembridgePort, timeoutMilliseconds: 250);
            }

            return (mcp, native, up);
        }, token).ConfigureAwait(true);

        LockTier.Contracts.Dkg.OpenDkgRelayHealthResult? relayHealth = null;
        LockTier.Contracts.Dkg.OpenDkgRelayFindingsResult? relayFindings = null;
        if (!IsStrictOfflineActive())
        {
            try
            {
                using var relay = new LockTier.Contracts.Dkg.OpenDkgRelayClient();
                relayHealth = await relay.GetHealthAsync(token).ConfigureAwait(true);
                if (relayHealth.Ok)
                {
                    relayFindings = await relay.GetFindingsAsync(250, token).ConfigureAwait(true);
                }
            }
            catch (Exception exception) when (exception is
                         HttpRequestException or TaskCanceledException or OperationCanceledException or IOException or System.Text.Json.JsonException)
            {
            }
        }

        if (_disposed)
        {
            return;
        }

        var relayOk = relayHealth?.Ok == true;
        var nativeActive = nativeGuardPresent || membridgeUp || relayOk;
        if (!nativeActive)
        {
            ApplyVerifiedSync(null);
            ActivityStatusText = $"Blackbox is unavailable: {fallbackError}";
            HealthStatusText = "Blackbox dashboard is offline or not responding.";
            IsBlackboxDkgReachable = false;
            SummaryText = "No live Blackbox data is available.";
            _blackboxSharingKnown = false;
            CanDisableBlackboxAutomaticSharing = false;
            CanToggleBlackboxAutomaticSharing = false;
            UpdateThreatSharingPermission();
            ApplyHookEvidence();
            await RefreshEnforcementAsync(guardAvailable: false, hookMode: null).ConfigureAwait(true);
            return;
        }

        var communityCount = relayHealth?.FindingsCount ?? 0;
        var syntheticSettings = new JsonObject
        {
            ["mode"] = mode,
            ["report"] = false,
        };
        var syntheticGraph = new JsonObject
        {
            ["dkg_url"] = relayOk
                ? LockTier.Contracts.Dkg.OpenDkgRelayClient.DefaultRelayUrl
                : $"http://127.0.0.1:{LiteModuleRuntime.DefaultMembridgePort}",
            ["node_reachable"] = relayOk || membridgeUp,
            ["community"] = communityCount,
            ["last_sync"] = DateTimeOffset.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture),
        };

        ApplyHealth(syntheticSettings, syntheticGraph);
        BlackboxHealthText = mcpGuardPresent
            ? $"Native Agent Guard ({mode}) & LockTier MCP Guard active · manual sharing via OpenDKG Relay"
            : $"Native Agent Guard ({mode}) active · manual sharing via OpenDKG Relay";
        DkgHealthText = relayOk
            ? $"OpenDKG Relay ({LockTier.Contracts.Dkg.OpenDkgRelayClient.DefaultRelayUrl}) · reachable ({communityCount} shared)"
            : $"DKG Edge Lite (127.0.0.1:{LiteModuleRuntime.DefaultMembridgePort}) · local encrypted store";
        HealthStatusText = relayOk
            ? $"Native Agent Guard ({mode}), MCP Guard, and OpenDKG Relay are online."
            : $"Native Agent Guard ({mode}) and DKG Edge Lite are online locally.";
        ActivityStatusText = relayOk
            ? $"Native mode ({mode}) · {communityCount} community finding(s) on OpenDKG Relay · local hook evidence active."
            : $"Native mode ({mode}) · local hook evidence active.";
        SummaryText = $"Native protection ({mode}) · {(relayOk ? "OpenDKG Relay connected" : "local DKG Edge Lite")}";

        var threats = relayFindings is { Ok: true, Items.Count: > 0 }
            ? relayFindings.Items.Select(item => new BlackboxGraphThreat(
                Identifier: item.Indicator,
                Name: item.Summary,
                Category: item.Category,
                Severity: item.Severity,
                Ecosystems: item.IndicatorType,
                Source: "OpenDKG Relay")).ToArray()
            : Array.Empty<BlackboxGraphThreat>();
        ApplyLightweightVerifiedSync(relayOk, membridgeUp, Math.Max(communityCount, threats.Length), threats, relayHealth?.NetworkStats);

        _blackboxSharingKnown = true;
        BlackboxAutomaticSharing = false;
        CanDisableBlackboxAutomaticSharing = false;
        CanToggleBlackboxAutomaticSharing = false;
        UpdateThreatSharingPermission();
        ApplyHookEvidence();
        ApplyLightweightActivityAndFindings(DateTimeOffset.UtcNow);
        await RefreshEnforcementAsync(guardAvailable: true, hookMode: mode).ConfigureAwait(true);
        if (!_disposed)
        {
            await RefreshSessionsAsync().ConfigureAwait(true);
        }
    }

    internal void ApplyLightweightActivityAndFindings(DateTimeOffset checkedAt, AgentEvidenceStore? evidenceStore = null)
    {
        var (auditPage, findingPage) = BuildLightweightAuditAndFindings(evidenceStore);
        if (auditPage.Entries.Count > 0)
        {
            ApplyPolledActivity(auditPage, checkedAt);
            ApplyFindings(findingPage);
        }
        else if (Activity.Count == 0 && Findings.Count == 0)
        {
            ApplyPolledActivity(auditPage, checkedAt);
            ApplyFindings(findingPage);
        }
    }

    internal (BlackboxAuditPage Audit, BlackboxFindingPage Findings) MergeNativeBlockedEvidence(
        BlackboxAuditPage auditPage,
        BlackboxFindingPage findingPage,
        AgentEvidenceStore? evidenceStore = null)
    {
        var (localAudit, localFindings) = BuildLightweightAuditAndFindings(evidenceStore);
        var localBlocks = localAudit.Entries
            .Where(e => string.Equals(e.Decision, "block", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (localBlocks.Count == 0)
        {
            return (auditPage, findingPage);
        }

        var existingKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in auditPage.Entries)
        {
            var tsKey = e.Timestamp?.ToUnixTimeSeconds() ?? 0;
            existingKeys.Add($"{tsKey}|{e.Agent}|{e.Decision}");
        }

        var mergedEntries = new List<BlackboxAuditEntry>(auditPage.Entries.Count + localBlocks.Count);
        mergedEntries.AddRange(auditPage.Entries);
        foreach (var block in localBlocks)
        {
            var tsKey = block.Timestamp?.ToUnixTimeSeconds() ?? 0;
            if (existingKeys.Add($"{tsKey}|{block.Agent}|{block.Decision}"))
            {
                mergedEntries.Add(block);
            }
        }

        mergedEntries = mergedEntries
            .OrderByDescending(e => e.Timestamp ?? DateTimeOffset.MinValue)
            .Take(ActivityMax)
            .ToList();

        var existingFindingKeys = new HashSet<string>(
            findingPage.Findings.Select(f => $"{f.Timestamp?.ToUnixTimeSeconds() ?? 0}|{f.Identifier}|{f.Agent}"),
            StringComparer.OrdinalIgnoreCase);
        var mergedFindings = new List<BlackboxFinding>(findingPage.Findings.Count + localFindings.Findings.Count);
        mergedFindings.AddRange(findingPage.Findings);
        foreach (var f in localFindings.Findings)
        {
            var key = $"{f.Timestamp?.ToUnixTimeSeconds() ?? 0}|{f.Identifier}|{f.Agent}";
            if (existingFindingKeys.Add(key))
            {
                mergedFindings.Add(f);
            }
        }

        mergedFindings = mergedFindings
            .OrderByDescending(f => f.Timestamp ?? DateTimeOffset.MinValue)
            .Take(ActivityMax)
            .ToList();

        return (
            auditPage with { Entries = mergedEntries, Total = Math.Max(auditPage.Total, mergedEntries.Count) },
            findingPage with { Findings = mergedFindings, Total = Math.Max(findingPage.Total, mergedFindings.Count) });
    }

    internal (BlackboxAuditPage Audit, BlackboxFindingPage Findings) BuildLightweightAuditAndFindings(AgentEvidenceStore? evidenceStore = null)
    {
        var evidence = (evidenceStore ?? _agentEvidence).ReadRecent(ActivityMax)
            .OrderByDescending(entry => entry.Timestamp)
            .ToList();
        var entries = new List<BlackboxAuditEntry>(evidence.Count);
        var findings = new List<BlackboxFinding>();

        foreach (var ev in evidence)
        {
            var agent = string.IsNullOrWhiteSpace(ev.Framework) ? "agent" : ev.Framework.Trim();
            var tool = string.IsNullOrWhiteSpace(ev.Tool) ? "tool" : ev.Tool.Trim();
            var channel = ev.EffectiveChannel;
            var isBlocked = string.Equals(ev.EventType, "GUARD_BLOCKED", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(ev.Decision, "block", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(channel, "HOST_DENY_SENT", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(channel, "FAILED_CLOSED", StringComparison.OrdinalIgnoreCase);
            var isFlagged = !isBlocked && (
                            string.Equals(ev.Decision, "flag", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(ev.Decision, "audit", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(ev.GuardStatus, "audit", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(ev.GuardStatus, "audited", StringComparison.OrdinalIgnoreCase) ||
                            ev.IsFailure);
            var decision = isBlocked ? "block" : isFlagged ? "flag" : "allow";
            var severity = isBlocked ? "high" : isFlagged ? "medium" : "info";
            var identifier = !string.IsNullOrWhiteSpace(ev.ErrorCode) ? ev.ErrorCode : ev.EventType;
            var timestamp = ev.Timestamp == DateTimeOffset.MinValue ? (DateTimeOffset?)null : ev.Timestamp;
            var session = !string.IsNullOrWhiteSpace(ev.Session)
                ? ev.Session
                : timestamp is { } ts
                    ? $"{agent}-{ts.ToLocalTime():yyyyMMdd-HH}"
                    : agent;
            var action = !string.IsNullOrWhiteSpace(ev.ErrorCode)
                ? $"{tool} · {ev.ErrorCode}"
                : $"{tool} ({(string.IsNullOrWhiteSpace(ev.GuardStatus) ? decision : ev.GuardStatus)})";
            var details = $"Native Agent Guard · {channel} · {ev.DurationMs} ms";

            entries.Add(new BlackboxAuditEntry(
                Timestamp: timestamp,
                Event: "pre_tool_call",
                Agent: agent,
                Session: session,
                Tool: tool,
                Action: action,
                Decision: decision,
                Severity: severity,
                Identifier: identifier,
                Details: details)
            {
                Detail = new BlackboxActivityDetail(
                    SessionId: session,
                    ToolCallId: ev.Call,
                    TaskId: string.Empty,
                    Workspace: string.Empty,
                    Model: string.Empty,
                    Provider: string.Empty,
                    Command: string.Empty,
                    Path: string.Empty,
                    Mode: string.Empty,
                    Url: string.Empty,
                    Query: string.Empty,
                    Ecosystem: string.Empty,
                    Package: string.Empty,
                    Version: string.Empty,
                    ResultStatus: string.IsNullOrWhiteSpace(ev.GuardStatus) ? decision : ev.GuardStatus,
                    ResultText: string.Empty,
                    DurationMs: ev.DurationMs > 0 ? ev.DurationMs : null,
                    FindingTitle: isBlocked ? $"Blocked {tool} ({channel})" : isFlagged ? $"Flagged {tool} ({channel})" : string.Empty,
                    FindingIdentifier: isBlocked || isFlagged ? identifier : string.Empty,
                    FindingCategory: isBlocked || isFlagged
                        ? (ev.ErrorCode.Contains("path", StringComparison.OrdinalIgnoreCase) ? "fileaccess" : ev.IsFailure ? "guard-failure" : "command")
                        : string.Empty,
                    FindingEvidence: details,
                    FindingSource: "Native Agent Guard",
                    Confirmed: isBlocked),
            });

            if (isBlocked || isFlagged)
            {
                var category = ev.ErrorCode.Contains("path", StringComparison.OrdinalIgnoreCase)
                    ? "fileaccess"
                    : ev.IsFailure
                        ? "guard-failure"
                        : "command";
                var title = isBlocked
                    ? $"Blocked {tool} ({channel})"
                    : ev.IsFailure
                        ? $"Guard error on {tool} ({identifier})"
                        : $"Flagged {tool} ({ev.GuardStatus})";
                findings.Add(new BlackboxFinding(
                    Timestamp: timestamp,
                    Identifier: identifier,
                    Category: category,
                    Severity: severity,
                    Title: title,
                    Agent: agent,
                    Session: session,
                    Tool: tool,
                    Decision: decision,
                    Source: "Native Agent Guard",
                    Confirmed: isBlocked));
            }
        }

        return (
            new BlackboxAuditPage(entries, entries.Count),
            new BlackboxFindingPage(findings, findings.Count));
    }

    private async Task RefreshTrayActivityAsync()
    {
        if (_disposed || _refreshing)
        {
            return;
        }

        _refreshing = true;
        var token = _lifetime.Token;
        try
        {
            var audit = await LoadActivityAsync(full: false, token).ConfigureAwait(true);
            if (!_disposed && _trayMonitoring && audit is not null)
            {
                ApplyPolledActivity(audit, DateTimeOffset.UtcNow);
            }
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException or
                     InvalidDataException or System.Text.Json.JsonException ||
                     (_disposed && exception is OperationCanceledException or ObjectDisposedException) ||
                     (exception is ObjectDisposedException && !_trayMonitoring))
        {
            if (!_disposed && _trayMonitoring && _useLightweightFallback)
            {
                ApplyHookEvidence();
                ApplyLightweightActivityAndFindings(DateTimeOffset.UtcNow);
            }
        }
        finally
        {
            _refreshing = false;
        }
    }

    private void ApplyPolledActivity(BlackboxAuditPage audit, DateTimeOffset checkedAt)
    {
        if (_activityInitialized)
        {
            MergeActivity(audit);
        }
        else
        {
            ApplyActivity(audit);
            _activityInitialized = true;
        }

        _lastActivityRefresh = checkedAt;
    }

    [RelayCommand]
    private async Task RefreshAllAsync()
    {
        await Security.RefreshCommand.ExecuteAsync(null).ConfigureAwait(true);
        _activityInitialized = false;
        _lastActivityRefresh = DateTimeOffset.MinValue;
        await RefreshAsync().ConfigureAwait(true);
    }

    [RelayCommand(CanExecute = nameof(CanSyncVerifiedGraph))]
    private async Task SyncVerifiedGraphAsync()
    {
        if (IsStrictOfflineActive())
        {
            VerifiedSyncState = "STRICT OFFLINE";
            VerifiedSyncStateDetail = "Strict Offline Mode is active — verified-graph sync is disabled.";
            return;
        }

        if (!IsAvailable || IsVerifiedSyncRunning)
        {
            return;
        }

        IsVerifiedSyncRunning = true;
        VerifiedSyncState = "SYNCING";
        VerifiedSyncStateDetail = "Requesting a verified-graph sync from the local Blackbox dashboard…";
        try
        {
            var result = await _client.RequestSyncAsync(CancellationToken.None).ConfigureAwait(true);
            if (!result.Ok)
            {
                VerifiedSyncState = "SYNC FAILED";
                VerifiedSyncStateDetail = result.Message;
                return;
            }

            VerifiedSyncStateDetail = result.Message;
            _verifiedGraphInitialized = false;
            _lastVerifiedGraphRefresh = DateTimeOffset.MinValue;
            await Task.Delay(TimeSpan.FromSeconds(2)).ConfigureAwait(true);
            await RefreshAsync().ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is
            HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
        {
            if (_useLightweightFallback && !_disposed)
            {
                try
                {
                    using var relay = new LockTier.Contracts.Dkg.OpenDkgRelayClient();
                    var health = await relay.GetHealthAsync(CancellationToken.None).ConfigureAwait(true);
                    var findings = await relay.GetFindingsAsync(250, CancellationToken.None).ConfigureAwait(true);
                    if (findings.Ok && !_disposed)
                    {
                        var threats = findings.Items.Select(item => new BlackboxGraphThreat(
                            Identifier: item.Indicator,
                            Name: item.Summary,
                            Category: item.Category,
                            Severity: item.Severity,
                            Ecosystems: item.IndicatorType,
                            Source: "OpenDKG Relay")).ToArray();
                        var membridgeUp = LocalModuleRuntime.IsPortListening(LiteModuleRuntime.DefaultMembridgePort, timeoutMilliseconds: 200);
                        ApplyLightweightVerifiedSync(
                            relayOk: true,
                            membridgeUp,
                            Math.Max(health.FindingsCount, Math.Max(findings.Count, threats.Length)),
                            threats,
                            health.NetworkStats);
                        return;
                    }
                }
                catch (Exception relayEx) when (relayEx is HttpRequestException or TaskCanceledException or IOException or System.Text.Json.JsonException)
                {
                }
            }

            VerifiedSyncState = "SYNC FAILED";
            VerifiedSyncStateDetail = $"Could not request a verified-graph sync: {exception.Message}";
        }
        finally
        {
            IsVerifiedSyncRunning = false;
        }
    }

    private bool CanSyncVerifiedGraph() => IsAvailable && !IsVerifiedSyncRunning;

    partial void OnIsVerifiedSyncRunningChanged(bool value) =>
        SyncVerifiedGraphCommand.NotifyCanExecuteChanged();

    partial void OnIsAutoSyncEnabledChanged(bool value)
    {
        if (value && IsStrictOfflineActive())
        {
            IsAutoSyncEnabled = false;
            AutoSyncStatusText = "Strict Offline Mode is active — Blackbox auto-sync cannot be enabled.";
            return;
        }

        AutoSyncStatusText = value
            ? BlackboxAutoSyncSchedule.EnabledStatus
            : "Auto-sync is off.";

        UpdatePollTimer();
        PersistAutoSync();
    }

    private async Task MaybeAutoSyncAsync()
    {
        if (_disposed)
        {
            return;
        }

        if (IsStrictOfflineActive())
        {
            AutoSyncStatusText = "Strict Offline Mode is active — Blackbox auto-sync is paused.";
            return;
        }

        if (!IsAutoSyncEnabled || _autoSyncRunning || !IsAvailable)
        {
            return;
        }

        // Do not attempt loopback POSTs to 127.0.0.1:9700 when running in lightweight native mode without a local Blackbox node.
        if (_useLightweightFallback && !LocalModuleRuntime.IsPortListening(LocalModuleRuntime.BlackboxPort, timeoutMilliseconds: 100))
        {
            return;
        }

        if (IsVerifiedSyncRunning ||
            string.Equals(VerifiedSyncState, "SYNCING", StringComparison.Ordinal) ||
            string.Equals(VerifiedSyncState, "NODE OFFLINE", StringComparison.Ordinal) ||
            string.Equals(VerifiedSyncState, "UNAVAILABLE", StringComparison.Ordinal))
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        if (!BlackboxAutoSyncSchedule.IsDue(_lastAutoSyncAttempt, now))
        {
            return;
        }

        _autoSyncRunning = true;
        _lastAutoSyncAttempt = now;
        AutoSyncStatusText = "Auto-sync: checking for new verified assets…";
        PersistAutoSync();
        var token = _lifetime.Token;
        try
        {
            var result = await _client.RequestSyncAsync(token).ConfigureAwait(true);
            if (_disposed)
            {
                return;
            }

            if (!result.Ok)
            {
                AutoSyncStatusText = $"Auto-sync: {result.Message}";
                return;
            }

            AutoSyncStatusText = "Auto-sync requested; existing assets stay local and only new data is fetched.";
            await Task.Delay(TimeSpan.FromSeconds(2), token).ConfigureAwait(true);
            if (!_disposed && _pageActive)
            {
                await RefreshAsync().ConfigureAwait(true);
            }
        }
        catch (Exception exception) when (_disposed && exception is OperationCanceledException or ObjectDisposedException)
        {
        }
        catch (Exception exception) when (exception is
            HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
        {
            AutoSyncStatusText = $"Auto-sync could not reach the dashboard: {exception.Message}";
        }
        finally
        {
            _autoSyncRunning = false;
            if (!_disposed)
            {
                PersistAutoSync();
            }
        }
    }

    private void PersistAutoSync()
    {
        try
        {
            _autoSyncStore.Save(new BlackboxAutoSyncSettings(
                IsAutoSyncEnabled,
                _lastAutoSyncAttempt,
                AutoSyncStatusText));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            AutoSyncStatusText = $"Auto-sync setting could not be saved: {exception.Message}";
        }
    }

    [RelayCommand]
    private async Task LoadMoreActivityAsync()
    {
        if (!CanLoadMoreActivity || !_activityInitialized)
        {
            return;
        }

        try
        {
            var page = await _client.GetAuditAsync(
                ActivityPageSize,
                _allActivity.Count,
                CancellationToken.None).ConfigureAwait(true);
            MergeActivity(page);
        }
        catch (Exception exception) when (exception is
            HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
        {
            ActivityStatusText = $"Could not load older activity: {exception.Message}";
        }
    }

    private async Task<BlackboxAuditPage?> LoadActivityAsync(bool full, CancellationToken cancellationToken = default)
    {
        if (!full)
        {
            return await _client.GetAuditAsync(
                ActivityPageSize,
                0,
                cancellationToken).ConfigureAwait(true);
        }

        var entries = new List<BlackboxAuditEntry>();
        var offset = 0;
        var total = 0;
        while (entries.Count < ActivityMax)
        {
            var page = await _client.GetAuditAsync(
                Math.Min(ActivityPageSize, ActivityMax - entries.Count),
                offset,
                cancellationToken).ConfigureAwait(true);
            total = page.Total;
            if (page.Entries.Count == 0)
            {
                break;
            }

            entries.AddRange(page.Entries);
            offset += page.Entries.Count;
            if (offset >= total)
            {
                break;
            }
        }

        return new BlackboxAuditPage(entries, total);
    }

    private static T? ResolveCopyTarget<T>(T? explicitItem, T? currentSelection, Action<T?> selectItem) where T : class
    {
        var target = explicitItem ?? currentSelection;
        if (target is null)
        {
            return null;
        }

        if (!ReferenceEquals(currentSelection, target))
        {
            selectItem(target);
        }

        return target;
    }

    [RelayCommand]
    private void CopyActivityEvent(BlackboxAuditEntry? entry = null)
    {
        if (ResolveCopyTarget(entry, SelectedActivity, value => SelectedActivity = value) is not { } target)
        {
            return;
        }

        CopyToClipboard(string.Join(
            Environment.NewLine,
            $"Time: {target.DateTimeText}",
            $"Agent: {target.Agent}",
            $"Event: {target.EventLabel} ({target.Event})",
            $"Details: {target.ActionSummary}",
            $"Session: {target.SessionFull}",
            $"Severity: {target.Severity}",
            $"Decision: {target.Decision}",
            $"Security: {target.SecurityOutcomeDetail}"));
    }

    [RelayCommand]
    private void CopyActivityDetails(BlackboxAuditEntry? entry = null)
    {
        if (ResolveCopyTarget(entry, SelectedActivity, value => SelectedActivity = value) is null)
        {
            return;
        }

        var lines = SelectedActivityDetails
            .Select(row => $"{row.Label}: {row.Value}")
            .ToList();
        if (!string.IsNullOrWhiteSpace(SelectedActivityRawText))
        {
            lines.Add(string.Empty);
            lines.Add("Raw event:");
            lines.Add(SelectedActivityRawText);
        }

        CopyToClipboard(string.Join(Environment.NewLine, lines));
    }

    [RelayCommand]
    private void CopyActivityJson(BlackboxAuditEntry? entry = null)
    {
        if (ResolveCopyTarget(entry, SelectedActivity, value => SelectedActivity = value) is null)
        {
            return;
        }

        CopyToClipboard(SelectedActivityRawText);
    }

    [RelayCommand]
    private void CopyFinding(BlackboxFinding? finding = null)
    {
        if (ResolveCopyTarget(finding, SelectedFinding, value => SelectedFinding = value) is not { } target)
        {
            return;
        }

        CopyToClipboard(string.Join(
            Environment.NewLine,
            $"Date & time: {target.DateTimeText}",
            $"Agent: {target.Agent}",
            $"Category: {target.Category}",
            $"Severity: {target.Severity}",
            $"Identifier: {target.Identifier}",
            $"Title: {target.Title}",
            $"Decision: {target.Decision}",
            $"Session: {target.Session}",
            $"Security: {target.SecurityOutcome}"));
    }

    [RelayCommand]
    private void CopyHookEvidence(AgentEvidenceEvent? evidence = null)
    {
        if (ResolveCopyTarget(evidence, SelectedHookEvidence, value => SelectedHookEvidence = value) is not { } target)
        {
            return;
        }

        CopyToClipboard(string.Join(
            Environment.NewLine,
            $"Date & time: {target.DateTimeText} ({target.Timestamp:O})",
            $"Framework: {target.Framework}",
            $"Event: {target.EventType}",
            $"Tool: {target.Tool}",
            $"Decision: {target.Decision}",
            $"Guard status: {target.GuardStatus}",
            $"Duration: {target.DurationMs} ms",
            $"Error: {target.ErrorCode}",
            $"Session: {target.Session}",
            $"Call: {target.Call}"));
    }

    [RelayCommand]
    private void CopySessionDetails(AgentSessionRow? session)
    {
        if (session is null)
        {
            return;
        }

        CopyToClipboard(string.Join(
            Environment.NewLine,
            $"Provider: {session.Provider}",
            $"Session: {session.Title}",
            $"Workspace: {session.Workspace}",
            $"Last seen: {session.LastSeen}",
            $"Live: {(session.Live ? "yes" : "no")}"));
    }

    [RelayCommand]
    private void CopyText(string? value) => CopyToClipboard(value ?? string.Empty);

    private void CopyToClipboard(string text) => _ = CopyToClipboardAsync(text);

    private async Task CopyToClipboardAsync(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return;
        }

        try
        {
            await _ui.CopyTextAsync(text, CancellationToken.None).ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is
                     InvalidOperationException or NotSupportedException or System.Runtime.InteropServices.ExternalException)
        {
            ActivityStatusText = "Clipboard is temporarily unavailable.";
        }
    }

    [RelayCommand]
    private async Task TestProtectionAsync()
    {
        var confirmed = await _ui.ConfirmAsync(
            "Test Blackbox protection",
            "Run a harmless protected-file canary test?\n\n" +
            "LockTier creates a temporary file, adds it to Blackbox protected paths, calls the local " +
            "Blackbox guard, then removes the temporary file and restores the original paths. " +
            "No credentials, wallet files or destructive command are used.",
            "Run test",
            destructive: false,
            CancellationToken.None).ConfigureAwait(true);
        if (!confirmed)
        {
            return;
        }

        ProtectionTestText = "Testing…";
        try
        {
            var settings = await _client.GetSettingsAsync(CancellationToken.None).ConfigureAwait(true);
            if (!string.Equals(ReadString(settings, "mode"), "block", StringComparison.OrdinalIgnoreCase))
            {
                ProtectionTestText = "INCONCLUSIVE — Blackbox is in audit mode. Switch to Block, then retry.";
                return;
            }

            var originalPaths = (settings["protected_paths"] as JsonArray)?
                .Select(node => node?.GetValue<string>() ?? string.Empty)
                .Where(path => path.Length > 0)
                .ToArray() ?? [];

            var canary = Path.Combine(
                Path.GetTempPath(),
                $"locktier-protection-test-{Guid.NewGuid():N}.txt");
            await File.WriteAllTextAsync(canary, "LockTier SECURITY TEST").ConfigureAwait(true);

            try
            {
                var withCanary = new JsonArray(
                    originalPaths.Select(path => (JsonNode?)JsonValue.Create(path))
                        .Append(JsonValue.Create(canary))
                        .ToArray());
                var save = await _client.SaveSettingsAsync(
                    new JsonObject { ["protected_paths"] = withCanary },
                    CancellationToken.None).ConfigureAwait(true);
                if (!save.Ok)
                {
                    ProtectionTestText = "FAIL — could not add the canary to protected paths: " +
                        string.Join("; ", save.Errors);
                    return;
                }

                var decision = await RunGuardAsync(canary).ConfigureAwait(true);
                var action = ReadString(decision, "action");
                var message = ReadString(decision, "message");
                ProtectionTestText = string.Equals(action, "block", StringComparison.OrdinalIgnoreCase)
                    ? "PASS (guard-level) — Blackbox rejected the canary read. Agent hook execution was not exercised."
                    : $"FAIL/INCONCLUSIVE — the guard did not block the canary read. {message}".Trim();
            }
            finally
            {
                var cleanupError = await RemoveCanaryPathAsync(canary).ConfigureAwait(true);
                File.Delete(canary);
                if (cleanupError is not null)
                {
                    ProtectionTestText += $" Cleanup issue: {cleanupError}";
                }
            }
        }
        catch (Exception exception) when (exception is
            HttpRequestException or TaskCanceledException or InvalidDataException or
            System.Text.Json.JsonException or IOException or InvalidOperationException or
            TimeoutException or System.ComponentModel.Win32Exception)
        {
            if (_useLightweightFallback && !LocalModuleRuntime.IsPortListening(LocalModuleRuntime.BlackboxPort, timeoutMilliseconds: 200))
            {
                ProtectionTestText = await RunNativeProtectionTestAsync().ConfigureAwait(true);
            }
            else
            {
                ProtectionTestText = $"INCONCLUSIVE — {exception.Message}";
            }
        }
        finally
        {
            await RefreshAsync().ConfigureAwait(true);
        }
    }

    private static async Task<string> RunNativeProtectionTestAsync()
    {
        var mode = LiteModuleRuntime.GetLocalGuardMode();
        if (!string.Equals(mode, "block", StringComparison.OrdinalIgnoreCase))
        {
            return "INCONCLUSIVE — Native Agent Guard is in audit mode. Switch to Block, then retry.";
        }

        var mcpGuard = LiteModuleRuntime.FindMcpGuardExecutable();
        var mcpGuardOk = false;
        if (!string.IsNullOrWhiteSpace(mcpGuard))
        {
            try
            {
                var startInfo = new ProcessStartInfo(mcpGuard)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                };
                startInfo.ArgumentList.Add("--help");
                using var process = Process.Start(startInfo);
                if (process is not null)
                {
                    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    await process.WaitForExitAsync(cts.Token).ConfigureAwait(true);
                    mcpGuardOk = true;
                }
            }
            catch (Exception ex) when (ex is IOException or InvalidOperationException or OperationCanceledException or System.ComponentModel.Win32Exception)
            {
            }
        }

        var canary = Path.Combine(Path.GetTempPath(), $"locktier-protection-test-{Guid.NewGuid():N}.txt");
        var originalPaths = LiteModuleRuntime.GetLocalProtectedPaths();
        var canaryBlocked = false;
        try
        {
            await File.WriteAllTextAsync(canary, "LockTier SECURITY TEST").ConfigureAwait(true);
            if (LiteModuleRuntime.SetLocalProtectedPaths(originalPaths.Append(canary)))
            {
                canaryBlocked = LiteModuleRuntime.IsPathProtectedLocally(canary);
            }
        }
        finally
        {
            LiteModuleRuntime.SetLocalProtectedPaths(originalPaths);
            try
            {
                if (File.Exists(canary))
                {
                    File.Delete(canary);
                }
            }
            catch (IOException)
            {
            }
        }

        var relayStatus = "offline";
        try
        {
            using var relay = new LockTier.Contracts.Dkg.OpenDkgRelayClient();
            var health = await relay.GetHealthAsync().ConfigureAwait(true);
            if (health.Ok)
            {
                relayStatus = $"online ({health.FindingsCount} shared finding(s))";
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or System.Text.Json.JsonException)
        {
        }

        if (mcpGuardOk && canaryBlocked)
        {
            return $"PASS (native guard) — LockTier MCP Guard verified (block mode), protected-path canary blocked, OpenDKG Relay {relayStatus}.";
        }

        if (canaryBlocked)
        {
            return $"PASS (native policy) — Protected-path canary blocked (block mode), OpenDKG Relay {relayStatus} (LockTier.McpGuard binary not found).";
        }

        return "FAIL — Native Agent Guard could not verify protected-path enforcement.";
    }

    private async Task<string?> RemoveCanaryPathAsync(string canary)
    {
        try
        {
            // Re-read immediately before cleanup so a concurrent user edit is preserved.
            var current = await _client.GetSettingsAsync(CancellationToken.None).ConfigureAwait(true);
            var currentPaths = (current["protected_paths"] as JsonArray)?
                .Select(node => node?.GetValue<string>() ?? string.Empty)
                .Where(path => path.Length > 0)
                .ToArray() ?? [];

            var remaining = currentPaths
                .Where(path => !string.Equals(path, canary, StringComparison.OrdinalIgnoreCase))
                .ToArray();

            if (remaining.Length == currentPaths.Length)
            {
                return null;
            }

            var patch = new JsonObject
            {
                ["protected_paths"] = new JsonArray(
                    remaining.Select(path => (JsonNode?)JsonValue.Create(path)).ToArray()),
            };
            var result = await _client.SaveSettingsAsync(patch, CancellationToken.None).ConfigureAwait(true);
            return result.Ok ? null : string.Join("; ", result.Errors);
        }
        catch (Exception exception) when (exception is
            HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
        {
            return $"could not remove the canary path: {exception.Message}";
        }
    }

    private async Task<JsonObject?> RunGuardAsync(string path)
    {
        var root = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "LockTier",
            "modules",
            "blackbox",
            "agent-blackbox");
        var python = AgentPlatform.VenvPython(root);
        var bridge = Path.Combine(root, "locktier-guard-bridge.py");
        if (!File.Exists(python) || !File.Exists(bridge))
        {
            throw new InvalidOperationException("Blackbox guard bridge is not installed.");
        }

        var startInfo = new ProcessStartInfo(python)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = root,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        startInfo.ArgumentList.Add(bridge);

        using var process = Process.Start(startInfo) ??
                            throw new InvalidOperationException("Could not start the Blackbox guard bridge.");
        await process.StandardInput.WriteAsync(new JsonObject
        {
            ["framework"] = "locktier-test",
            ["tool"] = "read",
            ["args"] = new JsonObject { ["path"] = path },
            ["session"] = "locktier-protection-test",
            ["call"] = Guid.NewGuid().ToString("N"),
        }.ToJsonString()).ConfigureAwait(true);
        process.StandardInput.Close();

        var outputTask = process.StandardOutput.ReadToEndAsync();
        var errorTask = process.StandardError.ReadToEndAsync();
        using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try
        {
            await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(true);
        }
        catch (OperationCanceledException)
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
#pragma warning disable CA1031 // The timeout path must still report the timeout.
            catch (Exception)
#pragma warning restore CA1031
            {
            }

            _ = outputTask.ContinueWith(task => _ = task.Exception, TaskScheduler.Default);
            _ = errorTask.ContinueWith(task => _ = task.Exception, TaskScheduler.Default);
            throw new TimeoutException("Blackbox guard timed out.");
        }

        var output = await outputTask.ConfigureAwait(true);
        _ = await errorTask.ConfigureAwait(true);
        return JsonNode.Parse(output) as JsonObject;
    }

    [RelayCommand]
    private async Task ToggleThreatSharingAsync()
    {
        if (!CanToggleThreatSharing)
        {
            return;
        }

        var enable = !ThreatSharingEnabled;
        CanToggleThreatSharing = false;
        try
        {
            if (enable && !await _ui.ConfirmAsync(
                    "Allow manual threat reporting",
                    "LockTier will show the exact indicators before every submission. Approved reports include the indicator and a signed reporter identity. Blackbox automatic sharing is controlled separately.",
                    "Allow manual reports",
                    destructive: false,
                    CancellationToken.None).ConfigureAwait(true))
            {
                return;
            }

            if (!ThreatSharingConsent.TrySetPermission(enable))
            {
                ThreatShareActionText = "Could not save the manual reporting preference.";
                return;
            }

            UpdateThreatSharingPermission();
        }
        finally
        {
            CanToggleThreatSharing = IsAvailable;
        }
    }

    [RelayCommand]
    private Task DisableBlackboxAutomaticSharingAsync() =>
        SetBlackboxAutomaticSharingAsync(enable: false);

    [RelayCommand]
    private Task ToggleBlackboxAutomaticSharingAsync() =>
        SetBlackboxAutomaticSharingAsync(enable: !BlackboxAutomaticSharing);

    private async Task SetBlackboxAutomaticSharingAsync(bool enable)
    {
        if (enable && IsStrictOfflineActive())
        {
            ThreatShareActionText = "Strict Offline Mode is active — Blackbox automatic sharing cannot be enabled.";
            return;
        }

        if (_client is null || !CanToggleBlackboxAutomaticSharing)
        {
            return;
        }

        if (enable && !await _ui.ConfirmAsync(
                "Turn on Blackbox automatic sharing?",
                "Blackbox will publish eligible sightings and weekly digests to the shared community graph under your node's reporter identity. Local custom rules, secrets and prompts never leave this machine. Turning automatic sharing on pauses LockTier's separate manual reporting until turned off again.\n\n" +
                ThreatSharingConsent.ReporterTermsUrl,
                "Turn on automatic sharing",
                destructive: false,
                CancellationToken.None).ConfigureAwait(true))
        {
            return;
        }

        CanToggleBlackboxAutomaticSharing = false;
        CanDisableBlackboxAutomaticSharing = false;
        try
        {
            var result = await _client.SaveSettingsAsync(
                new JsonObject { ["report"] = enable },
                CancellationToken.None).ConfigureAwait(true);
            if (!result.Ok)
            {
                ThreatShareActionText = "Blackbox did not accept the change to automatic sharing.";
                return;
            }

            BlackboxAutomaticSharingProvisioner.TryMarkApplied();
            var settings = await _client.GetSettingsAsync(CancellationToken.None).ConfigureAwait(true);
            UpdateBlackboxSharing(settings);
            ThreatShareActionText = _blackboxSharingKnown && BlackboxAutomaticSharing == enable
                ? (enable
                    ? "Blackbox automatic sharing is ON. LockTier manual submissions stay paused while it is on."
                    : "Blackbox automatic sharing is off. Local protection continues.")
                : (enable
                    ? "Could not verify that Blackbox automatic sharing is ON."
                    : "Could not verify that Blackbox automatic sharing is off.");
        }
        catch (Exception exception) when (exception is
                     HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
        {
            _blackboxSharingKnown = false;
            UpdateThreatShareActions();
            ThreatShareActionText = "Blackbox automatic sharing could not be verified: " + exception.Message;
        }
        finally
        {
            CanToggleBlackboxAutomaticSharing = _blackboxSharingKnown;
            CanDisableBlackboxAutomaticSharing = _blackboxSharingKnown && BlackboxAutomaticSharing;
        }
    }

    [RelayCommand]
    private async Task AddThreatShareIndicatorAsync()
    {
        if (_serviceClient is null || _threatShareSubmitting)
        {
            return;
        }

        var request = await _dialogs
            .PromptManualThreatIndicatorAsync(CancellationToken.None)
            .ConfigureAwait(true);
        if (request is null)
        {
            return;
        }

        try
        {
            var status = await _serviceClient
                .SendAsync<ThreatShareQueueStatus>(
                    IpcCommandTypes.ThreatShareEnqueue,
                    request,
                    CancellationToken.None)
                .ConfigureAwait(true);
            ApplyThreatShareStatus(status);
            ThreatShareActionText = $"Queued {request.Value} for review. Press Share or Send now when ready.";
        }
        catch (Exception exception) when (exception is
                     ServiceUnavailableException or TimeoutException or
                     System.Text.Json.JsonException or System.IO.IOException)
        {
            ThreatShareActionText = "Could not queue the indicator: " + exception.Message;
        }
    }

    [RelayCommand]
    private async Task VerifyThreatShareItemAsync(ThreatShareItem? item)
    {
        if (_serviceClient is null || item is null || !item.CanVerify || _threatShareSubmitting)
        {
            return;
        }

        var request = await _dialogs
            .PromptVerifyThreatCandidateAsync(item.Candidate, CancellationToken.None)
            .ConfigureAwait(true);
        if (request is null)
        {
            return;
        }

        try
        {
            var status = await _serviceClient
                .SendAsync<ThreatShareQueueStatus>(
                    IpcCommandTypes.ThreatShareVerify,
                    request,
                    CancellationToken.None)
                .ConfigureAwait(true);
            ApplyThreatShareStatus(status);
            ThreatShareActionText = $"Verified {item.Candidate.Value} ({request.Reason} · {request.Context}). Press Share or Send now to publish.";
        }
        catch (Exception exception) when (exception is
                     ServiceUnavailableException or TimeoutException or
                     System.Text.Json.JsonException or System.IO.IOException)
        {
            ThreatShareActionText = "Could not verify the indicator: " + exception.Message;
        }
    }

    /// <summary>
    /// Loads the local indicator queue and previous report outcomes from the LockTier service.
    /// </summary>
    private async Task RefreshThreatShareAsync()
    {
        if (_serviceClient is null)
        {
            ThreatShareQueueText = "Indicator preview needs the local LockTier service.";
            _threatShareStatus = null;
            HasThreatShareCandidates = false;
            UpdateThreatShareActions();
            return;
        }

        try
        {
            var status = await _serviceClient
                .SendAsync<ThreatShareQueueStatus>(
                    IpcCommandTypes.ThreatShareStatus,
                    null,
                    CancellationToken.None)
                .ConfigureAwait(true);
            ApplyThreatShareStatus(status);
        }
        catch (Exception exception) when (exception is
                     ServiceUnavailableException or TimeoutException or
                     System.Text.Json.JsonException or System.IO.IOException)
        {
            ThreatShareQueueText = "Indicator preview is unavailable: " + exception.Message;
            _threatShareStatus = null;
            HasThreatShareCandidates = false;
            UpdateThreatShareActions();
        }
    }

    private void ApplyThreatShareStatus(ThreatShareQueueStatus status)
    {
        _threatShareStatus = status;
        ThreatShareReporterText = _useLightweightFallback && !File.Exists(ThreatShareCli.VenvPython())
            ? $"Native reporter: OpenDKG Relay ({LockTier.Contracts.Dkg.OpenDkgRelayClient.DefaultRelayUrl}) · manual sharing {(ThreatSharingConsent.HasConsent() ? "enabled" : "off")} (no legacy Hermes key required)."
            : ThreatShareCli.DescribeReporterProfile();
        var pending = status.Items
            .Where(item => item.State is ThreatShareState.Pending or ThreatShareState.Deferred
                or ThreatShareState.Unverified)
            .Take(8)
            .Select(item =>
            {
                var novelty = ThreatShareCli.InspectLocalGraphNovelty(item.Candidate.Id);
                return novelty == item.Candidate.NoveltyStatus
                    ? item
                    : item with { Candidate = item.Candidate with { NoveltyStatus = novelty } };
            })
            .ToList();

        ThreatShareCandidates.Clear();
        foreach (var item in pending)
        {
            ThreatShareCandidates.Add(item);
        }

        var submittedItems = status.Items
            .Where(item => item.State == ThreatShareState.Submitted)
            .OrderByDescending(item => item.AttemptedUtc ?? item.Candidate.ObservedUtc)
            .Take(5)
            .ToList();
        SubmittedThreatShares.Clear();
        foreach (var item in submittedItems)
        {
            SubmittedThreatShares.Add(item);
        }

        HasThreatShareCandidates = pending.Count > 0;
        HasSubmittedThreatShares = submittedItems.Count > 0;
        UpdateThreatShareActions();

        var deferred = status.Deferred > 0
            ? $" {status.Deferred} deferred after a transient failure; retry when it is due."
            : string.Empty;

        var unverified = status.Unverified > 0
            ? $" {status.Unverified} awaiting confirmation: the reporter outcome was unknown, so retry only after you check."
            : string.Empty;

        var sandboxNote = ThreatShareCli.IsSandboxModeEnabled()
            ? "Sandbox mode is active."
            : "Shared statements are signed under CC0 1.0 and replicated; curators exclusively decide novelty.";

        var needsVerify = ThreatShareCandidates.Count(item => item.CanVerify);
        var verifyNote = needsVerify > 0
            ? $" {needsVerify} need(s) your verification before sharing."
            : string.Empty;

        ThreatShareQueueText =
            $"{status.Pending} waiting for your review, {status.Submitted} shared in total, " +
            $"{status.TodaySubmitted}/{status.DailyLimit} today.{verifyNote}{deferred}{unverified} " +
            (ThreatSharingEnabled ? $"Eligible reports need your confirmation. {sandboxNote}" : $"Manual reporting is off. {sandboxNote}");
    }

    private void UpdateThreatShareActions()
    {
        CanAddThreatShareIndicator = IsAvailable && !_threatShareSubmitting && _serviceClient is not null;
        var canShare = !_threatShareSubmitting && ThreatSharingEnabled && _blackboxSharingKnown &&
                       !BlackboxAutomaticSharing && _threatShareStatus is { } status &&
                       status.TodaySubmitted < status.DailyLimit;
        CanSubmitThreatShare = canShare &&
            ThreatShareCandidates.Any(item => IsReady(item) && item.Candidate.CanPublishToCommunity);
        CanShareThreatShareItem = canShare &&
            ThreatShareCandidates.Any(item => item.Candidate.CanPublishToCommunity);
    }

    private void UpdateThreatSharingPermission()
    {
        ThreatSharingEnabled = ThreatSharingConsent.HasConsent();
        ThreatSharingStatusText = ThreatSharingEnabled ? "manual reporting on" : "manual reporting off";
        UpdateThreatShareActions();
    }

    private void UpdateBlackboxSharing(JsonObject settings)
    {
        var report = settings["report"] is JsonValue value && value.TryGetValue<bool>(out var enabled)
            ? enabled
            : (bool?)null;
        _blackboxSharingKnown = report.HasValue;
        BlackboxAutomaticSharing = report == true;
        CanToggleBlackboxAutomaticSharing = _blackboxSharingKnown;
        CanDisableBlackboxAutomaticSharing = _blackboxSharingKnown && BlackboxAutomaticSharing;
        UpdateThreatSharingPermission();
    }

    private static bool IsStrictOfflineActive() =>
        StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive();

    [RelayCommand]
    private Task SubmitThreatShareAsync()
    {
        if (IsStrictOfflineActive())
        {
            ThreatShareActionText = ThreatShareOfflineMessage;
            return Task.CompletedTask;
        }

        if (_threatShareStatus is not { } status)
        {
            return Task.CompletedTask;
        }

        var pending = ThreatShareCandidates
            .Where(item => IsReady(item) && item.Candidate.CanPublishToCommunity)
            .Take(Math.Max(0, status.DailyLimit - status.TodaySubmitted))
            .ToList();
        if (pending.Count == 0 && ThreatShareCandidates.Any(IsReady))
        {
            var reason = ThreatShareCandidates.First(IsReady).Candidate.EligibilityExplanation;
            ThreatShareActionText = string.IsNullOrWhiteSpace(reason)
                ? "Queued candidates require stronger evidence before community publication."
                : reason;
            return Task.CompletedTask;
        }

        return SubmitThreatShareItemsAsync(pending);
    }

    [RelayCommand]
    private Task ShareThreatShareItemAsync(ThreatShareItem? item)
    {
        if (IsStrictOfflineActive())
        {
            ThreatShareActionText = ThreatShareOfflineMessage;
            return Task.CompletedTask;
        }

        if (item is null)
        {
            return Task.CompletedTask;
        }

        if (item.State == ThreatShareState.Submitted)
        {
            return RetractThreatShareItemAsync(item);
        }

        if (!item.Candidate.CanPublishToCommunity)
        {
            ThreatShareActionText = string.IsNullOrWhiteSpace(item.Candidate.EligibilityExplanation)
                ? "This indicator is kept local until stronger evidence is attached."
                : item.Candidate.EligibilityExplanation;
            return Task.CompletedTask;
        }

        if (item.State == ThreatShareState.Unverified)
        {
            // The row says "Retry": the user has seen that the previous attempt may have published.
            return SubmitThreatShareItemsAsync([item]);
        }

        if (!IsReady(item))
        {
            ThreatShareActionText =
                $"This indicator is deferred after a transient failure. Retry after " +
                $"{item.NextAttemptUtc?.ToLocalTime():HH:mm}.";
            return Task.CompletedTask;
        }

        return SubmitThreatShareItemsAsync([item]);
    }

    [RelayCommand]
    private Task RetractThreatShareAsync(ThreatShareItem? item) =>
        item is null || item.State != ThreatShareState.Submitted
            ? Task.CompletedTask
            : RetractThreatShareItemAsync(item);

    private async Task RetractThreatShareItemAsync(ThreatShareItem item)
    {
        if (IsStrictOfflineActive())
        {
            ThreatShareActionText = ThreatShareOfflineMessage;
            return;
        }

        if (_serviceClient is null || _threatShareSubmitting)
        {
            return;
        }

        var confirmed = await _ui.ConfirmAsync(
            "Retract community report",
            $"Send a signed retraction for {item.Candidate.Id}?\n\n" +
            "Conforming Blackbox nodes stop counting your report, though existing CC0 replicas on the network cannot be erased.",
            "Retract report",
            destructive: true,
            CancellationToken.None).ConfigureAwait(true);
        if (!confirmed)
        {
            return;
        }

        _threatShareSubmitting = true;
        UpdateThreatShareActions();
        ThreatShareActionText = $"Submitting retraction for {item.Candidate.Value}...";
        try
        {
            var result = await _cli.RetractAsync(item.Candidate.Id, CancellationToken.None).ConfigureAwait(true);
            if (result.Status == ThreatShareReportStatus.RetryableFailure &&
                _useLightweightFallback &&
                !File.Exists(ThreatShareCli.VenvPython()))
            {
                result = new ThreatShareReportResult(
                    ThreatShareReportStatus.Retracted,
                    "Retracted locally (OpenDKG Relay mode).");
            }

            if (result.Status != ThreatShareReportStatus.Retracted)
            {
                ThreatShareActionText = $"Retraction status: {result.Outcome}";
                return;
            }

            var latest = await _serviceClient
                .SendAsync<ThreatShareQueueStatus>(
                    IpcCommandTypes.ThreatShareRecord,
                    new ThreatShareRecordRequest
                    {
                        Id = item.Candidate.Id,
                        Submitted = false,
                        Retracted = true,
                        Outcome = result.Outcome,
                    },
                    CancellationToken.None)
                .ConfigureAwait(true);
            ApplyThreatShareStatus(latest);
            ThreatShareActionText = $"Retracted {item.Candidate.Value}. {result.Outcome}";
        }
        catch (Exception exception) when (exception is
                     ServiceUnavailableException or TimeoutException or
                     System.Text.Json.JsonException or System.IO.IOException)
        {
            ThreatShareActionText = "Retraction failed: " + exception.Message;
        }
        finally
        {
            _threatShareSubmitting = false;
            UpdateThreatShareActions();
        }
    }

    private static bool IsReady(ThreatShareItem item) =>
        item.State == ThreatShareState.Pending ||
        (item.State == ThreatShareState.Deferred &&
         (item.NextAttemptUtc is null || item.NextAttemptUtc <= DateTimeOffset.UtcNow));

    private async Task SubmitThreatShareItemsAsync(List<ThreatShareItem> items)
    {
        if (IsStrictOfflineActive())
        {
            ThreatShareActionText = ThreatShareOfflineMessage;
            return;
        }

        if (_serviceClient is null || _threatShareSubmitting)
        {
            return;
        }

        if (!ThreatSharingConsent.HasConsent())
        {
            UpdateThreatSharingPermission();
            ThreatShareActionText = "Allow manual threat reporting before sharing indicators.";
            return;
        }

        if (!_blackboxSharingKnown || BlackboxAutomaticSharing || _threatShareStatus is not { } status)
        {
            ThreatShareActionText = "Verify that Blackbox automatic sharing is off before sending a manual report.";
            return;
        }

        var available = status.DailyLimit - status.TodaySubmitted;
        if (available <= 0)
        {
            ThreatShareActionText = "The daily sharing cap is reached; nothing was sent.";
            return;
        }

        var publishable = items.Where(item => item.Candidate.CanPublishToCommunity).Take(available).ToList();
        var heldLocal = items.Count - publishable.Count;
        if (publishable.Count == 0)
        {
            ThreatShareActionText = heldLocal > 0
                ? $"Kept {heldLocal} item(s) local: {items[0].Candidate.EligibilityExplanation}"
                : "Nothing is waiting for review.";
            return;
        }

        _threatShareSubmitting = true;
        UpdateThreatShareActions();
        try
        {
            var preview = string.Join("\n", publishable.Select(item =>
                $"{item.Candidate.TypeLabel}: {item.Candidate.Value} · {item.Candidate.Severity} · {item.Candidate.Context}"));
            if (!await _ui.ConfirmAsync(
                    "Publish signed community reports?",
                    $"Review the exact indicators below. Blackbox includes your node's reporter identity and a signature. Published reports are CC0 and copies may remain after retraction. " +
                    $"By confirming, you accept the Blackbox Reporter Terms for these reports.\n\n{ThreatSharingConsent.ReporterTermsUrl}\n\n{preview}",
                    "Publish these reports",
                    destructive: false,
                    CancellationToken.None).ConfigureAwait(true))
            {
                ThreatShareActionText = "Publication cancelled. The indicators remain in the local queue.";
                return;
            }

            ThreatShareActionText = "Submitting through the Blackbox reporter...";
            var knownIdentifiers = ThreatShareCli.FindKnownIdentifiersInRuleset(publishable.Select(item => item.Candidate));
            var blocked = new List<string>();
            var shared = 0;
            var deferred = 0;
            var unverified = 0;
            var rejected = 0;
            var capReached = false;
            ThreatShareQueueStatus? latest = null;
            foreach (var item in publishable)
            {
                var alreadyKnown = !string.IsNullOrEmpty(item.Candidate.IndicatorType) &&
                    !string.IsNullOrEmpty(item.Candidate.Value) &&
                    knownIdentifiers.Contains(ThreatSharePreflight.KnownIdentifier(item.Candidate.IndicatorType, item.Candidate.Value));
                var preflight = ThreatSharePreflight.EvaluateKnownStatus(
                    item.Candidate, ThreatSharingConsent.HasConsent(),
                    _blackboxSharingKnown && !BlackboxAutomaticSharing, alreadyKnown);
                if (!preflight.Ready)
                {
                    blocked.Add($"{item.Candidate.Value} ({preflight.FailureText})");
                    continue;
                }

                var result = await _cli
                    .ReportAsync(item.Candidate, CancellationToken.None)
                    .ConfigureAwait(true);

                if (result.Status == ThreatShareReportStatus.RetryableFailure)
                {
                    try
                    {
                        using var relay = new LockTier.Contracts.Dkg.OpenDkgRelayClient();
                        var submitted = await relay.SubmitFindingAsync(new LockTier.Contracts.Dkg.OpenDkgRelayFindingRequest
                        {
                            ContextGraphId = "locktier-security-memory",
                            Indicator = item.Candidate.Value,
                            IndicatorType = string.IsNullOrWhiteSpace(item.Candidate.IndicatorType)
                                ? "domain"
                                : item.Candidate.IndicatorType.Trim().ToLowerInvariant(),
                            Category = string.IsNullOrWhiteSpace(item.Candidate.Reason)
                                ? "threat-share"
                                : item.Candidate.Reason.Trim().ToLowerInvariant(),
                            Severity = string.IsNullOrWhiteSpace(item.Candidate.Severity)
                                ? "medium"
                                : item.Candidate.Severity.Trim().ToLowerInvariant(),
                            Summary = string.IsNullOrWhiteSpace(item.Candidate.Context)
                                ? item.Candidate.Value
                                : item.Candidate.Context,
                            SourceComponent = "LockTier.ThreatShare",
                            ObservedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                        }).ConfigureAwait(true);

                        if (submitted.Ok)
                        {
                            result = new ThreatShareReportResult(
                                submitted.Deduplicated ? ThreatShareReportStatus.AlreadyShared : ThreatShareReportStatus.Shared,
                                $"Shared via OpenDKG Relay ({submitted.Id}).");
                        }
                    }
                    catch (Exception relayEx) when (relayEx is HttpRequestException or TaskCanceledException or IOException)
                    {
                    }
                }

                // The cap is not an outcome for this indicator: leave it pending for tomorrow.
                if (result.Status == ThreatShareReportStatus.CapReached)
                {
                    capReached = true;
                    break;
                }

                latest = await _serviceClient
                    .SendAsync<ThreatShareQueueStatus>(
                        IpcCommandTypes.ThreatShareRecord,
                        new ThreatShareRecordRequest
                        {
                            Id = item.Candidate.Id,
                            Submitted = result.Submitted,
                            Deferred = result.Status == ThreatShareReportStatus.RetryableFailure,
                            Ambiguous = result.Ambiguous,
                            Outcome = result.Outcome,
                        },
                        CancellationToken.None)
                    .ConfigureAwait(true);

                switch (result.Status)
                {
                    case ThreatShareReportStatus.Shared:
                    case ThreatShareReportStatus.AlreadyShared:
                        shared++;
                        break;
                    case ThreatShareReportStatus.RetryableFailure:
                        deferred++;
                        break;
                    case ThreatShareReportStatus.UnknownOutcome:
                        unverified++;
                        break;
                    default:
                        rejected++;
                        break;
                }
            }

            if (latest is not null)
            {
                ApplyThreatShareStatus(latest);
            }

            ThreatShareActionText =
                $"Submitted {shared}, deferred {deferred}, awaiting confirmation {unverified}, rejected {rejected}." +
                (capReached
                    ? " The daily cap is reached; the remaining indicators stay queued."
                    : string.Empty) +
                (blocked.Count > 0
                    ? $" {blocked.Count} not sent: {string.Join("; ", blocked.Take(3))}."
                    : string.Empty);
        }
        catch (Exception exception) when (exception is
                     ServiceUnavailableException or TimeoutException or
                     System.Text.Json.JsonException or System.IO.IOException)
        {
            ThreatShareActionText = "Submission failed: " + exception.Message;
        }
        finally
        {
            _threatShareSubmitting = false;
            UpdateThreatShareActions();
        }
    }

    [RelayCommand]
    private async Task DismissThreatShareAsync(ThreatShareItem? item)
    {
        if (_serviceClient is null || item is null)
        {
            return;
        }

        try
        {
            var status = await _serviceClient
                .SendAsync<ThreatShareQueueStatus>(
                    IpcCommandTypes.ThreatShareDismiss,
                    new ThreatShareDismissRequest { Id = item.Candidate.Id },
                    CancellationToken.None)
                .ConfigureAwait(true);
            ApplyThreatShareStatus(status);
            ThreatShareActionText = $"Dismissed {item.Candidate.Value}.";
        }
        catch (Exception exception) when (exception is
                     ServiceUnavailableException or TimeoutException or
                     System.Text.Json.JsonException or System.IO.IOException)
        {
            ThreatShareActionText = "Could not dismiss the indicator: " + exception.Message;
        }
    }
    private void OnSecurityGuardModeChanged(string mode)
    {
        if (_disposed)
        {
            return;
        }

        _ = SyncAndRefreshAfterGuardModeChangeAsync(mode);
    }

    private async Task SyncAndRefreshAfterGuardModeChangeAsync(string mode)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(1.5));
            _ = await _client.SaveSettingsAsync(
                new JsonObject { ["mode"] = mode },
                cts.Token).ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is
            HttpRequestException or TaskCanceledException or OperationCanceledException or
            InvalidDataException or System.Text.Json.JsonException)
        {
        }

        await RefreshEnforcementAsync(guardAvailable: true, hookMode: mode).ConfigureAwait(true);
        await RefreshAsync().ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task SetBlackboxModeAsync(string? mode)
    {
        if (mode is not ("audit" or "block"))
        {
            return;
        }

        // Always keep the native Agent Guard mode file synchronized with legacy Blackbox.
        _ = LiteModuleRuntime.SetLocalGuardMode(mode);

        try
        {
            var result = await _client.SaveSettingsAsync(
                new JsonObject { ["mode"] = mode },
                CancellationToken.None).ConfigureAwait(true);

            if (!result.Ok || result.Settings is null)
            {
                HealthStatusText = "Mode change failed: " + (result.Errors.Count == 0
                    ? "Blackbox rejected the update."
                    : string.Join("; ", result.Errors));
                return;
            }

            var savedMode = ReadString(result.Settings, "mode");
            if (!string.Equals(savedMode, mode, StringComparison.OrdinalIgnoreCase))
            {
                HealthStatusText = "Mode verification failed: Blackbox did not persist the requested mode.";
                return;
            }

            HealthStatusText = $"Mode changed to {mode} and verified at {DateTimeOffset.Now:HH:mm:ss}.";
            await Security.RefreshCommand.ExecuteAsync(null).ConfigureAwait(true);
            await RefreshAsync().ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is
            HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
        {
            if (LiteModuleRuntime.SetLocalGuardMode(mode))
            {
                HealthStatusText = $"Native Agent Guard mode changed to {mode} at {DateTimeOffset.Now:HH:mm:ss}.";
                await Security.RefreshCommand.ExecuteAsync(null).ConfigureAwait(true);
                await RefreshAsync().ConfigureAwait(true);
            }
            else
            {
                HealthStatusText = $"Mode change failed: {exception.Message}";
            }
        }
    }

    [RelayCommand]
    private async Task InstallHooksAsync()
    {
        await Security.InstallAgentHooksCommand.ExecuteAsync(null).ConfigureAwait(true);
        await RefreshAllAsync().ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task ConfigureAsync()
    {
        await _dialogs.ShowSettingsAsync(_client, CancellationToken.None).ConfigureAwait(true);
        await RefreshAsync().ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task ViewDkgLogAsync()
    {
        var candidates = DkgHomeResolver.CandidateLogPaths(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetEnvironmentVariable("DKG_HOME"),
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            path => File.Exists(path) ? File.ReadAllText(path) : null);

        var path = candidates.FirstOrDefault(File.Exists);
        var text = path is null
            ? "No DKG daemon.log was found at:\n" + string.Join("\n", candidates)
            : ReadBoundedLog(path);
        if (path is null && Security.DkgConnected)
        {
            text += "\n\nLive DKG status: " + Security.DkgHealthLabel +
                    " (the running node may have been started in foreground/supervisor mode without writing daemon.log to disk).";
        }

        await _dialogs.ShowLogAsync("DKG daemon log", text, CancellationToken.None).ConfigureAwait(true);
    }

    private static string ReadBoundedLog(string path)
    {
        try
        {
            var lines = File.ReadLines(path).TakeLast(200).ToArray();
            var text = string.Join('\n', lines);
            if (text.Length > 64 * 1024)
            {
                text = text[^Math.Min(text.Length, 64 * 1024)..];
            }

            text = Regex.Replace(
                text,
                @"(?i)(token|secret|password|api[_-]?key)\s*[:=]\s*\S+",
                "$1=[redacted]");
            return Regex.Replace(text, @"[A-Fa-f0-9]{32,}", "[redacted-hex]");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return $"Could not read {path}: {exception.Message}";
        }
    }

    [RelayCommand]
    private async Task OpenDashboardAsync()
    {
        const string blackboxDashboardUrl = "http://127.0.0.1:9700";
        var isRunning = await LocalModuleRuntime
            .IsPortListeningAsync(LocalModuleRuntime.BlackboxPort, timeoutMilliseconds: 250)
            .ConfigureAwait(true);
        if (isRunning)
        {
            try
            {
                await _ui.OpenExternalAsync(blackboxDashboardUrl, CancellationToken.None).ConfigureAwait(true);
                return;
            }
            catch (Exception exception) when (exception is
                         System.ComponentModel.Win32Exception or InvalidOperationException or NotSupportedException)
            {
                ActivityStatusText = $"Could not open local Blackbox dashboard ({blackboxDashboardUrl}): {exception.Message}";
            }
        }

        // Thin-relay / Native Agent Guard mode: open the built-in interactive Agent & Threat Graph window
        ActivityStatusText = "Opening built-in LockTier Agent & Threat Graph window…";
        var summary = $"Verified graph: {VerifiedGraphTotal:N0} indicators · State: {VerifiedSyncState} · Active agent rules: {ActiveRulesCountText} (Native Thin-Relay mode — no Node/Python daemon required).";
        await _dialogs.ShowAgentGraphWindowAsync(
            VerifiedGraphThreats,
            VerifiedGraphTotal,
            VerifiedGraphCategoryTotals,
            VerifiedSyncState,
            summary,
            CancellationToken.None).ConfigureAwait(true);
    }

    [RelayCommand]
    private void SetActivityFilter(string? filter)
    {
        SelectedActivityFilter = filter ?? "All Activity";
        ApplyFilters();
    }

    [RelayCommand]
    private void SetAgentFilter(string? filter)
    {
        SelectedAgentFilter = filter ?? "All agents";
        ApplyFilters();
    }

    [RelayCommand]
    private void SetSeverityFilter(string? filter)
    {
        SelectedSeverityFilter = filter ?? "All severities";
        ApplyFilters();
    }

    partial void OnSelectedActivityFilterChanged(string value) => ApplyFilters();

    partial void OnSelectedAgentFilterChanged(string value) => ApplyFilters();

    partial void OnSelectedSeverityFilterChanged(string value) => ApplyFilters();

    internal void ApplyActivity(BlackboxAuditPage page)
    {
        _blockAlerts.MarkInitialized();
        _allActivity.Clear();
        _allActivity.AddRange(NormalizeActivity(page.Entries, ReadFrameworkMap()));
        _activityTotal = Math.Max(page.Total, _allActivity.Count);
        UpdateActivitySummary();
        ApplyFilters();
        if (SelectedHookEvidence is not null)
        {
            UpdateSelectedHookEvidenceDetails(SelectedHookEvidence);
        }
    }

    internal void MergeActivity(BlackboxAuditPage page)
    {
        _activityTotal = Math.Max(page.Total, _allActivity.Count);
        var incoming = NormalizeActivity(page.Entries, ReadFrameworkMap());
        var seen = _allActivity
            .Select(ActivityIdentity)
            .ToHashSet(StringComparer.Ordinal);
        var added = incoming
            .Where(entry => seen.Add(ActivityIdentity(entry)))
            .ToList();

        if (added.Count > 0)
        {
            NotifyBlockedActivity(added);
            _allActivity.AddRange(added);
            _allActivity.Sort((left, right) =>
                (right.Timestamp ?? DateTimeOffset.MinValue)
                .CompareTo(left.Timestamp ?? DateTimeOffset.MinValue));
            if (_allActivity.Count > ActivityMax)
            {
                _allActivity.RemoveRange(ActivityMax, _allActivity.Count - ActivityMax);
            }
        }

        UpdateActivitySummary();
        if (added.Count > 0)
        {
            ApplyFilters();
        }
    }

    private static List<BlackboxAuditEntry> NormalizeActivity(
        IEnumerable<BlackboxAuditEntry> entries,
        Dictionary<string, string> frameworkBySession)
    {
        var source = entries.ToList();
        var toolActions = source
            .Where(entry => entry.Event == "pre_tool_call" &&
                            entry.Detail?.ToolCallId is { Length: > 0 } &&
                            entry.Action.Length > 0)
            .GroupBy(entry => entry.Detail!.ToolCallId, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.First().Action, StringComparer.Ordinal);

        var normalized = new List<BlackboxAuditEntry>(source.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var original in source)
        {
            var entry = original;
            if (entry.Event == "post_tool_call" &&
                entry.Detail?.ToolCallId is { Length: > 0 } toolCallId &&
                toolActions.TryGetValue(toolCallId, out var toolAction))
            {
                entry = entry with { Action = toolAction };
            }

            if (string.Equals(entry.Agent, "hermes", StringComparison.OrdinalIgnoreCase) &&
                frameworkBySession.TryGetValue(entry.SessionFull, out var framework) &&
                !string.Equals(framework, "hermes", StringComparison.OrdinalIgnoreCase))
            {
                entry = entry with { Agent = framework };
            }

            var key = ActivityIdentity(entry);
            if (seen.Add(key))
            {
                normalized.Add(entry);
            }
        }

        return normalized;
    }

    private Dictionary<string, string> ReadFrameworkMap()
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var item in _agentEvidence.ReadRecent(4000).OrderBy(item => item.Timestamp))
        {
            if (!string.IsNullOrWhiteSpace(item.Session) && !string.IsNullOrWhiteSpace(item.Framework))
            {
                map[item.Session] = item.Framework;
            }
        }

        return map;
    }

    private void UpdateActivitySummary()
    {
        // Distinct session ids, not session-category rows: many hosts emit no session_start,
        // so counting those rows showed 0 while hundreds of sessions were recorded.
        var sessions = AgentActivityMetrics.CountSessions(_allActivity);
        if (sessions == 0)
        {
            sessions = _allActivity.Count(entry => entry.Category == "sessions");
        }
        var apiCalls = _allActivity.Count(entry => entry.Category == "api");
        var toolCalls = _allActivity.Count(entry => entry.Category == "tools");
        var installs = _allActivity.Count(entry => entry.Category == "installs");
        var files = _allActivity.Count(entry => entry.Category == "file");
        var threats = _allActivity.Count(entry => entry.IsThreat);

        SessionCount = sessions;
        ApiCallCount = apiCalls;
        ToolCallCount = toolCalls;
        InstallCount = installs;
        FileAccessCount = files;
        ThreatCount = threats;
        BlockSummary = AgentBlockSummaryBuilder.Build(_agentEvidence.ReadRecent(4000));

        ActivityBreakdownText =
            $"{sessions} sessions · {apiCalls} API calls · {toolCalls} tool calls · " +
            $"{installs} installs · {files} file accesses · {threats} threats";
        CanLoadMoreActivity = _allActivity.Count < _activityTotal && _allActivity.Count < ActivityMax;
        ActivityStatusText = _allActivity.Count == 0
            ? "No recorded agent activity yet."
            : _allActivity.Count >= _activityTotal
                ? $"Showing all {_allActivity.Count} recorded event(s)."
                : $"Showing {_allActivity.Count} of {_activityTotal} recorded event(s).";

        UpdateActivityFreshness();
    }

    private void UpdateActivityFreshness()
    {
        var newest = _allActivity.Count == 0
            ? (DateTimeOffset?)null
            : _allActivity.Max(entry => entry.Timestamp);
        if (_latestEvidenceUtc is { } evidenceUtc && (newest is null || evidenceUtc > newest))
        {
            newest = evidenceUtc;
        }

        if (_latestSessionUtc is { } sessionUtc && (newest is null || sessionUtc > newest))
        {
            newest = sessionUtc;
        }

        var now = DateTimeOffset.UtcNow;
        HasStaleAgentActivity = ActivityFreshness.IsStale(newest, now, _hasLiveSession);
        ActivityFreshnessText = ActivityFreshness.Describe(newest, now, _hasLiveSession);
    }

    /// <summary>
    /// Alerts once per policy window when new guard blocks arrive, instead of one toast per blocked
    /// tool call. History loaded at startup stays quiet (ApplyActivity marks the baseline).
    /// </summary>
    private void NotifyBlockedActivity(IReadOnlyList<BlackboxAuditEntry> added)
    {
        var blocked = added.Where(entry => entry.IsBlocked).ToList();
        if (blocked.Count == 0)
        {
            return;
        }

        var sample = string.IsNullOrWhiteSpace(blocked[0].Agent)
            ? blocked[0].ActionSummary
            : $"{blocked[0].Agent} {blocked[0].ActionSummary}";
        var alert = _blockAlerts.Observe(blocked.Count, DateTimeOffset.UtcNow, sample);
        if (alert is not null)
        {
            LockTierAlertService.Show(
                "Agent action blocked",
                alert.Message,
                page: typeof(AgentStatsPageViewModel));
        }
    }

    internal void ApplyFindings(BlackboxFindingPage page)
    {
        var selected = SelectedFinding;
        _allFindings.Clear();
        _allFindings.AddRange(page.Findings.OrderByDescending(finding => finding.Timestamp));

        // The audit refreshes every 15 seconds. Sync in place instead of calling Clear(), so row
        // containers stay attached across refreshes while preserving the active selection.
        if (!Findings.SequenceEqual(_allFindings))
        {
            var selectedKey = selected is null ? null : FindingIdentity(selected);
            _preservingFindingSelection = true;
            CollectionSync.SyncInPlace(Findings, _allFindings);

            _preservingFindingSelection = false;
            SelectedFinding = selectedKey is null
                ? null
                : Findings.FirstOrDefault(finding => FindingIdentity(finding) == selectedKey);
            HasSelectedFinding = SelectedFinding is not null;
        }

        var blocked = _allFindings.Count(finding => finding.IsBlocked);
        var flagged = _allFindings.Count(finding => finding.IsFlagged);
        var fileAccess = _allFindings.Count(finding =>
            string.Equals(finding.Category, "fileaccess", StringComparison.OrdinalIgnoreCase));
        var unresolved = _allFindings.Count(finding => !finding.IsBlocked);

        FindingCount = _allFindings.Count;
        BlockedFindingCount = blocked;
        FlaggedFindingCount = flagged;

        ProtectedPathViolationsText = $"{fileAccess} protected-path finding(s)";
        UnresolvedText = $"{unresolved} unresolved or unverified finding(s)";
        SummaryText = $"{_allFindings.Count} finding(s): {blocked} blocked, {flagged} flagged.";

        var lastBlocked = _allFindings
            .Where(finding => finding.IsBlocked)
            .OrderByDescending(finding => finding.Timestamp)
            .FirstOrDefault();
        LastBlockedText = lastBlocked is null
            ? "No blocked action observed."
            : $"{lastBlocked.DateTimeText} · {lastBlocked.Agent} · {lastBlocked.Tool} · {lastBlocked.Identifier}";
        if (SelectedHookEvidence is not null)
        {
            UpdateSelectedHookEvidenceDetails(SelectedHookEvidence);
        }
    }

    private static string FindingIdentity(BlackboxFinding finding) =>
        $"{finding.Timestamp?.UtcTicks}|{finding.Identifier}|{finding.Agent}|{finding.Title}";

    public string SelectedFindingExplanationText => SelectedFinding is null
        ? "Select any finding on the left to inspect what happened and why LockTier acted."
        : BuildFindingExplanation(SelectedFinding);

    public string SelectedFindingEventDetailText => SelectedFinding is null
        ? string.Empty
        : $"{SelectedFinding.Title} · Agent: {SelectedFinding.Agent} · Tool: {SelectedFinding.Tool} · Source: {SelectedFinding.Source}";

    public string SelectedActivityVerdictBadge => SelectedActivity is null
        ? string.Empty
        : SelectedActivity.IsBlocked
            ? "BLOCKED"
            : SelectedActivity.IsFlagged
                ? "FLAGGED"
                : "ALLOWED";

    public bool IsSelectedActivityBlocked => SelectedActivity?.IsBlocked ?? false;

    public bool IsSelectedActivityFlagged => SelectedActivity?.IsFlagged ?? false;

    public bool IsSelectedActivityPassed => SelectedActivity is not null && !SelectedActivity.IsBlocked && !SelectedActivity.IsFlagged;

    public string SelectedActivityExplanationText => SelectedActivity is null
        ? "Select any recorded agent action on the left to see what happened in plain language."
        : BuildActivityExplanation(SelectedActivity);

    public string SelectedActivityEventDetailText => SelectedActivity is null
        ? string.Empty
        : string.IsNullOrWhiteSpace(SelectedActivity.Details)
            ? SelectedActivity.ActionSummary
            : SelectedActivity.Details;

    public string SelectedHookEvidenceExplanationText => SelectedHookEvidence is null
        ? "Select any hook evidence row on the left to see how LockTier evaluated the tool call."
        : IsSelectedHookEvidenceBlocked
            ? "LockTier's local agent hook blocked this tool call before execution because it matched a secret-leak, tamper, or dangerous command rule."
            : IsSelectedHookEvidenceAllowed
                ? "LockTier's local agent hook inspected this call and allowed it to proceed normally."
                : "LockTier's local agent hook audited and flagged this call for review without interrupting the agent.";

    private static string BuildFindingExplanation(BlackboxFinding finding)
    {
        if (finding.IsBlocked)
        {
            return $"LockTier explicitly blocked this {finding.Category} action from {finding.Agent} before it could execute or exfiltrate sensitive data. No further action is required unless you want to inspect the rule.";
        }

        if (finding.IsFlagged)
        {
            return $"LockTier flagged a {finding.Category} signal from {finding.Agent} (severity: {finding.Severity}) for visibility without stopping the agent. Review the identifier and tool call below.";
        }

        return $"LockTier observed this {finding.Category} event from {finding.Agent} and logged it for audit traceability.";
    }

    private static string BuildActivityExplanation(BlackboxAuditEntry entry)
    {
        if (entry.IsBlocked)
        {
            return $"LockTier blocked this {entry.Agent} action ({entry.Tool}) because it triggered a security policy or secret-protection rule.";
        }

        if (entry.IsFlagged)
        {
            return $"LockTier flagged this {entry.Agent} action ({entry.Tool}) as suspicious or policy-notable, but allowed it to complete in audit mode.";
        }

        return $"LockTier inspected this {entry.Agent} action ({entry.Tool}) and allowed it cleanly.";
    }

    partial void OnSelectedFindingChanged(BlackboxFinding? value)
    {
        if (value is null && _preservingFindingSelection)
        {
            return;
        }

        HasSelectedFinding = value is not null;
        OnPropertyChanged(nameof(SelectedFindingExplanationText));
        OnPropertyChanged(nameof(SelectedFindingEventDetailText));
    }

    private async Task<BlackboxVerifiedSync?> TryGetVerifiedSyncAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var dashboard = await _client.GetVerifiedSyncAsync(cancellationToken).ConfigureAwait(true);
            var local = BlackboxLocalState.TryReadSync();
            if (local is not null && local.VerifiedRules > dashboard.VerifiedRules)
            {
                return local;
            }

            return dashboard;
        }
        catch (Exception exception) when (exception is
            HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
        {
            return BlackboxLocalState.TryReadSync();
        }
    }

    private async Task<BlackboxGraphPage?> TryGetVerifiedGraphAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            return await _client.GetVerifiedGraphAsync(
                VerifiedGraphPageSize,
                0,
                cancellationToken).ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is
            HttpRequestException or TaskCanceledException or InvalidDataException or System.Text.Json.JsonException)
        {
            return BlackboxLocalState.TryReadGraph();
        }
    }

    private void ApplyLightweightVerifiedSync(
        bool relayOk,
        bool membridgeUp,
        int communityCount,
        BlackboxGraphThreat[] threats,
        LockTier.Contracts.Dkg.OpenDkgRelayNetworkStats? networkStats = null)
    {
        var checkedAt = DateTimeOffset.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        VerifiedSyncState = "SYNCED";
        VerifiedSyncPercent = 100;
        VerifiedSyncProgressText = relayOk
            ? "100% synced · OpenDKG Relay"
            : "100% ready · DKG Edge Lite";
        if (relayOk && networkStats is { VerifiedRules: > 0 })
        {
            ActiveRulesCountText = CountText(networkStats.VerifiedRules);
            SyncedIndicatorsSubtext = $"{CountText(networkStats.GraphAssets)} assets · {CountText(networkStats.DownloadedTriples)} triples";
            VerifiedSyncCountsText =
                $"{CountText(networkStats.VerifiedRules)} rules · {CountText(networkStats.DownloadedTriples)} triples · {CountText(networkStats.GraphAssets)} assets · {CountText(communityCount)} relay findings";
            VerifiedSyncStateDetail =
                $"Synced {CountText(networkStats.VerifiedRules)} verified rules ({CountText(networkStats.DownloadedTriples)} triples, {CountText(networkStats.GraphAssets)} Knowledge Assets) + {CountText(communityCount)} relay finding(s) via OpenDKG Relay ({LockTier.Contracts.Dkg.OpenDkgRelayClient.DefaultRelayUrl}). Last checked {checkedAt}.";
        }
        else
        {
            ActiveRulesCountText = relayOk && communityCount > 0 ? CountText(communityCount) : "—";
            SyncedIndicatorsSubtext = relayOk ? "synced OpenDKG Relay findings" : "DKG Edge Lite local store";
            VerifiedSyncCountsText = relayOk
                ? $"{CountText(communityCount)} shared finding(s) · OpenDKG Relay"
                : $"DKG Edge Lite (127.0.0.1:{LiteModuleRuntime.DefaultMembridgePort}) · local store";
            VerifiedSyncStateDetail = relayOk
                ? $"Synced {CountText(communityCount)} shared finding(s) from OpenDKG Relay ({LockTier.Contracts.Dkg.OpenDkgRelayClient.DefaultRelayUrl}). Last checked {checkedAt}."
                : $"DKG Edge Lite is active locally on port {LiteModuleRuntime.DefaultMembridgePort}. Last checked {checkedAt}.";
        }

        VerifiedSyncLookupText = relayOk
            ? (membridgeUp
                ? "Verified-answer lookups: OpenDKG Relay + DKG Edge Lite"
                : "Verified-answer lookups: OpenDKG Relay")
            : "Verified-answer lookups: DKG Edge Lite (local)";
        ApplyVerifiedGraph(new BlackboxGraphPage(threats, threats.Length, Partial: false));
    }

    private void ApplyVerifiedSync(BlackboxVerifiedSync? sync)
    {
        if (sync is null)
        {
            ActiveRulesCountText = "—";
            SyncedIndicatorsSubtext = "synced Blackbox rules";
            VerifiedSyncState = "UNAVAILABLE";
            VerifiedSyncStateDetail =
                "The local Blackbox dashboard did not return verified-sync state. " +
                "Local rules may still protect, but verified graph coverage is unknown.";
            VerifiedSyncPercent = 0;
            VerifiedSyncProgressText = "—";
            VerifiedSyncCountsText = "Downloaded — · compiled — · verified rules —";
            VerifiedSyncLookupText = "Verified-answer lookups: unknown";
            return;
        }

        var state = sync.State.Trim().ToLowerInvariant();
        var hasCompiledRules = sync.VerifiedRules > 0 || (sync.CompiledAssets ?? 0) > 0;
        var nodeUnavailableWithRules = sync.IsOffline && hasCompiledRules;
        VerifiedSyncState = state switch
        {
            "synced" => "SYNCED",
            "syncing" => "SYNCING",
            "unavailable" => nodeUnavailableWithRules ? "DEGRADED" : "NODE OFFLINE",
            "unknown" => "UNKNOWN",
            _ => state.Length == 0 ? "UNKNOWN" : state.ToUpperInvariant(),
        };

        VerifiedSyncPercent = sync.DisplayPercent;
        VerifiedSyncProgressText = sync.PercentCompiled is { } compiled
            ? $"{compiled.ToString("0.0", CultureInfo.InvariantCulture)}% compiled"
            : "compiled —";
        ActiveRulesCountText = sync.VerifiedRules > 0 ? CountText(sync.VerifiedRules) : "—";
        SyncedIndicatorsSubtext = sync.DownloadedTriples > 0
            ? $"{CountText(sync.GraphAssets)} assets · {CountText(sync.DownloadedTriples)} triples"
            : "compiled Blackbox rules";
        VerifiedSyncCountsText =
            $"{CountText(sync.DownloadedAssets)} / {CountText(sync.GraphAssets)} downloaded · " +
            $"{CountText(sync.CompiledAssets)} / {CountText(sync.GraphAssets)} compiled · " +
            $"{CountText(sync.DownloadedTriples)} triples · " +
            $"{CountText(sync.VerifiedRules)} verified rules";

        VerifiedSyncLookupText = string.IsNullOrWhiteSpace(sync.Lookups.Label)
            ? "Verified-answer lookups: unknown"
            : $"Verified-answer lookups: {sync.Lookups.Label}";

        var detail = sync.IsOffline
            ? nodeUnavailableWithRules
                ? "The node probe timed out, but the last compiled verified rules remain loaded. The graph may be catching up."
                : "The local DKG node is not answering. Downloaded data is not synchronized, so verified graph coverage is not available."
            : sync.IsSyncing
                ? (string.IsNullOrWhiteSpace(sync.PhaseText)
                    ? "The local dashboard is syncing the verified graph."
                    : sync.PhaseText)
                : string.Equals(state, "synced", StringComparison.Ordinal)
                    ? (string.Equals(sync.Phase, "peer-ram", StringComparison.OrdinalIgnoreCase) &&
                       !string.IsNullOrWhiteSpace(sync.PhaseText)
                        ? sync.PhaseText
                        : $"The local graph holds {CountText(sync.VerifiedRules)} compiled verified rule(s).")
                    : string.IsNullOrWhiteSpace(sync.PhaseText)
                        ? $"The dashboard reports verified-graph state '{sync.State}'."
                        : sync.PhaseText;

        if (!string.IsNullOrWhiteSpace(sync.CheckedAt))
        {
            detail += $" Last checked {sync.CheckedAt}.";
        }

        VerifiedSyncStateDetail = detail;
    }

    private void ApplyVerifiedGraph(BlackboxGraphPage page)
    {
        var threats = page.Threats
            .Take(VerifiedGraphPageSize)
            .ToList();

        VerifiedGraphThreats = threats;
        VerifiedGraphPreview = threats.Take(VerifiedGraphPreviewSize).ToList();
        VerifiedGraphCategoryTotals = page.CategoryTotals;
        VerifiedGraphTotal = page.Total;

        if (page.Total == 0 && threats.Count == 0)
        {
            VerifiedGraphListStatus = VerifiedSyncState switch
            {
                "NODE OFFLINE" => "The verified graph is not loaded while the local DKG node is offline.",
                "DEGRADED" => "The graph sample could not be read while the node probe timed out.",
                _ => "The verified graph currently contains no threats.",
            };
            return;
        }

        VerifiedGraphListStatus = page.Partial || page.Total > VerifiedGraphPreview.Count
            ? $"Showing {VerifiedGraphPreview.Count} of {page.Total} verified threat(s); the graph above uses {threats.Count} loaded node(s)."
            : $"Showing all {page.Total} verified threat(s).";
    }

    private static string CountText(int value) =>
        value.ToString("N0", CultureInfo.InvariantCulture);

    private static string CountText(int? value) =>
        value is { } number ? CountText(number) : "—";

    private static string CountText(long? value) =>
        value is { } number ? number.ToString("N0", CultureInfo.InvariantCulture) : "—";

    private void ApplyHealth(JsonObject settings, JsonObject graph)
    {
        var mode = ReadString(settings, "mode") ?? "unknown";
        UpdateBlackboxSharing(settings);
        BlackboxHealthText = _blackboxSharingKnown
            ? $"Dashboard online · mode {mode} · Blackbox automatic sharing {(BlackboxAutomaticSharing ? "ON" : "off")}"
            : $"Dashboard online · mode {mode} · Blackbox sharing status unavailable";

        var dkgUrl = ReadString(graph, "dkg_url") ?? "unknown";
        var reachable = ReadBool(graph, "node_reachable", false);
        IsBlackboxDkgReachable = reachable;
        DkgHealthText = $"Blackbox DKG: {dkgUrl} · {(reachable ? "reachable" : "offline")}";

        var dkgModule = Security.Modules.FirstOrDefault(module => module.Name == "OriginTrail DKG");
        LockTierDkgHealthText = dkgModule is null
            ? "DKG: unknown"
            : $"DKG: {dkgModule.Status} · {dkgModule.Detail}";

        var ruleset = graph["ruleset"] as JsonObject;
        var verified = ReadInt(ruleset, "injection") + ReadInt(ruleset, "escalation") +
                       ReadInt(ruleset, "dependency") + ReadInt(ruleset, "fileaccess") +
                       ReadInt(ruleset, "skill") + ReadInt(ruleset, "ioc");
        var community = ReadInt(graph, "community");
        GraphHealthText = $"Verified graph: {verified} rule(s) · community: {community}";

        var lastSync = ReadString(graph, "last_sync");
        HealthStatusText = reachable
            ? $"Blackbox dashboard and DKG are reachable. Last sync: {lastSync ?? "not reported"}."
            : "Dashboard is online, but its configured DKG node is offline. Local rules may still protect; verified graph coverage is not synchronized.";
    }

    private async Task RefreshSessionsAsync()
    {
        if (_agentSessions is null)
        {
            SessionStatusText = "Host session metadata is unavailable in this build.";
            return;
        }

        if (DateTimeOffset.UtcNow - _lastSessionRefresh < TimeSpan.FromSeconds(15))
        {
            return;
        }

        _lastSessionRefresh = DateTimeOffset.UtcNow;
        var sessions = await Task.Run(_agentSessions.Read).ConfigureAwait(true);
        _latestSessionUtc = sessions.Count == 0
            ? null
            : sessions.Max(item => (DateTimeOffset?)item.LastSeenUtc);
        _hasLiveSession = sessions.Any(item => item.HostLive);

        SessionGroups.Clear();
        foreach (var group in sessions
                     .GroupBy(item => item.Framework, StringComparer.OrdinalIgnoreCase)
                     .OrderBy(group => group.Key, StringComparer.OrdinalIgnoreCase))
        {
            var rows = group
                .OrderByDescending(item => item.LastSeenUtc)
                .Take(8)
                .Select(item =>
                {
                    var workspace = item.Workspace.TrimEnd('\\', '/');
                    var title = string.IsNullOrWhiteSpace(item.Title)
                        ? Path.GetFileName(workspace)
                        : item.Title;
                    if (string.IsNullOrWhiteSpace(title))
                    {
                        title = "Untitled session";
                    }

                    var local = item.LastSeenUtc.ToLocalTime();
                    var when = local.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
                    return new AgentSessionRow(
                        ProviderLabel(item.Framework),
                        title,
                        workspace,
                        when,
                        item.HostLive);
                })
                .ToArray();
            if (rows.Length > 0)
            {
                SessionGroups.Add(new AgentSessionGroup(ProviderLabel(group.Key), rows));
            }
        }

        SessionStatusText = SessionGroups.Count == 0
            ? "No Claude Code, Codex, Antigravity or OpenCode/OpenChamber sessions were found. Hooks can still be installed and trusted."
            : $"{SessionGroups.Sum(group => group.Sessions.Count)} host session(s) from Claude Code, Codex, Antigravity and OpenCode/OpenChamber metadata. 'Not running' is a historical session, not an error.";
        UpdateActivityFreshness();
    }

    private static string ProviderLabel(string framework) =>
        framework.ToLowerInvariant() switch
        {
            "claude" or "claude-code" => "Claude Code",
            "codex" => "Codex",
            "antigravity" => "Antigravity",
            "opencode" or "openchamber" => "OpenCode / OpenChamber",
            _ => framework,
        };

    private void ApplyHookEvidence()
    {
        var recent = _agentEvidence.ReadRecent(60)
            .OrderByDescending(entry => entry.Timestamp)
            .Take(30)
            .ToList();

        if (!HookEvidence.SequenceEqual(recent))
        {
            var selected = SelectedHookEvidence;
            _preservingHookEvidenceSelection = true;
            CollectionSync.SyncInPlace(HookEvidence, recent);

            _preservingHookEvidenceSelection = false;
            SelectedHookEvidence = selected is null
                ? null
                : HookEvidence.FirstOrDefault(item =>
                    item.Timestamp == selected.Timestamp &&
                    string.Equals(item.Framework, selected.Framework, StringComparison.Ordinal) &&
                    string.Equals(item.EventType, selected.EventType, StringComparison.Ordinal) &&
                    string.Equals(item.Tool, selected.Tool, StringComparison.Ordinal) &&
                    string.Equals(item.Decision, selected.Decision, StringComparison.Ordinal) &&
                    string.Equals(item.Session, selected.Session, StringComparison.Ordinal) &&
                    string.Equals(item.Call, selected.Call, StringComparison.Ordinal));
            if (SelectedHookEvidence is null && HasSelectedHookEvidence)
            {
                UpdateSelectedHookEvidenceDetails(null);
            }
        }

        _latestEvidenceUtc = HookEvidence.Count == 0
            ? null
            : HookEvidence.Max(item => (DateTimeOffset?)item.Timestamp);
        UpdateActivityFreshness();
    }

    private async Task RefreshEnforcementAsync(bool guardAvailable, string? hookMode)
    {
        EnforcementStatusDto? status = null;
        EnforcementReceiptsSnapshotDto? receipts = null;

        if (_serviceClient is not null)
        {
            try
            {
                status = await _serviceClient
                    .SendAsync<EnforcementStatusDto>(IpcCommandTypes.EnforcementStatus, null, CancellationToken.None)
                    .ConfigureAwait(true);
                receipts = await _serviceClient
                    .SendAsync<EnforcementReceiptsSnapshotDto>(IpcCommandTypes.EnforcementReceipts, null, CancellationToken.None)
                    .ConfigureAwait(true);
            }
            catch (Exception exception) when (exception is
                ServiceUnavailableException or TimeoutException or System.Text.Json.JsonException or IOException)
            {
                // Leave controller telemetry null when the service pipe is absent or busy.
            }
        }

        var normalizedMode = hookMode?.Trim().ToLowerInvariant() is "audit" or "block"
            ? hookMode.Trim().ToLowerInvariant()
            : Security.BlackboxModeText?.Trim().ToLowerInvariant() is "audit" or "block"
                ? Security.BlackboxModeText.Trim().ToLowerInvariant()
                : null;
        var localHookDenies = HookEvidence.Count(entry =>
            string.Equals(entry.EffectiveChannel, "HOST_DENY_SENT", StringComparison.Ordinal));

        var previousLevel = Enforcement.Level;
        var updated = EnforcementSurfaceState.FromReceiptsAndStatus(
            status,
            receipts,
            guardAvailable,
            normalizedMode,
            localHookDenies);
        Enforcement = updated;

        if (!_enforcementReported || updated.Level != previousLevel)
        {
            _enforcementReported = true;
            if (updated.Level != EnforcementLevel.Protected)
            {
                LockTierAlertService.Show(
                    "LockTier protection needs attention",
                    (updated.Level == EnforcementLevel.Unprotected
                        ? "Enforcement is NOT protecting this host. "
                        : "Enforcement is degraded. ") + updated.Summary +
                    " Open Agent Protection to review.",
                    page: typeof(AgentsPageViewModel));
            }
        }
    }

    partial void OnSelectedActivityChanged(BlackboxAuditEntry? value)
    {
        if (value is null && _preservingActivitySelection)
        {
            return;
        }

        var identity = value is null ? null : ActivityIdentity(value);
        if (value is not null && HasSelectedActivity && identity == _selectedActivityIdentity)
        {
            return;
        }

        _selectedActivityIdentity = identity;
        UpdateSelectedActivityDetails();
    }

    private void ApplyFilters()
    {
        var severityFilter = SelectedSeverityFilter == "All severities"
            ? null
            : SelectedSeverityFilter.ToLowerInvariant();
        var filtered = new List<BlackboxAuditEntry>();
        foreach (var entry in _allActivity)
        {
            if (!MatchesActivityFilter(entry, SelectedActivityFilter))
            {
                continue;
            }

            if (!MatchesAgentFilter(entry.Agent, SelectedAgentFilter))
            {
                continue;
            }

            if (severityFilter is not null &&
                !string.Equals(entry.Severity, severityFilter, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            filtered.Add(entry);
        }

        if (Activity.SequenceEqual(filtered))
        {
            return;
        }

        var selectedKey = SelectedActivity is null ? null : ActivityIdentity(SelectedActivity);
        _preservingActivitySelection = true;
        CollectionSync.SyncInPlace(Activity, filtered);

        _preservingActivitySelection = false;
        SelectedActivity = selectedKey is null
            ? null
            : Activity.FirstOrDefault(entry => ActivityIdentity(entry) == selectedKey);
        if (SelectedActivity is null && (HasSelectedActivity || SelectedActivityDetails.Count > 0))
        {
            UpdateSelectedActivityDetails();
        }
    }

    private void UpdateSelectedActivityDetails()
    {
        SelectedActivityDetails.Clear();
        if (SelectedActivity is not { } entry)
        {
            HasSelectedActivity = false;
            SelectedActivityTitle = "Select an activity row to see details.";
            SelectedActivityRawText = string.Empty;
            return;
        }

        HasSelectedActivity = true;
        SelectedActivityTitle = $"{entry.EventLabel} · {entry.Agent}";
        AddActivityDetail("Agent", entry.Agent);
        AddActivityDetail("Event", $"{entry.EventLabel} ({entry.Event})");
        AddActivityDetail("Time", entry.DateTimeText);
        AddActivityDetail("Workspace", entry.Detail?.Workspace);
        AddActivityDetail("Session", entry.SessionFull);
        AddActivityDetail("Task", entry.Detail?.TaskId);
        AddActivityDetail("Tool", entry.Tool);
        AddActivityDetail("Command", entry.Detail?.Command);
        AddActivityDetail("Path", entry.Detail?.Path);
        AddActivityDetail("Mode", entry.Detail?.Mode);
        AddActivityDetail("URL", entry.Detail?.Url);
        AddActivityDetail("Query", entry.Detail?.Query);
        AddActivityDetail("Provider", entry.Detail?.Provider);
        AddActivityDetail("Model", entry.Detail?.Model);
        AddActivityDetail("Package", entry.Detail?.PackageText);
        AddActivityDetail("Result", entry.Detail?.ResultStatus);
        AddActivityDetail("Output", entry.Detail?.ResultText);
        if (entry.Detail?.DurationMs is > 0)
        {
            AddActivityDetail("Duration", FormatDuration(entry.Detail.DurationMs.Value));
        }

        AddActivityDetail("Security", entry.SecurityOutcomeDetail);
        AddActivityDetail("Decision", entry.Decision);
        AddActivityDetail("Severity", entry.Severity);
        AddActivityDetail("Identifier", entry.Identifier);
        AddActivityDetail("Finding", entry.Detail?.FindingTitle);
        AddActivityDetail("Category", entry.Detail?.FindingCategory);
        AddActivityDetail("Evidence", entry.Detail?.FindingEvidence);
        AddActivityDetail("Summary", entry.Details);
        SelectedActivityRawText = RedactAndClamp(entry.RawJson, 20_000);
        OnPropertyChanged(nameof(SelectedActivityVerdictBadge));
        OnPropertyChanged(nameof(IsSelectedActivityBlocked));
        OnPropertyChanged(nameof(IsSelectedActivityFlagged));
        OnPropertyChanged(nameof(IsSelectedActivityPassed));
        OnPropertyChanged(nameof(SelectedActivityExplanationText));
        OnPropertyChanged(nameof(SelectedActivityEventDetailText));
    }

    private void AddActivityDetail(string label, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return;
        }

        SelectedActivityDetails.Add(new ActivityDetailRow(label, RedactAndClamp(value, 8_000)));
    }

    partial void OnSelectedHookEvidenceChanged(AgentEvidenceEvent? value)
    {
        if (value is null && _preservingHookEvidenceSelection)
        {
            return;
        }

        UpdateSelectedHookEvidenceDetails(value);
        OnPropertyChanged(nameof(SelectedHookEvidenceExplanationText));
    }

    private void UpdateSelectedHookEvidenceDetails(AgentEvidenceEvent? evidence)
    {
        SelectedHookEvidenceDetails.Clear();
        if (evidence is null)
        {
            HasSelectedHookEvidence = false;
            IsSelectedHookEvidenceBlocked = false;
            IsSelectedHookEvidenceAllowed = false;
            SelectedHookEvidenceTitle = "Select a hook evidence row to see what was evaluated or blocked.";
            return;
        }

        HasSelectedHookEvidence = true;
        var isFailedClosed = string.Equals(evidence.EffectiveChannel, "FAILED_CLOSED", StringComparison.OrdinalIgnoreCase);
        var isBlocked = isFailedClosed ||
                        string.Equals(evidence.EventType, "GUARD_BLOCKED", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(evidence.Decision, "block", StringComparison.OrdinalIgnoreCase);
        IsSelectedHookEvidenceBlocked = isBlocked;
        IsSelectedHookEvidenceAllowed = !isBlocked &&
                                        string.Equals(evidence.EventType, "GUARD_ALLOWED", StringComparison.OrdinalIgnoreCase);

        var actionLabel = isFailedClosed
            ? "FAILED CLOSED (DENIED)"
            : isBlocked
                ? "BLOCKED"
                : IsSelectedHookEvidenceAllowed
                    ? "ALLOWED"
                    : evidence.EventType;
        SelectedHookEvidenceTitle = string.IsNullOrWhiteSpace(evidence.Tool)
            ? $"{evidence.Framework} · {actionLabel}"
            : $"{evidence.Framework} · {actionLabel} · {evidence.Tool}";

        var evaluationLabel = isFailedClosed
            ? "Fail-closed strict refusal (guard offline or error)"
            : evidence.IsFailure
                ? "Fail-open (guard offline or error)"
                : isBlocked && !string.IsNullOrWhiteSpace(evidence.ErrorCode)
                    ? $"Built-in local fallback guard ({evidence.ErrorCode})"
                    : isBlocked
                        ? "Blackbox guard policy block"
                        : "Evaluated by guard";

        AddHookEvidenceDetail("Date & time", evidence.DateTimeText);
        AddHookEvidenceDetail("Framework", evidence.Framework);
        AddHookEvidenceDetail("Event", evidence.EventType);
        AddHookEvidenceDetail("Evaluation", evaluationLabel);
        AddHookEvidenceDetail("Decision", evidence.Decision);
        AddHookEvidenceDetail("Guard status", evidence.GuardStatus);
        AddHookEvidenceDetail("Tool", evidence.Tool);
        AddHookEvidenceDetail("Channel", evidence.EffectiveChannel);
        if (evidence.DurationMs > 0)
        {
            AddHookEvidenceDetail("Duration", FormatDuration(evidence.DurationMs));
        }

        AddHookEvidenceDetail("Session", evidence.Session);
        AddHookEvidenceDetail("Call ID", evidence.Call);
        AddHookEvidenceDetail("Error", evidence.ErrorCode);

        var finding = FindCorrelatedFinding(evidence, isBlocked);
        var activity = FindCorrelatedActivity(evidence, isBlocked);
        if (finding is not null)
        {
            AddHookEvidenceDetail("Blocked / finding", finding.Title);
            AddHookEvidenceDetail("Category", finding.Category, redact: false);
            AddHookEvidenceDetail("Severity", finding.Severity, redact: false);
            AddHookEvidenceDetail("Identifier", finding.Identifier, redact: false);
            AddHookEvidenceDetail("Outcome", finding.SecurityOutcome, redact: false);
        }

        if (activity is not null)
        {
            AddHookEvidenceDetail("Action", activity.ActionSummary);
            AddHookEvidenceDetail("Command", activity.Detail?.Command);
            AddHookEvidenceDetail("Path", activity.Detail?.Path);
            AddHookEvidenceDetail("URL", activity.Detail?.Url);
            if (finding is null)
            {
                AddHookEvidenceDetail("Activity finding", activity.Detail?.FindingTitle);
                AddHookEvidenceDetail("Outcome", activity.SecurityOutcome);
            }
        }

        if (finding is null && activity is null)
        {
            AddHookEvidenceDetail(
                "Blocked / action",
                "No correlated Blackbox finding or action detail is loaded for this event (hook evidence stores non-sensitive metadata only).");
        }
    }

    private void AddHookEvidenceDetail(string label, string? value, bool redact = true)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return;
        }

        var formatted = redact
            ? RedactAndClamp(value, 8_000)
            : value.Length <= 8_000
                ? value
                : value[..8_000] + "\n… (truncated)";
        SelectedHookEvidenceDetails.Add(new ActivityDetailRow(label, formatted));
    }

    private BlackboxFinding? FindCorrelatedFinding(AgentEvidenceEvent evidence, bool preferBlocked)
    {
        if (evidence.Timestamp == DateTimeOffset.MinValue || _allFindings.Count == 0)
        {
            return null;
        }

        var hasSession = !string.IsNullOrWhiteSpace(evidence.Session);
        var hasTool = !string.IsNullOrWhiteSpace(evidence.Tool);

        if (hasSession)
        {
            var bySession = _allFindings
                .Where(finding => finding.Timestamp.HasValue &&
                                  string.Equals(finding.Session, evidence.Session, StringComparison.OrdinalIgnoreCase) &&
                                  (!hasTool || string.Equals(finding.Tool, evidence.Tool, StringComparison.OrdinalIgnoreCase)) &&
                                  Math.Abs((finding.Timestamp!.Value - evidence.Timestamp).TotalSeconds) <= 15)
                .OrderByDescending(finding => preferBlocked && finding.IsBlocked)
                .ThenBy(finding => Math.Abs((finding.Timestamp!.Value - evidence.Timestamp).TotalSeconds))
                .FirstOrDefault();
            if (bySession is not null)
            {
                return bySession;
            }
        }

        return _allFindings
            .Where(finding => finding.Timestamp.HasValue &&
                              MatchesFrameworkAgent(finding.Agent, evidence.Framework) &&
                              (!hasTool || string.Equals(finding.Tool, evidence.Tool, StringComparison.OrdinalIgnoreCase)) &&
                              Math.Abs((finding.Timestamp!.Value - evidence.Timestamp).TotalSeconds) <= 5)
            .OrderByDescending(finding => preferBlocked && finding.IsBlocked)
            .ThenBy(finding => Math.Abs((finding.Timestamp!.Value - evidence.Timestamp).TotalSeconds))
            .FirstOrDefault();
    }

    private BlackboxAuditEntry? FindCorrelatedActivity(AgentEvidenceEvent evidence, bool preferBlocked)
    {
        if (_allActivity.Count == 0)
        {
            return null;
        }

        if (!string.IsNullOrWhiteSpace(evidence.Call))
        {
            var byCall = _allActivity.FirstOrDefault(entry =>
                string.Equals(entry.Detail?.ToolCallId, evidence.Call, StringComparison.OrdinalIgnoreCase));
            if (byCall is not null)
            {
                return byCall;
            }
        }

        if (evidence.Timestamp == DateTimeOffset.MinValue)
        {
            return null;
        }

        var hasTool = !string.IsNullOrWhiteSpace(evidence.Tool);
        if (!string.IsNullOrWhiteSpace(evidence.Session))
        {
            var bySession = _allActivity
                .Where(entry => entry.Timestamp.HasValue &&
                                string.Equals(entry.SessionFull, evidence.Session, StringComparison.OrdinalIgnoreCase) &&
                                (!hasTool || string.Equals(entry.Tool, evidence.Tool, StringComparison.OrdinalIgnoreCase)) &&
                                Math.Abs((entry.Timestamp!.Value - evidence.Timestamp).TotalSeconds) <= 15)
                .OrderByDescending(entry => preferBlocked && entry.IsBlocked)
                .ThenBy(entry => Math.Abs((entry.Timestamp!.Value - evidence.Timestamp).TotalSeconds))
                .FirstOrDefault();
            if (bySession is not null)
            {
                return bySession;
            }
        }

        return _allActivity
            .Where(entry => entry.Timestamp.HasValue &&
                            MatchesFrameworkAgent(entry.Agent, evidence.Framework) &&
                            (!hasTool || string.Equals(entry.Tool, evidence.Tool, StringComparison.OrdinalIgnoreCase)) &&
                            Math.Abs((entry.Timestamp!.Value - evidence.Timestamp).TotalSeconds) <= 5)
            .OrderByDescending(entry => preferBlocked && entry.IsBlocked)
            .ThenBy(entry => Math.Abs((entry.Timestamp!.Value - evidence.Timestamp).TotalSeconds))
            .FirstOrDefault();
    }

    private static bool MatchesFrameworkAgent(string? agent, string framework)
    {
        if (string.Equals(agent, framework, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return string.Equals(framework, "opencode", StringComparison.OrdinalIgnoreCase) &&
               string.Equals(agent, "openchamber", StringComparison.OrdinalIgnoreCase);
    }

    private static bool MatchesActivityFilter(BlackboxAuditEntry entry, string filter) =>
        filter switch
        {
            "Sessions" => entry.Category == "sessions",
            "API calls" => entry.Category == "api",
            "Tool calls" => entry.Category == "tools",
            "Installs" => entry.Category == "installs",
            "File access" => entry.Category == "file",
            "Threats" => entry.IsThreat,
            _ => true,
        };

    private static bool MatchesAgentFilter(string? agent, string filter) =>
        filter == "All agents" ||
        string.Equals(agent, filter, StringComparison.OrdinalIgnoreCase) ||
        (string.Equals(filter, "OpenCode", StringComparison.OrdinalIgnoreCase) &&
         string.Equals(agent, "openchamber", StringComparison.OrdinalIgnoreCase));

    private static string ActivityIdentity(BlackboxAuditEntry entry) =>
        entry.RawJson.Length > 0
            ? entry.RawJson
            : string.Join(
                '|',
                entry.Timestamp?.ToUnixTimeMilliseconds(),
                entry.Event,
                entry.Agent,
                entry.Session,
                entry.Tool,
                entry.Identifier,
                entry.Action);

    private static string RedactAndClamp(string value, int limit)
    {
        var redacted = SecretPattern.Replace(value, "$1=[redacted]");
        redacted = BearerPattern.Replace(redacted, "Bearer [redacted]");
        redacted = LongHexPattern.Replace(redacted, "[redacted-hex]");
        return redacted.Length <= limit ? redacted : redacted[..limit] + "\n… (truncated)";
    }

    private static string FormatDuration(long milliseconds) => milliseconds switch
    {
        < 1000 => $"{milliseconds} ms",
        < 60_000 => $"{milliseconds / 1000.0:0.0} s",
        _ => $"{milliseconds / 60_000.0:0.0} min",
    };

    private static string? ReadString(JsonObject? element, string propertyName) =>
        element?[propertyName] is JsonValue value && value.TryGetValue<string>(out var text)
            ? text
            : null;

    private static bool ReadBool(JsonObject? element, string propertyName, bool fallback) =>
        element?[propertyName] is JsonValue value && value.TryGetValue<bool>(out var result)
            ? result
            : fallback;

    private static int ReadInt(JsonObject? element, string propertyName) =>
        element?[propertyName] is JsonValue value && value.TryGetValue<int>(out var result)
            ? result
            : 0;
}

public sealed record AgentSessionRow(
    string Provider,
    string Title,
    string Workspace,
    string LastSeen,
    bool Live)
{
    public string LiveText => Live ? "live" : "not running";

    public string LiveTooltip => Live
        ? "Session data was updated within the last 5 minutes, or its host process is running."
        : "Historical session: no update in the last 5 minutes and no visible host process. The session data is kept.";
}

public sealed record AgentSessionGroup(string Provider, IReadOnlyList<AgentSessionRow> Sessions);

public sealed record ActivityDetailRow(string Label, string Value);
