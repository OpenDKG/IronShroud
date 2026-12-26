// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Globalization;
using LockTier.Contracts.Blackbox;
using LockTier.Presentation;
using CommunityToolkit.Mvvm.Input;

namespace LockTier.UI.Avalonia;

public sealed record MiniBlockedNetworkItem(string Title, string Detail, string Badge);

public sealed record MiniAttentionItem(
    string Severity,
    string Title,
    string Detail,
    string TargetRoute)
{
    public bool IsCritical => string.Equals(Severity, "CRITICAL", StringComparison.OrdinalIgnoreCase);
    public bool IsWarning => !IsCritical;
}

/// <summary>
/// Compact widget-like home page for Mini mode showing only blocked/pending items across
/// Network, AI Agents, and Privacy alongside quick protection toggles and core links.
/// </summary>
public sealed partial class MiniHomePageViewModel : PageViewModel, IActivatablePage, IDisposable
{
    private const int MaxItemsPerSection = 8;

    private const int MaxRecentAgentEntries = 4;

    private readonly Action _openNetworkOverview;
    private readonly Action _openPrivacy;
    private readonly Action _openAgents;
    private readonly Action _openSettings;
    private readonly Action _openSupport;
    private readonly Action _openWebsite;
    private readonly Func<Task> _openGitHub;
    private readonly Action _expandView;
    private readonly Action _openThreatShield;
    private readonly Action _openDeviceShield;

    public MiniHomePageViewModel(
        OverviewPageViewModel overview,
        FirewallPageViewModel firewall,
        PrivacyShieldPageViewModel privacyShield,
        AgentsPageViewModel agents,
        string versionText,
        Action openNetworkOverview,
        Action openPrivacy,
        Action openAgents,
        Action openSettings,
        Action openSupport,
        Action openWebsite,
        Func<Task> openGitHub,
        Action expandView,
        ThreatShieldPageViewModel? threatShield = null,
        Action? openThreatShield = null,
        DeviceShieldPageViewModel? deviceShield = null,
        Action? openDeviceShield = null)
        : base("Mini", "Compact blocked activity monitor", "M")
    {
        Overview = overview ?? throw new ArgumentNullException(nameof(overview));
        Firewall = firewall ?? throw new ArgumentNullException(nameof(firewall));
        PrivacyShield = privacyShield ?? throw new ArgumentNullException(nameof(privacyShield));
        Agents = agents ?? throw new ArgumentNullException(nameof(agents));
        ThreatShield = threatShield;
        DeviceShield = deviceShield;
        VersionText = versionText ?? string.Empty;
        _openNetworkOverview = openNetworkOverview ?? throw new ArgumentNullException(nameof(openNetworkOverview));
        _openPrivacy = openPrivacy ?? throw new ArgumentNullException(nameof(openPrivacy));
        _openAgents = openAgents ?? throw new ArgumentNullException(nameof(openAgents));
        _openSettings = openSettings ?? throw new ArgumentNullException(nameof(openSettings));
        _openSupport = openSupport ?? throw new ArgumentNullException(nameof(openSupport));
        _openWebsite = openWebsite ?? throw new ArgumentNullException(nameof(openWebsite));
        _openGitHub = openGitHub ?? throw new ArgumentNullException(nameof(openGitHub));
        _expandView = expandView ?? throw new ArgumentNullException(nameof(expandView));
        _openThreatShield = openThreatShield ?? expandView;
        _openDeviceShield = openDeviceShield ?? expandView;

        Firewall.PropertyChanged += OnChildPropertyChanged;
        PrivacyShield.PropertyChanged += OnChildPropertyChanged;
        Agents.PropertyChanged += OnChildPropertyChanged;
        Agents.Security.PropertyChanged += OnChildPropertyChanged;
        if (ThreatShield is not null)
        {
            ThreatShield.PropertyChanged += OnChildPropertyChanged;
        }
        if (DeviceShield is not null)
        {
            DeviceShield.PropertyChanged += OnChildPropertyChanged;
        }
        Firewall.Rules.CollectionChanged += OnFirewallCollectionChanged;
        Firewall.Decisions.CollectionChanged += OnFirewallCollectionChanged;
        Firewall.Pending.CollectionChanged += OnFirewallCollectionChanged;
        Agents.Activity.CollectionChanged += OnAgentsCollectionChanged;
        PrivacyShield.RecentBlockedGroups.CollectionChanged += OnPrivacyCollectionChanged;

        SyncBlockedNetwork();
        SyncBlockedAgents();
        SyncBlockedPrivacy();
        SyncRecentAgentActivity();
        SyncAttentionItems();
    }

    public FirewallPageViewModel Firewall { get; }

    public PrivacyShieldPageViewModel PrivacyShield { get; }

    public AgentsPageViewModel Agents { get; }

    public OverviewPageViewModel Overview { get; }

    public ThreatShieldPageViewModel? ThreatShield { get; }

    public bool HasThreatShield => ThreatShield is not null;

    public DeviceShieldPageViewModel? DeviceShield { get; }

    public bool HasDeviceShield => DeviceShield is not null;

    public bool IsDeviceShieldOn => DeviceShield?.ClipboardShieldEnabled ?? false;

    public string DeviceShieldButtonText => IsDeviceShieldOn ? "Device: ON" : "Device: OFF";

    [RelayCommand]
    private void OpenThreatShield() => _openThreatShield();

    [RelayCommand]
    private void OpenDeviceShield() => _openDeviceShield();

    [RelayCommand]
    private void ToggleDeviceShield()
    {
        if (DeviceShield is null)
        {
            return;
        }

        DeviceShield.ToggleClipboardShieldCommand.Execute(null);
        OnPropertyChanged(nameof(IsDeviceShieldOn));
        OnPropertyChanged(nameof(DeviceShieldButtonText));
    }

    public string VersionText { get; }

    public ObservableCollection<MiniBlockedNetworkItem> BlockedNetwork { get; } = [];

    public ObservableCollection<BlackboxAuditEntry> BlockedAgents { get; } = [];

    /// <summary>The last few guard-observed actions, shown under the throughput chart.</summary>
    public ObservableCollection<BlackboxAuditEntry> RecentAgentActivity { get; } = [];

    public bool HasAgentActivity => RecentAgentActivity.Count > 0;

    public ObservableCollection<RecentBlockedGroup> BlockedPrivacy { get; } = [];

    public ObservableCollection<MiniAttentionItem> AttentionItems { get; } = [];

    private bool _isAttentionExpanded;

    public bool IsAttentionExpanded
    {
        get => _isAttentionExpanded;
        set
        {
            if (_isAttentionExpanded != value)
            {
                _isAttentionExpanded = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(ShowAttentionList));
                OnPropertyChanged(nameof(AttentionToggleText));
            }
        }
    }

    public bool HasAttentionItems => AttentionItems.Count > 0;

    public bool HasNoAttentionItems => AttentionItems.Count == 0;

    public bool ShowAttentionList => HasAttentionItems && IsAttentionExpanded;

    public string AttentionSummaryText => HasAttentionItems
        ? $"{AttentionItems.Count} item{(AttentionItems.Count == 1 ? string.Empty : "s")} need your attention"
        : "All clear — nothing needs your attention";

    public string AttentionToggleText => IsAttentionExpanded ? "Hide ▴" : "Review ▾";

    [RelayCommand]
    private void ToggleAttentionExpanded() => IsAttentionExpanded = !IsAttentionExpanded;

    [RelayCommand]
    private void OpenAttentionItem(MiniAttentionItem? item)
    {
        if (item is null)
        {
            Expand();
            return;
        }

        switch (item.TargetRoute)
        {
            case "firewall":
                OpenNetworkOverview();
                break;
            case "neural":
                OpenNeural();
                break;
            case "guard":
                OpenThreatShield();
                break;
            case "device":
                OpenDeviceShield();
                break;
            case "agents":
                OpenAgents();
                break;
            case "privacy":
                OpenPrivacy();
                break;
            default:
                Expand();
                break;
        }
    }

    public bool HasBlockedNetwork => BlockedNetwork.Count > 0;

    public bool HasBlockedAgents => BlockedAgents.Count > 0;

    public bool HasBlockedPrivacy => BlockedPrivacy.Count > 0;

    // While the service has not answered the shield state is unknown, not OFF.
    public string ShieldButtonText => !Firewall.ProtectionKnown
        ? "Firewall: ..."
        : Firewall.ShieldEnabled ? "Firewall: ON" : "Firewall: OFF";

    /// <summary>Shield entry of the module health row, same model as the header lamp.</summary>
    public string ShieldLevelText => ShieldProtection.ShieldText(Firewall.ShieldLevel, Firewall.VerifiedByOs);

    public bool IsShieldToneOk => ShieldProtection.Tone(Firewall.ShieldLevel) == "ok";

    public bool IsShieldToneWarn => ShieldProtection.Tone(Firewall.ShieldLevel) == "warn";

    public bool IsShieldToneFail => ShieldProtection.Tone(Firewall.ShieldLevel) == "fail";

    public bool IsShieldToneIdle => ShieldProtection.Tone(Firewall.ShieldLevel) == "idle";

    public string PrivacyButtonText => PrivacyShield.Enabled ? "Privacy DNS: ON" : "Privacy DNS: OFF";

    public bool CanTogglePrivacy => PrivacyShield.IsSupported && !PrivacyShield.IsBusy;

    public string ThreatShieldButtonText => ThreatShield is null
        ? "Guard: OFF"
        : ThreatShield.IsBlockMode ? "Guard: BLOCK" : "Guard: AUDIT";

    public bool IsThreatShieldBlock => ThreatShield?.IsBlockMode == true;

    public string AgentGuardButtonText => Agents.Security.BlackboxModeIsBlock
        ? "Agent Guard: BLOCK"
        : "Agent Guard: AUDIT";

    public bool IsAgentGuardBlock => Agents.Security.BlackboxModeIsBlock;

    public string NetworkBlockedCountText
    {
        get
        {
            var count = Math.Max(
                BlockedNetwork.Count,
                Firewall.Rules.Count(r => r.IsBlock) + Firewall.Decisions.Count(d => d.IsBlock));
            return count.ToString(CultureInfo.InvariantCulture) + " blocked";
        }
    }

    public string AgentsBlockedCountText =>
        Math.Max(Agents.BlockSummary.Blocked, BlockedAgents.Count).ToString("N0", CultureInfo.InvariantCulture) + " blocked";

    public string PrivacyBlockedCountText => PrivacyShield.BlockedCountText + " blocked";

    public void Activate()
    {
        Overview.ActivateSummary();
        (PrivacyShield as IActivatablePage).Activate();
        (Agents as IActivatablePage).Activate();
    }

    public void Deactivate()
    {
        (Overview as IActivatablePage).Deactivate();
        (PrivacyShield as IActivatablePage).Deactivate();
        (Agents as IActivatablePage).Deactivate();
    }

    private string _actionErrorText = string.Empty;

    /// <summary>Inline failure text for a Shield or Privacy toggle; empty when the last action worked.</summary>
    public string ActionErrorText => _actionErrorText;

    public bool HasActionError => !string.IsNullOrEmpty(_actionErrorText);

    private void SetActionError(string text)
    {
        if (_actionErrorText == text)
        {
            return;
        }

        _actionErrorText = text;
        OnPropertyChanged(nameof(ActionErrorText));
        OnPropertyChanged(nameof(HasActionError));
    }

    [RelayCommand]
    private async Task ToggleShieldAsync()
    {
        SetActionError(string.Empty);
        if (Firewall.ToggleShieldCommand.CanExecute(null))
        {
            await Firewall.ToggleShieldCommand.ExecuteAsync(null);
        }

        if (!string.IsNullOrWhiteSpace(Firewall.ShieldActionError))
        {
            SetActionError(Firewall.ShieldActionError);
        }
    }

    [RelayCommand]
    private async Task TogglePrivacyAsync()
    {
        SetActionError(string.Empty);
        if (!PrivacyShield.IsSupported || PrivacyShield.IsBusy)
        {
            return;
        }

        var turnOn = !PrivacyShield.Enabled;
        if (!await PrivacyShield.SetEnabledFromHomeAsync(turnOn))
        {
            var reason = string.IsNullOrWhiteSpace(PrivacyShield.StatusText) ? "the local service did not apply it" : PrivacyShield.StatusText;
            SetActionError($"Could not turn {(turnOn ? "on" : "off")} Privacy Shield: {reason}");
        }
    }

    [RelayCommand]
    private void ToggleThreatShieldMode()
    {
        SetActionError(string.Empty);
        if (ThreatShield is null)
        {
            return;
        }

        if (ThreatShield.IsBlockMode)
        {
            if (ThreatShield.SetAuditModeCommand.CanExecute(null))
            {
                ThreatShield.SetAuditModeCommand.Execute(null);
            }
        }
        else if (ThreatShield.SetBlockModeCommand.CanExecute(null))
        {
            ThreatShield.SetBlockModeCommand.Execute(null);
        }
    }

    [RelayCommand]
    private void ToggleAgentGuardMode()
    {
        SetActionError(string.Empty);
        var nextMode = Agents.Security.BlackboxModeIsBlock ? "audit" : "block";
        if (Agents.Security.SetBlackboxModeCommand.CanExecute(nextMode))
        {
            Agents.Security.SetBlackboxModeCommand.Execute(nextMode);
        }
    }

    [RelayCommand]
    private void OpenNetworkOverview() => _openNetworkOverview();

    [RelayCommand]
    private void OpenPrivacy() => _openPrivacy();

    [RelayCommand]
    private void OpenAgents() => _openAgents();

    [RelayCommand]
    private void OpenSettings() => _openSettings();

    [RelayCommand]
    private void OpenSupport() => _openSupport();

    [RelayCommand]
    private Task OpenGitHubAsync() => _openGitHub();

    [RelayCommand]
    private void Expand() => _expandView();

    public void Dispose()
    {
        Firewall.PropertyChanged -= OnChildPropertyChanged;
        PrivacyShield.PropertyChanged -= OnChildPropertyChanged;
        Agents.PropertyChanged -= OnChildPropertyChanged;
        Agents.Security.PropertyChanged -= OnChildPropertyChanged;
        if (ThreatShield is not null)
        {
            ThreatShield.PropertyChanged -= OnChildPropertyChanged;
        }
        if (DeviceShield is not null)
        {
            DeviceShield.PropertyChanged -= OnChildPropertyChanged;
        }
        if (Neural is not null)
        {
            Neural.PropertyChanged -= OnNeuralPropertyChanged;
        }
        Firewall.Rules.CollectionChanged -= OnFirewallCollectionChanged;
        Firewall.Decisions.CollectionChanged -= OnFirewallCollectionChanged;
        Firewall.Pending.CollectionChanged -= OnFirewallCollectionChanged;
        Agents.Activity.CollectionChanged -= OnAgentsCollectionChanged;
        PrivacyShield.RecentBlockedGroups.CollectionChanged -= OnPrivacyCollectionChanged;
    }

    private void OnFirewallCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        SyncBlockedNetwork();
        SyncAttentionItems();
        OnPropertyChanged(nameof(NetworkBlockedCountText));
    }

    private void OnAgentsCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        SyncBlockedAgents();
        SyncRecentAgentActivity();
        SyncAttentionItems();
        OnPropertyChanged(nameof(AgentsBlockedCountText));
    }

    [RelayCommand]
    private void OpenWebsite() => _openWebsite();

    private void SyncRecentAgentActivity()
    {
        RecentAgentActivity.Clear();
        var count = Math.Min(MaxRecentAgentEntries, Agents.Activity.Count);
        for (var i = 0; i < count; i++)
        {
            RecentAgentActivity.Add(Agents.Activity[i]);
        }

        OnPropertyChanged(nameof(HasAgentActivity));
    }

    private void OnPrivacyCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        SyncBlockedPrivacy();
        OnPropertyChanged(nameof(PrivacyBlockedCountText));
    }

    private void OnChildPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        OnPropertyChanged(nameof(ShieldButtonText));
        OnPropertyChanged(nameof(ShieldLevelText));
        OnPropertyChanged(nameof(IsShieldToneOk));
        OnPropertyChanged(nameof(IsShieldToneWarn));
        OnPropertyChanged(nameof(IsShieldToneFail));
        OnPropertyChanged(nameof(IsShieldToneIdle));
        OnPropertyChanged(nameof(PrivacyButtonText));
        OnPropertyChanged(nameof(CanTogglePrivacy));
        OnPropertyChanged(nameof(ThreatShieldButtonText));
        OnPropertyChanged(nameof(IsThreatShieldBlock));
        OnPropertyChanged(nameof(AgentGuardButtonText));
        OnPropertyChanged(nameof(IsAgentGuardBlock));
        OnPropertyChanged(nameof(NetworkBlockedCountText));
        OnPropertyChanged(nameof(AgentsBlockedCountText));
        OnPropertyChanged(nameof(PrivacyBlockedCountText));
        SyncAttentionItems();
    }

    internal void SyncAttentionItems()
    {
        var items = new List<MiniAttentionItem>();

        if (Firewall.Pending.Count > 0)
        {
            var first = Firewall.Pending[0];
            items.Add(new MiniAttentionItem(
                "WARN",
                $"{Firewall.Pending.Count} app{(Firewall.Pending.Count == 1 ? string.Empty : "s")} awaiting Firewall decision",
                $"Latest: {first.AppName} → {first.RemoteSummary}",
                "firewall"));
        }

        if (Neural is { HighConfCount: > 0 })
        {
            items.Add(new MiniAttentionItem(
                "CRITICAL",
                $"{Neural.HighConfCount} high-confidence Neural AI alert{(Neural.HighConfCount == 1 ? string.Empty : "s")}",
                "Inspect behavioral signals, quarantine, or allowlist.",
                "neural"));
        }

        if (ThreatShield is { BlockedHitCount: > 0 })
        {
            items.Add(new MiniAttentionItem(
                "CRITICAL",
                $"{ThreatShield.BlockedHitCount} LockTier Guard block{(ThreatShield.BlockedHitCount == 1 ? string.Empty : "s")}",
                "Malware, ransomware, or IOC activity blocked.",
                "guard"));
        }

        if (DeviceShield is { ClipboardBlockedCount: > 0 })
        {
            items.Add(new MiniAttentionItem(
                "WARN",
                $"{DeviceShield.ClipboardBlockedCount} Clipboard Shield intercept{(DeviceShield.ClipboardBlockedCount == 1 ? string.Empty : "s")}",
                "ClickFix lure, crypto-clipper, or secret auto-clear.",
                "device"));
        }

        if (Firewall.ProtectionKnown && !Firewall.ShieldEnabled)
        {
            items.Add(new MiniAttentionItem(
                "WARN",
                "OS Firewall Shield is OFF",
                "Outbound application Ask/Block enforcement is paused.",
                "firewall"));
        }

        if (Agents.Enforcement.IsUnprotected)
        {
            items.Add(new MiniAttentionItem(
                "WARN",
                "AI Agent Guard needs attention",
                Agents.Enforcement.Summary,
                "agents"));
        }

        if (DeviceShield is not null &&
            DeviceShield.OsPostureChecks.Any(c => !c.IsPass))
        {
            var warnCount = DeviceShield.OsPostureChecks.Count(c => !c.IsPass);
            items.Add(new MiniAttentionItem(
                "WARN",
                $"{warnCount} OS Hardening recommendation{(warnCount == 1 ? string.Empty : "s")}",
                "Open Device Shield → OS Hardening for 1-click fixes.",
                "device"));
        }

        AttentionItems.Clear();
        foreach (var item in items.Take(MaxItemsPerSection))
        {
            AttentionItems.Add(item);
        }

        OnPropertyChanged(nameof(HasAttentionItems));
        OnPropertyChanged(nameof(HasNoAttentionItems));
        OnPropertyChanged(nameof(ShowAttentionList));
        OnPropertyChanged(nameof(AttentionSummaryText));
    }

    private void SyncBlockedNetwork()
    {
        BlockedNetwork.Clear();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var rule in Firewall.Rules)
        {
            if (rule is null || !rule.HasRuleSpec)
            {
                continue;
            }

            if (!rule.IsBlock || !seen.Add(rule.Application + "|" + rule.DirectionText))
            {
                continue;
            }

            BlockedNetwork.Add(new MiniBlockedNetworkItem(
                rule.Application,
                $"{rule.DirectionText} · {rule.ProtocolText} · ports {rule.PortsText}",
                "BLOCKED"));
            if (BlockedNetwork.Count >= MaxItemsPerSection)
            {
                break;
            }
        }

        if (BlockedNetwork.Count < MaxItemsPerSection)
        {
            foreach (var decision in Firewall.Decisions)
            {
                if (!decision.IsBlock || !seen.Add(decision.AppName + "|Out"))
                {
                    continue;
                }

                BlockedNetwork.Add(new MiniBlockedNetworkItem(
                    decision.AppName,
                    $"Shield rule · {decision.DecidedText}",
                    "BLOCKED"));
                if (BlockedNetwork.Count >= MaxItemsPerSection)
                {
                    break;
                }
            }
        }

        OnPropertyChanged(nameof(HasBlockedNetwork));
    }

    private void SyncBlockedAgents()
    {
        BlockedAgents.Clear();
        foreach (var entry in Agents.Activity)
        {
            if (!entry.IsBlocked && !entry.IsThreat)
            {
                continue;
            }

            BlockedAgents.Add(entry);
            if (BlockedAgents.Count >= MaxItemsPerSection)
            {
                break;
            }
        }

        OnPropertyChanged(nameof(HasBlockedAgents));
    }

    private void SyncBlockedPrivacy()
    {
        BlockedPrivacy.Clear();
        foreach (var group in PrivacyShield.RecentBlockedGroups)
        {
            BlockedPrivacy.Add(group);
            if (BlockedPrivacy.Count >= MaxItemsPerSection)
            {
                break;
            }
        }

        OnPropertyChanged(nameof(HasBlockedPrivacy));
    }
}
