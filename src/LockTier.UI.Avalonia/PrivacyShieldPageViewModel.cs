// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Privacy;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

public sealed record PrivacyShieldProfileOption(PrivacyShieldProfile Value, string Label)
{
    public override string ToString() => Label;
}

public sealed record PrivacyShieldResolverOption(
    string Key,
    string Label,
    string Description,
    string UpstreamDns,
    bool EncryptViaDoh)
{
    public override string ToString() => Label;
}

public sealed record PrivacyShieldAdapterOption(
    string Name,
    string Description,
    string DnsText,
    bool HasDefaultRoute,
    bool UsesResolver = false,
    bool HasFallback = false)
{
    public string DisplayName => HasDefaultRoute
        ? $"{Name} — default route · DNS {DnsText}"
        : $"{Name} — DNS {DnsText}";

    public override string ToString() => DisplayName;
}

public sealed partial class PrivacyShieldSourceRow : ObservableObject
{
    public PrivacyShieldSourceRow(PrivacyShieldSourceInfo source)
    {
        Id = source.Id;
        Name = source.Name;
        License = source.License;
        Description = source.Description;
    }

    public string Id { get; }

    public string Name { get; }

    public string License { get; }

    public string Description { get; }

    [ObservableProperty]
    private bool _enabled;

    [ObservableProperty]
    private int _entries;

    [ObservableProperty]
    private string _updatedText = "not downloaded";

    [ObservableProperty]
    private string _errorText = string.Empty;
}

/// <summary>A blocked DNS event with the current allow/block action for that domain.</summary>
public sealed class BlockedEventRow(PrivacyShieldBlockedEvent blocked, bool isAllowed)
{
    public string Domain => blocked.Domain;

    public string AppDisplay => blocked.AppDisplay;

    public string AppPath => blocked.AppPath;

    public string CategoryText => blocked.CategoryText;

    public DateTimeOffset TimestampUtc => blocked.BlockedUtc;

    public string DateTimeText => blocked.BlockedUtc == DateTimeOffset.MinValue
        ? "—"
        : blocked.BlockedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    public bool IsAllowed => isAllowed;

    public bool CanAllow => !isAllowed;

    public bool CanBlock => isAllowed;

    public string StateText => isAllowed ? "allowed" : "blocked";

    public string Tooltip => (string.IsNullOrWhiteSpace(blocked.AppPath)
        ? $"{blocked.Domain}\nBlocked app: {blocked.AppDisplay}\nCategory: {blocked.CategoryText}"
        : $"{blocked.Domain}\nBlocked app: {blocked.AppDisplay}\nPath: {blocked.AppPath}\nCategory: {blocked.CategoryText}") +
        (string.IsNullOrWhiteSpace(ProvenanceText) ? string.Empty : $"\n{ProvenanceText}");

    /// <summary>Local list provenance; never sent to Blackbox as free text.</summary>
    public string ProvenanceText => blocked.SourceId.Length == 0
        ? string.Empty
        : $"Source: {blocked.SourceName} ({blocked.SourceId}) {blocked.SourceVersion} · " +
          $"{blocked.DetectionReason} · LockTier {blocked.LockTierVersion}".TrimEnd(' ', '·');
}

/// <summary>One (domain, app) pair in the live list, so a chatty app cannot flood the page.</summary>
public sealed class RecentBlockedGroup(
    string domain,
    string appDisplay,
    string categoryText,
    int count,
    DateTimeOffset lastUtc,
    BlockedEventRow latest)
{
    public string Domain => domain;

    public string AppDisplay => appDisplay;

    public string CategoryText => categoryText;

    public int Count => count;

    public string CountText => count > 1 ? $"{count}x" : string.Empty;

    public DateTimeOffset LastUtc => lastUtc;

    public string LastLocalDateTimeText => lastUtc == DateTimeOffset.MinValue
        ? "—"
        : lastUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    public BlockedEventRow Latest => latest;

    public bool CanAllow => latest.CanAllow;

    public bool CanBlock => latest.CanBlock;

    public string Tooltip => $"{latest.Tooltip}\nSeen {count} time(s) in the live window.";
}

/// <summary>One domain inside an application's retained history group.</summary>
public sealed class BlockedHistoryDomainRow(
    string domain,
    string categoryText,
    int count,
    DateTimeOffset lastUtc,
    BlockedEventRow latest)
{
    public string Domain => domain;

    public string CategoryText => categoryText;

    public int Count => count;

    public string CountText => count > 1 ? $"{count}x" : string.Empty;

    public DateTimeOffset LastUtc => lastUtc;

    public string LastLocalDateTimeText => lastUtc == DateTimeOffset.MinValue
        ? "—"
        : lastUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    public BlockedEventRow Latest => latest;

    public bool CanAllow => latest.CanAllow;

    public bool CanBlock => latest.CanBlock;

    public string Tooltip => $"{latest.Tooltip}\nSeen {count} time(s) in the retained history.";
}

/// <summary>One application in the retained history, expandable to its blocked domains.</summary>
public sealed class BlockedHistoryAppGroup(
    string appDisplay,
    string appPath,
    IReadOnlyList<BlockedHistoryDomainRow> domains,
    DateTimeOffset lastUtc) : INotifyPropertyChanged
{
    private bool _isExpanded;

    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>
    /// Bound two-way to the Expander. The page refreshes every two seconds and rebuilds this list,
    /// so the open/closed state has to live on the item instead of the control, otherwise a group
    /// collapses while the user is reading it.
    /// </summary>
    public bool IsExpanded
    {
        get => _isExpanded;
        set
        {
            if (_isExpanded == value)
            {
                return;
            }

            _isExpanded = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsExpanded)));
        }
    }

    public string AppDisplay => appDisplay;

    public string AppPath => appPath;

    public IReadOnlyList<BlockedHistoryDomainRow> Domains => domains;

    public int TotalBlocks => domains.Sum(domain => domain.Count);

    public int DomainCount => domains.Count;

    public DateTimeOffset LastUtc => lastUtc;

    public string LastLocalDateTimeText => lastUtc == DateTimeOffset.MinValue
        ? "—"
        : lastUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    public string SummaryText => $"{TotalBlocks} blocks · {DomainCount} domains";

    public string Tooltip => string.IsNullOrWhiteSpace(appPath)
        ? appDisplay
        : $"{appDisplay}\n{appPath}";
}

/// <summary>
/// Privacy Shield is a local DNS filter. Complete installation enables the resolver; a partial
/// installation leaves it opt-in. The service never changes adapter DNS settings; the user must
/// point Windows at the displayed loopback resolver explicitly.
/// </summary>
public sealed partial class PrivacyShieldPageViewModel : PageViewModel, IActivatablePage, IDisposable
{
    private static readonly System.Net.Http.HttpClient PrivacyShareHttp = CreatePrivacyShareHttp();

    private static System.Net.Http.HttpClient CreatePrivacyShareHttp()
    {
        var handler = new System.Net.Http.SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(2),
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        };
        var client = new System.Net.Http.HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(4),
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("LockTier-LockTierGuard/2.2");
        return client;
    }

    private readonly IServiceRequestClient? _client;
    private readonly IUserInteraction _ui;
    private readonly IDnsAdapterHelper _dnsHelper;
    private readonly IUiTimer? _statsTimer;
    private readonly BlackboxGraphLookup _graphLookup = new();
    private bool _updating;
    private bool _resolverActive;

    /// <summary>True while the service reports the resolver as running (Overview wording).</summary>
    public bool IsResolverActive => _resolverActive;
    private bool _statsRefreshing;
    private int _consecutiveStatsFailures;
    private readonly HashSet<string> _sharedPrivacyDomains = new(StringComparer.OrdinalIgnoreCase);
    private DateTimeOffset _lastPrivacyShareUtc = DateTimeOffset.MinValue;
    private int _privacyShareInFlight;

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
        ? "Opt-in active — sharing anonymized non-PII blocked threat indicators with LockTierGuard (zero browsing history, IPs, or personal data). OFF by default across all editions."
        : "OFF by default (strict opt-in across Community & Enterprise). Local DNS filtering and blocklist updates remain 100% active.";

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
        }
    }

    [RelayCommand]
    private void SetCommunitySharingOff()
    {
        if (ThreatSharingConsent.TrySetCommunitySharing(false))
        {
            IsCommunitySharingEnabled = false;
        }
    }
    private readonly HashSet<string> _expandedHistoryApps = new(StringComparer.OrdinalIgnoreCase);
    private string? _blockedHistorySignature;
    private DateTimeOffset _lastDohScanUtc = DateTimeOffset.MinValue;
    private DateTimeOffset _lastAdapterScanUtc = DateTimeOffset.MinValue;
    private bool _dohScanRunning;
    private bool _adapterScanRunning;
    private bool _disposed;

    private static readonly TimeSpan DohScanInterval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan AdapterScanInterval = TimeSpan.FromSeconds(15);

    public PrivacyShieldPageViewModel(
        IServiceRequestClient? serviceClient,
        IUserInteraction ui,
        IDnsAdapterHelper dnsHelper,
        IUiTimerFactory timers)
        : base("Privacy Shield", "DNS Protection — local DNS filtering; complete installation enables the resolver", "P")
    {
        ArgumentNullException.ThrowIfNull(ui);
        ArgumentNullException.ThrowIfNull(dnsHelper);
        ArgumentNullException.ThrowIfNull(timers);
        _client = serviceClient;
        _ui = ui;
        _dnsHelper = dnsHelper;

        Profiles =
        [
            new(PrivacyShieldProfile.Basic, "Basic · Windows telemetry"),
            new(PrivacyShieldProfile.Balanced, "Balanced · telemetry, ads, tracking"),
            new(PrivacyShieldProfile.Strict, "Strict · all categories"),
        ];
        _selectedProfile = Profiles[2];
        _selectedResolverOption = ResolverOptions[0];
        RefreshCommunitySharingState();
        ApplyProfileCategories(PrivacyShieldProfile.Strict);
        foreach (var source in Sources)
        {
            source.Enabled = true;
        }
        Adapters = new ObservableCollection<PrivacyShieldAdapterOption>();
        _selectedAdapter = null;
        _adapterScanRunning = true;
        _lastAdapterScanUtc = DateTimeOffset.UtcNow;
        _ = RefreshAdaptersAsync(updateOutageWarning: false);

        if (_client is null)
        {
            StatusBadge = "SERVICE REQUIRED";
            StatusText = "Privacy Shield runs in the local LockTier service. Start this host with --service.";
            DetailText = "No DNS settings were changed.";
        }
        else
        {
            _statsTimer = timers.Create(TimeSpan.FromSeconds(2));
            _statsTimer.Tick += (_, _) => _ = RefreshStatsAsync();
            _ = RefreshAsync();
        }
    }

    public bool IsSupported => _client is not null;

    public IReadOnlyList<PrivacyShieldProfileOption> Profiles { get; }

    /// <summary>
    /// Plain-language resolver choices (issue #366). Automatic keeps LockTier's built-in encrypted
    /// resolver, the security preset sends queries to Cloudflare over DoH, and Custom leaves the
    /// upstream fields below under the user's control.
    /// </summary>
    public IReadOnlyList<PrivacyShieldResolverOption> ResolverOptions { get; } =
    [
        new("automatic", "Automatic - LockTier's encrypted resolver (recommended)",
            "LockTier forwards to its built-in encrypted DoH resolver. The network adapter is only changed when 'Auto-point adapter DNS' is enabled.",
            string.Empty, true),
        new("cloudflare", "Security-focused - Cloudflare 1.1.1.1",
            "Forwards DNS to Cloudflare's public resolver over encrypted DoH, so queries leave this machine to Cloudflare. The adapter is only changed when 'Auto-point adapter DNS' is enabled.",
            "1.1.1.1, 1.0.0.1", true),
        new("custom", "Custom upstream",
            "Use the upstream list and DoH switch below, for example a resolver on your own network. The adapter is only changed when 'Auto-point adapter DNS' is enabled.",
            string.Empty, true),
    ];

    public ObservableCollection<PrivacyShieldTopDomain> TopBlocked { get; } = [];

    public ObservableCollection<BlockedEventRow> RecentBlocked { get; } = [];

    public ObservableCollection<BlockedHistoryAppGroup> BlockedHistoryGroups { get; } = [];

    [ObservableProperty]
    private string _blockedHistorySummary = "No blocked query history yet.";

    [ObservableProperty]
    private bool _hasDnsOutageRisk;

    [ObservableProperty]
    private string _dnsOutageWarningText = string.Empty;

    [ObservableProperty]
    private bool _hasDohBypass;

    [ObservableProperty]
    private string _dohBypassText = DohBypassDetector.NoBypassTextForCurrentPlatform;

    /// <summary>Grouped live list: one row per (domain, app), newest first, bounded.</summary>
    public ObservableCollection<RecentBlockedGroup> RecentBlockedGroups { get; } = [];

    [ObservableProperty]
    private bool _showAllRecentBlocked;

    [ObservableProperty]
    private string _recentBlockedSummary = "No blocked queries in the live window.";

    private List<RecentBlockedGroup> _recentGroups = [];

    private bool _dnsOutageAlerted;

    public string RecentBlockedToggleText => ShowAllRecentBlocked ? "Show top" : "Show all";

    partial void OnShowAllRecentBlockedChanged(bool value)
    {
        ApplyRecentGroupView();
        OnPropertyChanged(nameof(RecentBlockedToggleText));
    }

    [RelayCommand]
    private void ToggleRecentBlocked() => ShowAllRecentBlocked = !ShowAllRecentBlocked;

    public ObservableCollection<PrivacyShieldSourceRow> Sources { get; } =
        new(PrivacyShieldSourceCatalog.All.Select(source => new PrivacyShieldSourceRow(source)));

    public ObservableCollection<PrivacyShieldAdapterOption> Adapters { get; }

    [ObservableProperty]
    private PrivacyShieldAdapterOption? _selectedAdapter;

    [ObservableProperty]
    private string _dnsHelperStatusText = "No adapter DNS change has been made.";

    partial void OnSelectedAdapterChanged(PrivacyShieldAdapterOption? value)
    {
        if (value is null)
        {
            return;
        }

        var already = $"Adapter '{value.Name}' already sends DNS to the Privacy Shield resolver at 127.0.0.1.";
        if (value.UsesResolver && DnsHelperStatusText == "No adapter DNS change has been made.")
        {
            DnsHelperStatusText = already;
        }
        else if (!value.UsesResolver && DnsHelperStatusText == already)
        {
            DnsHelperStatusText = "No adapter DNS change has been made.";
        }
    }

    public string StarterRulesText =>
        $"{PrivacyShieldPolicy.StarterRulesAll.Count} starter rules (manually reviewed, not a third-party list)";

    public string ManualSetupText => PlatformText.DaemonSwitchesDns
        ? $"The LockTier daemon points the DNS servers of every network link ({PlatformText.DnsResolverName}) at 127.0.0.1 while the " +
          "Privacy Shield resolver runs, saves the previous servers first, and restores them when the " +
          "resolver stops, the service stops or LockTier is uninstalled. No manual change or password " +
          "prompt is needed. This is DNS filtering only: applications still connect directly to " +
          "destination IPs; traffic is not routed or proxied through LockTier."
        : ManualSetupTextWindows;

    private static string ManualSetupTextWindows =>
        "Complete installation enables the LockTier Windows service to point your active adapter's DNS " +
        "at 127.0.0.1 automatically while keeping your existing DNS server behind it as a fallback. " +
        "You can also use the UAC helper or 'Restore DNS' below to switch adapters manually or opt out. " +
        "Until Windows DNS points at this resolver, normal traffic bypasses it " +
        "and the counters stay at zero. This is DNS filtering only: applications still connect " +
        "directly to destination IPs; traffic is not routed or proxied through LockTier.";

    public string BypassText =>
        "Privacy Shield is a DNS filter, not a VPN or traffic proxy. It does not block hardcoded IPs, " +
        "DoH/DoT/DoQ, VPN tunnels or answers cached before activation. A blocked query is not proof " +
        "that a connection was prevented.";

    [ObservableProperty]
    private PrivacyShieldProfileOption _selectedProfile;

    [ObservableProperty]
    private PrivacyShieldResolverOption _selectedResolverOption = null!;

    [ObservableProperty]
    private bool _enabled;

    [ObservableProperty]
    private bool _telemetry = true;

    [ObservableProperty]
    private bool _ads = true;

    [ObservableProperty]
    private bool _tracking = true;

    [ObservableProperty]
    private bool _analytics = true;

    [ObservableProperty]
    private bool _malware = true;

    [ObservableProperty]
    private bool _phishing = true;

    public bool IsProtectionOn => Enabled || _resolverActive;

    public string ProtectionToggleText => IsProtectionOn
        ? "Turn Off Privacy Shield"
        : "Turn On Privacy Shield";

    public string ProtectionToggleShortText => IsProtectionOn
        ? "Turn Off"
        : "Turn On";

    partial void OnEnabledChanged(bool value)
    {
        OnPropertyChanged(nameof(IsProtectionOn));
        OnPropertyChanged(nameof(ProtectionToggleText));
        OnPropertyChanged(nameof(ProtectionToggleShortText));
    }

    [ObservableProperty]
    private bool _autoUpdateSources = true;

    private string _preferredAdapterAlias = string.Empty;

    [ObservableProperty]
    private bool _autoPointAdapterDns;

    private int _autoUpdateIntervalHours = 24;

    partial void OnAutoPointAdapterDnsChanged(bool value)
    {
        if (_updating)
        {
            return;
        }

        _preferredAdapterAlias = value ? SelectedAdapter?.Name ?? string.Empty : string.Empty;
    }

    [ObservableProperty]
    private string _portText = "53";

    [ObservableProperty]
    private string _upstreamText = string.Empty;

    [ObservableProperty]
    private bool _encryptDnsViaDoh = true;

    [ObservableProperty]
    private string _allowedDomainsText = string.Empty;

    [ObservableProperty]
    private string _blockedDomainsText = string.Empty;

    [ObservableProperty]
    private string _statusBadge = "DISABLED";

    [ObservableProperty]
    private string _statusText = "Privacy Shield is disabled. No DNS query is observed or filtered.";

    [ObservableProperty]
    private string _detailText = string.Empty;

    [ObservableProperty]
    private string _statsText = "No queries observed.";

    [ObservableProperty]
    private string _ruleCountText = "0";

    [ObservableProperty]
    private string _queriesCountText = "0";

    [ObservableProperty]
    private string _allowedCountText = "0";

    [ObservableProperty]
    private string _blockedCountText = "0";

    [ObservableProperty]
    private string _errorsCountText = "0";

    [ObservableProperty]
    private string _blockRateText = "no queries yet";

    [ObservableProperty]
    private string _endpointSummaryText = "Resolver stopped";

    [ObservableProperty]
    private string _profileSummaryText = "Balanced · 0 source(s)";

    [ObservableProperty]
    private bool _hasTopBlocked;

    [ObservableProperty]
    private bool _hasRecentBlocked;

    [ObservableProperty]
    private bool _hasBlockedHistory;

    [ObservableProperty]
    private string _statsHintText = string.Empty;

    [ObservableProperty]
    private bool _hasStatsHint;

    [ObservableProperty]
    private string _lastUpdatedText = "Not refreshed.";

    [ObservableProperty]
    private string _lastErrorText = string.Empty;

    [ObservableProperty]
    private bool _isBusy;

    partial void OnSelectedResolverOptionChanged(PrivacyShieldResolverOption value)
    {
        if (_updating || value is null || value.Key == "custom")
        {
            return;
        }

        UpstreamText = value.UpstreamDns;
        EncryptDnsViaDoh = value.EncryptViaDoh;
    }

    partial void OnSelectedProfileChanged(PrivacyShieldProfileOption value)
    {
        if (_updating || value is null)
        {
            return;
        }

        ApplyProfileCategories(value.Value);
    }

    public void Activate()
    {
        RefreshAdapters(force: false);
        QueueDohScan(force: false);
        _statsTimer?.Start();
        _ = RefreshAsync();
    }

    public void Deactivate() => _statsTimer?.StopTimer();

    public void Dispose()
    {
        _disposed = true;
        _statsTimer?.StopTimer();
        _statsTimer?.Dispose();
        ClearBlockedHistoryGroups();
        _graphLookup.Dispose();
    }

    [RelayCommand]
    private async Task CheckGraphAsync(BlockedEventRow? row)
    {
        if (row is null)
        {
            return;
        }

        var domain = (row.Domain ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(domain))
        {
            return;
        }

        var indicator = $"ioc:domain:{domain}";
        var relayBase = (Environment.GetEnvironmentVariable("LOCKTIER_GUARD_URL")
            ?? Environment.GetEnvironmentVariable("LOCKTIER_GUARD_RELAY_URL")
            ?? LockTierGuardModeStore.DefaultRelayBaseUrl).Trim().TrimEnd('/');

        string threatBridgeNote;
        if (LockTierGuardModeStore.IsStrictOfflineActive())
        {
            threatBridgeNote = "LockTierGuard: Strict Offline Mode active — zero outbound relay requests (using local graph only).";
        }
        else
        try
        {
            RefreshCommunitySharingState();
            using var checkResp = await PrivacyShareHttp
                .GetAsync($"{relayBase}/v1/check?indicator={Uri.EscapeDataString(indicator)}")
                .ConfigureAwait(true);
            if (checkResp.IsSuccessStatusCode)
            {
                var body = await checkResp.Content.ReadAsStringAsync().ConfigureAwait(true);
                using var doc = System.Text.Json.JsonDocument.Parse(body);
                var verdict = doc.RootElement.TryGetProperty("verdict", out var v) ? (v.GetString() ?? "unknown") : "unknown";
                var cat = doc.RootElement.TryGetProperty("policy_category", out var c) ? (c.GetString() ?? "privacy:tracker") : "privacy:tracker";
                if (!string.Equals(verdict, "unknown", StringComparison.OrdinalIgnoreCase))
                {
                    threatBridgeNote = $"LockTierGuard: ALREADY TRACKED ({verdict.ToUpperInvariant()} · {cat}) — no duplicate submitted.";
                }
                else if (!IsCommunitySharingEnabled)
                {
                    threatBridgeNote = "LockTierGuard: not listed yet (community sharing is currently off — nothing submitted).";
                }
                else
                {
                    var isAd = row.CategoryText.Contains("ad", StringComparison.OrdinalIgnoreCase);
                    var policyCat = isAd ? "privacy:adblock" : "privacy:tracker";
                    var kind = isAd ? "adblock" : "tracker";
                    var submitJson = System.Text.Json.JsonSerializer.Serialize(new
                    {
                        identifier = indicator,
                        source_id = "locktier",
                        kind,
                        policy_category = policyCat,
                        severity = "low",
                        evidence = new
                        {
                            detector = "locktier-privacy-shield",
                            blocked_category = policyCat,
                            observed_utc = DateTimeOffset.UtcNow.ToString("O"),
                        },
                    });
                    using var content = new System.Net.Http.StringContent(submitJson, System.Text.Encoding.UTF8, "application/json");
                    using var subResp = await PrivacyShareHttp.PostAsync($"{relayBase}/v1/submit", content).ConfigureAwait(true);
                    threatBridgeNote = subResp.IsSuccessStatusCode
                        ? "LockTierGuard: NEW domain submitted as deduplicated privacy FLAG to shared graph."
                        : "LockTierGuard: not present yet (submission skipped).";
                }
            }
            else
            {
                threatBridgeNote = $"LockTierGuard relay unavailable (HTTP {(int)checkResp.StatusCode}).";
            }
        }
        catch
        {
            threatBridgeNote = "LockTierGuard relay offline (fail-open).";
        }

        var result = await _graphLookup
            .LookupDomainAsync(row.Domain, CancellationToken.None)
            .ConfigureAwait(true);
        await _ui
            .ShowMessageAsync("LockTierGuard & Local Graph Lookup", $"{threatBridgeNote}\n\n{result.Describe()}", CancellationToken.None)
            .ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task RefreshAsync()
    {
        if (_client is null || IsBusy)
        {
            return;
        }

        IsBusy = true;
        try
        {
            RefreshAdapters();
            var status = await _client
                .SendAsync<PrivacyShieldStatus>(IpcCommandTypes.PrivacyStatus, null, CancellationToken.None)
                .ConfigureAwait(true);
            ApplyStatus(status);
        }
        catch (ServiceUnavailableException exception)
        {
            _consecutiveStatsFailures++;
            if (!_resolverActive || _consecutiveStatsFailures >= 4)
            {
                StatusBadge = "UNAVAILABLE";
                StatusText = exception.Message;
                DetailText = "No DNS query is observed while the service is unavailable.";
            }
        }
        finally
        {
            IsBusy = false;
        }
    }

    public Task RefreshSummaryAsync() => RefreshStatsAsync();

    private async Task RefreshStatsAsync()
    {
        if (_client is null || IsBusy || _statsRefreshing)
        {
            return;
        }

        _statsRefreshing = true;
        try
        {
            var status = await _client
                .SendAsync<PrivacyShieldStatus>(IpcCommandTypes.PrivacyStatus, null, CancellationToken.None)
                .ConfigureAwait(true);
            _consecutiveStatsFailures = 0;
            ApplyStats(status);
        }
        catch (ServiceUnavailableException exception)
        {
            _consecutiveStatsFailures++;
            if (!_resolverActive || _consecutiveStatsFailures >= 4)
            {
                StatusBadge = "UNAVAILABLE";
                StatusText = exception.Message;
            }
        }
        finally
        {
            _statsRefreshing = false;
        }
    }

    [RelayCommand]
    private async Task SetProtectionOnAsync()
    {
        if (!IsProtectionOn)
        {
            await ToggleProtectionAsync().ConfigureAwait(true);
        }
    }

    [RelayCommand]
    private async Task SetProtectionOffAsync()
    {
        if (IsProtectionOn)
        {
            await ToggleProtectionAsync().ConfigureAwait(true);
        }
    }

    [RelayCommand]
    private async Task ToggleProtectionAsync()
    {
        if (IsProtectionOn)
        {
            await DisableAsync().ConfigureAwait(true);
            return;
        }

        if (_client is null)
        {
            StatusBadge = "SERVICE REQUIRED";
            StatusText = "Privacy Shield requires the local LockTier Service to run DNS on port 53. Launch the installed LockTier app or start the LockTier service.";
            return;
        }

        // Enable with full Strict defaults + all lists + automatic adapter DNS when turning on.
        if (Sources.All(s => !s.Enabled))
        {
            foreach (var source in Sources)
            {
                source.Enabled = true;
            }
        }

        if (!Telemetry && !Ads && !Tracking && !Analytics && !Malware && !Phishing)
        {
            SelectedProfile = Profiles[2];
            ApplyProfileCategories(PrivacyShieldProfile.Strict);
        }

        Enabled = true;
        AutoPointAdapterDns = true;
        EncryptDnsViaDoh = true;
        if (string.IsNullOrWhiteSpace(_preferredAdapterAlias) && SelectedAdapter is not null)
        {
            _preferredAdapterAlias = SelectedAdapter.Name;
        }

        await ApplyAsync().ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task ApplyAsync()
    {
        if (_client is null || IsBusy)
        {
            return;
        }

        IsBusy = true;
        try
        {
            var settings = BuildSettings();
            if (!_resolverActive && settings.Enabled && settings.EnabledSourceIds.Count == 0)
            {
                settings = PrivacyShieldProvisioner.ApplySeamlessDefaultsIfUnconfigured(settings);
            }

            if (!ValidateSettingsSize(settings))
            {
                return;
            }

            var status = await CreateConfigureClient()!
                .SendAsync<PrivacyShieldStatus>(
                    IpcCommandTypes.PrivacyConfigure,
                    settings,
                    CancellationToken.None)
                .ConfigureAwait(true);
            ApplyStatus(status);
            WarnIfSourcesDropped(settings, status);
        }
        catch (ServiceUnavailableException exception)
        {
            StatusBadge = "UNAVAILABLE";
            StatusText = exception.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    /// <summary>
    /// Enables or disables from the Simple/Mini home toggles without optimistic UI state: the
    /// switch only changes after PrivacyConfigure succeeds, and the failure text stays in
    /// <see cref="StatusText"/> for the caller to surface inline.
    /// </summary>
    internal async Task<bool> SetEnabledFromHomeAsync(bool enabled)
    {
        if (_client is null || IsBusy)
        {
            return false;
        }

        IsBusy = true;
        try
        {
            var settings = BuildSettings() with { Enabled = enabled };
            if (enabled && !_resolverActive && settings.EnabledSourceIds.Count == 0)
            {
                settings = PrivacyShieldProvisioner.ApplySeamlessDefaultsIfUnconfigured(settings);
            }

            if (!ValidateSettingsSize(settings))
            {
                return false;
            }

            var status = await CreateConfigureClient()!
                .SendAsync<PrivacyShieldStatus>(
                    IpcCommandTypes.PrivacyConfigure,
                    settings,
                    CancellationToken.None)
                .ConfigureAwait(true);
            ApplyStatus(status);
            return status.Enabled == enabled;
        }
        catch (ServiceUnavailableException exception)
        {
            StatusBadge = "UNAVAILABLE";
            StatusText = exception.Message;
            return false;
        }
#pragma warning disable CA1031 // The home view shows the failure inline.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            StatusBadge = "ERROR";
            StatusText = exception.Message;
            return false;
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private async Task DisableAsync()
    {
        if (_client is null || IsBusy)
        {
            return;
        }

        IsBusy = true;
        try
        {
            var settings = BuildSettings() with { Enabled = false };
            if (!ValidateSettingsSize(settings))
            {
                return;
            }

            var status = await CreateConfigureClient()!
                .SendAsync<PrivacyShieldStatus>(
                    IpcCommandTypes.PrivacyConfigure,
                    settings,
                    CancellationToken.None)
                .ConfigureAwait(true);
            ApplyStatus(status);
        }
        catch (ServiceUnavailableException exception)
        {
            StatusBadge = "UNAVAILABLE";
            StatusText = exception.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private async Task UpdateSourcesAsync()
    {
        if (_client is null || IsBusy)
        {
            return;
        }

        IsBusy = true;
        try
        {
            var settings = BuildSettings();
            if (!_resolverActive && settings.Enabled && settings.EnabledSourceIds.Count == 0)
            {
                settings = PrivacyShieldProvisioner.ApplySeamlessDefaultsIfUnconfigured(settings);
            }

            if (!ValidateSettingsSize(settings))
            {
                return;
            }

            await CreateConfigureClient()!
                .SendAsync<PrivacyShieldStatus>(
                    IpcCommandTypes.PrivacyConfigure,
                    settings,
                    CancellationToken.None)
                .ConfigureAwait(true);
            var updateClient = _client is ServicePipeClient
                ? new ServicePipeClient(requestTimeout: TimeSpan.FromMinutes(5))
                : _client;
            var status = await updateClient
                .SendAsync<PrivacyShieldStatus>(
                    IpcCommandTypes.PrivacySourcesUpdate,
                    null,
                    CancellationToken.None)
                .ConfigureAwait(true);
            ApplyStatus(status);
            WarnIfSourcesDropped(settings, status);
        }
        catch (ServiceUnavailableException exception)
        {
            StatusBadge = "UNAVAILABLE";
            StatusText = exception.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private static string MacDnsNote => PlatformText.DaemonDnsNote;

    // The installed service changes adapter DNS without a prompt when it can; only when it has not,
    // the elevated helper runs and the OS asks. The dialogs cannot know which will happen.
    internal static string ChangeDnsConfirmation(string adapterName, string osName) =>
        $"Point adapter '{adapterName}' at the Privacy Shield loopback resolver 127.0.0.1?\n\n" +
        "The adapter keeps its current DNS servers behind the resolver as a fallback, so a stopped " +
        $"resolver cannot take the network down. {osName} will ask for elevation only if the LockTier service " +
        "does not make the change itself. The previous DNS settings are saved and can be restored.";

    internal static string RestoreDnsConfirmation(string osName) =>
        "Restore the original adapter DNS settings and pause automatic loopback DNS persistence?\n\n" +
        $"{osName} will ask for elevation only if the LockTier service does not restore them itself.";

    [RelayCommand]
    private async Task EnableSystemDnsAsync()
    {
        if (PlatformText.DaemonSwitchesDns)
        {
            // The macOS/Linux daemon points system DNS at the resolver itself and restores it on stop.
            DnsHelperStatusText = MacDnsNote;
            return;
        }

        if (SelectedAdapter is null)
        {
            DnsHelperStatusText = "Select a network adapter first.";
            return;
        }

        if (!_resolverActive)
        {
            if (_client is null)
            {
                DnsHelperStatusText = "Privacy Shield requires the local LockTier Service to run DNS on port 53. Start the installed LockTier service first.";
                return;
            }

            // Automatically start the Privacy Shield resolver before pointing the adapter DNS.
            Enabled = true;
            AutoPointAdapterDns = true;
            _preferredAdapterAlias = SelectedAdapter.Name;
            if (Sources.All(s => !s.Enabled))
            {
                foreach (var source in Sources)
                {
                    source.Enabled = true;
                }
            }

            await ApplyAsync().ConfigureAwait(true);
            if (!_resolverActive)
            {
                DnsHelperStatusText = "Could not start the Privacy Shield resolver on port 53. Check whether another DNS service is using port 53.";
                return;
            }
        }

        var adapterName = SelectedAdapter.Name;
        var confirmed = await _ui.ConfirmAsync(
            "Change adapter DNS",
            ChangeDnsConfirmation(adapterName, PlatformText.OsName),
            "Change DNS",
            destructive: true,
            CancellationToken.None).ConfigureAwait(true);
        if (!confirmed)
        {
            DnsHelperStatusText = "Adapter DNS change cancelled.";
            return;
        }

        var previousAlias = _preferredAdapterAlias;
        var previousAutoPoint = AutoPointAdapterDns;
        AutoPointAdapterDns = true;
        _preferredAdapterAlias = adapterName;

        if (await TryConfigureAsync().ConfigureAwait(true) is not null)
        {
            RefreshAdapters();
            var updatedAdapter = Adapters.FirstOrDefault(adapter =>
                string.Equals(adapter.Name, adapterName, StringComparison.OrdinalIgnoreCase));
            if (updatedAdapter?.UsesResolver == true)
            {
                SelectedAdapter = updatedAdapter;
                DnsHelperStatusText =
                    $"Adapter '{adapterName}' now uses 127.0.0.1 and will stay configured across restarts and updates.";
                return;
            }
        }

        DnsHelperStatusText = $"Waiting for {(OperatingSystem.IsWindows() ? "the Windows elevation prompt" : PlatformText.ElevationPrompt)}...";
        var dnsEnabled = false;
        try
        {
            var exitCode = await _dnsHelper
                .EnableAsync(adapterName, "127.0.0.1", CancellationToken.None)
                .ConfigureAwait(true);
            dnsEnabled = exitCode == 0;
            DnsHelperStatusText = dnsEnabled
                ? $"Adapter '{adapterName}' now uses 127.0.0.1, with its previous DNS kept as fallback. Original settings were saved."
                : $"The elevated DNS helper exited with code {exitCode}.";
        }
        catch (Exception exception) when (exception is
                     System.ComponentModel.Win32Exception or InvalidOperationException or IOException or NotSupportedException)
        {
            DnsHelperStatusText = "Elevation was cancelled or the DNS helper failed: " + exception.Message;
        }

        if (!dnsEnabled)
        {
            AutoPointAdapterDns = previousAutoPoint;
            _preferredAdapterAlias = previousAlias;
            await TryConfigureAsync().ConfigureAwait(true);
        }

        RefreshAdapters();
    }

    [RelayCommand]
    private async Task RestoreSystemDnsAsync()
    {
        if (PlatformText.DaemonSwitchesDns)
        {
            // The macOS/Linux daemon points system DNS at the resolver itself and restores it on stop.
            DnsHelperStatusText = MacDnsNote;
            return;
        }

        var confirmed = await _ui.ConfirmAsync(
            "Restore adapter DNS",
            RestoreDnsConfirmation(PlatformText.OsName),
            "Restore DNS",
            destructive: false,
            CancellationToken.None).ConfigureAwait(true);
        if (!confirmed)
        {
            DnsHelperStatusText = "DNS restore cancelled.";
            return;
        }

        AutoPointAdapterDns = false;
        if (CreateConfigureClient() is { } configureClient)
        {
            try
            {
                var status = await configureClient
                    .SendAsync<PrivacyShieldStatus>(
                        IpcCommandTypes.PrivacyConfigure,
                        BuildSettings(),
                        CancellationToken.None)
                    .ConfigureAwait(true);
                ApplyStatus(status);
                RefreshAdapters();
                if (!Adapters.Any(adapter => adapter.UsesResolver))
                {
                    DnsHelperStatusText = "Original adapter DNS settings were restored.";
                    return;
                }
            }
            catch (ServiceUnavailableException)
            {
            }
        }

        DnsHelperStatusText = $"Waiting for {(OperatingSystem.IsWindows() ? "the Windows elevation prompt" : PlatformText.ElevationPrompt)}...";
        try
        {
            var exitCode = await _dnsHelper
                .RestoreAsync(CancellationToken.None)
                .ConfigureAwait(true);
            DnsHelperStatusText = exitCode == 0
                ? "Original adapter DNS settings were restored."
                : $"The elevated restore helper exited with code {exitCode}.";
        }
        catch (Exception exception) when (exception is
                     System.ComponentModel.Win32Exception or InvalidOperationException or IOException or NotSupportedException)
        {
            DnsHelperStatusText = "Elevation was cancelled or the DNS restore failed: " + exception.Message;
        }

        RefreshAdapters();
    }

    [RelayCommand]
    private async Task CopyBlockedDomainAsync(object? item)
    {
        var domain = item switch
        {
            BlockedEventRow row => row.Domain,
            RecentBlockedGroup group => group.Domain,
            BlockedHistoryDomainRow history => history.Domain,
            PrivacyShieldTopDomain top => top.Domain,
            string text => text,
            _ => null,
        };

        if (string.IsNullOrWhiteSpace(domain))
        {
            return;
        }

        try
        {
            await _ui.CopyTextAsync(domain, CancellationToken.None).ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is
                     InvalidOperationException or NotSupportedException or System.Runtime.InteropServices.ExternalException)
        {
        }
    }

    [RelayCommand]
    private async Task ImportBlocklistAsync()
    {
        var path = await _ui
            .PickOpenFileAsync("Import a local domain blocklist", ".txt", "Domain lists", CancellationToken.None)
            .ConfigureAwait(true);
        if (path is null)
        {
            return;
        }

        try
        {
            var info = new FileInfo(path);
            if (info.Length > 8 * 1024 * 1024)
            {
                LastErrorText = "The list is larger than the 8 MB import limit.";
                return;
            }

            var domains = PrivacyShieldPolicy.ParseList(await File.ReadAllTextAsync(path).ConfigureAwait(true));
            if (domains.Count == 0)
            {
                LastErrorText = "No valid domains were found in the selected file.";
                return;
            }

            var existing = PrivacyShieldPolicy.ParseList(BlockedDomainsText).ToList();
            var seen = existing.ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var domain in domains)
            {
                if (seen.Add(domain))
                {
                    existing.Add(domain);
                }
            }

            BlockedDomainsText = string.Join(Environment.NewLine, existing);
            LastErrorText = $"Imported {domains.Count} unique domain(s) into the custom blocklist.";
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            LastErrorText = "Could not read the selected list: " + exception.Message;
        }
    }

    [RelayCommand]
    private void ClearDomains()
    {
        AllowedDomainsText = string.Empty;
        BlockedDomainsText = string.Empty;
        LastErrorText = "Custom allow/block lists cleared in the form. Apply to save.";
    }

    [RelayCommand]
    private Task AllowBlockedDomainAsync(BlockedEventRow? row) => SetBlockedDomainDecisionAsync(row, allow: true);

    [RelayCommand]
    private Task BlockBlockedDomainAsync(BlockedEventRow? row) => SetBlockedDomainDecisionAsync(row, allow: false);

    private async Task SetBlockedDomainDecisionAsync(BlockedEventRow? row, bool allow)
    {
        if (row is null || _client is null || IsBusy)
        {
            return;
        }

        var allowed = PrivacyShieldPolicy.ParseList(AllowedDomainsText).ToList();
        var blocked = PrivacyShieldPolicy.ParseList(BlockedDomainsText).ToList();
        if (allow)
        {
            if (!allowed.Contains(row.Domain, StringComparer.OrdinalIgnoreCase))
            {
                allowed.Add(row.Domain);
            }

            blocked.RemoveAll(domain => string.Equals(domain, row.Domain, StringComparison.OrdinalIgnoreCase));
        }
        else
        {
            blocked.RemoveAll(domain => string.Equals(domain, row.Domain, StringComparison.OrdinalIgnoreCase));
            blocked.Add(row.Domain);
            allowed.RemoveAll(domain => string.Equals(domain, row.Domain, StringComparison.OrdinalIgnoreCase));
        }

        AllowedDomainsText = string.Join(Environment.NewLine, allowed);
        BlockedDomainsText = string.Join(Environment.NewLine, blocked);
        await ApplyAsync().ConfigureAwait(true);
        if (string.IsNullOrWhiteSpace(LastErrorText))
        {
            LastErrorText = allow
                ? $"{row.Domain}: allowed. Use Block to block it again."
                : $"{row.Domain}: blocked in the custom list. Allow removes this custom block.";
        }
    }

    [RelayCommand]
    private async Task ClearBlockedHistoryAsync()
    {
        if (_client is null || IsBusy)
        {
            return;
        }

        IsBusy = true;
        try
        {
            var status = await _client
                .SendAsync<PrivacyShieldStatus>(
                    IpcCommandTypes.PrivacyHistoryClear,
                    null,
                    CancellationToken.None)
                .ConfigureAwait(true);
            ApplyStatus(status);
        }
        catch (ServiceUnavailableException exception)
        {
            StatusBadge = "UNAVAILABLE";
            StatusText = exception.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private PrivacyShieldSettings BuildSettings()
    {
        var categories = PrivacyCategory.Custom;
        if (Telemetry)
        {
            categories |= PrivacyCategory.Telemetry;
        }

        if (Ads)
        {
            categories |= PrivacyCategory.Ads;
        }

        if (Tracking)
        {
            categories |= PrivacyCategory.Tracking;
        }

        if (Analytics)
        {
            categories |= PrivacyCategory.Analytics;
        }

        if (Malware)
        {
            categories |= PrivacyCategory.Malware;
        }

        if (Phishing)
        {
            categories |= PrivacyCategory.Phishing;
        }

        return new PrivacyShieldSettings
        {
            Enabled = Enabled,
            Profile = SelectedProfile?.Value ?? PrivacyShieldProfile.Balanced,
            Categories = categories,
            Port = int.TryParse(PortText, out var port) ? port : 53,
            UpstreamDns = UpstreamText.Trim(),
            EncryptDnsViaDoh = EncryptDnsViaDoh,
            AllowedDomains = PrivacyShieldPolicy.ParseList(
                AllowedDomainsText,
                PrivacyShieldPolicy.MaxSettingsDomains),
            BlockedDomains = PrivacyShieldPolicy.ParseList(
                BlockedDomainsText,
                PrivacyShieldPolicy.MaxSettingsDomains),
            EnabledSourceIds = Sources
                .Where(source => source.Enabled)
                .Select(source => source.Id)
                .ToArray(),
            PreferredAdapterAlias = _preferredAdapterAlias,
            AutoPointAdapterDns = AutoPointAdapterDns,
            AutoUpdateSources = AutoUpdateSources,
            AutoUpdateIntervalHours = _autoUpdateIntervalHours,
        };
    }

    private bool ValidateSettingsSize(PrivacyShieldSettings settings)
    {
        var characters = settings.AllowedDomains.Sum(domain => domain.Length) +
                         settings.BlockedDomains.Sum(domain => domain.Length);
        if (characters <= 180_000)
        {
            return true;
        }

        LastErrorText =
            "The allow/block lists are too large for the local IPC settings message. " +
            $"Keep the combined list under 180,000 characters (currently {characters:N0}).";
        return false;
    }

    private void ApplyStatus(PrivacyShieldStatus status)
    {
        _updating = true;
        try
        {
            _resolverActive = status.Running;
            var settings = status.Settings;
            var isUnconfigured = !settings.Enabled && settings.EnabledSourceIds.Count == 0;
            Enabled = settings.Enabled;
            SelectedProfile = isUnconfigured
                ? Profiles[2]
                : Profiles.FirstOrDefault(profile => profile.Value == settings.Profile) ?? Profiles[2];
            var effectiveCategories = isUnconfigured
                ? PrivacyShieldCategories.ForProfile(PrivacyShieldProfile.Strict)
                : settings.Categories;
            Telemetry = (effectiveCategories & PrivacyCategory.Telemetry) != 0;
            Ads = (effectiveCategories & PrivacyCategory.Ads) != 0;
            Tracking = (effectiveCategories & PrivacyCategory.Tracking) != 0;
            Analytics = (effectiveCategories & PrivacyCategory.Analytics) != 0;
            Malware = (effectiveCategories & PrivacyCategory.Malware) != 0;
            Phishing = (effectiveCategories & PrivacyCategory.Phishing) != 0;
            PortText = settings.Port.ToString(CultureInfo.InvariantCulture);
            UpstreamText = settings.UpstreamDns;
            EncryptDnsViaDoh = settings.EncryptDnsViaDoh;
            SelectedResolverOption = ResolverOptions.FirstOrDefault(option =>
                (option.Key == "automatic" && string.IsNullOrWhiteSpace(settings.UpstreamDns)) ||
                (option.Key == "cloudflare" && string.Equals(option.UpstreamDns, settings.UpstreamDns, StringComparison.OrdinalIgnoreCase)))
                ?? ResolverOptions.First(option => option.Key == "custom");
            AllowedDomainsText = string.Join(Environment.NewLine, settings.AllowedDomains);
            BlockedDomainsText = string.Join(Environment.NewLine, settings.BlockedDomains);
            AutoUpdateSources = settings.AutoUpdateSources;
            _autoUpdateIntervalHours = settings.AutoUpdateIntervalHours > 0
                ? settings.AutoUpdateIntervalHours
                : 24;
            _preferredAdapterAlias = settings.PreferredAdapterAlias;
            AutoPointAdapterDns = settings.AutoPointAdapterDns;
            if (!string.IsNullOrWhiteSpace(_preferredAdapterAlias))
            {
                var matchingAdapter = Adapters.FirstOrDefault(adapter =>
                    string.Equals(adapter.Name, _preferredAdapterAlias, StringComparison.OrdinalIgnoreCase));
                if (matchingAdapter is not null)
                {
                    SelectedAdapter = matchingAdapter;
                }
            }
            foreach (var source in Sources)
            {
                var state = status.Sources.FirstOrDefault(item =>
                    string.Equals(item.Id, source.Id, StringComparison.OrdinalIgnoreCase));
                source.Enabled = isUnconfigured || settings.EnabledSourceIds.Contains(
                    source.Id,
                    StringComparer.OrdinalIgnoreCase);
                source.Entries = state?.Entries ?? 0;
                source.UpdatedText = state?.UpdatedUtc is { } updated
                    ? $"updated {updated.ToLocalTime():MM-dd HH:mm} · {state.Entries:N0} entries"
                    : "not downloaded";
                source.ErrorText = state?.Error ?? string.Empty;
            }
        }
        finally
        {
            _updating = false;
        }

        OnPropertyChanged(nameof(IsProtectionOn));
        OnPropertyChanged(nameof(ProtectionToggleText));
        OnPropertyChanged(nameof(ProtectionToggleShortText));
        ApplyStats(status);
    }

    private void ApplyStats(PrivacyShieldStatus status)
    {
        var previousActive = _resolverActive;
        var previousEnabled = Enabled;
        _resolverActive = status.Running;
        if (Enabled != status.Enabled)
        {
            _updating = true;
            try
            {
                Enabled = status.Enabled;
            }
            finally
            {
                _updating = false;
            }
        }

        if (previousActive != _resolverActive || previousEnabled != Enabled)
        {
            OnPropertyChanged(nameof(IsResolverActive));
            OnPropertyChanged(nameof(IsProtectionOn));
            OnPropertyChanged(nameof(ProtectionToggleText));
            OnPropertyChanged(nameof(ProtectionToggleShortText));
        }

        StatusBadge = status.Running ? "ACTIVE" : status.Enabled ? "ERROR" : "DISABLED";
        StatusText = status.Running
            ? $"Listening on {status.BindAddress}:{status.Port}; upstream {status.Upstream}."
            : status.Detail;
        DetailText = $"{status.RuleCount:N0} active rules · {status.Allowed:N0} allowed · " +
                     $"{status.Blocked:N0} blocked · {status.Errors:N0} errors. " +
                     "Counts are in memory and reset when the resolver restarts.";
        StatsText = status.Running
            ? $"{status.Queries:N0} queries observed."
            : "No queries observed.";
        RuleCountText = status.RuleCount.ToString("N0", CultureInfo.InvariantCulture);
        QueriesCountText = status.Queries.ToString("N0", CultureInfo.InvariantCulture);
        AllowedCountText = status.Allowed.ToString("N0", CultureInfo.InvariantCulture);
        BlockedCountText = status.Blocked.ToString("N0", CultureInfo.InvariantCulture);
        ErrorsCountText = status.Errors.ToString("N0", CultureInfo.InvariantCulture);
        BlockRateText = status.Queries > 0
            ? $"{status.Blocked * 100.0 / status.Queries:0.0}% blocked"
            : "no queries yet";
        EndpointSummaryText = status.Running
            ? $"{status.BindAddress}:{status.Port} · {status.Upstream}"
            : "Resolver stopped";
        var enabledSourceCount = Sources.Count(source => source.Enabled);
        var activeProfile = SelectedProfile?.Value.ToString() ?? status.Settings.Profile.ToString();
        ProfileSummaryText = $"{activeProfile} · {enabledSourceCount} source(s)";
        UpdateStatsHint(status);
        if (SelectedAdapter is { UsesResolver: true } activeAdapter &&
            DnsHelperStatusText == "No adapter DNS change has been made.")
        {
            DnsHelperStatusText =
                $"Adapter '{activeAdapter.Name}' already sends DNS to the Privacy Shield resolver at 127.0.0.1.";
        }

        LastUpdatedText = $"Updated {DateTimeOffset.Now:HH:mm:ss}";
        LastErrorText = status.LastError ?? string.Empty;

        TopBlocked.Clear();
        foreach (var domain in status.TopBlocked)
        {
            TopBlocked.Add(domain);
        }

        var allowedDomains = status.Settings.AllowedDomains.ToHashSet(StringComparer.OrdinalIgnoreCase);

        RecentBlocked.Clear();
        foreach (var blocked in status.RecentBlocked)
        {
            RecentBlocked.Add(new BlockedEventRow(blocked, allowedDomains.Contains(blocked.Domain)));
        }

        TrySchedulePrivacyCommunityShare(status.RecentBlocked);

        // Viber and similar apps can emit dozens of blocks a minute. Group by domain and app so the
        // page shows what is happening instead of a growing wall of identical rows.
        _recentGroups = RecentBlocked
            .GroupBy(row => (row.Domain, row.AppDisplay))
            .Select(group => new RecentBlockedGroup(
                group.Key.Domain,
                group.Key.AppDisplay,
                group.First().CategoryText,
                group.Count(),
                group.Max(row => row.TimestampUtc),
                group.OrderByDescending(row => row.TimestampUtc).First()))
            .OrderByDescending(group => group.Count)
            .ThenByDescending(group => group.LastUtc)
            .ToList();
        ApplyRecentGroupView();

        var historyRows = status.BlockedHistory
            .Select(blocked => new BlockedEventRow(blocked, allowedDomains.Contains(blocked.Domain)))
            .ToList();

        UpdateBlockedHistory(historyRows);
        HasTopBlocked = TopBlocked.Count > 0;
        HasRecentBlocked = RecentBlockedGroups.Count > 0;
        HasBlockedHistory = BlockedHistoryGroups.Count > 0;
        RefreshAdapters(force: false);
    }

    /// <summary>
    /// Rebuilds the grouped retained history only when its content changed, and restores the groups
    /// the user opened. Rebuilding on every two-second tick replaced the items, so every Expander
    /// closed again and a list could not be read while blocked queries were still arriving.
    /// </summary>
    private void UpdateBlockedHistory(List<BlockedEventRow> historyRows)
    {
        var signature = BuildBlockedHistorySignature(historyRows);
        if (string.Equals(signature, _blockedHistorySignature, StringComparison.Ordinal))
        {
            return;
        }

        _blockedHistorySignature = signature;
        ClearBlockedHistoryGroups();

        var knownApps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var appGroup in historyRows
                     .GroupBy(row => row.AppDisplay, StringComparer.OrdinalIgnoreCase)
                     .OrderByDescending(group => group.Count())
                     .ThenByDescending(group => group.Max(row => row.TimestampUtc)))
        {
            var domains = appGroup
                .GroupBy(row => row.Domain, StringComparer.OrdinalIgnoreCase)
                .Select(domainGroup => new BlockedHistoryDomainRow(
                    domainGroup.Key,
                    domainGroup.First().CategoryText,
                    domainGroup.Count(),
                    domainGroup.Max(row => row.TimestampUtc),
                    domainGroup.OrderByDescending(row => row.TimestampUtc).First()))
                .OrderByDescending(domain => domain.Count)
                .ThenByDescending(domain => domain.LastUtc)
                .ToList();

            var group = new BlockedHistoryAppGroup(
                appGroup.Key,
                appGroup.Select(row => row.AppPath).FirstOrDefault(path => !string.IsNullOrWhiteSpace(path))
                ?? string.Empty,
                domains,
                appGroup.Max(row => row.TimestampUtc));
            group.IsExpanded = _expandedHistoryApps.Contains(group.AppDisplay);
            group.PropertyChanged += OnBlockedHistoryGroupPropertyChanged;
            knownApps.Add(group.AppDisplay);
            BlockedHistoryGroups.Add(group);
        }

        _expandedHistoryApps.RemoveWhere(app => !knownApps.Contains(app));

        BlockedHistorySummary = historyRows.Count == 0
            ? "No blocked query history yet."
            : $"{historyRows.Count} blocks from {BlockedHistoryGroups.Count} apps; open an app to see its domains.";
    }

    private void TrySchedulePrivacyCommunityShare(IReadOnlyList<PrivacyShieldBlockedEvent> recentBlocked)
    {
        RefreshCommunitySharingState();
        if (!IsCommunitySharingEnabled ||
            recentBlocked.Count == 0 ||
            LockTierGuardModeStore.IsStrictOfflineActive())
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        if (now - _lastPrivacyShareUtc < TimeSpan.FromSeconds(20))
        {
            return;
        }

        PrivacyShieldBlockedEvent? candidate = null;
        foreach (var item in recentBlocked)
        {
            if (string.IsNullOrWhiteSpace(item.Domain) ||
                !item.Domain.Contains('.', StringComparison.Ordinal) ||
                IsPrivateOrInternalDomain(item.Domain))
            {
                continue;
            }

            if (_sharedPrivacyDomains.Count >= 500)
            {
                _sharedPrivacyDomains.Clear();
            }

            if (_sharedPrivacyDomains.Add(item.Domain))
            {
                candidate = item;
                break;
            }
        }

        if (candidate is null || Interlocked.CompareExchange(ref _privacyShareInFlight, 1, 0) != 0)
        {
            return;
        }

        _lastPrivacyShareUtc = now;
        var domain = candidate.Domain.Trim().ToLowerInvariant();
        var isAd = (candidate.Category & PrivacyCategory.Ads) != 0;
        var isMalware = (candidate.Category & PrivacyCategory.Malware) != 0;
        var isPhishing = (candidate.Category & PrivacyCategory.Phishing) != 0;
        var policyCat = isMalware
            ? "security:malware"
            : isPhishing
                ? "security:phishing"
                : isAd
                    ? "privacy:adblock"
                    : "privacy:tracker";
        var kind = isMalware
            ? "ioc"
            : isPhishing
                ? "phishing"
                : isAd
                    ? "adblock"
                    : "tracker";

        _ = Task.Run(async () =>
        {
            try
            {
                var relayBase = (Environment.GetEnvironmentVariable("LOCKTIER_GUARD_URL")
                    ?? Environment.GetEnvironmentVariable("LOCKTIER_GUARD_RELAY_URL")
                    ?? LockTierGuardModeStore.DefaultRelayBaseUrl).Trim().TrimEnd('/');
                var payload = System.Text.Json.JsonSerializer.Serialize(new
                {
                    identifier = $"ioc:domain:{domain}",
                    source_id = "locktier",
                    kind,
                    policy_category = policyCat,
                    severity = isMalware || isPhishing ? "high" : "low",
                    evidence = new
                    {
                        detector = "locktier-privacy-shield",
                        blocked_category = policyCat,
                        observed_utc = DateTimeOffset.UtcNow.ToString("O"),
                    },
                });
                using var content = new System.Net.Http.StringContent(payload, System.Text.Encoding.UTF8, "application/json");
                using var _ = await PrivacyShareHttp.PostAsync($"{relayBase}/v1/submit", content).ConfigureAwait(false);
            }
            catch
            {
                // Best-effort fail-open; never impacts DNS filtering or UI.
            }
            finally
            {
                Interlocked.Exchange(ref _privacyShareInFlight, 0);
            }
        });
    }

    private static bool IsPrivateOrInternalDomain(string rawDomain)
    {
        var d = rawDomain.Trim().TrimEnd('.').ToLowerInvariant();
        if (d.Length == 0 || d == "localhost" || System.Net.IPAddress.TryParse(d, out _))
        {
            return true;
        }

        return d.EndsWith(".local", StringComparison.Ordinal) ||
               d.EndsWith(".localhost", StringComparison.Ordinal) ||
               d.EndsWith(".internal", StringComparison.Ordinal) ||
               d.EndsWith(".lan", StringComparison.Ordinal) ||
               d.EndsWith(".home", StringComparison.Ordinal) ||
               d.EndsWith(".home.arpa", StringComparison.Ordinal) ||
               d.EndsWith(".arpa", StringComparison.Ordinal) ||
               d.EndsWith(".corp", StringComparison.Ordinal) ||
               d.EndsWith(".localdomain", StringComparison.Ordinal) ||
               d.EndsWith(".invalid", StringComparison.Ordinal) ||
               d.EndsWith(".test", StringComparison.Ordinal) ||
               d.EndsWith(".example", StringComparison.Ordinal);
    }

    private void ClearBlockedHistoryGroups()
    {
        foreach (var group in BlockedHistoryGroups)
        {
            group.PropertyChanged -= OnBlockedHistoryGroupPropertyChanged;
        }

        BlockedHistoryGroups.Clear();
    }

    private void OnBlockedHistoryGroupPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(BlockedHistoryAppGroup.IsExpanded) ||
            sender is not BlockedHistoryAppGroup group)
        {
            return;
        }

        if (group.IsExpanded)
        {
            _expandedHistoryApps.Add(group.AppDisplay);
        }
        else
        {
            _expandedHistoryApps.Remove(group.AppDisplay);
        }
    }

    private static string BuildBlockedHistorySignature(List<BlockedEventRow> rows)
    {
        if (rows.Count == 0)
        {
            return string.Empty;
        }

        var builder = new StringBuilder();
        foreach (var row in rows
                     .OrderBy(row => row.AppDisplay, StringComparer.OrdinalIgnoreCase)
                     .ThenBy(row => row.Domain, StringComparer.OrdinalIgnoreCase)
                     .ThenBy(row => row.TimestampUtc.UtcTicks)
                     .ThenBy(row => row.CategoryText, StringComparer.Ordinal))
        {
            builder.Append(row.AppDisplay).Append('\u001f')
                .Append(row.AppPath).Append('\u001f')
                .Append(row.Domain).Append('\u001f')
                .Append(row.CategoryText).Append('\u001f')
                .Append(row.CanAllow ? '1' : '0').Append('\u001f')
                .Append(row.TimestampUtc.UtcTicks).Append('\u001e');
        }

        return builder.ToString();
    }

    /// <summary>
    /// Browser DoH is a property of a profile file, not of the resolver, so it is read off the UI
    /// thread and refreshed at most every 30 seconds. A browser that resolves names itself leaves
    /// the resolver's counters at zero without saying why.
    /// </summary>
    private void QueueDohScan(bool force = false)
    {
        if (_dohScanRunning)
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        if (!force && now - _lastDohScanUtc < DohScanInterval)
        {
            return;
        }

        _lastDohScanUtc = now;
        _dohScanRunning = true;
        _ = RefreshDohAsync();
    }

    private async Task RefreshDohAsync()
    {
        try
        {
            if (!DohBypassDetector.IsCheckSupported)
            {
                // No known profile locations here: say so rather than "no override found".
                DohBypassText = DohBypassDetector.UnsupportedPlatformText;
                HasDohBypass = false;
                return;
            }

            var findings = await Task
                .Run(DohBypassDetector.DetectForCurrentPlatform)
                .ConfigureAwait(true);
            DohBypassText = DohBypassDetector.BuildWarningText(
                findings,
                DohBypassDetector.NoBypassTextForCurrentPlatform);
            HasDohBypass = findings.Count > 0;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            DohBypassText = "Browser secure-DNS settings could not be read: " + exception.Message;
            HasDohBypass = false;
        }
        finally
        {
            _dohScanRunning = false;
        }
    }

    private static readonly TimeSpan MacDnsOutageGrace = TimeSpan.FromSeconds(8);
    private DateTimeOffset? _dnsOutageFirstSeenUtc;

    /// <summary>
    /// A stopped resolver while an adapter points at 127.0.0.1 means names stop resolving unless
    /// the adapter kept a fallback server. Say which of the two is true instead of leaving the user
    /// with a dead LAN and no explanation.
    /// </summary>
    private void UpdateDnsOutageWarning()
    {
        var risky = Adapters.FirstOrDefault(adapter => adapter.UsesResolver);
        if (_resolverActive || risky is null)
        {
            HasDnsOutageRisk = false;
            DnsOutageWarningText = string.Empty;
            _dnsOutageAlerted = false;
            _dnsOutageFirstSeenUtc = null;
            return;
        }

        // On macOS the daemon restores system DNS right after it stops the resolver, and the
        // system resolver configuration reaches this process a moment later. Only warn when the
        // adapter still points at 127.0.0.1 after a short grace period, so a normal Disable does
        // not raise a false "DNS is not answering" alert.
        if (PlatformText.DaemonSwitchesDns)
        {
            var now = DateTimeOffset.UtcNow;
            _dnsOutageFirstSeenUtc ??= now;
            if (now - _dnsOutageFirstSeenUtc.Value < MacDnsOutageGrace)
            {
                return;
            }
        }

        HasDnsOutageRisk = true;
        if (risky.HasFallback)
        {
            DnsOutageWarningText =
                $"Adapter '{risky.Name}' sends DNS to 127.0.0.1 first, but the Privacy Shield resolver " +
                "is not running. Its fallback DNS server still answers, so names keep resolving, but " +
                "filtering is bypassed until you start Privacy Shield.";

            if (!_dnsOutageAlerted)
            {
                _dnsOutageAlerted = true;
                LockTierAlertService.Show(
                    "Privacy Shield resolver is stopped",
                    $"{risky.Name} falls back to its saved DNS server. The network still works, but " +
                    "Privacy Shield filtering is bypassed.",
                    force: false,
                    page: typeof(PrivacyShieldPageViewModel));
            }

            return;
        }

        DnsOutageWarningText =
            $"Adapter '{risky.Name}' sends DNS to 127.0.0.1, but the Privacy Shield resolver is not " +
            "running. Names will not resolve on that adapter until you start Privacy Shield or " +
            "restore the saved DNS.";

        if (!_dnsOutageAlerted)
        {
            _dnsOutageAlerted = true;
            LockTierAlertService.Show(
                "Privacy Shield DNS is not answering",
                $"{risky.Name} points at 127.0.0.1 while the resolver is stopped. Restore the saved DNS " +
                "or start Privacy Shield.",
                force: true,
                page: typeof(PrivacyShieldPageViewModel));
        }
    }

    private void ApplyRecentGroupView()
    {
        RecentBlockedGroups.Clear();
        var limit = ShowAllRecentBlocked ? 40 : 6;
        foreach (var group in _recentGroups.Take(limit))
        {
            RecentBlockedGroups.Add(group);
        }

        if (_recentGroups.Count == 0)
        {
            RecentBlockedSummary = "No blocked queries in the live window.";
            return;
        }

        var total = _recentGroups.Sum(group => group.Count);
        RecentBlockedSummary = _recentGroups.Count <= limit
            ? $"{total} blocks across {_recentGroups.Count} domain/app pairs."
            : $"{total} blocks across {_recentGroups.Count} domain/app pairs; showing the top {limit}.";
    }

    private void UpdateStatsHint(PrivacyShieldStatus status)
    {
        if (!status.Running || status.Queries > 0)
        {
            StatsHintText = string.Empty;
            HasStatsHint = false;
            return;
        }

        var pointed = Adapters
            .Where(adapter => adapter.UsesResolver)
            .Select(adapter => adapter.Name)
            .ToArray();
        StatsHintText = pointed.Length > 0
            ? $"No DNS query yet. {string.Join(", ", pointed)} already sends DNS to 127.0.0.1, " +
              "so the next query will appear here. Counters reset when the resolver restarts."
            : "The resolver is running but nothing uses it: no adapter DNS points at 127.0.0.1. " +
              "Select the default-route adapter below and press \"Point adapter at resolver\" " +
              "(Windows asks for elevation). Until then Windows bypasses Privacy Shield and these " +
              "counters stay at zero.";
        HasStatsHint = true;
    }

    private static PrivacyShieldAdapterOption[] BuildAdapterOptions()
    {
        // systemd-resolved: per-link servers come from resolvectl, never the 127.0.0.53 stub.
        var resolved = ResolvedLinkDns.Read();
        return NetworkInterface.GetAllNetworkInterfaces()
            .Where(network => network.OperationalStatus == OperationalStatus.Up &&
                              network.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .Select(network =>
            {
                var properties = network.GetIPProperties();
                IReadOnlyList<IPAddress> dnsAddresses =
                    resolved is not null && resolved.TryGetValue(network.Name, out var linkDns)
                        ? linkDns
                        : properties.DnsAddresses.Where(address => !ResolvedLinkDns.IsStub(address)).ToArray();
                var usesResolver = dnsAddresses.Any(IPAddress.IsLoopback);
                var resolverAddress = dnsAddresses
                    .Where(IPAddress.IsLoopback)
                    .OrderBy(address => address.AddressFamily == AddressFamily.InterNetwork ? 0 : 1)
                    .Select(address => address.ToString())
                    .FirstOrDefault();
                var otherDns = dnsAddresses
                    .Where(address => !IPAddress.IsLoopback(address))
                    .Select(address => address.ToString())
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToArray();
                var dnsText = usesResolver
                    ? $"{resolverAddress} · Privacy Shield" +
                      (otherDns.Length == 0 ? string.Empty : ", " + string.Join(", ", otherDns))
                    : otherDns.Length == 0
                        ? "automatic"
                        : string.Join(", ", otherDns);

                var hasDefaultRoute = properties.GatewayAddresses.Any(gateway =>
                    !gateway.Address.Equals(IPAddress.Any) &&
                    !gateway.Address.Equals(IPAddress.IPv6Any) &&
                    !IPAddress.IsLoopback(gateway.Address));
                return new PrivacyShieldAdapterOption(
                    network.Name,
                    network.Description,
                    dnsText,
                    hasDefaultRoute,
                    usesResolver,
                    otherDns.Length > 0);
            })
            .OrderByDescending(adapter => adapter.HasDefaultRoute)
            .ThenBy(adapter => adapter.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private void RefreshAdapters(bool force = true)
    {
        var now = DateTimeOffset.UtcNow;
        if ((force || now - _lastAdapterScanUtc >= AdapterScanInterval) && !_adapterScanRunning)
        {
            _adapterScanRunning = true;
            _lastAdapterScanUtc = now;
            _ = RefreshAdaptersAsync();
        }

        UpdateDnsOutageWarning();
        QueueDohScan();
    }

    private async Task RefreshAdaptersAsync(bool updateOutageWarning = true)
    {
        try
        {
            var options = await Task.Run(BuildAdapterOptions).ConfigureAwait(true);
            if (_disposed)
            {
                return;
            }

            var selectedName = SelectedAdapter?.Name;
            if (!Adapters.SequenceEqual(options))
            {
                CollectionSync.SyncInPlace(Adapters, options);
                SelectedAdapter = Adapters.FirstOrDefault(adapter =>
                                      string.Equals(adapter.Name, selectedName, StringComparison.OrdinalIgnoreCase))
                                  ?? Adapters.FirstOrDefault();
            }

            if (updateOutageWarning)
            {
                UpdateDnsOutageWarning();
            }
        }
        catch
        {
            // Keep existing adapter list if OS network interface enumeration fails transiently.
        }
        finally
        {
            _adapterScanRunning = false;
        }
    }

    private void ApplyProfileCategories(PrivacyShieldProfile profile)
    {
        var categories = PrivacyShieldCategories.ForProfile(profile);
        _updating = true;
        try
        {
            Telemetry = (categories & PrivacyCategory.Telemetry) != 0;
            Ads = (categories & PrivacyCategory.Ads) != 0;
            Tracking = (categories & PrivacyCategory.Tracking) != 0;
            Analytics = (categories & PrivacyCategory.Analytics) != 0;
            Malware = (categories & PrivacyCategory.Malware) != 0;
            Phishing = (categories & PrivacyCategory.Phishing) != 0;
        }
        finally
        {
            _updating = false;
        }
    }

    private IServiceRequestClient? CreateConfigureClient() =>
        _client is ServicePipeClient
            ? new ServicePipeClient(requestTimeout: TimeSpan.FromSeconds(60))
            : _client;

    private async Task<PrivacyShieldStatus?> TryConfigureAsync()
    {
        if (CreateConfigureClient() is not { } configureClient)
        {
            return null;
        }

        try
        {
            var status = await configureClient
                .SendAsync<PrivacyShieldStatus>(
                    IpcCommandTypes.PrivacyConfigure,
                    BuildSettings(),
                    CancellationToken.None)
                .ConfigureAwait(true);
            ApplyStatus(status);
            return status;
        }
        catch (ServiceUnavailableException)
        {
            return null;
        }
    }

    private void WarnIfSourcesDropped(PrivacyShieldSettings requested, PrivacyShieldStatus actual)
    {
        var dropped = requested.EnabledSourceIds
            .Where(id => !actual.Settings.EnabledSourceIds.Contains(id, StringComparer.OrdinalIgnoreCase))
            .ToArray();
        if (dropped.Length == 0)
        {
            return;
        }

        var note =
            $"The running LockTier service skipped {dropped.Length} source(s) ({string.Join(", ", dropped)}). " +
            "Update or restart LockTier Service so the latest blocklist catalog is active.";
        LastErrorText = string.IsNullOrWhiteSpace(LastErrorText)
            ? note
            : $"{LastErrorText} {note}";
    }
}
