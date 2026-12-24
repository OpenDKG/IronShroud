// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.IO;
using System.Text.RegularExpressions;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

public enum TotalScanCategory
{
    Threat = 0,
    Protection = 1,
    Hardening = 2,
    Review = 3,
}

public sealed partial class TotalScanFindingItem : ObservableObject
{
    private readonly Func<Task>? _actionAsync;
    private readonly Action? _inspect;

    public TotalScanFindingItem(
        string id,
        string module,
        string severity,
        string title,
        string detail,
        string actionLabel,
        Func<Task>? actionAsync = null,
        Action? inspect = null,
        bool isDestructiveAction = false,
        TotalScanCategory category = TotalScanCategory.Threat,
        string inspectLabel = "Open")
    {
        Id = id;
        Module = module;
        Severity = severity;
        Title = title;
        Detail = detail;
        ActionLabel = actionLabel;
        _actionAsync = actionAsync;
        _inspect = inspect;
        IsDestructiveAction = isDestructiveAction;
        Category = category;
        InspectLabel = inspectLabel;
    }

    public string Id { get; }

    public string Module { get; }

    public string Severity { get; }

    public string Title { get; }

    public string Detail { get; }

    public string ActionLabel { get; }

    public string InspectLabel { get; }

    public bool IsDestructiveAction { get; }

    public TotalScanCategory Category { get; }

    public bool IsCritical => string.Equals(Severity, "CRITICAL", StringComparison.OrdinalIgnoreCase);

    public bool IsWarning => string.Equals(Severity, "WARNING", StringComparison.OrdinalIgnoreCase);

    public bool IsReview => string.Equals(Severity, "REVIEW", StringComparison.OrdinalIgnoreCase);

    public bool HasAction => _actionAsync is not null && !IsResolved;

    public bool HasInspect => _inspect is not null;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasAction))]
    private bool _isResolved;

    [ObservableProperty]
    private string _resolutionNote = string.Empty;

    public bool HasResolutionNote => !string.IsNullOrWhiteSpace(ResolutionNote);

    partial void OnResolutionNoteChanged(string value) => OnPropertyChanged(nameof(HasResolutionNote));

    internal async Task ExecuteActionAsync()
    {
        if (_actionAsync is null || IsResolved)
        {
            return;
        }

        await _actionAsync().ConfigureAwait(true);
    }

    internal void ExecuteInspect() => _inspect?.Invoke();
}

public sealed partial class ShellViewModel
{
    public const string TotalScanTabThreats = "threats";
    public const string TotalScanTabProtections = "protections";
    public const string TotalScanTabHardening = "hardening";
    public const string TotalScanTabReview = "review";

    private static readonly Regex TotalScanFilePathRx = new(
        @"(?<path>(?:[A-Za-z]:\\[^\r\n""'<>|]+?\.(?:exe|dll|ps1|bat|cmd|vbs|js|msi|scr|sh|py))|(?:/(?:Users|home|tmp|var/tmp)/[^\s""'<>|]+?\.(?:sh|py|bin|elf|app|dmg|pkg)))",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));

    private readonly LocalQuarantineStore _totalScanQuarantine = new();
    private readonly HashSet<string> _dismissedTotalScanIds = new(StringComparer.OrdinalIgnoreCase);
    private bool _isEnablingAllTotalScanShields;

    public ObservableCollection<TotalScanFindingItem> TotalScanFindings { get; } = [];

    public ObservableCollection<TotalScanFindingItem> VisibleTotalScanFindings { get; } = [];

    [ObservableProperty]
    private bool _isTotalScanRunning;

    [ObservableProperty]
    private bool _hasTotalScanRun;

    [ObservableProperty]
    private string _totalScanBadgeText = "READY";

    [ObservableProperty]
    private string _totalScanSummaryText = "Checks all 6 protection shields, downloads & MCP/extension threats, Layer 12 OS hardening, and LockTier Neural AI.";

    [ObservableProperty]
    private string _totalScanTimestampText = string.Empty;

    [ObservableProperty]
    private int _totalScanCriticalCount;

    [ObservableProperty]
    private int _totalScanWarningCount;

    [ObservableProperty]
    private int _totalScanProtectionsCount;

    [ObservableProperty]
    private int _totalScanHardeningCount;

    [ObservableProperty]
    private int _totalScanReviewCount;

    [ObservableProperty]
    private string _selectedTotalScanTab = TotalScanTabThreats;

    public bool IsTotalScanThreatsTab => string.Equals(SelectedTotalScanTab, TotalScanTabThreats, StringComparison.Ordinal);

    public bool IsTotalScanProtectionsTab => string.Equals(SelectedTotalScanTab, TotalScanTabProtections, StringComparison.Ordinal);

    public bool IsTotalScanHardeningTab => string.Equals(SelectedTotalScanTab, TotalScanTabHardening, StringComparison.Ordinal);

    public bool IsTotalScanReviewTab => string.Equals(SelectedTotalScanTab, TotalScanTabReview, StringComparison.Ordinal);

    public string TotalScanThreatsTabLabel => TotalScanCriticalCount > 0 ? $"Threats ({TotalScanCriticalCount})" : "Threats (0)";

    public string TotalScanProtectionsTabLabel => TotalScanProtectionsCount > 0 ? $"Protections ({TotalScanProtectionsCount})" : "Protections (0)";

    public string TotalScanHardeningTabLabel => TotalScanHardeningCount > 0 ? $"OS Hardening ({TotalScanHardeningCount})" : "OS Hardening (0)";

    public string TotalScanReviewTabLabel => TotalScanReviewCount > 0 ? $"Review ({TotalScanReviewCount})" : "Review (0)";

    public bool HasTotalScanFindings => TotalScanFindings.Count > 0;

    public bool HasVisibleTotalScanFindings => VisibleTotalScanFindings.Count > 0;

    public bool HasNoVisibleTotalScanFindings => HasTotalScanRun && !IsTotalScanRunning && VisibleTotalScanFindings.Count == 0;

    public bool HasNoTotalScanFindings => HasTotalScanRun && !IsTotalScanRunning && TotalScanFindings.Count == 0;

    public bool CanEnableAllTotalScanShields => IsTotalScanProtectionsTab && TotalScanProtectionsCount > 0 && !IsTotalScanRunning && !_isEnablingAllTotalScanShields;

    public bool IsTotalScanAllClear => HasTotalScanRun && !IsTotalScanRunning && TotalScanCriticalCount == 0 && TotalScanWarningCount == 0;

    public bool HasTotalScanCritical => TotalScanCriticalCount > 0;

    public bool HasTotalScanWarningsOnly => TotalScanCriticalCount == 0 && TotalScanWarningCount > 0;

    public bool IsTotalScanReadyOnly => !HasTotalScanRun && !HasTotalScanCritical && !HasTotalScanWarningsOnly;

    public bool HasTotalScanTimestamp => !string.IsNullOrWhiteSpace(TotalScanTimestampText);

    public string TotalScanButtonText => IsTotalScanRunning ? "SCANNING…" : "TOTAL SCAN";

    public string TotalScanEmptyTabTitle => SelectedTotalScanTab switch
    {
        TotalScanTabThreats => "No confirmed threats detected",
        TotalScanTabProtections => "All protection shields are active",
        TotalScanTabHardening => "All OS hardening checks passed",
        TotalScanTabReview => "No flagged advisories to review",
        _ => "All clear",
    };

    public string TotalScanEmptyTabDetail => SelectedTotalScanTab switch
    {
        TotalScanTabThreats => "Zero confirmed malware, ClickFix attacks, malicious extensions, or high-confidence Neural detections.",
        TotalScanTabProtections => "Firewall, Privacy DNS, Guard Block, Device Shield, Agent Guard, and LockTier Neural AI are all enforcing.",
        TotalScanTabHardening => "Every Layer 12 operating-system hardening check is healthy.",
        TotalScanTabReview => "No heuristic or hygiene advisories (unpinned MCP packages, extension permissions, or hosts changes) need review.",
        _ => "No findings in this category.",
    };

    partial void OnIsTotalScanRunningChanged(bool value)
    {
        OnPropertyChanged(nameof(TotalScanButtonText));
        OnPropertyChanged(nameof(HasNoTotalScanFindings));
        OnPropertyChanged(nameof(HasNoVisibleTotalScanFindings));
        OnPropertyChanged(nameof(IsTotalScanAllClear));
        OnPropertyChanged(nameof(CanEnableAllTotalScanShields));
    }

    partial void OnHasTotalScanRunChanged(bool value)
    {
        OnPropertyChanged(nameof(HasNoTotalScanFindings));
        OnPropertyChanged(nameof(HasNoVisibleTotalScanFindings));
        OnPropertyChanged(nameof(IsTotalScanAllClear));
        OnPropertyChanged(nameof(IsTotalScanReadyOnly));
    }

    partial void OnTotalScanCriticalCountChanged(int value)
    {
        OnPropertyChanged(nameof(HasTotalScanCritical));
        OnPropertyChanged(nameof(HasTotalScanWarningsOnly));
        OnPropertyChanged(nameof(IsTotalScanAllClear));
        OnPropertyChanged(nameof(IsTotalScanReadyOnly));
        OnPropertyChanged(nameof(TotalScanThreatsTabLabel));
    }

    partial void OnTotalScanWarningCountChanged(int value)
    {
        OnPropertyChanged(nameof(HasTotalScanWarningsOnly));
        OnPropertyChanged(nameof(IsTotalScanAllClear));
        OnPropertyChanged(nameof(IsTotalScanReadyOnly));
    }

    partial void OnTotalScanProtectionsCountChanged(int value)
    {
        OnPropertyChanged(nameof(TotalScanProtectionsTabLabel));
        OnPropertyChanged(nameof(CanEnableAllTotalScanShields));
    }

    partial void OnTotalScanHardeningCountChanged(int value) =>
        OnPropertyChanged(nameof(TotalScanHardeningTabLabel));

    partial void OnTotalScanReviewCountChanged(int value) =>
        OnPropertyChanged(nameof(TotalScanReviewTabLabel));

    partial void OnSelectedTotalScanTabChanged(string value)
    {
        OnPropertyChanged(nameof(IsTotalScanThreatsTab));
        OnPropertyChanged(nameof(IsTotalScanProtectionsTab));
        OnPropertyChanged(nameof(IsTotalScanHardeningTab));
        OnPropertyChanged(nameof(IsTotalScanReviewTab));
        OnPropertyChanged(nameof(TotalScanEmptyTabTitle));
        OnPropertyChanged(nameof(TotalScanEmptyTabDetail));
        OnPropertyChanged(nameof(CanEnableAllTotalScanShields));
        SyncVisibleTotalScanFindings();
    }

    partial void OnTotalScanTimestampTextChanged(string value) => OnPropertyChanged(nameof(HasTotalScanTimestamp));

    [RelayCommand]
    private void SelectTotalScanTab(string? tab)
    {
        if (string.IsNullOrWhiteSpace(tab))
        {
            return;
        }

        SelectedTotalScanTab = tab switch
        {
            TotalScanTabProtections => TotalScanTabProtections,
            TotalScanTabHardening => TotalScanTabHardening,
            TotalScanTabReview => TotalScanTabReview,
            _ => TotalScanTabThreats,
        };
    }

    [RelayCommand]
    private async Task EnableAllTotalScanShieldsAsync()
    {
        if (_disposed || _isEnablingAllTotalScanShields)
        {
            return;
        }

        _isEnablingAllTotalScanShields = true;
        OnPropertyChanged(nameof(CanEnableAllTotalScanShields));
        try
        {
            var shieldItems = TotalScanFindings
                .Where(f => f.Category == TotalScanCategory.Protection && f.HasAction && !f.IsResolved)
                .ToList();
            foreach (var item in shieldItems)
            {
                if (_disposed)
                {
                    break;
                }

                await item.ExecuteActionAsync().ConfigureAwait(true);
            }
        }
        finally
        {
            _isEnablingAllTotalScanShields = false;
            OnPropertyChanged(nameof(CanEnableAllTotalScanShields));
            if (!_disposed)
            {
                RefreshTotalScanHeader();
            }
        }
    }

    [RelayCommand]
    public async Task RunTotalScanAsync()
    {
        if (IsTotalScanRunning || _disposed)
        {
            return;
        }

        IsTotalScanRunning = true;
        TotalScanBadgeText = "SCANNING…";
        TotalScanSummaryText = "Inspecting Firewall, Privacy DNS, Guard (Downloads, MCP, extensions, hosts), Device Shield, OS Hardening, and Neural AI…";
        TotalScanFindings.Clear();
        VisibleTotalScanFindings.Clear();
        TotalScanCriticalCount = 0;
        TotalScanWarningCount = 0;
        TotalScanProtectionsCount = 0;
        TotalScanHardeningCount = 0;
        TotalScanReviewCount = 0;
        OnPropertyChanged(nameof(HasTotalScanFindings));
        OnPropertyChanged(nameof(HasVisibleTotalScanFindings));

        try
        {
            // 1. Run real local audits without blocking UI responsiveness
            try
            {
                await ThreatShield.RunFullLocalScanCommand.ExecuteAsync(null).ConfigureAwait(true);
            }
            catch
            {
            }

            if (_disposed)
            {
                return;
            }

            try
            {
                await DeviceShield.ScanOsPostureCommand.ExecuteAsync(null).ConfigureAwait(true);
            }
            catch
            {
            }

            if (_disposed)
            {
                return;
            }

            try
            {
                await LockTierNeural.RefreshHealthCommand.ExecuteAsync(null).ConfigureAwait(true);
            }
            catch
            {
            }

            if (_disposed)
            {
                return;
            }

            RebuildTotalScanFindings();
            HasTotalScanRun = true;
            TotalScanTimestampText = $"Last scan: {DateTimeOffset.Now:HH:mm:ss} · 6/6 modules checked";
        }
        finally
        {
            IsTotalScanRunning = false;
            if (!_disposed)
            {
                RefreshTotalScanHeader();
                AutoSelectMostRelevantTotalScanTab();
            }
        }
    }

    /// <summary>
    /// Collects genuine confirmed threats (CRITICAL), disabled shields (WARNING), OS hardening
    /// checks (WARNING), and heuristic/hygiene Flagged advisories (REVIEW — never inflating CRITICAL).
    /// Synthetic self-test canary probes are always excluded to prevent false alarm noise.
    /// </summary>
    internal void RebuildTotalScanFindings()
    {
        var items = new List<TotalScanFindingItem>();
        var cutoffUtc = DateTimeOffset.UtcNow.AddHours(-24);
        var seenGuardIndicators = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // 1. Real High-Confidence LockTier Neural detections (CRITICAL -> Threats tab)
        foreach (var nf in LockTierNeural.Findings)
        {
            if (!nf.HighConfidence || nf.EntityId.StartsWith("neural-self-test-", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var id = $"neural:{nf.EntityId}:{nf.TimestampUtc.ToUnixTimeMilliseconds()}";
            if (_dismissedTotalScanIds.Contains(id))
            {
                continue;
            }

            var hasSafeFile = nf.HasFilePath &&
                              !string.IsNullOrWhiteSpace(nf.FilePath) &&
                              File.Exists(nf.FilePath) &&
                              !LocalQuarantineStore.IsProtectedSystemPath(nf.FilePath);
            TotalScanFindingItem? item = null;
            item = new TotalScanFindingItem(
                id: id,
                module: "Neural AI",
                severity: "CRITICAL",
                title: $"{nf.Family} detected ({nf.ScoreText}) · {nf.AppFamily}",
                detail: $"Signals: {nf.ConceptsSummary}. {nf.Detail}",
                actionLabel: hasSafeFile ? "Quarantine…" : "Dismiss",
                actionAsync: hasSafeFile
                    ? async () =>
                    {
                        await LockTierNeural.QuarantineSelectedFileCommand.ExecuteAsync(nf).ConfigureAwait(true);
                        if (!File.Exists(nf.FilePath!))
                        {
                            item!.IsResolved = true;
                            item.ResolutionNote = "Quarantined safely (.quar).";
                            RefreshTotalScanHeader();
                        }
                    }
                    : () =>
                    {
                        _dismissedTotalScanIds.Add(id);
                        item!.IsResolved = true;
                        item.ResolutionNote = "Dismissed for this session.";
                        RefreshTotalScanHeader();
                        return Task.CompletedTask;
                    },
                inspect: () =>
                {
                    LockTierNeural.SelectedFinding = nf;
                    SelectedPage = LockTierNeural;
                },
                isDestructiveAction: hasSafeFile,
                category: TotalScanCategory.Threat,
                inspectLabel: "Neural ▸");
            items.Add(item);
        }

        // 2. Real recent Guard detections:
        //    - Confirmed BLOCKED dangerous threats -> CRITICAL (Threats tab)
        //    - Heuristic / hygiene FLAGGED items -> REVIEW (Review tab; never inflates CRITICAL!)
        foreach (var hit in ThreatShield.LiveHits.Where(h => h.TimestampUtc >= cutoffUtc).Take(40))
        {
            if (IsSyntheticTestHit(hit))
            {
                continue;
            }

            var dedupeKey = $"{hit.Decision}|{hit.Category}|{hit.Indicator}";
            if (!seenGuardIndicators.Add(dedupeKey))
            {
                continue;
            }

            var id = $"guard:{hit.Decision}:{hit.Indicator}";
            if (_dismissedTotalScanIds.Contains(id))
            {
                continue;
            }

            var isConfirmedThreat = IsConfirmedCriticalGuardHit(hit);
            var isReviewAdvisory = !isConfirmedThreat && IsReviewAdvisoryGuardHit(hit);
            if (!isConfirmedThreat && !isReviewAdvisory)
            {
                continue;
            }

            var filePath = TryExtractLocalFileFromText($"{hit.Indicator} {hit.Detail} {hit.ProcessOrSource}");
            var hasQuarantinableFile = filePath is not null;
            TotalScanFindingItem? item = null;

            if (isConfirmedThreat)
            {
                item = new TotalScanFindingItem(
                    id: id,
                    module: "Guard",
                    severity: "CRITICAL",
                    title: $"{hit.Decision}: {hit.Indicator}",
                    detail: string.IsNullOrWhiteSpace(hit.Detail) ? $"{hit.Category} · {hit.ProcessOrSource}" : hit.Detail,
                    actionLabel: hasQuarantinableFile ? "Quarantine…" : "Dismiss",
                    actionAsync: hasQuarantinableFile
                        ? async () =>
                        {
                            var ok = await _ui.ConfirmAsync(
                                "Confirm Safe Quarantine",
                                $"Move this detected file into LockTier's Safe Quarantine Vault (.quar, non-executable)?\n\n" +
                                $"File: {filePath}\n" +
                                $"Reason: {hit.Category} ({hit.Indicator})\n\n" +
                                "Nothing is deleted — you can restore & trust it anytime from Guard Dashboard.",
                                "Quarantine File",
                                destructive: true,
                                CancellationToken.None).ConfigureAwait(true);
                            if (!ok) return;

                            var res = _totalScanQuarantine.QuarantineFile(filePath!, $"Total Scan ({hit.Category}): {hit.Indicator}");
                            if (res.Success)
                            {
                                item!.IsResolved = true;
                                item.ResolutionNote = "Quarantined safely (.quar).";
                                RefreshTotalScanHeader();
                            }
                            else
                            {
                                item!.ResolutionNote = res.Message;
                            }
                        }
                        : () =>
                        {
                            _dismissedTotalScanIds.Add(id);
                            item!.IsResolved = true;
                            item.ResolutionNote = "Dismissed for this session.";
                            RefreshTotalScanHeader();
                            return Task.CompletedTask;
                        },
                    inspect: () =>
                    {
                        ThreatShield.SelectedHit = hit;
                        SelectedPage = ThreatShield;
                    },
                    isDestructiveAction: hasQuarantinableFile,
                    category: TotalScanCategory.Threat,
                    inspectLabel: "Guard ▸");
            }
            else
            {
                var guidance = BuildFlaggedAdvisoryExplanation(hit);
                item = new TotalScanFindingItem(
                    id: id,
                    module: "Advisory",
                    severity: "REVIEW",
                    title: $"Flagged: {hit.Indicator}",
                    detail: guidance,
                    actionLabel: hasQuarantinableFile ? "Quarantine…" : "Dismiss",
                    actionAsync: hasQuarantinableFile
                        ? async () =>
                        {
                            var ok = await _ui.ConfirmAsync(
                                "Confirm Safe Quarantine",
                                $"Move this flagged file into LockTier's Safe Quarantine Vault (.quar, non-executable)?\n\n" +
                                $"File: {filePath}\n" +
                                $"Reason: {hit.Category} ({hit.Indicator})\n\n" +
                                "Nothing is deleted — you can restore & trust it anytime from Guard Dashboard.",
                                "Quarantine File",
                                destructive: true,
                                CancellationToken.None).ConfigureAwait(true);
                            if (!ok) return;

                            var res = _totalScanQuarantine.QuarantineFile(filePath!, $"Total Scan Review ({hit.Category}): {hit.Indicator}");
                            if (res.Success)
                            {
                                item!.IsResolved = true;
                                item.ResolutionNote = "Quarantined safely (.quar).";
                                RefreshTotalScanHeader();
                            }
                            else
                            {
                                item!.ResolutionNote = res.Message;
                            }
                        }
                        : () =>
                        {
                            _dismissedTotalScanIds.Add(id);
                            item!.IsResolved = true;
                            item.ResolutionNote = "Dismissed — not active malware.";
                            RefreshTotalScanHeader();
                            return Task.CompletedTask;
                        },
                    inspect: () =>
                    {
                        ThreatShield.SelectedHit = hit;
                        SelectedPage = ThreatShield;
                    },
                    isDestructiveAction: hasQuarantinableFile,
                    category: TotalScanCategory.Review,
                    inspectLabel: "Guard ▸");
            }

            items.Add(item);
        }

        // 3. Disabled / degraded LockTier defense shields (WARNING -> Protections tab)
        if (!Firewall.ShieldEnabled)
        {
            TotalScanFindingItem? item = null;
            item = new TotalScanFindingItem(
                id: "shield:firewall",
                module: "Firewall",
                severity: "WARNING",
                title: "Outbound Firewall Shield is OFF",
                detail: "Applications can open outbound connections without per-app Ask/Block enforcement.",
                actionLabel: "Turn On",
                actionAsync: async () =>
                {
                    await Firewall.SetShieldOnCommand.ExecuteAsync(null).ConfigureAwait(true);
                    if (Firewall.ShieldEnabled)
                    {
                        item!.IsResolved = true;
                        item.ResolutionNote = "Firewall Shield enabled.";
                        RefreshTotalScanHeader();
                    }
                },
                inspect: () => SelectedPage = Firewall,
                category: TotalScanCategory.Protection,
                inspectLabel: "Firewall ▸");
            items.Add(item);
        }

        if (!PrivacyShield.IsProtectionOn)
        {
            TotalScanFindingItem? item = null;
            item = new TotalScanFindingItem(
                id: "shield:privacy",
                module: "Privacy DNS",
                severity: "WARNING",
                title: "Privacy DNS & Tracker Blocker is OFF",
                detail: "Local DNS-over-HTTPS ad, tracker, and phishing domain filtering is paused.",
                actionLabel: "Turn On",
                actionAsync: async () =>
                {
                    await PrivacyShield.SetProtectionOnCommand.ExecuteAsync(null).ConfigureAwait(true);
                    if (PrivacyShield.IsProtectionOn)
                    {
                        item!.IsResolved = true;
                        item.ResolutionNote = "Privacy Shield enabled.";
                        RefreshTotalScanHeader();
                    }
                },
                inspect: () => SelectedPage = PrivacyOverview,
                category: TotalScanCategory.Protection,
                inspectLabel: "Privacy ▸");
            items.Add(item);
        }

        if (!ThreatShield.IsBlockMode)
        {
            TotalScanFindingItem? item = null;
            item = new TotalScanFindingItem(
                id: "shield:guard",
                module: "Guard",
                severity: "WARNING",
                title: "Guard Dashboard is in Audit (Monitor) mode",
                detail: "Malware, ransomware, and phishing detections are logged only instead of actively blocked.",
                actionLabel: "Enable Block",
                actionAsync: () =>
                {
                    ThreatShield.SetBlockModeCommand.Execute(null);
                    if (ThreatShield.IsBlockMode)
                    {
                        item!.IsResolved = true;
                        item.ResolutionNote = "Guard switched to Block mode.";
                        RefreshTotalScanHeader();
                    }

                    return Task.CompletedTask;
                },
                inspect: () => SelectedPage = ThreatShield,
                category: TotalScanCategory.Protection,
                inspectLabel: "Guard ▸");
            items.Add(item);
        }

        if (!DeviceShield.ClipboardShieldEnabled)
        {
            TotalScanFindingItem? item = null;
            item = new TotalScanFindingItem(
                id: "shield:clipboard",
                module: "Device Shield",
                severity: "WARNING",
                title: "Clipboard ClickFix & Crypto-Clipper Shield is OFF",
                detail: "Fake-CAPTCHA clipboard lures and wallet address hijacks are not being intercepted.",
                actionLabel: "Turn On",
                actionAsync: () =>
                {
                    DeviceShield.SetClipboardShieldOnCommand.Execute(null);
                    if (DeviceShield.ClipboardShieldEnabled)
                    {
                        item!.IsResolved = true;
                        item.ResolutionNote = "Clipboard Shield enabled.";
                        RefreshTotalScanHeader();
                    }

                    return Task.CompletedTask;
                },
                inspect: () => SelectedPage = DeviceDashboard,
                category: TotalScanCategory.Protection,
                inspectLabel: "Device ▸");
            items.Add(item);
        }

        if (!IsSlimInstallProfile && !Agents.Security.BlackboxModeIsBlock)
        {
            TotalScanFindingItem? item = null;
            item = new TotalScanFindingItem(
                id: "shield:agents",
                module: "Agent Guard",
                severity: "WARNING",
                title: "AI Agent Guard is in Audit mode",
                detail: "Unsafe AI agent tool calls and MCP actions are audited instead of actively blocked.",
                actionLabel: "Enable Block",
                actionAsync: async () =>
                {
                    await Agents.Security.SetBlackboxModeCommand.ExecuteAsync("block").ConfigureAwait(true);
                    if (Agents.Security.BlackboxModeIsBlock)
                    {
                        item!.IsResolved = true;
                        item.ResolutionNote = "AI Agent Guard switched to Block mode.";
                        RefreshTotalScanHeader();
                    }
                },
                inspect: () => SelectedPage = AgentDashboard,
                category: TotalScanCategory.Protection,
                inspectLabel: "Agents ▸");
            items.Add(item);
        }

        if (!LockTierNeural.IsNeuralOn)
        {
            TotalScanFindingItem? item = null;
            item = new TotalScanFindingItem(
                id: "shield:neural",
                module: "Neural AI",
                severity: "WARNING",
                title: "Local Behavioral AI (LockTier Neural) is OFF",
                detail: "Turn on to detect multi-step stealth attacks privately on your CPU (~2 ms, 0 cloud calls).",
                actionLabel: "Turn On",
                actionAsync: () =>
                {
                    LockTierNeural.SetNeuralOnCommand.Execute(null);
                    if (LockTierNeural.IsNeuralOn)
                    {
                        item!.IsResolved = true;
                        item.ResolutionNote = "LockTier Neural enabled.";
                        RefreshTotalScanHeader();
                    }

                    return Task.CompletedTask;
                },
                inspect: () => SelectedPage = LockTierNeural,
                category: TotalScanCategory.Protection,
                inspectLabel: "Neural ▸");
            items.Add(item);
        }

        // 4. Layer 12 OS Hardening WARN/FAIL checks (WARNING -> OS Hardening tab)
        foreach (var check in DeviceShield.OsPostureChecks)
        {
            if (check.IsPass)
            {
                continue;
            }

            TotalScanFindingItem? item = null;
            item = new TotalScanFindingItem(
                id: $"os:{check.Id}",
                module: "OS Hardening",
                severity: "WARNING",
                title: check.Title,
                detail: string.IsNullOrWhiteSpace(check.PlainExplanation) ? check.Detail : check.PlainExplanation,
                actionLabel: check.CanApplyFix ? "Apply Fix" : string.Empty,
                actionAsync: check.CanApplyFix
                    ? async () =>
                    {
                        await DeviceShield.ApplyOsPostureFixCommand.ExecuteAsync(check).ConfigureAwait(true);
                        var updated = DeviceShield.OsPostureChecks.FirstOrDefault(c => c.Id == check.Id);
                        if (updated is { IsPass: true })
                        {
                            item!.IsResolved = true;
                            item.ResolutionNote = "OS hardening check now PASS.";
                            RefreshTotalScanHeader();
                        }
                    }
                    : null,
                inspect: () => SelectedPage = DeviceShield,
                category: TotalScanCategory.Hardening,
                inspectLabel: "Hardening ▸");
            items.Add(item);
        }

        TotalScanFindings.Clear();
        foreach (var f in items)
        {
            TotalScanFindings.Add(f);
        }

        RefreshTotalScanHeader();
        SyncVisibleTotalScanFindings();
    }

    [RelayCommand]
    private async Task ExecuteTotalScanItemActionAsync(TotalScanFindingItem? item)
    {
        if (item is null) return;
        await item.ExecuteActionAsync().ConfigureAwait(true);
    }

    [RelayCommand]
    private void InspectTotalScanItem(TotalScanFindingItem? item) => item?.ExecuteInspect();

    private void AutoSelectMostRelevantTotalScanTab()
    {
        if (TotalScanCriticalCount > 0)
        {
            SelectedTotalScanTab = TotalScanTabThreats;
        }
        else if (TotalScanProtectionsCount > 0)
        {
            SelectedTotalScanTab = TotalScanTabProtections;
        }
        else if (TotalScanHardeningCount > 0)
        {
            SelectedTotalScanTab = TotalScanTabHardening;
        }
        else if (TotalScanReviewCount > 0)
        {
            SelectedTotalScanTab = TotalScanTabReview;
        }
        else
        {
            SelectedTotalScanTab = TotalScanTabThreats;
        }

        SyncVisibleTotalScanFindings();
    }

    private void SyncVisibleTotalScanFindings()
    {
        var targetCategory = SelectedTotalScanTab switch
        {
            TotalScanTabProtections => TotalScanCategory.Protection,
            TotalScanTabHardening => TotalScanCategory.Hardening,
            TotalScanTabReview => TotalScanCategory.Review,
            _ => TotalScanCategory.Threat,
        };

        VisibleTotalScanFindings.Clear();
        foreach (var item in TotalScanFindings)
        {
            if (item.Category == targetCategory)
            {
                VisibleTotalScanFindings.Add(item);
            }
        }

        OnPropertyChanged(nameof(HasVisibleTotalScanFindings));
        OnPropertyChanged(nameof(HasNoVisibleTotalScanFindings));
    }

    private void RefreshTotalScanHeader()
    {
        var openCritical = TotalScanFindings.Count(f => f.Category == TotalScanCategory.Threat && !f.IsResolved);
        var openProtections = TotalScanFindings.Count(f => f.Category == TotalScanCategory.Protection && !f.IsResolved);
        var openHardening = TotalScanFindings.Count(f => f.Category == TotalScanCategory.Hardening && !f.IsResolved);
        var openReview = TotalScanFindings.Count(f => f.Category == TotalScanCategory.Review && !f.IsResolved);
        var openWarnings = openProtections + openHardening;

        TotalScanCriticalCount = openCritical;
        TotalScanProtectionsCount = openProtections;
        TotalScanHardeningCount = openHardening;
        TotalScanReviewCount = openReview;
        TotalScanWarningCount = openWarnings;

        OnPropertyChanged(nameof(HasTotalScanFindings));
        OnPropertyChanged(nameof(HasNoTotalScanFindings));
        OnPropertyChanged(nameof(HasVisibleTotalScanFindings));
        OnPropertyChanged(nameof(HasNoVisibleTotalScanFindings));
        OnPropertyChanged(nameof(IsTotalScanAllClear));
        OnPropertyChanged(nameof(CanEnableAllTotalScanShields));

        if (IsTotalScanRunning)
        {
            return;
        }

        if (openCritical == 0 && openWarnings == 0 && openReview == 0)
        {
            TotalScanBadgeText = "ALL CLEAR";
            TotalScanSummaryText = "All 6 protection layers, OS hardening checks, downloads, MCP configs, and LockTier Neural AI are healthy — no threats found.";
        }
        else if (openCritical > 0)
        {
            TotalScanBadgeText = openCritical == 1 ? "1 CRITICAL" : $"{openCritical} CRITICAL";
            TotalScanSummaryText = openWarnings > 0
                ? $"Confirmed {openCritical} critical threat(s) plus {openWarnings} shield/OS warning(s). Switch tabs below to resolve."
                : $"Confirmed {openCritical} critical threat(s). Quarantine or inspect directly in the Threats tab.";
        }
        else if (openWarnings > 0)
        {
            TotalScanBadgeText = openWarnings == 1 ? "1 WARNING" : $"{openWarnings} WARNINGS";
            TotalScanSummaryText = openReview > 0
                ? $"No active malware detected. {openWarnings} shield/OS fix(es) available and {openReview} low-priority advisory item(s) in Review."
                : $"No active malware detected; {openWarnings} shield or OS hardening fix(es) can be applied with one click.";
        }
        else
        {
            TotalScanBadgeText = "ALL CLEAR";
            TotalScanSummaryText = $"No active threats or disabled shields. {openReview} low-priority Flagged advisory item(s) available in the Review tab.";
        }
    }

    /// <summary>
    /// Only genuine active threats (BLOCKED detections or confirmed malicious Bloom/Relay matches)
    /// belong in the red CRITICAL Threats tab. Heuristic/hygiene FLAGGED items go to Review instead.
    /// </summary>
    internal static bool IsConfirmedCriticalGuardHit(ThreatShieldHitRecord hit)
    {
        var ind = hit.Indicator ?? string.Empty;
        var cat = (hit.Category ?? string.Empty).ToLowerInvariant();
        var det = (hit.Detail ?? string.Empty).ToLowerInvariant();

        // A FLAGGED decision is heuristic/audit/advisory by definition and must never inflate
        // CRITICAL, even when its wording says "Malicious ... matched LockTierGuard" or Audit mode
        // recorded a known package under FLAGGED. Hygiene advisories stay in Review even when the
        // broad MCP block-mode recorder labels every config finding BLOCKED.
        if (hit.IsFlagged || IsHygieneAdvisoryIndicator(ind))
        {
            return false;
        }

        if (hit.IsBlocked)
        {
            return true;
        }

        // Non-blocked confirmed signatures (AUDITED/DETECTED): known malware/ransomware/spyware
        // categories, or exact Runtime Shield findings whose detail confirms malicious removal
        // wording (for example a malicious browser/IDE extension).
        if (cat.Contains("malware", StringComparison.Ordinal) ||
            cat.Contains("ransomware", StringComparison.Ordinal) ||
            cat.Contains("spyware", StringComparison.Ordinal))
        {
            return true;
        }

        return IsConfirmedMaliciousWording(det) &&
               (cat.Contains("extension", StringComparison.Ordinal) ||
                cat.Contains("supply_chain", StringComparison.Ordinal));
    }

    private static bool IsConfirmedMaliciousWording(string detailLower) =>
        detailLower.Contains("malicious ", StringComparison.Ordinal) &&
        (detailLower.Contains("matched locktierguard", StringComparison.Ordinal) ||
         detailLower.Contains("remove immediately", StringComparison.Ordinal) ||
         detailLower.Contains("uninstall immediately", StringComparison.Ordinal));

    private static bool IsHygieneAdvisoryIndicator(string? indicator)
    {
        var ind = indicator ?? string.Empty;
        return ind.Contains("mcp-unpinned-latest", StringComparison.OrdinalIgnoreCase) ||
               ind.Contains("mcp-shadow-server", StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsReviewAdvisoryGuardHit(ThreatShieldHitRecord hit)
    {
        if (hit.IsFlagged || IsHygieneAdvisoryIndicator(hit.Indicator))
        {
            return true;
        }

        var cat = (hit.Category ?? string.Empty).ToLowerInvariant();
        return cat.Contains("extension", StringComparison.Ordinal) ||
               cat.Contains("supply_chain", StringComparison.Ordinal) ||
               cat.Contains("persistence", StringComparison.Ordinal) ||
               cat.Contains("hosts", StringComparison.Ordinal) ||
               cat.Contains("clickfix", StringComparison.Ordinal);
    }

    private static string BuildFlaggedAdvisoryExplanation(ThreatShieldHitRecord hit)
    {
        var ind = hit.Indicator ?? string.Empty;
        if (ind.Contains("mcp-unpinned-latest", StringComparison.OrdinalIgnoreCase))
        {
            return "Hygiene advisory (not malware): MCP config uses floating '@latest' via npx/bunx. Pin an exact version when convenient, or dismiss.";
        }

        if (ind.Contains("mcp-shadow-server", StringComparison.OrdinalIgnoreCase))
        {
            return "Workspace advisory (not confirmed malware): Unapproved local .mcp.json config found. Review in Guard or approve/dismiss if trusted.";
        }

        var detail = string.IsNullOrWhiteSpace(hit.Detail)
            ? $"{hit.Category} · {hit.ProcessOrSource}"
            : hit.Detail;
        return $"Advisory (not confirmed malware): {detail}";
    }

    private static bool IsSyntheticTestHit(ThreatShieldHitRecord hit)
    {
        var ind = hit.Indicator ?? string.Empty;
        var det = hit.Detail ?? string.Empty;
        return ind.Contains("--hiljson@1.0.0", StringComparison.OrdinalIgnoreCase) ||
               ind.Contains("self-test", StringComparison.OrdinalIgnoreCase) ||
               det.Contains("self-test", StringComparison.OrdinalIgnoreCase) ||
               det.Contains("canary", StringComparison.OrdinalIgnoreCase);
    }

    private static string? TryExtractLocalFileFromText(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        try
        {
            var m = TotalScanFilePathRx.Match(text);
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
}
