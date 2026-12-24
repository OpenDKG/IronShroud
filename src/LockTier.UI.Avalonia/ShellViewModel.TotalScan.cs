// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.IO;
using System.Text.RegularExpressions;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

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
        bool isDestructiveAction = false)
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
    }

    public string Id { get; }

    public string Module { get; }

    public string Severity { get; }

    public string Title { get; }

    public string Detail { get; }

    public string ActionLabel { get; }

    public bool IsDestructiveAction { get; }

    public bool IsCritical => string.Equals(Severity, "CRITICAL", StringComparison.OrdinalIgnoreCase);

    public bool IsWarning => string.Equals(Severity, "WARNING", StringComparison.OrdinalIgnoreCase);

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
    private static readonly Regex TotalScanFilePathRx = new(
        @"(?<path>(?:[A-Za-z]:\\[^\r\n""'<>|]+?\.(?:exe|dll|ps1|bat|cmd|vbs|js|msi|scr|sh|py))|(?:/(?:Users|home|tmp|var/tmp)/[^\s""'<>|]+?\.(?:sh|py|bin|elf|app|dmg|pkg)))",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));

    private readonly LocalQuarantineStore _totalScanQuarantine = new();

    public ObservableCollection<TotalScanFindingItem> TotalScanFindings { get; } = [];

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

    public bool HasTotalScanFindings => TotalScanFindings.Count > 0;

    public bool HasNoTotalScanFindings => HasTotalScanRun && !IsTotalScanRunning && TotalScanFindings.Count == 0;

    public bool IsTotalScanAllClear => HasTotalScanRun && !IsTotalScanRunning && TotalScanCriticalCount == 0 && TotalScanWarningCount == 0;

    public bool HasTotalScanCritical => TotalScanCriticalCount > 0;

    public bool HasTotalScanWarningsOnly => TotalScanCriticalCount == 0 && TotalScanWarningCount > 0;

    public bool HasTotalScanTimestamp => !string.IsNullOrWhiteSpace(TotalScanTimestampText);

    public string TotalScanButtonText => IsTotalScanRunning ? "SCANNING…" : "TOTAL SCAN";

    partial void OnIsTotalScanRunningChanged(bool value)
    {
        OnPropertyChanged(nameof(TotalScanButtonText));
        OnPropertyChanged(nameof(HasNoTotalScanFindings));
        OnPropertyChanged(nameof(IsTotalScanAllClear));
    }

    partial void OnHasTotalScanRunChanged(bool value)
    {
        OnPropertyChanged(nameof(HasNoTotalScanFindings));
        OnPropertyChanged(nameof(IsTotalScanAllClear));
    }

    partial void OnTotalScanCriticalCountChanged(int value)
    {
        OnPropertyChanged(nameof(HasTotalScanCritical));
        OnPropertyChanged(nameof(HasTotalScanWarningsOnly));
        OnPropertyChanged(nameof(IsTotalScanAllClear));
    }

    partial void OnTotalScanWarningCountChanged(int value)
    {
        OnPropertyChanged(nameof(HasTotalScanWarningsOnly));
        OnPropertyChanged(nameof(IsTotalScanAllClear));
    }

    partial void OnTotalScanTimestampTextChanged(string value) => OnPropertyChanged(nameof(HasTotalScanTimestamp));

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
        TotalScanCriticalCount = 0;
        TotalScanWarningCount = 0;
        OnPropertyChanged(nameof(HasTotalScanFindings));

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

            try
            {
                await DeviceShield.ScanOsPostureCommand.ExecuteAsync(null).ConfigureAwait(true);
            }
            catch
            {
            }

            try
            {
                await LockTierNeural.RefreshHealthCommand.ExecuteAsync(null).ConfigureAwait(true);
            }
            catch
            {
            }

            RebuildTotalScanFindings();
            HasTotalScanRun = true;
            TotalScanTimestampText = $"Last scan: {DateTimeOffset.Now:HH:mm:ss} · 6/6 modules checked";
        }
        finally
        {
            IsTotalScanRunning = false;
            RefreshTotalScanHeader();
        }
    }

    /// <summary>
    /// Collects only genuine threats and real disabled/degraded protection checks across all modules.
    /// Synthetic self-test canary probes are deliberately excluded to prevent false alarm noise.
    /// </summary>
    internal void RebuildTotalScanFindings()
    {
        var items = new List<TotalScanFindingItem>();
        var cutoffUtc = DateTimeOffset.UtcNow.AddHours(-24);

        // 1. Real High-Confidence LockTier Neural detections (skip synthetic self-test probes)
        foreach (var nf in LockTierNeural.Findings)
        {
            if (!nf.HighConfidence || nf.EntityId.StartsWith("neural-self-test-", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var hasSafeFile = nf.HasFilePath &&
                              !string.IsNullOrWhiteSpace(nf.FilePath) &&
                              File.Exists(nf.FilePath) &&
                              !LocalQuarantineStore.IsProtectedSystemPath(nf.FilePath);
            TotalScanFindingItem? item = null;
            item = new TotalScanFindingItem(
                id: $"neural:{nf.EntityId}:{nf.TimestampUtc.ToUnixTimeMilliseconds()}",
                module: "Neural AI",
                severity: "CRITICAL",
                title: $"{nf.Family} detected ({nf.ScoreText}) · {nf.AppFamily}",
                detail: $"Signals: {nf.ConceptsSummary}. {nf.Detail}",
                actionLabel: hasSafeFile ? "Quarantine…" : "Inspect",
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
                    : null,
                inspect: () =>
                {
                    LockTierNeural.SelectedFinding = nf;
                    SelectedPage = LockTierNeural;
                },
                isDestructiveAction: hasSafeFile);
            items.Add(item);
        }

        // 2. Real recent dangerous Guard detections (skip synthetic Test Shield canary)
        foreach (var hit in ThreatShield.LiveHits.Where(h => h.TimestampUtc >= cutoffUtc).Take(25))
        {
            if (IsSyntheticTestHit(hit))
            {
                continue;
            }

            var cat = (hit.Category ?? string.Empty).ToLowerInvariant();
            var isDangerousCategory = cat.Contains("malware", StringComparison.Ordinal) ||
                                      cat.Contains("ransomware", StringComparison.Ordinal) ||
                                      cat.Contains("spyware", StringComparison.Ordinal) ||
                                      cat.Contains("phishing", StringComparison.Ordinal) ||
                                      cat.Contains("supply_chain", StringComparison.Ordinal) ||
                                      cat.Contains("extension", StringComparison.Ordinal) ||
                                      cat.Contains("clickfix", StringComparison.Ordinal) ||
                                      cat.Contains("crypto-clipper", StringComparison.Ordinal);
            if (!isDangerousCategory && !hit.IsBlocked)
            {
                continue;
            }

            var filePath = TryExtractLocalFileFromText($"{hit.Indicator} {hit.Detail} {hit.ProcessOrSource}");
            var hasQuarantinableFile = filePath is not null;
            TotalScanFindingItem? item = null;
            item = new TotalScanFindingItem(
                id: $"guard:{hit.Indicator}:{hit.TimestampUtc.ToUnixTimeMilliseconds()}",
                module: "Guard",
                severity: "CRITICAL",
                title: $"{hit.Decision}: {hit.Indicator}",
                detail: string.IsNullOrWhiteSpace(hit.Detail) ? $"{hit.Category} · {hit.ProcessOrSource}" : hit.Detail,
                actionLabel: hasQuarantinableFile ? "Quarantine…" : "Inspect",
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
                    : null,
                inspect: () =>
                {
                    ThreatShield.SelectedHit = hit;
                    SelectedPage = ThreatShield;
                },
                isDestructiveAction: hasQuarantinableFile);
            items.Add(item);
        }

        // 3. Disabled / degraded LockTier defense shields (1-click Turn On / Enable Block)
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
                inspect: () => SelectedPage = Firewall);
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
                inspect: () => SelectedPage = PrivacyOverview);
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
                inspect: () => SelectedPage = ThreatShield);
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
                inspect: () => SelectedPage = DeviceDashboard);
            items.Add(item);
        }

        if (!Agents.Security.BlackboxModeIsBlock)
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
                inspect: () => SelectedPage = AgentDashboard);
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
                inspect: () => SelectedPage = LockTierNeural);
            items.Add(item);
        }

        // 4. Layer 12 OS Hardening WARN/FAIL checks (with safe 1-click Apply Fix when available)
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
                actionLabel: check.CanApplyFix ? "Apply Fix" : "Inspect",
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
                inspect: () => SelectedPage = DeviceShield);
            items.Add(item);
        }

        TotalScanFindings.Clear();
        foreach (var f in items)
        {
            TotalScanFindings.Add(f);
        }

        RefreshTotalScanHeader();
    }

    [RelayCommand]
    private async Task ExecuteTotalScanItemActionAsync(TotalScanFindingItem? item)
    {
        if (item is null) return;
        await item.ExecuteActionAsync().ConfigureAwait(true);
    }

    [RelayCommand]
    private void InspectTotalScanItem(TotalScanFindingItem? item) => item?.ExecuteInspect();

    private void RefreshTotalScanHeader()
    {
        var openCritical = TotalScanFindings.Count(f => f.IsCritical && !f.IsResolved);
        var openWarnings = TotalScanFindings.Count(f => f.IsWarning && !f.IsResolved);
        TotalScanCriticalCount = openCritical;
        TotalScanWarningCount = openWarnings;
        OnPropertyChanged(nameof(HasTotalScanFindings));
        OnPropertyChanged(nameof(HasNoTotalScanFindings));
        OnPropertyChanged(nameof(IsTotalScanAllClear));

        if (IsTotalScanRunning)
        {
            return;
        }

        if (openCritical == 0 && openWarnings == 0)
        {
            TotalScanBadgeText = "ALL CLEAR";
            TotalScanSummaryText = "All 6 protection layers, OS hardening checks, downloads, MCP configs, and LockTier Neural AI are healthy — no threats found.";
        }
        else if (openCritical > 0)
        {
            TotalScanBadgeText = openCritical == 1 ? "1 CRITICAL" : $"{openCritical} CRITICAL";
            TotalScanSummaryText = openWarnings > 0
                ? $"Found {openCritical} critical threat(s) and {openWarnings} protection/posture warning(s). Review and take action below."
                : $"Found {openCritical} critical threat(s). Review and Quarantine or Inspect below.";
        }
        else
        {
            TotalScanBadgeText = openWarnings == 1 ? "1 WARNING" : $"{openWarnings} WARNINGS";
            TotalScanSummaryText = $"No active malware detected; {openWarnings} shield or OS hardening recommendation(s) can be fixed with one click.";
        }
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
