// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.ComponentModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Read-only overview &amp; live findings dashboard for Layers 10–12 (Clipboard Shield,
/// Agent Secret Vault, and OS Hardening), symmetrically paired with <see cref="DeviceShieldPageViewModel"/>.
/// </summary>
public sealed partial class DeviceDashboardPageViewModel : PageViewModel, IDisposable
{
    private readonly Action _openDeviceShield;
    private ClipboardEventRow? _pinnedClipboardEvent;
    private bool _syncingClipboardEvents;

    public DeviceDashboardPageViewModel(
        DeviceShieldPageViewModel deviceShield,
        Action openDeviceShield)
        : base("Device Dashboard", "Clipboard detections, secret vault and OS posture overview", "\uE83D")
    {
        DeviceShield = deviceShield ?? throw new ArgumentNullException(nameof(deviceShield));
        _openDeviceShield = openDeviceShield ?? throw new ArgumentNullException(nameof(openDeviceShield));

        DeviceShield.PropertyChanged += OnDeviceShieldPropertyChanged;
        DeviceShield.ClipboardEventsRefreshed += OnClipboardEventsRefreshed;
        RebuildFilteredClipboardEvents();
    }

    public DeviceShieldPageViewModel DeviceShield { get; }

    public int ClipboardBlockedCount => DeviceShield.ClipboardBlockedCount;

    public int ClipboardFlaggedCount => DeviceShield.ClipboardFlaggedCount;

    public int VaultSecretsCount => DeviceShield.VaultSecretsCount;

    public string OsPostureScoreBadge => DeviceShield.OsPostureScoreBadge;

    public string OsChecksPassedSummary => DeviceShield.OsChecksPassedSummary;

    public string ClipboardStatusBadge => DeviceShield.ClipboardStatusBadge;

    public bool IsClipboardShieldOn => DeviceShield.IsClipboardShieldOn;

    public bool IsClipboardShieldOff => DeviceShield.IsClipboardShieldOff;

    public string OsPostureSummaryText => DeviceShield.OsPostureSummaryText;

    public string ClipboardActionStatus => DeviceShield.ClipboardActionStatus;

    public bool HasClipboardActionStatus => DeviceShield.HasClipboardActionStatus;

    public bool HasRestorableClipboardPayload => DeviceShield.HasRestorableClipboardPayload;

    public ObservableCollection<ClipboardEventRow> ClipboardEvents => DeviceShield.ClipboardEvents;

    public ObservableCollection<ClipboardEventRow> FilteredClipboardEvents { get; } = [];

    public ObservableCollection<ClipboardDetailField> SelectedClipboardDetails { get; } = [];

    public IReadOnlyList<string> ClipboardFilters { get; } = ["All", "Blocked", "Flagged", "Passed"];

    [ObservableProperty]
    private string _selectedClipboardFilter = "All";

    [ObservableProperty]
    private ClipboardEventRow? _selectedClipboardEvent;

    [ObservableProperty]
    private string _copyStatusText = string.Empty;

    [ObservableProperty]
    private bool _hasCopyStatus;

    public bool HasSelectedClipboardEvent => SelectedClipboardEvent is not null;

    public string SelectedClipboardTitle => SelectedClipboardEvent is null
        ? string.Empty
        : $"{SelectedClipboardEvent.VerdictText} · {SelectedClipboardEvent.Indicator}";

    public string SelectedClipboardExplanationText => SelectedClipboardEvent is null
        ? "Select any clipboard detection on the left to inspect what happened and whether action is needed."
        : BuildClipboardExplanation(SelectedClipboardEvent);

    public bool HasClipboardEvents => FilteredClipboardEvents.Count > 0;

    public bool HasNoClipboardEvents => FilteredClipboardEvents.Count == 0;

    public string EmptyClipboardMessage => ClipboardEvents.Count == 0
        ? "No clipboard attacks detected yet. Click 'Test Clipboard' above to verify ClickFix detection."
        : $"No clipboard detections match filter '{SelectedClipboardFilter}'.";

    public ObservableCollection<DeviceOsPostureRow> OsPostureChecks => DeviceShield.OsPostureChecks;

    partial void OnSelectedClipboardFilterChanged(string value)
    {
        RebuildFilteredClipboardEvents();
    }

    internal void SelectLatestMatchingClipboardEvent(string? indicator)
    {
        if (!string.Equals(SelectedClipboardFilter, "All", StringComparison.OrdinalIgnoreCase))
        {
            SelectedClipboardFilter = "All";
        }
        else
        {
            RebuildFilteredClipboardEvents();
        }

        var match = !string.IsNullOrWhiteSpace(indicator)
            ? FilteredClipboardEvents.FirstOrDefault(e =>
                string.Equals(e.Indicator, indicator, StringComparison.OrdinalIgnoreCase))
            : null;
        SelectedClipboardEvent = match ?? (FilteredClipboardEvents.Count > 0 ? FilteredClipboardEvents[0] : null);
    }

    partial void OnSelectedClipboardEventChanged(ClipboardEventRow? value)
    {
        if (!_syncingClipboardEvents)
        {
            _pinnedClipboardEvent = value;
        }

        SelectedClipboardDetails.Clear();
        if (value is not null)
        {
            SelectedClipboardDetails.Add(new ClipboardDetailField("Verdict", value.VerdictText));
            SelectedClipboardDetails.Add(new ClipboardDetailField("Timestamp", value.FullTimestampText));
            SelectedClipboardDetails.Add(new ClipboardDetailField("Layer", "Layer 10 · Clipboard Shield"));
            SelectedClipboardDetails.Add(new ClipboardDetailField("Verification", "Local Layer 10 + Neural CPU (Zero-Cloud)"));
            SelectedClipboardDetails.Add(new ClipboardDetailField("Category", value.Category));
            SelectedClipboardDetails.Add(new ClipboardDetailField("Rule / Indicator", value.Indicator));
            SelectedClipboardDetails.Add(new ClipboardDetailField("Source", value.Source));
            SelectedClipboardDetails.Add(new ClipboardDetailField("Detail", value.Detail));
        }

        OnPropertyChanged(nameof(HasSelectedClipboardEvent));
        OnPropertyChanged(nameof(SelectedClipboardTitle));
        OnPropertyChanged(nameof(SelectedClipboardExplanationText));
    }

    private static string BuildClipboardExplanation(ClipboardEventRow row)
    {
        if (row.Indicator.StartsWith("clipboard-test:", StringComparison.OrdinalIgnoreCase))
        {
            return "Synthetic self-test triggered by you. Confirms that Layer 10 Clipboard Shield detects fake-CAPTCHA ClickFix payloads and logs them cleanly.";
        }

        if (row.Category.Contains("crypto-clipper", StringComparison.OrdinalIgnoreCase) ||
            row.Indicator.Contains("crypto-clipper", StringComparison.OrdinalIgnoreCase))
        {
            return row.IsBlocked
                ? "LockTier caught a rapid wallet address swap (possible crypto-clipper malware) and cleared your clipboard so you cannot accidentally send funds to an attacker."
                : "LockTier noticed a rapid crypto wallet address change in your clipboard. Verify the address carefully before pasting or sending funds.";
        }

        if (string.Equals(row.Indicator, "clipboard.clickfix.remote-pipe", StringComparison.OrdinalIgnoreCase) ||
            row.Category.Contains("clickfix-pipe", StringComparison.OrdinalIgnoreCase))
        {
            return row.IsBlocked
                ? "LockTier blocked and cleared a remote install pipe (curl/wget | sh or irm | iex) under strict policy or plain HTTP. Use 'Restore Cleared Clipboard' if you copied this command intentionally."
                : "LockTier noticed a remote HTTPS install command (curl/wget | bash or irm | iex) in your clipboard and flagged it for awareness without clearing it. Verify the URL before pasting.";
        }

        if (row.Category.Contains("clickfix", StringComparison.OrdinalIgnoreCase) ||
            row.Indicator.Contains("clickfix", StringComparison.OrdinalIgnoreCase))
        {
            return row.IsBlocked
                ? "LockTier intercepted a fake-CAPTCHA / ClickFix shell payload in your clipboard and cleared it before it could be pasted into Win+R or a terminal."
                : "LockTier flagged a suspicious shell command copied into your clipboard. Do not paste it into Run (Win+R) or PowerShell unless you wrote it yourself.";
        }

        if (row.Category.Contains("secret", StringComparison.OrdinalIgnoreCase) ||
            row.Indicator.Contains("secret", StringComparison.OrdinalIgnoreCase))
        {
            return "A sensitive API token or private key was copied to the clipboard. LockTier flagged it and scheduled an automatic clipboard clear to prevent accidental leaks.";
        }

        return row.IsBlocked
            ? "LockTier blocked and cleared a malicious clipboard payload before it could execute."
            : row.IsPassed
                ? "Clipboard content was inspected and passed all Layer 10 safety checks."
                : "LockTier flagged this clipboard item for review without clearing it.";
    }

    [RelayCommand]
    private void OpenDeviceShield() => _openDeviceShield();

    [RelayCommand]
    private void OpenDeviceShieldTab(string? tabIndexText)
    {
        if (int.TryParse(tabIndexText, out var idx) && idx is >= 0 and <= 2)
        {
            DeviceShield.SelectedTabIndex = idx;
        }

        _openDeviceShield();
    }

    [RelayCommand]
    private void SetClipboardShieldOn() => DeviceShield.SetClipboardShieldOnCommand.Execute(null);

    [RelayCommand]
    private void SetClipboardShieldOff() => DeviceShield.SetClipboardShieldOffCommand.Execute(null);

    [RelayCommand]
    private void TestClipboardShield() => DeviceShield.TestClipboardShieldCommand.Execute(null);

    [RelayCommand]
    private async Task RestoreLastClearedClipboardAsync()
    {
        if (DeviceShield.RestoreLastClearedClipboardCommand.CanExecute(null))
        {
            await DeviceShield.RestoreLastClearedClipboardCommand.ExecuteAsync(null).ConfigureAwait(true);
            OnPropertyChanged(nameof(HasRestorableClipboardPayload));
        }
    }

    [RelayCommand]
    private async Task RescanOsPostureAsync()
    {
        if (DeviceShield.ScanOsPostureCommand.CanExecute(null))
        {
            await DeviceShield.ScanOsPostureCommand.ExecuteAsync(null).ConfigureAwait(true);
        }
    }

    [RelayCommand]
    private async Task CopyClipboardEventAsync()
    {
        var row = SelectedClipboardEvent;
        if (row is null)
        {
            return;
        }

        var summary = $"[{row.FullTimestampText}] {row.VerdictText} | {row.Category} | {row.Indicator} | {row.Detail}";
        await DeviceShield.CopyTextAsync(summary).ConfigureAwait(true);
        CopyStatusText = "Copied detection summary to clipboard.";
        HasCopyStatus = true;
    }

    [RelayCommand]
    private async Task CopyClipboardIndicatorAsync()
    {
        var row = SelectedClipboardEvent;
        if (row is null)
        {
            return;
        }

        await DeviceShield.CopyTextAsync(row.Indicator).ConfigureAwait(true);
        CopyStatusText = $"Copied indicator '{row.Indicator}' to clipboard.";
        HasCopyStatus = true;
    }

    [RelayCommand]
    private async Task CopyClipboardJsonAsync()
    {
        var row = SelectedClipboardEvent;
        if (row is null)
        {
            return;
        }

        var json = DeviceShieldPageViewModel.SerializeClipboardEventJson(row);
        await DeviceShield.CopyTextAsync(json).ConfigureAwait(true);
        CopyStatusText = "Copied detection JSON to clipboard.";
        HasCopyStatus = true;
    }

    private void OnClipboardEventsRefreshed(object? sender, EventArgs e)
    {
        RebuildFilteredClipboardEvents();
    }

    private void RebuildFilteredClipboardEvents()
    {
        var desired = new List<ClipboardEventRow>();
        foreach (var item in DeviceShield.ClipboardEvents)
        {
            var match = SelectedClipboardFilter switch
            {
                "Blocked" => item.IsBlocked,
                "Flagged" => item.IsFlagged,
                "Passed" => item.IsPassed,
                _ => true,
            };

            if (match)
            {
                desired.Add(item);
            }
        }

        var pinned = _pinnedClipboardEvent ?? SelectedClipboardEvent;
        _syncingClipboardEvents = true;
        try
        {
            CollectionSync.SyncInPlace(FilteredClipboardEvents, desired);

            var preserved = pinned is not null
                ? FilteredClipboardEvents.FirstOrDefault(row => row == pinned)
                : null;

            if (preserved is not null)
            {
                SelectedClipboardEvent = preserved;
            }
            else
            {
                SelectedClipboardEvent = FilteredClipboardEvents.Count > 0 ? FilteredClipboardEvents[0] : null;
            }
        }
        finally
        {
            _syncingClipboardEvents = false;
        }

        OnPropertyChanged(nameof(HasClipboardEvents));
        OnPropertyChanged(nameof(HasNoClipboardEvents));
        OnPropertyChanged(nameof(EmptyClipboardMessage));
    }

    private void OnDeviceShieldPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        OnPropertyChanged(nameof(ClipboardBlockedCount));
        OnPropertyChanged(nameof(ClipboardFlaggedCount));
        OnPropertyChanged(nameof(VaultSecretsCount));
        OnPropertyChanged(nameof(OsPostureScoreBadge));
        OnPropertyChanged(nameof(OsChecksPassedSummary));
        OnPropertyChanged(nameof(ClipboardStatusBadge));
        OnPropertyChanged(nameof(IsClipboardShieldOn));
        OnPropertyChanged(nameof(IsClipboardShieldOff));
        OnPropertyChanged(nameof(OsPostureSummaryText));
        OnPropertyChanged(nameof(ClipboardActionStatus));
        OnPropertyChanged(nameof(HasClipboardActionStatus));
        OnPropertyChanged(nameof(HasRestorableClipboardPayload));
    }

    public void Dispose()
    {
        DeviceShield.PropertyChanged -= OnDeviceShieldPropertyChanged;
        DeviceShield.ClipboardEventsRefreshed -= OnClipboardEventsRefreshed;
    }
}
