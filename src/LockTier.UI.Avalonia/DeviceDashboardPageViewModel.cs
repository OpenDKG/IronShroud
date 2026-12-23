// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.ComponentModel;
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

    public DeviceDashboardPageViewModel(
        DeviceShieldPageViewModel deviceShield,
        Action openDeviceShield)
        : base("Device Dashboard", "Clipboard blocks, secret vault and OS posture overview", "\uE83D")
    {
        DeviceShield = deviceShield ?? throw new ArgumentNullException(nameof(deviceShield));
        _openDeviceShield = openDeviceShield ?? throw new ArgumentNullException(nameof(openDeviceShield));

        DeviceShield.PropertyChanged += OnDeviceShieldPropertyChanged;
    }

    public DeviceShieldPageViewModel DeviceShield { get; }

    public int ClipboardBlockedCount => DeviceShield.ClipboardBlockedCount;

    public int VaultSecretsCount => DeviceShield.VaultSecretsCount;

    public string OsPostureScoreBadge => DeviceShield.OsPostureScoreBadge;

    public string OsChecksPassedSummary => DeviceShield.OsChecksPassedSummary;

    public string ClipboardStatusBadge => DeviceShield.ClipboardStatusBadge;

    public string OsPostureSummaryText => DeviceShield.OsPostureSummaryText;

    public ObservableCollection<ClipboardEventRow> ClipboardEvents => DeviceShield.ClipboardEvents;

    public bool HasClipboardEvents => DeviceShield.HasClipboardEvents;

    public bool HasNoClipboardEvents => DeviceShield.HasNoClipboardEvents;

    public ObservableCollection<DeviceOsPostureRow> OsPostureChecks => DeviceShield.OsPostureChecks;

    [RelayCommand]
    private void OpenDeviceShield() => _openDeviceShield();

    [RelayCommand]
    private void TestClipboardShield() => DeviceShield.TestClipboardShieldCommand.Execute(null);

    [RelayCommand]
    private async Task RescanOsPostureAsync()
    {
        if (DeviceShield.ScanOsPostureCommand.CanExecute(null))
        {
            await DeviceShield.ScanOsPostureCommand.ExecuteAsync(null).ConfigureAwait(true);
        }
    }

    private void OnDeviceShieldPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        OnPropertyChanged(nameof(ClipboardBlockedCount));
        OnPropertyChanged(nameof(VaultSecretsCount));
        OnPropertyChanged(nameof(OsPostureScoreBadge));
        OnPropertyChanged(nameof(OsChecksPassedSummary));
        OnPropertyChanged(nameof(ClipboardStatusBadge));
        OnPropertyChanged(nameof(OsPostureSummaryText));
        OnPropertyChanged(nameof(HasClipboardEvents));
        OnPropertyChanged(nameof(HasNoClipboardEvents));
    }

    public void Dispose()
    {
        DeviceShield.PropertyChanged -= OnDeviceShieldPropertyChanged;
    }
}
