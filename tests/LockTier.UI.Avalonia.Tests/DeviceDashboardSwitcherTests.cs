// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia.Controls;
using Avalonia.Threading;
using Avalonia.VisualTree;
using LockTier.Contracts.Monitoring;
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class DeviceDashboardSwitcherTests
{
    [Fact]
    public void DeviceDashboard_header_has_working_on_off_switcher_synced_with_device_shield()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            using var shell = new ShellViewModel(
                new FakeSource(),
                new FakeTimerFactory(),
                uiModeService: new FixedUiModeService(UiMode.Advanced));
            var window = new MainWindow { DataContext = shell };
            window.Show();
            Dispatcher.UIThread.RunJobs();

            try
            {
                shell.SelectedPage = shell.DeviceDashboard;
                Dispatcher.UIThread.RunJobs();
                window.UpdateLayout();

                var buttons = window.GetVisualDescendants().OfType<Button>().ToList();
                var shieldOnBtn = Assert.Single(buttons, b => string.Equals(b.Content as string, "Shield On", StringComparison.Ordinal));
                var offButtons = buttons.Where(b => string.Equals(b.Content as string, "Off", StringComparison.Ordinal)).ToList();
                Assert.True(offButtons.Count >= 2, "Expected both Device Shield Off and Notify Off buttons in Device Dashboard header.");

                var dashboard = shell.DeviceDashboard;
                var shield = shell.DeviceShield;

                dashboard.SetClipboardShieldOffCommand.Execute(null);
                Dispatcher.UIThread.RunJobs();
                window.UpdateLayout();
                Assert.False(dashboard.IsClipboardShieldOn);
                Assert.True(dashboard.IsClipboardShieldOff);
                Assert.False(shield.ClipboardShieldEnabled);
                Assert.Equal("PAUSED", dashboard.ClipboardStatusBadge);
                Assert.DoesNotContain("primary", shieldOnBtn.Classes);

                dashboard.SetClipboardShieldOnCommand.Execute(null);
                Dispatcher.UIThread.RunJobs();
                window.UpdateLayout();
                Assert.True(dashboard.IsClipboardShieldOn);
                Assert.False(dashboard.IsClipboardShieldOff);
                Assert.True(shield.ClipboardShieldEnabled);
                Assert.Equal("ACTIVE", dashboard.ClipboardStatusBadge);
                Assert.Contains("primary", shieldOnBtn.Classes);
            }
            finally
            {
                window.Close();
            }
        });
    }

    [Fact]
    public void Guard_and_device_dashboards_are_strictly_disjoint_for_command_guard_clickfix_vs_clipboard_shield()
    {
        var commandGuardClickFix = new ThreatShieldHitRecord(
            DateTimeOffset.UtcNow,
            "ioc:script:clickfix-powershell-encoded",
            "Malware",
            "FLAGGED",
            "Command Guard (powershell)",
            "Encoded or in-memory PowerShell download/execution (ClickFix pattern)");

        var clipboardClickFix = new ThreatShieldHitRecord(
            DateTimeOffset.UtcNow,
            "clipboard.clickfix.lure",
            "Clickfix",
            "BLOCKED",
            "LockTier Clipboard Shield (Layer 10)",
            "ClickFix remote execution command detected in clipboard.");

        var clipboardPipe = new ThreatShieldHitRecord(
            DateTimeOffset.UtcNow,
            "clipboard.clickfix.remote-pipe",
            "Clickfix pipe",
            "FLAGGED",
            "LockTier Clipboard Shield (Layer 10)",
            "Remote install pipe detected.");

        var cryptoClipper = new ThreatShieldHitRecord(
            DateTimeOffset.UtcNow,
            "clipboard.crypto-clipper",
            "Crypto clipper",
            "BLOCKED",
            "LockTier Clipboard Shield (Layer 10)",
            "Wallet swap detected.");

        var copiedSecret = new ThreatShieldHitRecord(
            DateTimeOffset.UtcNow,
            "clipboard.secret.api-key",
            "Clipboard secret",
            "FLAGGED",
            "LockTier Clipboard Shield (Layer 10)",
            "Copied API key detected.");

        Assert.False(ThreatShieldPageViewModel.IsClipboardShieldHit(commandGuardClickFix));
        Assert.True(ThreatShieldPageViewModel.IsClipboardShieldHit(clipboardClickFix));
        Assert.True(ThreatShieldPageViewModel.IsClipboardShieldHit(clipboardPipe));
        Assert.True(ThreatShieldPageViewModel.IsClipboardShieldHit(cryptoClipper));
        Assert.True(ThreatShieldPageViewModel.IsClipboardShieldHit(copiedSecret));

        TestAppBuilder.RunOnUiThread(() =>
        {
            var tempRoot = Path.Combine(Path.GetTempPath(), $"lt-disjoint-{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempRoot);
            try
            {
                var auditStore = new ThreatShieldAuditStore(tempRoot);
                using var threatShield = new ThreatShieldPageViewModel(
                    modeStore: new LockTierGuardModeStore(tempRoot),
                    auditStore: auditStore,
                    enableDownloadsWatcher: false,
                    quarantineStore: new LocalQuarantineStore(tempRoot),
                    clipboardSettingsStore: new ClipboardShieldSettingsStore(tempRoot));
                using var deviceShield = new DeviceShieldPageViewModel(
                    new NullUserInteraction(),
                    threatShield);

                auditStore.RecordHit(
                    "ioc:script:clickfix-powershell-encoded",
                    "Malware",
                    "FLAGGED",
                    "Command Guard (powershell)",
                    "Encoded PowerShell ClickFix execution");
                auditStore.RecordHit(
                    "clipboard.clickfix.lure",
                    "security:clickfix",
                    "BLOCKED",
                    "LockTier Clipboard Shield (Layer 10)",
                    "Clipboard ClickFix lure");
                auditStore.RecordHit(
                    "clipboard-test:clickfix",
                    "Malware",
                    "BLOCKED",
                    "LockTier Clipboard Shield (Layer 10)",
                    "Legacy self-test row with Malware category");

                Dispatcher.UIThread.RunJobs();

                Assert.Single(threatShield.LiveHits);
                Assert.Equal("ioc:script:clickfix-powershell-encoded", threatShield.LiveHits[0].Indicator);
                var malwareBar = Assert.Single(threatShield.HitCategoryBars);
                Assert.Equal("Malware", malwareBar.Label);
                Assert.Equal(1, malwareBar.Count);

                Assert.Equal(2, deviceShield.ClipboardEvents.Count);
                Assert.DoesNotContain(
                    deviceShield.ClipboardEvents,
                    e => string.Equals(e.Indicator, "ioc:script:clickfix-powershell-encoded", StringComparison.OrdinalIgnoreCase));
            }
            finally
            {
                try { Directory.Delete(tempRoot, recursive: true); } catch { }
            }
        });
    }

    private sealed class FakeSource : IConnectionSnapshotSource
    {
        public string Name => "test";

        public TimeSpan PollInterval => TimeSpan.FromSeconds(1);

        public Task<ConnectionSnapshot> CaptureAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new ConnectionSnapshot
            {
                CapturedUtc = DateTimeOffset.UtcNow,
                Connections = [],
                ProcessCount = 0,
                SourceName = "test",
            });
    }

    private sealed class FakeTimerFactory : IUiTimerFactory
    {
        public IUiTimer Create(TimeSpan interval) => new FakeTimer();

        private sealed class FakeTimer : IUiTimer
        {
            public TimeSpan Interval { get; set; }

            public bool IsEnabled { get; private set; }

            public event EventHandler? Tick
            {
                add { }
                remove { }
            }

            public void Start() => IsEnabled = true;

            public void StopTimer() => IsEnabled = false;

            public void Dispose()
            {
            }
        }
    }
}
