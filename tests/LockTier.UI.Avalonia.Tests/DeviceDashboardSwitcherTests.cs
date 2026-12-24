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
