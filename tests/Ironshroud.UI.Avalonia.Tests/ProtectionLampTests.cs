// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia.Media;
using Ironshroud.Contracts.Ipc;
using Ironshroud.Contracts.Monitoring;
using Ironshroud.Contracts.Protection;
using Ironshroud.Presentation;
using Xunit;

namespace Ironshroud.UI.Avalonia.Tests;

/// <summary>
/// Off Windows the header lamp, Home and Mini follow the daemon: unknown (neutral) until it answers
/// and again as soon as it stops answering, amber while the shield is on but the network filter has
/// not verified the rules, never a stale green.
/// </summary>
public sealed class ProtectionLampTests
{
    [Fact]
    public async Task Lamp_is_neutral_without_an_answer_amber_unverified_and_never_stale_green()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // Windows keeps its existing header behaviour.
        }

        await TestAppBuilder.RunOnUiThreadAsync(async () =>
        {
        var client = new MutableProtectionClient { Enabled = true };
        var shell = new ShellViewModel(
            new ServiceSnapshotSource(client),
            new NoopTimerFactory(),
            serviceClient: client,
            uiModeService: new FixedUiModeService(UiMode.Simple));
        try
        {
            Assert.False(shell.Firewall.ProtectionKnown);
            Assert.Equal("Firewall: ...", shell.MiniHome.ShieldButtonText);
            Assert.Equal("STATUS UNKNOWN", shell.SimpleHome.HeroBadgeText);

            await shell.ProbeProtectionAsync(force: true);

            Assert.True(shell.Firewall.ProtectionKnown);
            Assert.Equal("SHIELD ON", shell.StatusFirewallBadgeText);
            Assert.Contains("blocks not verified", shell.StatusFirewallText, StringComparison.Ordinal);
            Assert.Equal(Color.Parse(ShellViewModel.UnverifiedLampColor), ((ISolidColorBrush)shell.StatusFirewallBadgeBrush).Color);
            Assert.Equal("Firewall: ON", shell.MiniHome.ShieldButtonText);
            Assert.Equal("NOT VERIFIED", shell.SimpleHome.HeroBadgeText);
            Assert.Equal(EnforcementLevel.Degraded, shell.Firewall.ShieldLevel);
            Assert.False(shell.SimpleHome.IsFullyProtected);

            client.Failure = new ServiceUnavailableException(IpcErrorCodes.ServiceUnavailable, "service offline");
            await shell.ProbeProtectionAsync(force: true);

            Assert.False(shell.Firewall.ProtectionKnown);
            Assert.Equal("UNKNOWN", shell.StatusFirewallBadgeText);
            Assert.Contains("unknown", shell.StatusFirewallText, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(Color.Parse(ShellViewModel.UnknownLampColor), ((ISolidColorBrush)shell.StatusFirewallBadgeBrush).Color);
            Assert.Null(shell.Firewall.ShieldLevel); // unknown is not green (and not red)
            Assert.Equal("Firewall: ...", shell.MiniHome.ShieldButtonText);
            Assert.False(shell.SimpleHome.IsShieldActive);
            Assert.Equal("STATUS UNKNOWN", shell.SimpleHome.HeroBadgeText);

            client.Failure = null;
            client.Enabled = false;
            await shell.ProbeProtectionAsync(force: true);
            Assert.True(shell.Firewall.ProtectionKnown);
            Assert.Equal("Firewall: OFF", shell.MiniHome.ShieldButtonText);
            Assert.Equal("Protection: off", shell.StatusFirewallText);
            Assert.Equal(EnforcementLevel.Unprotected, shell.Firewall.ShieldLevel);
        }
        finally
        {
            shell.Dispose();
        }
        });
    }

    private sealed class MutableProtectionClient : IServiceRequestClient
    {
        public bool Enabled { get; set; }

        public Exception? Failure { get; set; }

        public Task<T> SendAsync<T>(string command, object? payload, CancellationToken cancellationToken)
        {
            if (Failure is not null)
            {
                return Task.FromException<T>(Failure);
            }

            if (command != IpcCommandTypes.ProtectionStatus)
            {
                return Task.FromException<T>(new ServiceUnavailableException(IpcErrorCodes.NotSupported, "not supported"));
            }

            object result = new ProtectionStatus
            {
                Enabled = Enabled,
                ServiceElevated = true,
                WriteGateOpen = Enabled,
                AccountName = "root",
                DefaultPolicy = "ask",
                Pending = [],
                Decisions = [],
                AgentPaths = [],
                OwnedRuleCount = 0,
            };
            return Task.FromResult((T)result);
        }
    }

    private sealed class NoopTimerFactory : IUiTimerFactory
    {
        public IUiTimer Create(TimeSpan interval) => new NoopTimer(interval);

        private sealed class NoopTimer(TimeSpan interval) : IUiTimer
        {
            public TimeSpan Interval { get; set; } = interval;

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
