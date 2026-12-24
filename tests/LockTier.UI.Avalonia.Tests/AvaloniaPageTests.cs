// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia.Controls;
using Avalonia.Controls.Shapes;
using Avalonia.Media;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;
using LockTier.Contracts.Ai;
using LockTier.Contracts.Firewall;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Monitoring;
using LockTier.Contracts.Protection;
using LockTier.Presentation;
using LockTier.UI.Avalonia;
using LockTier.UI.Avalonia.Views;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class AvaloniaPageTests
{
    [Theory]
    [InlineData("SUSPICIOUS", "high", "High-priority finding", "#E0525E", "#DC2626")]
    [InlineData("SUSPICIOUS", "medium", "Flagged for review", "#D9A13B", "#B45309")]
    [InlineData("LOW_OBSERVED_RISK", "low", "Low observed risk", "#34A876", "#059669")]
    [InlineData("UNKNOWN", "unknown", "Inconclusive", "#6E7480", "#475569")]
    public void Analyst_shows_matching_badges_in_history_and_details(
        string status, string severity, string label, string dark, string light)
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            using var shell = new ShellViewModel(new FakeSource(), new FakeTimerFactory());
            var finding = new AiFinding { Status = status, Severity = severity };
            shell.AiAnalyst.History.Clear();
            shell.AiAnalyst.History.Add(finding);
            shell.AiAnalyst.SelectedFinding = finding;
            var view = new AiAnalystView { DataContext = shell.AiAnalyst };
            var window = new Window { Width = 1100, Height = 820, Content = view };
            window.Show();
            try
            {
                foreach (var (theme, color) in new[] { (ThemeVariant.Dark, dark), (ThemeVariant.Light, light) })
                {
                    window.RequestedThemeVariant = theme;
                    Dispatcher.UIThread.RunJobs();
                    window.UpdateLayout();
                    var objects = view.GetVisualDescendants().ToArray();
                    var marks = objects.OfType<Ellipse>().Where(mark => mark.Classes.Contains("finding-risk")).ToArray();
                    Assert.Equal(2, marks.Length);
                    Assert.All(marks, mark => Assert.Equal(Color.Parse(color), Assert.IsAssignableFrom<ISolidColorBrush>(mark.Fill).Color));
                    Assert.Equal(2, objects.OfType<TextBlock>().Count(text => text.Text == label));
                }
            }
            finally
            {
                window.Close();
            }
        });
    }

    [Fact]
    public void Shell_exposes_all_navigation_pages()
    {
        var shell = new ShellViewModel(new FakeSource(), new FakeTimerFactory());

        Assert.True(shell.Pages.Count >= 19);
        Assert.Contains(shell.Pages, page => page.Title == "Agent Dashboard");
        Assert.Contains(shell.Pages, page => page.Title == "Network Dashboard");
        Assert.Contains(shell.Pages, page => page.Title == "Privacy Dashboard");
        Assert.Contains(shell.Pages, page => page.Title == "Guard Dashboard");
        Assert.Contains(shell.Pages, page => page.Title == "Neural Dashboard");
        Assert.Contains(shell.Pages, page => page.Title == "Integrations");
        Assert.Contains(shell.Pages, page => page.Title == "Agent Protection");
        Assert.DoesNotContain(shell.Pages, page => page.Title == "Agent Activity");
        Assert.False(shell.IsServiceMode);

        shell.Dispose();
    }

    [Fact]
    public void Navigation_pages_follow_the_requested_order()
    {
        var shell = new ShellViewModel(new FakeSource(), new FakeTimerFactory());

        string[] expectedCoreOrder =
        [
            "Agent Dashboard",
            "Guard Dashboard",
            "Neural Dashboard",
            "Device Dashboard",
            "Privacy Dashboard",
            "Network Dashboard",
            "Agent Protection",
            "Agent Health",
            "AI Analyst",
            "Network Control",
            "Privacy Shield",
            "Device Shield",
            "Integrations",
            "Settings",
            "Community Guide",
            "About LockTier",
            "License & Fleet",
            "Policies & Compliance",
            "Deployment Kit",
            "Enterprise Guide",
        ];
        var coreSet = new HashSet<string>(expectedCoreOrder, StringComparer.Ordinal);
        Assert.Equal(
            expectedCoreOrder,
            shell.Pages.Select(page => page.Title).Where(coreSet.Contains));

        shell.Dispose();
    }

    [Fact]
    public void Navigation_groups_start_on_the_expected_pages()
    {
        var shell = new ShellViewModel(new FakeSource(), new FakeTimerFactory());

        var groups = shell.Pages
            .Where(page => page.HasGroupLabel)
            .Select(page => (page.Title, page.GroupLabel))
            .ToArray();

        Assert.Equal(
            [
                ("Agent Dashboard", "OVERVIEW"),
                ("Agent Protection", "AI"),
                ("Network Control", "NETWORK & PRIVACY"),
                ("Settings", "GENERAL"),
                ("License & Fleet", "ENTERPRISE"),
            ],
            groups);

        shell.Dispose();
    }

    [Fact]
    public void Events_page_requires_the_service_instead_of_generating_rows()
    {
        var page = new EventsPageViewModel(null, new FakeTimerFactory(), new NullUserInteraction());

        Assert.True(page.IsEmpty);
        Assert.Contains("local service", page.StatusText, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(page.Rows);

        page.Dispose();
    }

    [Fact]
    public void Events_page_disables_block_actions_without_firewall_writes()
    {
        var page = new EventsPageViewModel(null, new FakeTimerFactory(), new NullUserInteraction());

        Assert.False(page.CanWrite);
        Assert.False(page.BlockEventOutboundCommand.CanExecute(null));
        Assert.False(page.BlockEventInboundCommand.CanExecute(null));
        Assert.Contains("local service", page.EmptyHintText, StringComparison.OrdinalIgnoreCase);

        page.Dispose();
    }

    [Fact]
    public void Privacy_shield_reports_service_required_without_changing_dns()
    {
        var page = new PrivacyShieldPageViewModel(
            null,
            new NullUserInteraction(),
            new UnsupportedDnsAdapterHelper(),
            new FakeTimerFactory());

        Assert.False(page.IsSupported);
        Assert.Equal("SERVICE REQUIRED", page.StatusBadge);
        Assert.Contains("No DNS settings were changed", page.DetailText);

        page.Dispose();
    }

    [Fact]
    public async Task Privacy_overview_and_network_overview_expose_live_privacy_metrics()
    {
        var client = new PrivacyStatusClient(new LockTier.Contracts.Privacy.PrivacyShieldStatus
        {
            State = "running",
            Enabled = true,
            Running = true,
            Port = 53,
            BindAddress = "127.0.0.1",
            Upstream = "https://cloudflare-dns.com/dns-query",
            RuleCount = 1_234,
            Queries = 500,
            Allowed = 420,
            Blocked = 75,
            Errors = 5,
            Detail = "Listening on 127.0.0.1:53",
        });

        using var privacyShield = new PrivacyShieldPageViewModel(
            client,
            new NullUserInteraction(),
            new UnsupportedDnsAdapterHelper(),
            new FakeTimerFactory());

        await privacyShield.RefreshCommand.ExecuteAsync(null);

        var settingsOpened = false;
        var privacyOverviewOpened = false;
        var privacyOverview = new PrivacyOverviewPageViewModel(
            privacyShield,
            openSettings: () => settingsOpened = true);
        using var monitor = new ConnectionMonitor(new FakeSource(), new FakeTimerFactory());
        using var traffic = new TrafficEngine(new FakeTimerFactory());
        using var networkOverview = new OverviewPageViewModel(
            monitor,
            traffic,
            new NullUserInteraction(),
            client,
            privacyShield: privacyShield,
            openPrivacyOverview: () => privacyOverviewOpened = true,
            openPrivacySettings: () => settingsOpened = true);

        Assert.Equal("ACTIVE", privacyShield.StatusBadge);
        Assert.Equal("1,234", privacyShield.RuleCountText);
        Assert.Equal("500", privacyShield.QueriesCountText);
        Assert.Equal("420", privacyShield.AllowedCountText);
        Assert.Equal("75", privacyShield.BlockedCountText);
        Assert.Equal("5", privacyShield.ErrorsCountText);
        Assert.Equal("15.0% blocked", privacyShield.BlockRateText);
        Assert.Same(privacyShield, privacyOverview.PrivacyShield);
        Assert.True(networkOverview.HasPrivacyShield);
        Assert.Same(privacyShield, networkOverview.PrivacyShield);

        privacyOverview.OpenSettingsCommand.Execute(null);
        Assert.True(settingsOpened);

        networkOverview.OpenPrivacyOverviewCommand.Execute(null);
        Assert.True(privacyOverviewOpened);
    }

    [Fact]
    public async Task Firewall_page_reports_an_offline_service()
    {
        var page = new FirewallPageViewModel(new OfflineClient(), new NullUserInteraction());

        await Task.Delay(200);

        Assert.Equal("Service offline", page.CapabilityStatusText);
        Assert.True(page.IsEmpty);
        Assert.False(page.WritesEnabled);
        Assert.Empty(page.Rules);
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

    [Fact]
    public async Task Firewall_page_applies_shield_status()
    {
        var pending = new ProtectionPendingApp
        {
            AppPath = @"C:\Tools\opencode.exe",
            AppName = "opencode.exe",
            SocketCount = 3,
            FirstObservedUtc = DateTimeOffset.UnixEpoch,
            IsAgent = true,
        };

        var status = new ProtectionStatus
        {
            Enabled = true,
            ServiceElevated = true,
            WriteGateOpen = true,
            AccountName = "SYSTEM",
            DefaultPolicy = "ask",
            Pending = [pending],
            Decisions = [],
            AgentPaths = [@"C:\Tools\opencode.exe"],
            AgentLockdown = false,
            OwnedRuleCount = 1,
        };

        var page = new FirewallPageViewModel(new ShieldClient(status), new NullUserInteraction());

        await Task.Delay(300);

        Assert.True(page.ShieldEnabled);
        Assert.True(page.ServiceElevated);
        Assert.True(page.WritesEnabled);
        Assert.Equal("ON", page.ShieldBadgeText);
        Assert.Equal(1, page.PendingCount);
        Assert.True(page.HasPending);
        Assert.Equal(1, page.AgentPathCount);
        Assert.Single(page.Pending);
        Assert.Equal("opencode.exe", page.Pending[0].AppName);
        Assert.True(page.Pending[0].IsAgent);
    }

    [Fact]
    public async Task Overview_loads_persisted_history_for_longer_ranges()
    {
        using var monitor = new ConnectionMonitor(new FakeSource(), new FakeTimerFactory());
        using var traffic = new TrafficEngine(new FakeTimerFactory());
        var page = new OverviewPageViewModel(monitor, traffic, null, new ThroughputClient());

        Assert.Contains("12h", page.RangeOptions);
        Assert.Equal("5m", page.SelectedRange);

        page.SelectedRange = "12h";

        var deadline = DateTime.UtcNow.AddSeconds(3);
        while (page.UploadSeries.Count == 0 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(10);
        }

        Assert.False(page.ShowNoDataOverlay);
        Assert.Equal(3, page.UploadSeries.Count);
        Assert.True(double.IsFinite(page.UploadSeries[0]));

        // A bucket without measured seconds stays a gap instead of a fake zero.
        Assert.True(double.IsNaN(page.DownloadSeries[1]));

        Assert.Contains("service history", page.RangeNote, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("12h", page.BucketLabel, StringComparison.Ordinal);

        page.Dispose();
    }

    [Fact]
    public async Task Overview_explains_missing_history_without_the_service()
    {
        using var monitor = new ConnectionMonitor(new FakeSource(), new FakeTimerFactory());
        using var traffic = new TrafficEngine(new FakeTimerFactory());
        var page = new OverviewPageViewModel(monitor, traffic, null, new OfflineClient());

        page.SelectedRange = "1h";

        var deadline = DateTime.UtcNow.AddSeconds(3);
        while (page.ShowNoDataOverlay && page.UploadSeries.Count == 0 &&
               !page.NoDataText.Contains("unavailable", StringComparison.OrdinalIgnoreCase) &&
               DateTime.UtcNow < deadline)
        {
            await Task.Delay(10);
        }

        Assert.True(page.ShowNoDataOverlay);
        Assert.Contains("unavailable", page.NoDataText, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(page.UploadSeries);

        page.Dispose();
    }

    [Theory]
    [InlineData("PROTECTED", true, false, false)]
    [InlineData("VERIFIED BLOCKING", true, false, false)]
    [InlineData("HOOK LOADED", true, false, false)]
    [InlineData("HOOK INSTALLED", true, false, false)]
    [InlineData("TRUST REQUIRED", false, true, false)]
    [InlineData("DETECTED", false, true, false)]
    [InlineData("AUDIT ONLY", false, true, false)]
    [InlineData("DEGRADED", false, true, false)]
    [InlineData("OFFLINE", false, false, true)]
    [InlineData("FAIL", false, false, true)]
    [InlineData("NOT DETECTED", false, false, false)]
    public void Protected_agent_tone_matches_hook_state(string status, bool ok, bool warn, bool fail)
    {
        var agent = new ProtectedAgent("opencode", @"C:\temp", status, "detail");

        Assert.Equal(ok, agent.ToneOk);
        Assert.Equal(warn, agent.ToneWarn);
        Assert.Equal(fail, agent.ToneFail);
        Assert.Equal(!ok && !warn && !fail, agent.ToneIdle);
    }

    private sealed class ThroughputClient : IServiceRequestClient
    {
        public Task<T> SendAsync<T>(string command, object? payload, CancellationToken cancellationToken)
        {
            if (command != IpcCommandTypes.ThroughputHistory)
            {
                throw new ServiceUnavailableException(IpcErrorCodes.NotSupported, "not supported");
            }

            var query = (ThroughputHistoryQuery)payload!;
            object result = new ThroughputHistory
            {
                BucketSeconds = query.BucketSeconds,
                QueriedUtc = DateTimeOffset.UtcNow,
                Detail = "service history recorded locally",
                Points =
                [
                    new ThroughputPoint
                    {
                        StartUtc = DateTimeOffset.UtcNow.AddMinutes(-2),
                        UploadBytes = 1_200,
                        DownloadBytes = 2_400,
                        MeasuredSeconds = 60,
                    },
                    new ThroughputPoint
                    {
                        StartUtc = DateTimeOffset.UtcNow.AddMinutes(-1),
                        UploadBytes = 0,
                        DownloadBytes = 0,
                        MeasuredSeconds = 0,
                    },
                    new ThroughputPoint
                    {
                        StartUtc = DateTimeOffset.UtcNow,
                        UploadBytes = 600,
                        DownloadBytes = 300,
                        MeasuredSeconds = 30,
                    },
                ],
            };

            return Task.FromResult((T)result);
        }
    }

    private sealed class ShieldClient(ProtectionStatus status) : IServiceRequestClient
    {
        public Task<T> SendAsync<T>(string command, object? payload, CancellationToken cancellationToken)
        {
            object result = command switch
            {
                IpcCommandTypes.RulesQuery => new FirewallRulesSnapshot
                {
                    Capability = new FirewallCapabilityReport
                    {
                        Status = FirewallCapabilityStatus.Available,
                        ManagedRulesReadable = true,
                        ManagedRuleCount = 0,
                    },
                    Rules = [],
                    WritesEnabled = true,
                },
                IpcCommandTypes.ProtectionStatus => status,
                _ => throw new ServiceUnavailableException(IpcErrorCodes.NotSupported, "not supported"),
            };

            return Task.FromResult((T)result);
        }
    }

    private sealed class OfflineClient : IServiceRequestClient
    {
        public Task<T> SendAsync<T>(string command, object? payload, CancellationToken cancellationToken) =>
            throw new ServiceUnavailableException(IpcErrorCodes.ServiceUnavailable, "offline");
    }

    private sealed class PrivacyStatusClient(LockTier.Contracts.Privacy.PrivacyShieldStatus status) : IServiceRequestClient
    {
        public Task<T> SendAsync<T>(string command, object? payload, CancellationToken cancellationToken)
        {
            if (command == IpcCommandTypes.PrivacyStatus)
            {
                return Task.FromResult((T)(object)status);
            }

            throw new ServiceUnavailableException(IpcErrorCodes.NotSupported, "not supported");
        }
    }
    private sealed class FakeTimerFactory : IUiTimerFactory
    {
        public IUiTimer Create(TimeSpan interval) => new FakeTimer(interval);

        private sealed class FakeTimer(TimeSpan interval) : IUiTimer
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
