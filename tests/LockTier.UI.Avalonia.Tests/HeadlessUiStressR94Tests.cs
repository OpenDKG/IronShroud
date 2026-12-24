// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using Avalonia.Threading;
using Avalonia.VisualTree;
using LockTier.Contracts.Monitoring;
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class HeadlessUiStressR94Tests
{
    private const int Cycles = 2;

    [Fact]
    public void All_nineteen_pages_subtabs_modes_and_themes_render_repeatedly_without_exceptions()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var modeService = new FixedUiModeService(UiMode.Advanced);
            var themeService = new RecordingThemeService();

            using var shell = new ShellViewModel(
                new FakeSource(),
                new FakeTimerFactory(),
                themeService: themeService,
                uiModeService: modeService);
            var window = new MainWindow { DataContext = shell };
            window.Show();
            Dispatcher.UIThread.RunJobs();

            try
            {
                Assert.True(shell.Pages.Count >= 20);
                Assert.All(shell.Pages, page => Assert.False(string.IsNullOrWhiteSpace(page.Title)));
                var pages = shell.Pages.ToArray();

                for (var cycle = 0; cycle < Cycles; cycle++)
                {
                    var cycleLabel = (cycle + 1).ToString(CultureInfo.InvariantCulture);

                    // Theme switching with full visual-tree layout.
                    foreach (var themeLabel in shell.Themes)
                    {
                        RunStep($"cycle {cycleLabel} theme '{themeLabel}'", () =>
                        {
                            shell.SelectedTheme = themeLabel;
                            Dispatcher.UIThread.RunJobs();
                            window.UpdateLayout();
                            Assert.Equal(themeLabel, shell.SelectedTheme);
                        });
                    }

                    // Agent Protection 3 sub-tabs (Setup & Relays / Verified Graph / Threat Sharing).
                    shell.SelectedPage = shell.Agents;
                    Dispatcher.UIThread.RunJobs();
                    window.UpdateLayout();
                    RunStep($"cycle {cycleLabel} agent subtab setup", () =>
                    {
                        shell.Agents.SelectSetupSectionCommand.Execute(null);
                        Dispatcher.UIThread.RunJobs();
                        window.UpdateLayout();
                        Assert.True(shell.Agents.IsSetupSection);
                    });
                    RunStep($"cycle {cycleLabel} agent subtab graph", () =>
                    {
                        shell.Agents.SelectGraphSectionCommand.Execute(null);
                        Dispatcher.UIThread.RunJobs();
                        window.UpdateLayout();
                        Assert.True(shell.Agents.IsGraphSection);
                    });
                    RunStep($"cycle {cycleLabel} agent subtab sharing", () =>
                    {
                        shell.Agents.SelectSharingSectionCommand.Execute(null);
                        Dispatcher.UIThread.RunJobs();
                        window.UpdateLayout();
                        Assert.True(shell.Agents.IsSharingSection);
                    });

                    // All 19 pages in Advanced mode, including Device Shield/Dashboard and all Enterprise pages.
                    foreach (var page in pages)
                    {
                        RunStep($"cycle {cycleLabel} page '{page.Title}'", () =>
                        {
                            shell.SelectedPage = page;
                            Dispatcher.UIThread.RunJobs();
                            window.UpdateLayout();
                            Assert.Same(page, shell.SelectedPage);
                        });
                    }

                    // Explicit coverage of the requested named surfaces.
                    Assert.Contains(pages, p => p.Title == "Device Shield");
                    Assert.Contains(pages, p => p.Title == "Device Dashboard");
                    Assert.Contains(pages, p => p.Title == "License & Fleet");
                    Assert.Contains(pages, p => p.Title == "Policies & Compliance");
                    Assert.Contains(pages, p => p.Title == "Deployment Kit");
                    Assert.Contains(pages, p => p.Title == "Agent Protection");

                    // Simple / Mini / Advanced switching + deep-link rendering each cycle.
                    RunStep($"cycle {cycleLabel} simple mode", () =>
                    {
                        shell.SelectedPage = shell.AgentStats;
                        Dispatcher.UIThread.RunJobs();
                        shell.SwitchToSimpleModeCommand.Execute(null);
                        Dispatcher.UIThread.RunJobs();
                        window.UpdateLayout();
                        Assert.True(shell.IsSimpleMode);
                        Assert.Same(shell.SimpleHome, shell.SelectedPage);
                        Assert.True(shell.NavigationPages.Count >= 13);
                    });
                    RunStep($"cycle {cycleLabel} simple contextual device shield", () =>
                    {
                        shell.SelectedPage = shell.DeviceShield;
                        Dispatcher.UIThread.RunJobs();
                        window.UpdateLayout();
                        Assert.Same(shell.DeviceShield, shell.SelectedPage);
                    });
                    RunStep($"cycle {cycleLabel} mini mode", () =>
                    {
                        shell.SwitchToMiniModeCommand.Execute(null);
                        Dispatcher.UIThread.RunJobs();
                        window.UpdateLayout();
                        Assert.True(shell.IsMiniMode);
                        Assert.Same(shell.MiniHome, shell.SelectedPage);
                    });
                    RunStep($"cycle {cycleLabel} mini contextual device dashboard", () =>
                    {
                        shell.SelectedPage = shell.DeviceDashboard;
                        Dispatcher.UIThread.RunJobs();
                        window.UpdateLayout();
                        Assert.Same(shell.DeviceDashboard, shell.SelectedPage);
                    });
                    RunStep($"cycle {cycleLabel} advanced mode", () =>
                    {
                        shell.SwitchToAdvancedModeCommand.Execute(null);
                        Dispatcher.UIThread.RunJobs();
                        window.UpdateLayout();
                        Assert.True(shell.IsAdvancedMode);
                        Assert.Equal(shell.Pages.Count, shell.NavigationPages.Count);
                    });
                }

                Assert.True(window.GetVisualDescendants().Any(), "main window visual tree was empty");
            }
            finally
            {
                window.Close();
                shell.Dispose();
            }
        });
    }

    private static void RunStep(string label, Action action)
    {
        try
        {
            action();
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"UI stress step failed: {label}", ex);
        }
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

    private sealed class RecordingThemeService : IThemeService
    {
        public UiTheme Current { get; private set; } = UiTheme.GlassDark;

        public List<UiTheme> Applied { get; } = [];

        public event EventHandler? Changed;

        public void Apply(UiTheme theme)
        {
            Current = theme;
            Applied.Add(theme);
            Changed?.Invoke(this, EventArgs.Empty);
        }
    }
}
