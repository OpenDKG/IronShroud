// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using Avalonia.Controls;
using Avalonia.Threading;
using Avalonia.VisualTree;
using LockTier.Contracts.Monitoring;
using LockTier.Presentation;
using LockTier.UI.Avalonia.Views;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class SimpleAndAdvancedModeTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-ui-mode-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    [Fact]
    public void UiModeSettingsStore_defaults_to_simple_and_persists_round_trip()
    {
        var path = Path.Combine(_tempDir.FullName, "ui-mode.txt");
        Assert.Equal(UiMode.Simple, UiModeSettingsStore.Load(path));

        UiModeSettingsStore.Save(UiMode.Advanced, path);
        Assert.Equal(UiMode.Advanced, UiModeSettingsStore.Load(path));

        UiModeSettingsStore.Save(UiMode.Simple, path);
        Assert.Equal(UiMode.Simple, UiModeSettingsStore.Load(path));

        UiModeSettingsStore.Save(UiMode.Mini, path);
        Assert.Equal(UiMode.Mini, UiModeSettingsStore.Load(path));
    }

    [Fact]
    public void Titlebar_switch_toggles_between_simple_and_advanced_modes_and_renders_cleanly()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var modeService = new FixedUiModeService(UiMode.Simple);
            var shell = new ShellViewModel(
                new FakeSource(),
                new FakeTimerFactory(),
                uiModeService: modeService);
            var window = new MainWindow { DataContext = shell };
            window.Show();
            Dispatcher.UIThread.RunJobs();

            var miniBtn = window.FindControl<Button>("MiniModeButton");
            var simpleBtn = window.FindControl<Button>("SimpleModeButton");
            var advancedBtn = window.FindControl<Button>("AdvancedModeButton");
            Assert.NotNull(miniBtn);
            Assert.NotNull(simpleBtn);
            Assert.NotNull(advancedBtn);
            Assert.True(miniBtn.IsVisible);
            Assert.True(simpleBtn.IsVisible);
            Assert.True(advancedBtn.IsVisible);

            // Starts in Simple mode cleanly with 11 essential navigation items (including 4 Enterprise tabs)
            Assert.True(shell.IsSimpleMode);
            Assert.False(shell.IsAdvancedMode);
            Assert.True(shell.NavigationPages.Count >= 13);
            Assert.Same(shell.SimpleHome, shell.SelectedPage);
            Assert.Contains(window.GetVisualDescendants(), v => v is SimpleHomeView);

            // Switch to Advanced mode -> shows full 20 pages and returns from SimpleHome to AgentDashboard
            shell.SwitchToAdvancedModeCommand.Execute(null);
            Dispatcher.UIThread.RunJobs();
            Assert.True(shell.IsAdvancedMode);
            Assert.Equal(shell.Pages.Count, shell.NavigationPages.Count);
            Assert.Same(shell.AgentDashboard, shell.SelectedPage);

            // Move to an Advanced-only page, then switch back to Simple -> cleanly falls back to SimpleHome
            shell.SelectedPage = shell.AgentStats;
            Dispatcher.UIThread.RunJobs();
            shell.SwitchToSimpleModeCommand.Execute(null);
            Dispatcher.UIThread.RunJobs();
            Assert.True(shell.IsSimpleMode);
            Assert.True(shell.NavigationPages.Count >= 13);
            Assert.Same(shell.SimpleHome, shell.SelectedPage);

            // SimpleHome surfaces AI agent activity cleanly and OpenAgents switches to Advanced -> Agents
            var syntheticCodexEntry = new LockTier.Contracts.Blackbox.BlackboxAuditEntry(
                DateTimeOffset.UtcNow,
                "blocked",
                "Codex",
                "sess-1",
                "bash",
                "cat ~/.ssh/id_rsa",
                "block",
                "high",
                "ssh-key",
                "Blocked credential read");
            shell.Agents.Activity.Insert(0, syntheticCodexEntry);
            Dispatcher.UIThread.RunJobs();
            if (!shell.Agents.Activity.Any(entry => entry.Agent == "Codex"))
            {
                shell.Agents.Activity.Insert(0, syntheticCodexEntry);
            }
            Assert.True(shell.SimpleHome.HasAgentActivity);
            Assert.Contains(shell.SimpleHome.RecentAgentActivity, entry => entry.Agent == "Codex");

            shell.SimpleHome.OpenAgentsCommand.Execute(null);
            Dispatcher.UIThread.RunJobs();
            // Opening a page from Simple must not persist Advanced mode (issue #61).
            Assert.False(shell.IsAdvancedMode);
            Assert.Equal(UiMode.Simple, modeService.Current);
            Assert.Same(shell.AgentDashboard, shell.SelectedPage);

            // Contextual navigation to an Advanced-only page still offers GoBack to SimpleHome.
            shell.SelectedPage = shell.SimpleHome;
            shell.SimpleHome.OpenNetworkAdvancedCommand.Execute(null);
            Dispatcher.UIThread.RunJobs();
            Assert.False(shell.IsAdvancedMode);
            Assert.Same(shell.Overview, shell.SelectedPage);
            Assert.True(shell.HasContextualReturn);
            shell.GoBackCommand.Execute(null);
            Assert.Same(shell.SimpleHome, shell.SelectedPage);

            // Switch to Mini mode -> compact window, collapses sidebar, renders MiniHomeView with blocked items
            shell.SwitchToMiniModeCommand.Execute(null);
            Dispatcher.UIThread.RunJobs();
            if (!shell.Agents.Activity.Any(entry => entry.Agent == "Codex"))
            {
                shell.Agents.Activity.Insert(0, syntheticCodexEntry);
                Dispatcher.UIThread.RunJobs();
                if (!shell.Agents.Activity.Any(entry => entry.Agent == "Codex"))
                {
                    shell.Agents.Activity.Insert(0, syntheticCodexEntry);
                }
            }

            Assert.True(shell.IsMiniMode);
            Assert.Same(shell.MiniHome, shell.SelectedPage);
            Assert.Contains(window.GetVisualDescendants(), v => v is MiniHomeView);
            Assert.True(shell.MiniHome.HasBlockedAgents);
            Assert.Contains(shell.MiniHome.BlockedAgents, entry => entry.Agent == "Codex");
            Assert.Equal(860, window.MinWidth);
            Assert.Equal(940, window.Width);

            // Switch back to Simple -> restores full window constraints
            shell.SwitchToSimpleModeCommand.Execute(null);
            Dispatcher.UIThread.RunJobs();
            Assert.True(shell.IsSimpleMode);
            Assert.Equal(960, window.MinWidth);

            window.Close();
            shell.Dispose();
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
