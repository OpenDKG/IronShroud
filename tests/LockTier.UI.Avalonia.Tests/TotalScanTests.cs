// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Threading;
using LockTier.Contracts.Monitoring;
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class TotalScanTests
{
    [Fact]
    public void Total_scan_excludes_synthetic_probes_and_surfaces_real_neural_threat_with_quarantine()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"locktier-scan-probe-{Guid.NewGuid():N}.ps1");
        File.WriteAllText(tempFile, "Write-Host 'test'");
        try
        {
            TestAppBuilder.RunOnUiThread(() =>
            {
                using var shell = new ShellViewModel(new FakeSource(), new FakeTimerFactory());

                // Synthetic probe must be ignored (zero false alarm)
                shell.LockTierNeural.Findings.Add(new NeuralFindingRow(
                    DateTimeOffset.UtcNow,
                    "neural-self-test-clickfix",
                    "browser",
                    "clickfix_lure",
                    0.99f,
                    HighConfidence: true,
                    ["clickfix_pipe_or_lure"],
                    "clickfix_pipe_or_lure",
                    "powershell -w hidden"));

                // Real high-confidence threat pointing to a real non-system file must appear as CRITICAL with Quarantine...
                shell.LockTierNeural.Findings.Add(new NeuralFindingRow(
                    DateTimeOffset.UtcNow,
                    "real-proc-42",
                    "powershell",
                    "clickfix_lure",
                    0.96f,
                    HighConfidence: true,
                    ["clickfix_pipe_or_lure", "obfuscated_shell"],
                    "clickfix_pipe_or_lure, obfuscated_shell",
                    $"Executed {tempFile}",
                    FilePath: tempFile));

                shell.RebuildTotalScanFindings();

                Assert.DoesNotContain(shell.TotalScanFindings, f => f.Id.Contains("neural-self-test", StringComparison.OrdinalIgnoreCase));
                var realItem = Assert.Single(shell.TotalScanFindings, f => f.Id.StartsWith("neural:real-proc-42:", StringComparison.Ordinal));
                Assert.True(realItem.IsCritical);
                Assert.Equal("Quarantine…", realItem.ActionLabel);
                Assert.True(realItem.HasAction);
                Assert.True(realItem.IsDestructiveAction);
                Assert.True(shell.TotalScanCriticalCount >= 1);
            });
        }
        finally
        {
            try { File.Delete(tempFile); } catch { }
        }
    }

    [Fact]
    public void MainWindow_wires_TotalScanButton_and_TotalScanPopup_cleanly()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            using var shell = new ShellViewModel(new FakeSource(), new FakeTimerFactory());
            var window = new MainWindow { DataContext = shell };
            window.Show();
            Dispatcher.UIThread.RunJobs();
            try
            {
                var btn = window.FindControl<Button>("TotalScanButton");
                var popup = window.FindControl<Popup>("TotalScanPopup");
                var threatsTab = window.FindControl<Button>("TotalScanThreatsTabButton");
                var reviewTab = window.FindControl<Button>("TotalScanReviewTabButton");
                Assert.NotNull(btn);
                Assert.NotNull(popup);
                Assert.NotNull(threatsTab);
                Assert.NotNull(reviewTab);
                Assert.Equal("TOTAL SCAN", shell.TotalScanButtonText);
            }
            finally
            {
                window.Close();
            }
        });
    }

    [Fact]
    public void Total_scan_routes_flagged_hygiene_hits_to_review_tab_without_inflating_critical()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            using var shell = new ShellViewModel(new FakeSource(), new FakeTimerFactory());
            shell.ThreatShield.LiveHits.Clear();

            // Flagged hygiene advisory (npx @latest) -> Review tab, NOT Critical!
            shell.ThreatShield.LiveHits.Add(new ThreatShieldHitRecord(
                DateTimeOffset.UtcNow,
                "skill:mcp-unpinned-latest:demo-server",
                "security:ai_supply_chain",
                "FLAGGED",
                "MCP Guard",
                "MCP server runs unpinned floating '@latest' package via npx."));

            // Confirmed BLOCKED ClickFix attack -> Threats tab (CRITICAL)
            shell.ThreatShield.LiveHits.Add(new ThreatShieldHitRecord(
                DateTimeOffset.UtcNow,
                "clipboard.clickfix.deobfuscated",
                "security:clickfix",
                "BLOCKED",
                "Clipboard Guard",
                "Deobfuscated PowerShell download-and-execute chain detected."));

            shell.RebuildTotalScanFindings();

            Assert.Equal(1, shell.TotalScanCriticalCount);
            Assert.Equal(1, shell.TotalScanReviewCount);

            shell.SelectTotalScanTabCommand.Execute(ShellViewModel.TotalScanTabThreats);
            var threat = Assert.Single(shell.VisibleTotalScanFindings);
            Assert.True(threat.IsCritical);
            Assert.Equal(TotalScanCategory.Threat, threat.Category);

            shell.SelectTotalScanTabCommand.Execute(ShellViewModel.TotalScanTabReview);
            var advisory = Assert.Single(shell.VisibleTotalScanFindings);
            Assert.True(advisory.IsReview);
            Assert.False(advisory.IsCritical);
            Assert.Equal(TotalScanCategory.Review, advisory.Category);
        });
    }

    [Fact]
    public void Slim_install_profile_hides_dev_and_enterprise_tabs_and_settings_upgrade_restores_full()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var modeService = new FixedUiModeService(UiMode.Simple);
            using var shell = new ShellViewModel(
                new FakeSource(),
                new FakeTimerFactory(),
                uiModeService: modeService);

            shell.RefreshInstallProfile(new InstallProfileSnapshot(
                InstallProfileStore.SlimProfile,
                AgentHooksInstalled: false,
                NeuralEnabled: true,
                IsEnterprise: false));

            Assert.True(shell.IsSlimInstallProfile);
            Assert.True(shell.Settings.CanUpgradeToFull);
            Assert.DoesNotContain(shell.AgentDashboard, shell.NavigationPages);
            Assert.DoesNotContain(shell.Enterprise, shell.NavigationPages);
            Assert.Contains(shell.ThreatShield, shell.NavigationPages);
            Assert.Contains(shell.LockTierNeural, shell.NavigationPages);
            Assert.Contains(shell.DeviceDashboard, shell.NavigationPages);

            // Switching to Full restores AI Agent & Enterprise navigation cleanly
            shell.RefreshInstallProfile(new InstallProfileSnapshot(
                InstallProfileStore.FullProfile,
                AgentHooksInstalled: true,
                NeuralEnabled: true,
                IsEnterprise: false));

            Assert.False(shell.IsSlimInstallProfile);
            Assert.False(shell.Settings.CanUpgradeToFull);
            Assert.Contains(shell.AgentDashboard, shell.NavigationPages);
            Assert.Contains(shell.Enterprise, shell.NavigationPages);
        });
    }

    [Fact]
    public void Critical_alert_action_labels_and_direct_finding_selection_work()
    {
        Assert.Equal("Inspect in Neural", AlertRecord.ActionTextFor(typeof(LockTierNeuralDashboardPageViewModel)));
        Assert.Equal("Inspect in Guard", AlertRecord.ActionTextFor(typeof(ThreatShieldPageViewModel)));
        Assert.Equal("Open Device Shield", AlertRecord.ActionTextFor(typeof(DeviceDashboardPageViewModel)));

        TestAppBuilder.RunOnUiThread(() =>
        {
            using var shell = new ShellViewModel(new FakeSource(), new FakeTimerFactory());
            var hit = new ThreatShieldHitRecord(
                DateTimeOffset.UtcNow,
                "ioc:ransomware:test-note",
                "security:ransomware",
                "DETECTED",
                "Ransomware Shield",
                "Suspicious mass rename detected");
            shell.ThreatShield.LiveHits.Insert(0, hit);

            var alert = new AlertRecord(
                DateTimeOffset.Now,
                "Ransomware activity detected",
                "Click to inspect",
                typeof(ThreatShieldPageViewModel),
                onOpen: () => shell.ThreatShield.SelectLatestMatchingHit("ioc:ransomware:test-note"),
                isCritical: true);

            shell.OpenAlert(alert);

            Assert.True(alert.IsRead);
            Assert.Same(shell.ThreatShield, shell.SelectedPage);
            Assert.Same(hit, shell.ThreatShield.SelectedHit);
        });
    }

    private sealed class FixedUiModeService(UiMode initial) : IUiModeService
    {
        public UiMode Current { get; private set; } = initial;

        public event EventHandler? Changed;

        public void Apply(UiMode mode)
        {
            if (Current == mode) return;
            Current = mode;
            Changed?.Invoke(this, EventArgs.Empty);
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
        public IUiTimer Create(TimeSpan interval) => new FakeTimer(interval);

        private sealed class FakeTimer(TimeSpan interval) : IUiTimer
        {
            public TimeSpan Interval { get; set; } = interval;

            public bool IsEnabled { get; private set; }

            public event EventHandler? Tick { add { } remove { } }

            public void Start() => IsEnabled = true;

            public void StopTimer() => IsEnabled = false;

            public void Dispose() { }
        }
    }
}
