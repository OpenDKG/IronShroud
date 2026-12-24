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
                Assert.NotNull(btn);
                Assert.NotNull(popup);
                Assert.Equal("TOTAL SCAN", shell.TotalScanButtonText);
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
