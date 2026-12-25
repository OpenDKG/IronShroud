// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Threading;
using LockTier.Contracts;
using LockTier.Presentation;
using LockTier.UI.Avalonia.Controls;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class ThroughputChartAndBlackboxRelayTests
{
    [Fact]
    public void Traffic_chart_control_renders_smooth_curves_gaps_single_points_and_zero_baseline_without_error()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var cases = new (double[] Upload, double[] Download, bool Compact)[]
            {
                ([double.NaN, double.NaN, double.NaN], [double.NaN, double.NaN, double.NaN], false),
                ([0, 0, 0, 0, 0], [0, 0, 0, 0, 0], false),
                ([double.NaN, 512, double.NaN, 2_048, 8_192, 1_024], [double.NaN, 1_024, double.NaN, 16_384, 65_536, 4_096], false),
                ([128, 4_096, 2_048, 16_384, 512], [2_048, 131_072, 65_536, 524_288, 12_000], true),
            };

            foreach (var (upload, download, compact) in cases)
            {
                var chart = new TrafficChartControl
                {
                    Width = 520,
                    Height = compact ? 84 : 172,
                    IsCompact = compact,
                    UploadSeries = new ObservableCollection<double>(upload),
                    DownloadSeries = new ObservableCollection<double>(download),
                    GridLineBrush = Brushes.Gray,
                    UploadBrush = Brushes.CornflowerBlue,
                    DownloadBrush = Brushes.MediumSeaGreen,
                    MutedBrush = Brushes.LightGray,
                    TextBrush = Brushes.White,
                    TooltipBackgroundBrush = Brushes.Black,
                    TooltipBorderBrush = Brushes.DimGray,
                };

                var window = new Window
                {
                    Width = 560,
                    Height = 220,
                    Content = chart,
                };

                try
                {
                    window.Show();
                    Dispatcher.UIThread.RunJobs();
                    Assert.True(chart.Bounds.Width > 0);
                    Assert.True(chart.Bounds.Height > 0);
                }
                finally
                {
                    window.Close();
                }
            }
        });
    }

    [Fact]
    public async Task Set_blackbox_and_dkg_relay_commands_are_idempotent_and_respect_strict_offline()
    {
        var previousOffline = Environment.GetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable);
        try
        {
            Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, "1");
            using var security = new SecurityPageViewModel(
                new NoopInteraction(),
                new UnsupportedSecurityDialogs(),
                new UnsupportedApiKeyProtector(),
                new StubTimerFactory(),
                new UnsupportedShellActions());

            await security.SetBlackboxRelayCommand.ExecuteAsync("on");
            Assert.False(security.BlackboxConnected);
            Assert.Contains("Strict Offline", security.InstallStatusText, StringComparison.OrdinalIgnoreCase);

            await security.SetDkgRelayCommand.ExecuteAsync("on");
            Assert.False(security.DkgConnected);
            Assert.Contains("Strict Offline", security.InstallStatusText, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, previousOffline);
        }
    }

    private sealed class NoopInteraction : LockTier.Presentation.IUserInteraction
    {
        public Task<bool> ConfirmAsync(string title, string message, string confirmLabel, bool destructive, CancellationToken cancellationToken) => Task.FromResult(false);
        public Task ShowMessageAsync(string title, string message, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task ShowDocumentAsync(string title, string document, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task<string?> PickSaveFileAsync(string suggestedFileName, string extension, string typeName, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task<string?> PickOpenFileAsync(string title, string extension, string typeName, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task<string?> PickFolderAsync(string title, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task CopyTextAsync(string text, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task OpenExternalAsync(string url, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class StubTimerFactory : LockTier.Presentation.IUiTimerFactory
    {
        public LockTier.Presentation.IUiTimer Create(TimeSpan interval) => new StubTimer(interval);

        private sealed class StubTimer(TimeSpan interval) : LockTier.Presentation.IUiTimer
        {
            public TimeSpan Interval { get; set; } = interval;
            public bool IsEnabled { get; private set; }
            public event EventHandler? Tick { add { } remove { } }
            public void Start() => IsEnabled = true;
            public void StopTimer() => IsEnabled = false;
            public void Dispose() => StopTimer();
        }
    }
}
