// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Presentation;
using Xunit;
using LockTier.UI.Avalonia;

namespace LockTier.UI.Avalonia.Tests;

public sealed class SecurityDragDropPathR108Tests
{
    [Fact]
    public async Task Dropped_unc_ads_and_device_paths_are_rejected_without_remote_access()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"locktier-r108-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            var localFile = Path.Combine(tempRoot, "local.bin");
            File.WriteAllText(localFile, "local-test-payload");
            var adsFile = localFile + ":hidden";
            var uncPath = @"\\127.0.0.1\C$\Windows\win.ini";
            var devicePath = @"\\.\CON";
            var extendedPath = @"\\?\C:\Windows\win.ini";
            string[] dropped = OperatingSystem.IsWindows()
                ? [uncPath, devicePath, extendedPath, adsFile, localFile]
                : [$"//127.0.0.1/C$/Windows/win.ini", localFile];

            await TestAppBuilder.RunOnUiThreadAsync(async () =>
            {
                using var vm = new SecurityPageViewModel(
                    new NoopInteraction(),
                    new UnsupportedSecurityDialogs(),
                    new UnsupportedApiKeyProtector(),
                    new NoopTimerFactory(),
                    new UnsupportedShellActions());

                await vm.ScanDroppedPathsAsync(dropped);

                foreach (var rejected in dropped[..^1])
                {
                    var row = vm.FileScanResults.FirstOrDefault(r =>
                        string.Equals(r.Path, rejected, StringComparison.OrdinalIgnoreCase));
                    Assert.NotNull(row);
                    Assert.False(row!.HasHash, $"unsafe path was hashed/opened: {rejected}");
                    Assert.Contains("reject", row.SkippedReason ?? string.Empty, StringComparison.OrdinalIgnoreCase);
                }

                var localRow = vm.FileScanResults.Single(r =>
                    string.Equals(r.Path, localFile, StringComparison.OrdinalIgnoreCase));
                Assert.True(localRow.HasHash);
            });
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    private sealed class NoopInteraction : IUserInteraction
    {
        public Task<bool> ConfirmAsync(string title, string message, string confirmLabel, bool destructive, CancellationToken cancellationToken) =>
            Task.FromResult(false);
        public Task ShowMessageAsync(string title, string message, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task ShowDocumentAsync(string title, string document, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task<string?> PickSaveFileAsync(string suggestedFileName, string extension, string typeName, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task<string?> PickOpenFileAsync(string title, string extension, string typeName, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task<string?> PickFolderAsync(string title, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task CopyTextAsync(string text, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task OpenExternalAsync(string url, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class NoopTimerFactory : IUiTimerFactory
    {
        public IUiTimer Create(TimeSpan interval) => new NoopTimer();
        private sealed class NoopTimer : IUiTimer
        {
            public TimeSpan Interval { get; set; }
            public bool IsEnabled { get; private set; }
#pragma warning disable CS0067
            public event EventHandler? Tick;
#pragma warning restore CS0067
            public void Start() => IsEnabled = true;
            public void StopTimer() => IsEnabled = false;
            public void Dispose() { }
        }
    }
}
