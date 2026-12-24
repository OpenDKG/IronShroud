// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Text;
using LockTier.Contracts;
using LockTier.Contracts.Reputation;
using LockTier.Core;
using LockTier.Presentation;
using LockTier.UI.Avalonia;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

[Collection("R95StrictOfflineUi")]
public sealed class StrictOfflineHashLookupR104Tests
{
    [Fact]
    public async Task Strict_offline_managed_policy_blocks_gate_direct_client_and_virustotal_hash_lookups()
    {
        var previousConfig = Environment.GetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable);
        var previousOffline = Environment.GetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable);
        var previousPolicy = LockTierGuardModeStore.ManagedPolicyLoaderForTests;
        var tempRoot = Path.Combine(Path.GetTempPath(), "locktier-r104-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        try
        {
            var offlineConfig = Path.Combine(tempRoot, "offline-mode.json");
            File.WriteAllText(offlineConfig, """{"mode":"block","offlineMode":false}""");
            Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, null);
            Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, offlineConfig);
            LockTierGuardModeStore.ManagedPolicyLoaderForTests = () => new EnterpriseManagedPolicy
            {
                IsEnforced = true,
                ForceStrictOffline = true,
            };

            // Both the unified StrictOfflineGate (used by all outbound clients) and the mode store
            // must enforce managed ForceStrictOffline=true even when offlineMode=false on disk.
            Assert.True(StrictOfflineGate.IsActive());
            Assert.True(LockTierGuardModeStore.IsStrictOfflineActive());

            var sample = Path.Combine(tempRoot, "sample.bin");
            File.WriteAllText(sample, "hash-only-offline-test");

            // Direct VirusTotalClient invocation must also fail closed with zero outbound HTTP calls.
            var directHandler = new CountingHandler();
            using (var directHttp = new HttpClient(directHandler))
            using (var directVt = new VirusTotalClient(directHttp))
            {
                var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    directVt.LookupHashAsync(
                        new string('a', 64),
                        "test-key",
                        CancellationToken.None));
                Assert.Equal(0, directHandler.RequestCount);
                Assert.Contains("Strict Offline", ex.Message, StringComparison.OrdinalIgnoreCase);
            }

            await TestAppBuilder.RunOnUiThreadAsync(async () =>
            {
                using var vm = new SecurityPageViewModel(
                    new NoopInteraction(),
                    new UnsupportedSecurityDialogs(),
                    new UnsupportedApiKeyProtector(),
                    new NoopTimerFactory(),
                    new UnsupportedShellActions());

                var settingsField = typeof(SecurityPageViewModel).GetField(
                    "_reputationSettings", BindingFlags.Instance | BindingFlags.NonPublic)!;
                settingsField.SetValue(vm, new ReputationSettings(true, "test-key"));

                var vtField = typeof(SecurityPageViewModel).GetField(
                    "_virusTotal", BindingFlags.Instance | BindingFlags.NonPublic)!;
                var originalVt = (VirusTotalClient)vtField.GetValue(vm)!;
                var handler = new CountingHandler();
                using var trapHttp = new HttpClient(handler);
                using var trapVt = new VirusTotalClient(trapHttp);
                vtField.SetValue(vm, trapVt);
                try
                {
                    await vm.ScanDroppedPathsAsync([sample]);

                    Assert.Equal(0, handler.RequestCount);
                    var row = Assert.Single(vm.FileScanResults);
                    Assert.NotNull(row.Sha256);
                    Assert.Contains("Strict Offline", vm.FileScanStatus, StringComparison.OrdinalIgnoreCase);

                    var checkMethod = typeof(SecurityPageViewModel).GetMethod(
                        "CheckHashAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
                    var checkTask = (Task)checkMethod.Invoke(vm, [row])!;
                    await checkTask;

                    Assert.Equal(0, handler.RequestCount);
                    Assert.Contains("Strict Offline", row.VerdictText, StringComparison.OrdinalIgnoreCase);
                }
                finally
                {
                    vtField.SetValue(vm, originalVt);
                }
            });
        }
        finally
        {
            LockTierGuardModeStore.ManagedPolicyLoaderForTests = previousPolicy;
            Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, previousConfig);
            Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, previousOffline);
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    private sealed class CountingHandler : HttpMessageHandler
    {
        public int RequestCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            RequestCount++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound)
            {
                Content = new StringContent("{}", Encoding.UTF8, "application/json"),
            });
        }
    }

    private sealed class NoopInteraction : IUserInteraction
    {
        public Task<bool> ConfirmAsync(string title, string message, string confirmLabel, bool destructive, CancellationToken cancellationToken) =>
            Task.FromResult(false);

        public Task ShowMessageAsync(string title, string message, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task ShowDocumentAsync(string title, string document, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task<string?> PickSaveFileAsync(string suggestedFileName, string extension, string typeName, CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task<string?> PickOpenFileAsync(string title, string extension, string typeName, CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task<string?> PickFolderAsync(string title, CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task CopyTextAsync(string text, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task OpenExternalAsync(string url, CancellationToken cancellationToken) =>
            Task.CompletedTask;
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
