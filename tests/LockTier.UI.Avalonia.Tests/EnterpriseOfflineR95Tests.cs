// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using LockTier.Contracts;
using LockTier.Core;
using LockTier.Presentation;
using LockTier.UI.Avalonia;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

[CollectionDefinition("R95StrictOfflineUi", DisableParallelization = true)]
public sealed class R95StrictOfflineUiDefinition
{
}

[Collection("R95StrictOfflineUi")]
public sealed class EnterpriseOfflineR95Tests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r95-ui-{Guid.NewGuid():N}"));

    private readonly string? _previousOfflineConfig = Environment.GetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable);
    private readonly string? _previousOfflineEnv = Environment.GetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable);

    public void Dispose()
    {
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, _previousOfflineConfig);
        Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, _previousOfflineEnv);
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task Fleet_heartbeat_is_blocked_before_network_when_strict_offline_is_active()
    {
        var offlineConfig = Path.Combine(_tempDir.FullName, "offline-mode.json");
        File.WriteAllText(offlineConfig, """{"mode":"block","offlineMode":true}""", new UTF8Encoding(false));
        Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, null);
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, offlineConfig);
        Assert.True(StrictOfflineGate.IsActive());

        using var trap = new LoopbackHttpTrap();
        var vm = new EnterprisePageViewModel();
        var licenseField = typeof(EnterprisePageViewModel).GetField("_license", BindingFlags.Instance | BindingFlags.NonPublic)!;
        licenseField.SetValue(vm, new LockTierLicenseInfo(
            IsValid: true,
            Organization: "Offline Test Org",
            Tier: "enterprise",
            Seats: 5,
            ExpiresUtc: DateTimeOffset.UtcNow.AddDays(30),
            Features: ["dlp", "siem"],
            StatusMessage: "Active",
            LicenseId: "LIC-R95-TEST"));
        vm.FleetConsoleUrl = $"http://127.0.0.1:{trap.Port}/";
        vm.FleetBearerToken = "fleet-test-token-1234567890";

        await vm.SendFleetHeartbeatCommand.ExecuteAsync(null);
        await Task.Delay(200);

        Assert.Equal(0, trap.ConnectionCount);
        Assert.Contains("Strict Offline Mode", vm.FeedbackText, StringComparison.Ordinal);
        Assert.True(vm.IsFeedbackError);
    }

    private sealed class LoopbackHttpTrap : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;
        private int _connections;

        public LoopbackHttpTrap()
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _loop = Task.Run(AcceptLoopAsync);
        }

        public int Port { get; }

        public int ConnectionCount => Volatile.Read(ref _connections);

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(_cts.Token);
                }
                catch
                {
                    break;
                }

                Interlocked.Increment(ref _connections);
                _ = Task.Run(async () =>
                {
                    try
                    {
                        using (client)
                        using (var stream = client.GetStream())
                        {
                            var buffer = new byte[4096];
                            _ = await stream.ReadAsync(buffer, _cts.Token);
                            var response = Encoding.ASCII.GetBytes(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
                            await stream.WriteAsync(response, _cts.Token);
                        }
                    }
                    catch
                    {
                    }
                });
            }
        }

        public void Dispose()
        {
            _cts.Cancel();
            try { _listener.Stop(); } catch { }
            try { _loop.Wait(500); } catch { }
            _cts.Dispose();
        }
    }
}
