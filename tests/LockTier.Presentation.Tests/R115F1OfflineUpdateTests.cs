// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LockTier.Contracts;
using LockTier.Core;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

[Collection("R95StrictOffline")]
public sealed class R115F1OfflineUpdateTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r115f1-update-{Guid.NewGuid():N}"));

    private readonly string? _previousOffline = Environment.GetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable);
    private readonly string? _previousConfig = Environment.GetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable);
    private readonly Func<EnterpriseManagedPolicy>? _previousPolicy =
        LockTierGuardModeStore.ManagedPolicyLoaderForTests;

    public void Dispose()
    {
        LockTierGuardModeStore.ManagedPolicyLoaderForTests = _previousPolicy;
        Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, _previousOffline);
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, _previousConfig);
        try
        {
            if (_tempDir.Exists)
            {
                _tempDir.Delete(recursive: true);
            }
        }
        catch
        {
        }
    }

    private string WriteConfig(string name, string json)
    {
        var path = Path.Combine(_tempDir.FullName, name);
        File.WriteAllText(path, json, new UTF8Encoding(false));
        return path;
    }

    private void SetOnlineBaseline()
    {
        Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, null);
        var onlineConfig = WriteConfig("online-mode.json", """{"mode":"block","offlineMode":false}""");
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, onlineConfig);
        LockTierGuardModeStore.ManagedPolicyLoaderForTests = () => new EnterpriseManagedPolicy
        {
            IsEnforced = false,
            ForceStrictOffline = false,
        };
        Assert.False(StrictOfflineGate.IsActive());
        Assert.False(LockTierGuardModeStore.IsStrictOfflineActive());
    }

    [Theory]
    [InlineData("env")]
    [InlineData("config")]
    [InlineData("managed-policy")]
    public async Task R115F1_SO04_installer_download_is_blocked_with_zero_http_when_strict_offline_is_active(
        string mode)
    {
        SetOnlineBaseline();
        var installer = Encoding.UTF8.GetBytes("locktier-r115f1-installer-payload");
        var assetName = OperatingSystem.IsWindows()
            ? "LockTier-Setup.exe"
            : OperatingSystem.IsLinux()
                ? "locktier-firewall_1.5.9_amd64.deb"
                : "LockTier-1.5.9-26-osx-x64-adhoc.zip";
        var downloadUrl = $"https://github.com/OpenDKG/LockTier/releases/download/v1.5.9/{assetName}";
        var releaseJson = JsonSerializer.Serialize(new
        {
            tag_name = "v1.5.9",
            draft = false,
            prerelease = false,
            assets = new[]
            {
                new
                {
                    name = assetName,
                    browser_download_url = downloadUrl,
                    size = installer.Length,
                    digest = "sha256:" + Convert.ToHexString(SHA256.HashData(installer)),
                },
            },
        });
        using var handler = new UpdateRouteHandler(releaseJson, installer);
        using var http = new HttpClient(handler);
        var store = new UpdateSettingsStore(Path.Combine(_tempDir.FullName, "updates.json"));
        using var service = new UpdateCheckService(new Version(1, 5, 8), store, http);

        Assert.True(await service.CheckIfDueAsync());
        Assert.True(service.IsUpdateAvailable);
        Assert.True(service.HasDirectInstaller);
        Assert.Equal(1, handler.RequestCount);

        switch (mode)
        {
            case "env":
                Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, "1");
                break;
            case "config":
                var offlineConfig = WriteConfig("offline-mode.json", """{"mode":"block","offlineMode":true}""");
                Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, offlineConfig);
                break;
            case "managed-policy":
                LockTierGuardModeStore.ManagedPolicyLoaderForTests = () => new EnterpriseManagedPolicy
                {
                    IsEnforced = true,
                    ForceStrictOffline = true,
                };
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(mode), mode, "Unknown offline activation mode.");
        }

        var error = await Assert.ThrowsAsync<InvalidOperationException>(
            () => service.DownloadPlatformInstallerAsync(CancellationToken.None));
        Assert.Contains("Strict Offline", error.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, handler.RequestCount);
        Assert.False(Directory.Exists(Path.Combine(_tempDir.FullName, "updates")));

        // Control: once Strict Offline is inactive, the same verified download succeeds.
        SetOnlineBaseline();
        var downloadedPath = await service.DownloadPlatformInstallerAsync(CancellationToken.None);
        Assert.Equal(2, handler.RequestCount);
        Assert.Equal(installer, await File.ReadAllBytesAsync(downloadedPath));
    }

    private sealed class UpdateRouteHandler(string releaseJson, byte[] installer) : HttpMessageHandler
    {
        private int _requests;

        public int RequestCount => Volatile.Read(ref _requests);

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _requests);
            var path = request.RequestUri?.AbsolutePath ?? string.Empty;
            if (path.Contains("/releases/download/", StringComparison.Ordinal))
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(installer),
                });
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(releaseJson, Encoding.UTF8, "application/json"),
            });
        }
    }
}
