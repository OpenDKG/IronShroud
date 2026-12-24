// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Text;
using LockTier.Contracts;
using LockTier.Contracts.Privacy;
using LockTier.Core;
using LockTier.Service;
using Xunit;

namespace LockTier.Service.Tests;

[CollectionDefinition("R105StrictOfflineSerial", DisableParallelization = true)]
public sealed class R105StrictOfflineSerialDefinition
{
}

[Collection("R105StrictOfflineSerial")]
public sealed class StrictOfflineServiceClientsR105Tests
{
    [Fact]
    public async Task Managed_offline_blocks_push_relay_and_privacy_source_updater_clients()
    {
        using var policyScope = new ManagedPolicyScope();

        // LockTierGuardPushClient
        var pushHandler = new CountingHandler(_ => Json(HttpStatusCode.OK, "{}"));
        using var pushHttp = new HttpClient(pushHandler);
        using var push = new LockTierGuardPushClient("http://127.0.0.1:8787", enabled: true, httpClient: pushHttp);
        var withdrawn = await push.TryWithdrawCandidateAsync("ioc:domain:false-alarm.example", "offline test");
        Assert.False(withdrawn);
        Assert.Equal(0, pushHandler.RequestCount);

        // LockTierGuardRelayClient
        var relayHandler = new CountingHandler(_ => Json(HttpStatusCode.OK, "{}"));
        using var relayHttp = new HttpClient(relayHandler);
        using var relay = new LockTierGuardRelayClient("http://127.0.0.1:8787", httpClient: relayHttp);
        var refreshed = await relay.RefreshBloomAsync();
        var check = await relay.CheckAsync("ioc:domain:evil.example");
        Assert.False(refreshed);
        Assert.Equal("unknown", check.Verdict);
        Assert.Equal(0, relayHandler.RequestCount);

        // PrivacyShieldSourceUpdater
        var sourceHandler = new CountingHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("ads.example\n", Encoding.UTF8, "text/plain"),
        });
        using var sourceHttp = new HttpClient(sourceHandler);
        using var updater = new PrivacyShieldSourceUpdater(sourceHttp);
        var source = new PrivacyShieldSourceInfo(
            "test",
            "Test source",
            "https://example.test/list",
            "MIT",
            PrivacyCategory.Ads,
            "test");
        var update = await updater.UpdateAsync([source], CancellationToken.None);
        Assert.False(update.Success);
        Assert.Equal(0, sourceHandler.RequestCount);
    }

    private static HttpResponseMessage Json(HttpStatusCode status, string json) => new(status)
    {
        Content = new StringContent(json, Encoding.UTF8, "application/json"),
    };

    private sealed class CountingHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public int RequestCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            RequestCount++;
            return Task.FromResult(respond(request));
        }
    }

    private sealed class ManagedPolicyScope : IDisposable
    {
        private readonly string? _previousConfig =
            Environment.GetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable);
        private readonly string? _previousOffline =
            Environment.GetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable);
        private readonly string _tempConfig =
            Path.Combine(Path.GetTempPath(), $"locktier-r105-service-offline-{Guid.NewGuid():N}.json");
        private readonly PropertyInfo? _policyProperty;

        public ManagedPolicyScope()
        {
            File.WriteAllText(_tempConfig, """{"mode":"block","offlineMode":false}""");
            Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, _tempConfig);
            Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, null);

            var bridgeType = Type.GetType("LockTier.Core.StrictOfflineManagedPolicyBridge, LockTier.Core");
            _policyProperty = bridgeType?.GetProperty(
                "ManagedPolicyLoaderForTests",
                BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public);
            _policyProperty?.SetValue(null, (Func<EnterpriseManagedPolicy>)(() =>
                new EnterpriseManagedPolicy
                {
                    IsEnforced = true,
                    ForceStrictOffline = true,
                }));
        }

        public void Dispose()
        {
            _policyProperty?.SetValue(null, null);
            Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, _previousConfig);
            Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, _previousOffline);
            try { File.Delete(_tempConfig); } catch { }
        }
    }
}
