// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Text;
using LockTier.Contracts;
using LockTier.Contracts.Community;
using LockTier.Contracts.Dkg;
using LockTier.Contracts.Reputation;
using LockTier.Core;
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

[Collection("R95StrictOfflineUi")]
public sealed class StrictOfflineRemainingClientsR105Tests
{
    [Fact]
    public async Task Managed_offline_blocks_community_feed_opendkg_relay_virustotal_and_runtime_shields_clients()
    {
        using var policyScope = new ManagedPolicyScope();
        var tempCache = Path.Combine(Path.GetTempPath(), $"locktier-r105-shields-{Guid.NewGuid():N}.json");
        try
        {
            // CommunityFeedClient (Contracts)
            var communityHandler = new CountingHandler(_ => Json(HttpStatusCode.OK, "[]"));
            using var communityHttp = new HttpClient(communityHandler);
            using var community = new CommunityFeedClient(communityHttp);
            var communityException = await Record.ExceptionAsync(() =>
                community.FetchAsync("https://feeds.example.test/feed.json", null, CancellationToken.None));
            Assert.Equal(0, communityHandler.RequestCount);
            Assert.IsType<InvalidOperationException>(communityException);

            // OpenDkgRelayClient (Contracts)
            var relayHandler = new CountingHandler(_ => Json(HttpStatusCode.OK, "{\"ok\":true,\"count\":0,\"items\":[]}"));
            using var relayHttp = new HttpClient(relayHandler);
            using var relay = new OpenDkgRelayClient(new Uri("https://relay.opendkg.org"), relayHttp);
            var health = await relay.GetHealthAsync();
            var findings = await relay.GetFindingsAsync(5);
            var submitted = await relay.SubmitFindingAsync(new OpenDkgRelayFindingRequest
            {
                Indicator = "evil.example",
                Summary = "hash-only test",
            });
            Assert.False(health.Ok);
            Assert.False(findings.Ok);
            Assert.False(submitted.Ok);
            Assert.Equal(0, relayHandler.RequestCount);

            // VirusTotalClient (Contracts)
            var vtHandler = new CountingHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound));
            using var vtHttp = new HttpClient(vtHandler);
            using var vt = new VirusTotalClient(vtHttp);
            var vtException = await Record.ExceptionAsync(() =>
                vt.LookupHashAsync(new string('A', 64), "test-key", CancellationToken.None));
            Assert.Equal(0, vtHandler.RequestCount);
            Assert.IsType<InvalidOperationException>(vtException);

            // RuntimeShieldsCatalog (Presentation)
            var shieldsHandler = new CountingHandler(_ => Json(HttpStatusCode.OK, "{}"));
            using var shieldsHttp = new HttpClient(shieldsHandler);
            var shields = new RuntimeShieldsCatalog(tempCache);
            var refreshed = await shields.RefreshAsync(shieldsHttp, "https://relay.example.test", CancellationToken.None);
            Assert.False(refreshed);
            Assert.Equal(0, shieldsHandler.RequestCount);
        }
        finally
        {
            try { File.Delete(tempCache); } catch { }
        }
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
            Path.Combine(Path.GetTempPath(), $"locktier-r105-offline-{Guid.NewGuid():N}.json");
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
