// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using LockTier.Contracts.Threat;
using LockTier.Service;
using Xunit;

namespace LockTier.Service.Tests;

[Collection("R105StrictOfflineSerial")]
public sealed class LockTierGuardPushClientTests
{
    private sealed class CapturingHandler : HttpMessageHandler
    {
        public List<(Uri? Uri, string? Auth, string Body)> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            var body = request.Content is null
                ? string.Empty
                : await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            Requests.Add((request.RequestUri, request.Headers.Authorization?.ToString(), body));
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"verdict\":\"flag\"}", Encoding.UTF8, "application/json"),
            };
        }
    }

    [Fact]
    public void RejectsRemotePlainHttpAndAllowsHttpsRelay()
    {
        using var plainRemote = new LockTierGuardPushClient("http://remote.example:8787", enabled: true);
        Assert.False(plainRemote.IsConfigured);

        using var unpinnedRemote = new LockTierGuardPushClient("https://relay.example.workers.dev", enabled: true);
        Assert.False(unpinnedRemote.IsConfigured);

        using var httpsRelay = new LockTierGuardPushClient("https://locktierguard-thin-relay.opendkg.workers.dev", enabled: true);
        Assert.True(httpsRelay.IsConfigured);
    }

    [Fact]
    public async Task AntiEchoSkipsPublicFeedMatches()
    {
        var handler = new CapturingHandler();
        using var http = new HttpClient(handler);
        using var client = new LockTierGuardPushClient("http://127.0.0.1:8787", enabled: true, httpClient: http);

        var publicMatch = new ThreatShareCandidate
        {
            Id = "ioc:domain:from-list.example",
            IndicatorType = "domain",
            Value = "from-list.example",
            Reason = "malware",
            Context = "agent",
            Source = ThreatShareSource.PrivacyShield,
            EvidenceClass = ThreatShareEvidenceClass.PublicFeedMatch,
            PublicationEligibility = ThreatSharePublicationEligibility.LocalOnly,
        };

        var pushed = await client.TryPushCandidateAsync(publicMatch);
        Assert.False(pushed);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task PushesEligibleAiAnalystCandidateWithBearerToken()
    {
        var handler = new CapturingHandler();
        using var http = new HttpClient(handler);
        using var client = new LockTierGuardPushClient(
            "http://127.0.0.1:8787",
            token: "test-token",
            enabled: true,
            httpClient: http);

        var candidate = new ThreatShareCandidate
        {
            Id = "ioc:domain:evil-ai-observed.example",
            IndicatorType = "domain",
            Value = "evil-ai-observed.example",
            Reason = "phishing",
            Context = "agent",
            Source = ThreatShareSource.AiAnalyst,
            Detail = "Observed exfil attempt",
            ObservedUtc = DateTimeOffset.UtcNow,
            Severity = "high",
            EvidenceClass = ThreatShareEvidenceClass.HeuristicOrAiSuspected,
            ProofGrade = ThreatShareProofGrade.Observed,
            PublicationEligibility = ThreatSharePublicationEligibility.NeedsOperatorReview,
        };

        var pushed = await client.TryPushCandidateAsync(candidate);
        Assert.True(pushed);
        Assert.Single(handler.Requests);
        Assert.Equal("http://127.0.0.1:8787/v1/observations", handler.Requests[0].Uri?.ToString());
        Assert.Equal("Bearer test-token", handler.Requests[0].Auth);

        using var doc = JsonDocument.Parse(handler.Requests[0].Body);
        Assert.Equal("locktier", doc.RootElement.GetProperty("source_id").GetString());
        Assert.Equal("phishing", doc.RootElement.GetProperty("kind").GetString());
        Assert.Equal("ioc:domain:evil-ai-observed.example", doc.RootElement.GetProperty("identifier").GetString());
    }

    [Fact]
    public async Task WithdrawPostsToWithdrawEndpoint()
    {
        var handler = new CapturingHandler();
        using var http = new HttpClient(handler);
        using var client = new LockTierGuardPushClient("http://127.0.0.1:8787", enabled: true, httpClient: http);

        var ok = await client.TryWithdrawCandidateAsync("ioc:domain:false-alarm.example", "operator retracted");
        Assert.True(ok);
        Assert.Single(handler.Requests);
        Assert.Equal("http://127.0.0.1:8787/v1/observations/withdraw", handler.Requests[0].Uri?.ToString());
    }
}
