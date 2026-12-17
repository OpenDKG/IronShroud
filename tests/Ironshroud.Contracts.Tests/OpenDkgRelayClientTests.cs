// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using Ironshroud.Contracts.Dkg;
using Xunit;

namespace Ironshroud.Contracts.Tests;

public sealed class OpenDkgRelayClientTests
{
    [Fact]
    public void Rejects_non_https_remote_relay_urls()
    {
        Assert.Throws<ArgumentException>(() => new OpenDkgRelayClient(new Uri("http://relay.opendkg.org")));
    }

    [Fact]
    public async Task Submits_sanitized_finding_to_v1_findings_endpoint()
    {
        var handler = new StubHandler(HttpStatusCode.Created, new
        {
            ok = true,
            id = "rel_123456",
            status = "queued",
            deduplicated = false,
        });

        using var http = new HttpClient(handler);
        using var client = new OpenDkgRelayClient(new Uri("https://relay.opendkg.org"), http);

        var result = await client.SubmitFindingAsync(new OpenDkgRelayFindingRequest
        {
            ContextGraphId = "ironshroud-security-memory",
            Indicator = "evil.example",
            IndicatorType = "domain",
            Severity = "high",
            Summary = "Suspicious outbound beacon",
            ObservedUtc = "2026-12-04T12:00:00Z",
        });

        Assert.True(result.Ok);
        Assert.Equal("rel_123456", result.Id);
        Assert.Equal("queued", result.Status);
        Assert.False(result.Deduplicated);
        Assert.Equal("/v1/findings", handler.LastPath);
    }

    [Fact]
    public async Task Reads_health_status_from_v1_health_endpoint()
    {
        var handler = new StubHandler(HttpStatusCode.OK, new
        {
            ok = true,
            service = "opendkg-relay",
            version = "1.0.0",
            findingsCount = 42,
            queuedCount = 5,
        });

        using var http = new HttpClient(handler);
        using var client = new OpenDkgRelayClient(new Uri("https://relay.opendkg.org"), http);

        var health = await client.GetHealthAsync();

        Assert.True(health.Ok);
        Assert.Equal("opendkg-relay", health.Service);
        Assert.Equal(42, health.FindingsCount);
        Assert.Equal("/v1/health", handler.LastPath);
    }

    [Fact]
    public async Task Reads_findings_from_v1_findings_endpoint()
    {
        var handler = new StubHandler(HttpStatusCode.OK, new
        {
            ok = true,
            items = new[]
            {
                new
                {
                    id = "rel_abc",
                    indicator = "bad.example",
                    indicator_type = "domain",
                    category = "malware",
                    severity = "high",
                    summary = "Known C2 beacon",
                    observed_utc = "2026-12-04T12:00:00Z",
                },
            },
        });

        using var http = new HttpClient(handler);
        using var client = new OpenDkgRelayClient(new Uri("https://relay.opendkg.org"), http);

        var findings = await client.GetFindingsAsync(25);

        Assert.True(findings.Ok);
        var item = Assert.Single(findings.Items);
        Assert.Equal("bad.example", item.Indicator);
        Assert.Equal("domain", item.IndicatorType);
        Assert.Equal("high", item.Severity);
        Assert.Equal("/v1/findings", handler.LastPath);
    }

    private sealed class StubHandler(HttpStatusCode status, object payload) : HttpMessageHandler
    {
        public string? LastPath { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastPath = request.RequestUri?.AbsolutePath;
            return Task.FromResult(new HttpResponseMessage(status)
            {
                Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json"),
            });
        }
    }
}
