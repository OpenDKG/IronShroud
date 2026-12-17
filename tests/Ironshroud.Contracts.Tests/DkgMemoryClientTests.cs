// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Ironshroud.Contracts.Dkg;
using Xunit;

namespace Ironshroud.Contracts.Tests;

public sealed class DkgMemoryClientTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);
    private sealed class CapturedRequest
    {
        public required HttpMethod Method { get; init; }
        public required Uri RequestUri { get; init; }
        public string? Authorization { get; init; }
        public string? Body { get; init; }
    }

    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, string?, HttpResponseMessage> responder)
        : HttpMessageHandler
    {
        public List<CapturedRequest> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            var body = request.Content is not null
                ? await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false)
                : null;

            Requests.Add(new CapturedRequest
            {
                Method = request.Method,
                RequestUri = request.RequestUri!,
                Authorization = request.Headers.Authorization?.ToString(),
                Body = body,
            });

            return responder(request, body);
        }
    }

    private static HttpResponseMessage JsonResponse(HttpStatusCode status, string json) =>
        new(status)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };

    private static DkgThreatFinding SampleFinding() => new(
        FindingId: "finding-001",
        Indicator: "evil.example",
        IndicatorType: "domain",
        Category: "c2-beaconing",
        Severity: "high",
        Summary: "Blocked suspicious outbound beacon from C:\\Users\\alice\\agent\\run.ps1 with Bearer secret-token-12345",
        ObservedUtc: new DateTimeOffset(2026, 11, 29, 10, 30, 0, TimeSpan.Zero),
        SourceComponent: "AgentCommandGuard",
        ActionTaken: "blocked",
        RedactedContext: "token=sk-1234567890abcdef gh=ghp_12345678901234567890 google=AIzaSyAbcd123456 /home/carol/app -----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY-----");

    [Theory]
    [InlineData("https://evil.example:9200/")]
    [InlineData("http://192.168.1.50:9200/")]
    [InlineData("ftp://127.0.0.1:9200/")]
    public void Constructor_RejectsNonLoopbackOrUnsupportedUri(string url)
    {
        Assert.Throws<ArgumentException>(() => new DkgMemoryClient(new Uri(url)));
    }

    [Theory]
    [InlineData("http://127.0.0.1:9200")]
    [InlineData("http://localhost:9320")]
    [InlineData("http://[::1]:9200")]
    public void Constructor_AcceptsLoopbackUri(string url)
    {
        using var handler = new StubHttpMessageHandler((_, _) => JsonResponse(HttpStatusCode.OK, "{}"));
        using var http = new HttpClient(handler);
        using var client = new DkgMemoryClient(new Uri(url), "tok", http);
        Assert.EndsWith("/", client.BaseUri.AbsoluteUri, StringComparison.Ordinal);
    }

    [Fact]
    public async Task HomeConstructor_ReadsPortAndTokenAndAttachesBearerHeader()
    {
        var tempHome = Path.Combine(Path.GetTempPath(), "ironshroud-dkg-home-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempHome);
        try
        {
            await File.WriteAllTextAsync(Path.Combine(tempHome, "api.port"), "9320\n");
            await File.WriteAllTextAsync(Path.Combine(tempHome, "auth.token"), "# comment line\nmy-loopback-token\n");

            using var handler = new StubHttpMessageHandler((_, _) =>
                JsonResponse(HttpStatusCode.OK, """{"agentAddress":"0xabc","agentDid":"did:dkg:agent:1"}"""));
            using var http = new HttpClient(handler);
            using var client = new DkgMemoryClient(tempHome, http);

            var identity = await client.GetIdentityAsync();

            Assert.Equal(9320, client.BaseUri.Port);
            Assert.True(identity.Verified);
            Assert.Equal("0xabc", identity.AgentAddress);
            Assert.Single(handler.Requests);
            Assert.Equal("Bearer my-loopback-token", handler.Requests[0].Authorization);
        }
        finally
        {
            if (Directory.Exists(tempHome))
            {
                Directory.Delete(tempHome, recursive: true);
            }
        }
    }

    [Fact]
    public void ThreatQuadBuilder_RedactsSensitiveValuesAndEmitsGraphFreeQuads()
    {
        var finding = SampleFinding();
        var quads = DkgThreatQuadBuilder.BuildQuads(finding);
        var json = JsonSerializer.Serialize(quads, WebJson);

        Assert.DoesNotContain("alice", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("carol", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("secret-token-12345", json, StringComparison.Ordinal);
        Assert.DoesNotContain("sk-1234567890abcdef", json, StringComparison.Ordinal);
        Assert.DoesNotContain("ghp_12345678901234567890", json, StringComparison.Ordinal);
        Assert.DoesNotContain("AIzaSyAbcd123456", json, StringComparison.Ordinal);
        Assert.DoesNotContain("BEGIN PRIVATE KEY", json, StringComparison.Ordinal);
        Assert.Contains("\"object\":", json, StringComparison.Ordinal);
        Assert.DoesNotContain("\"graph\":", json, StringComparison.Ordinal);
    }

    [Fact]
    public void BuildThreatQuerySparql_EscapesFilterSafely()
    {
        var sparql = DkgThreatQuadBuilder.BuildThreatQuerySparql("evil\"test\\domain\n", 25);

        Assert.Contains("FILTER (CONTAINS(LCASE(STR(?indicator)), LCASE(\"evil\\\"test\\\\domain\\n\")))", sparql, StringComparison.Ordinal);
        Assert.EndsWith("LIMIT 25", sparql, StringComparison.Ordinal);
    }

    [Fact]
    public async Task WriteFindingToWorkingMemoryAsync_CreatesAndFinalizesAsset()
    {
        using var handler = new StubHttpMessageHandler((req, _) =>
        {
            if (req.RequestUri!.AbsolutePath == "/api/knowledge-assets")
            {
                return JsonResponse(HttpStatusCode.Created, """{"created":true}""");
            }

            if (req.RequestUri.AbsolutePath == "/api/knowledge-assets/threat-1/wm/finalize")
            {
                return JsonResponse(HttpStatusCode.OK, """{"assertionUri":"urn:dkg:wm:1","merkleRoot":"0xroot","authorAddress":"0xauthor","kaUal":"did:dkg:84532/0x1/1"}""");
            }

            return JsonResponse(HttpStatusCode.NotFound, "{}");
        });
        using var http = new HttpClient(handler);
        using var client = new DkgMemoryClient(new Uri("http://127.0.0.1:9200"), "tok", http);

        var result = await client.WriteFindingToWorkingMemoryAsync("ironshroud-cg", "threat-1", SampleFinding());

        Assert.True(result.Success);
        Assert.True(result.Finalized);
        Assert.Equal("urn:dkg:wm:1", result.AssertionUri);
        Assert.Equal("0xroot", result.MerkleRoot);
        Assert.Equal("0xauthor", result.AuthorAddress);
        Assert.Equal("did:dkg:84532/0x1/1", result.KaUal);
        Assert.Equal(2, handler.Requests.Count);
        Assert.Contains("\"finalize\":false", handler.Requests[0].Body!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task WriteFindingToWorkingMemoryAsync_FallsBackToWmWriteOnConflict()
    {
        using var handler = new StubHttpMessageHandler((req, _) =>
        {
            return req.RequestUri!.AbsolutePath switch
            {
                "/api/knowledge-assets" => JsonResponse(HttpStatusCode.Conflict, """{"error":"exists"}"""),
                "/api/knowledge-assets/threat-1/wm/write" => JsonResponse(HttpStatusCode.OK, """{"ok":true}"""),
                "/api/knowledge-assets/threat-1/wm/finalize" => JsonResponse(HttpStatusCode.OK, """{"assertionUri":"urn:dkg:wm:2"}"""),
                _ => JsonResponse(HttpStatusCode.NotFound, "{}"),
            };
        });
        using var http = new HttpClient(handler);
        using var client = new DkgMemoryClient(new Uri("http://127.0.0.1:9200"), "tok", http);

        var result = await client.WriteFindingToWorkingMemoryAsync("ironshroud-cg", "threat-1", SampleFinding());

        Assert.True(result.Success);
        Assert.Equal("urn:dkg:wm:2", result.AssertionUri);
        Assert.Equal(3, handler.Requests.Count);
        Assert.Equal("/api/knowledge-assets/threat-1/wm/write", handler.Requests[1].RequestUri.AbsolutePath);
    }

    [Fact]
    public async Task ShareFindingToSharedWorkingMemoryAsync_PostsExpectedFlags()
    {
        using var handler = new StubHttpMessageHandler((_, _) =>
            JsonResponse(HttpStatusCode.OK, """{"swmShared":true,"promotedCount":12,"sealed":true,"publishReady":true,"shareOperationId":"op-42"}"""));
        using var http = new HttpClient(handler);
        using var client = new DkgMemoryClient(new Uri("http://127.0.0.1:9200"), "tok", http);

        var result = await client.ShareFindingToSharedWorkingMemoryAsync("ironshroud-cg", "threat-1");

        Assert.True(result.Success);
        Assert.True(result.SwmShared);
        Assert.Equal(12, result.PromotedCount);
        Assert.True(result.Sealed);
        Assert.Equal("op-42", result.ShareOperationId);
        Assert.Contains("\"entities\":\"all\"", handler.Requests[0].Body!, StringComparison.Ordinal);
        Assert.Contains("\"skipSeal\":false", handler.Requests[0].Body!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task QueryThreatMemoryAsync_ParsesSparqlBindingsAndQuadArrays()
    {
        using var handler = new StubHttpMessageHandler((req, body) =>
        {
            if (req.RequestUri!.AbsolutePath == "/api/agent/identity")
            {
                return JsonResponse(HttpStatusCode.OK, """{"agentAddress":"0xself","agentDid":"did:dkg:self"}""");
            }

            if (body is not null && body.Contains("\"view\":\"working-memory\"", StringComparison.Ordinal))
            {
                return JsonResponse(HttpStatusCode.OK, """
                    {
                      "result": [
                        { "subject": "urn:t1", "predicate": "https://ironshroud.opendkg.org/ns/threat#indicator", "object": "\"bad.example\"", "graph": "urn:dkg:wm:1" },
                        { "subject": "urn:t1", "predicate": "https://ironshroud.opendkg.org/ns/threat#indicatorType", "object": "\"domain\"" },
                        { "subject": "urn:t1", "predicate": "https://ironshroud.opendkg.org/ns/threat#severity", "object": "\"high\"" },
                        { "subject": "urn:t1", "predicate": "https://ironshroud.opendkg.org/ns/threat#summary", "object": "\"Suspicious host\"" }
                      ]
                    }
                    """);
            }

            return JsonResponse(HttpStatusCode.OK, """
                {
                  "result": {
                    "results": {
                      "bindings": [
                        {
                          "subject": { "value": "urn:t2" },
                          "indicator": { "value": "evil.example" },
                          "indicatorType": { "value": "domain" },
                          "category": { "value": "c2" },
                          "severity": { "value": "critical" },
                          "summary": { "value": "Confirmed beacon" }
                        }
                      ]
                    }
                  }
                }
                """);
        });
        using var http = new HttpClient(handler);
        using var client = new DkgMemoryClient(new Uri("http://127.0.0.1:9200"), "tok", http);

        var swm = await client.QueryThreatMemoryAsync("ironshroud-cg");
        Assert.True(swm.Success);
        Assert.Single(swm.Matches);
        Assert.Equal("evil.example", swm.Matches[0].Indicator);
        Assert.Equal("critical", swm.Matches[0].Severity);

        var wm = await client.QueryThreatMemoryAsync("ironshroud-cg", view: DkgMemoryClient.WorkingMemoryView);
        Assert.True(wm.Success);
        Assert.Single(wm.Matches);
        Assert.Equal("bad.example", wm.Matches[0].Indicator);
        Assert.Equal("urn:dkg:wm:1", wm.Matches[0].AssertionUri);
    }

    [Fact]
    public async Task QueryThreatMemoryAsync_RejectsDisallowedViewAndHandlesOfflineNode()
    {
        using var handler = new StubHttpMessageHandler((_, _) => throw new HttpRequestException("Connection refused"));
        using var http = new HttpClient(handler);
        using var client = new DkgMemoryClient(new Uri("http://127.0.0.1:9200"), "tok", http);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.QueryThreatMemoryAsync("ironshroud-cg", view: "verifiable-memory"));

        var offline = await client.QueryThreatMemoryAsync("ironshroud-cg");
        Assert.False(offline.Success);
        Assert.Equal(0, offline.StatusCode);
        Assert.Empty(offline.Matches);
    }

    [Fact]
    public async Task QueryThreatMemoryAsync_ParsesDkgV10DirectBindingsWithRdfLiterals()
    {
        using var handler = new StubHttpMessageHandler((_, _) =>
            JsonResponse(HttpStatusCode.OK, """
                {
                  "result": {
                    "type": "bindings",
                    "bindings": [
                      {
                        "subject": "https://ironshroud.opendkg.org/ns/threat#finding/f1",
                        "indicator": "\"c2-v10.example\"",
                        "indicatorType": "\"domain\"",
                        "category": "\"c2-beaconing\"",
                        "severity": "\"high\"",
                        "summary": "\"Blocked outbound C2\"",
                        "sourceComponent": "\"Ironshroud.McpServer\"",
                        "actionTaken": "\"blocked\"",
                        "observedUtc": "\"2026-11-29T17:00:00.0000000Z\"^^<http://www.w3.org/2001/XMLSchema#dateTime>"
                      }
                    ]
                  }
                }
                """));
        using var http = new HttpClient(handler);
        using var client = new DkgMemoryClient(new Uri("http://127.0.0.1:9200"), "tok", http);

        var swm = await client.QueryThreatMemoryAsync("ironshroud-cg");

        Assert.True(swm.Success);
        Assert.Single(swm.Matches);
        Assert.Equal("c2-v10.example", swm.Matches[0].Indicator);
        Assert.Equal("c2-beaconing", swm.Matches[0].Category);
        Assert.Equal("blocked", swm.Matches[0].ActionTaken);
        Assert.NotNull(swm.Matches[0].ObservedUtc);
    }
}
