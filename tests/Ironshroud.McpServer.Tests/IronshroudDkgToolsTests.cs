// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Ironshroud.Contracts.Dkg;
using Xunit;

namespace Ironshroud.McpServer.Tests;

public sealed class IronshroudDkgToolsTests
{
    private sealed class StubHandler(Func<HttpRequestMessage, string?, HttpResponseMessage> responder)
        : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Requests.Add(request);
            var body = request.Content is not null
                ? await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false)
                : null;
            return responder(request, body);
        }
    }

    private static HttpResponseMessage JsonResponse(HttpStatusCode code, string json) =>
        new(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    [Fact]
    public async Task GetDkgStatus_ReturnsUnavailableCleanlyWhenNoNodeExists()
    {
        var originalFactory = DkgMemoryTools.ServiceFactory;
        var originalAudit = McpAuditLog.AuditPathResolver;
        try
        {
            McpAuditLog.AuditPathResolver = static () => null;
            DkgMemoryTools.ServiceFactory = static () => new DkgMemoryToolService(static () => null);

            var json = await DkgMemoryTools.GetDkgStatus();
            using var doc = JsonDocument.Parse(json);

            Assert.Equal("1", doc.RootElement.GetProperty("schemaVersion").GetString());
            Assert.Equal("UNAVAILABLE", doc.RootElement.GetProperty("status").GetString());
        }
        finally
        {
            DkgMemoryTools.ServiceFactory = originalFactory;
            McpAuditLog.AuditPathResolver = originalAudit;
        }
    }

    [Fact]
    public async Task DkgTools_SupportStatusRecordShareAndQueryRoundTrip()
    {
        var originalFactory = DkgMemoryTools.ServiceFactory;
        var originalAudit = McpAuditLog.AuditPathResolver;
        var tempAudit = Path.Combine(Path.GetTempPath(), $"ironshroud-mcp-dkg-{Guid.NewGuid():N}.jsonl");

        using var handler = new StubHandler((req, _) =>
        {
            return req.RequestUri!.AbsolutePath switch
            {
                "/api/agent/identity" => JsonResponse(HttpStatusCode.OK, """{"agentAddress":"0xagent","agentDid":"did:dkg:agent:1"}"""),
                "/api/context-graph/list" => JsonResponse(HttpStatusCode.OK, """[{"id":"ironshroud-cg","name":"Ironshroud CG","accessPolicy":1}]"""),
                "/api/context-graph/exists" => JsonResponse(HttpStatusCode.OK, """{"exists":true}"""),
                "/api/knowledge-assets" => JsonResponse(HttpStatusCode.Created, """{"created":true}"""),
                "/api/knowledge-assets/threat-1/wm/finalize" => JsonResponse(HttpStatusCode.OK, """{"assertionUri":"urn:dkg:wm:1","merkleRoot":"0xroot"}"""),
                "/api/knowledge-assets/threat-1/swm/share" => JsonResponse(HttpStatusCode.OK, """{"swmShared":true,"promotedCount":8,"sealed":true,"publishReady":true,"shareOperationId":"share-1"}"""),
                "/api/query" => JsonResponse(HttpStatusCode.OK, """{"result":{"results":{"bindings":[{"subject":{"value":"urn:1"},"indicator":{"value":"evil.example"},"indicatorType":{"value":"domain"},"category":{"value":"c2"},"severity":{"value":"high"},"summary":{"value":"Detected outbound beacon"}}]}}}"""),
                _ => JsonResponse(HttpStatusCode.NotFound, "{}"),
            };
        });
        using var http = new HttpClient(handler);

        try
        {
            McpAuditLog.AuditPathResolver = () => tempAudit;
            DkgMemoryTools.ServiceFactory = () => new DkgMemoryToolService(() =>
                new DkgMemoryClient(new Uri("http://127.0.0.1:9200"), "tok", http));

            using var statusDoc = JsonDocument.Parse(await DkgMemoryTools.GetDkgStatus());
            Assert.Equal("OK", statusDoc.RootElement.GetProperty("status").GetString());
            Assert.Equal(1, statusDoc.RootElement.GetProperty("contextGraphCount").GetInt32());

            using var wmDoc = JsonDocument.Parse(await DkgMemoryTools.RecordThreatMemoryWm(
                "ironshroud-cg",
                "threat-1",
                "evil.example",
                "c2",
                "Detected beacon from C:\\Users\\alice\\run.ps1",
                "domain",
                "high",
                "blocked"));
            Assert.Equal("OK", wmDoc.RootElement.GetProperty("status").GetString());
            Assert.Equal("urn:dkg:wm:1", wmDoc.RootElement.GetProperty("assertionUri").GetString());

            using var swmDoc = JsonDocument.Parse(await DkgMemoryTools.ShareThreatMemorySwm("ironshroud-cg", "threat-1"));
            Assert.Equal("OK", swmDoc.RootElement.GetProperty("status").GetString());
            Assert.True(swmDoc.RootElement.GetProperty("swmShared").GetBoolean());

            using var queryDoc = JsonDocument.Parse(await DkgMemoryTools.QueryThreatMemory("ironshroud-cg", "evil"));
            Assert.Equal("OK", queryDoc.RootElement.GetProperty("status").GetString());
            Assert.Equal(1, queryDoc.RootElement.GetProperty("matchCount").GetInt32());
            Assert.False(queryDoc.RootElement.GetProperty("enforcesBlock").GetBoolean());

            using var invalidDoc = JsonDocument.Parse(await DkgMemoryTools.QueryThreatMemory(" ", null));
            Assert.Equal("INVALID_INPUT", invalidDoc.RootElement.GetProperty("status").GetString());

            Assert.True(File.Exists(tempAudit));
        }
        finally
        {
            DkgMemoryTools.ServiceFactory = originalFactory;
            McpAuditLog.AuditPathResolver = originalAudit;
            if (File.Exists(tempAudit))
            {
                File.Delete(tempAudit);
            }
        }
    }
}
