// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Text;
using Ironshroud.Contracts.Blackbox;
using Ironshroud.Contracts.Dkg;
using Ironshroud.Presentation;
using Xunit;

namespace Ironshroud.Presentation.Tests;

public sealed class DkgContextAnnotatorTests
{
    private static readonly DateTimeOffset SnapshotTime =
        new(2026, 11, 14, 1, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Annotates_verified_community_unknown_and_local_false_positive_without_enforcing()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"ironshroud-dkg-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var fpPath = Path.Combine(tempDir, "fp.json");

        try
        {
            var threats = new[]
            {
                new BlackboxGraphThreat("c2.verified.example", "Verified C2", "ioc", "high", "", "verified"),
                new BlackboxGraphThreat("sighting.community.example", "Comm", "ioc", "medium", "", "community"),
            };

            var annotator = new DkgContextAnnotator(threats, SnapshotTime, fpPath);

            var verified = annotator.Annotate("c2.verified.example", SnapshotTime.AddMinutes(10));
            Assert.Equal(DkgContextTier.Verified, verified.Tier);
            Assert.Equal("Verified threat", verified.BadgeLabel);
            Assert.False(verified.EnforcesBlock);
            Assert.False(verified.IsStaleCache);

            var community = annotator.Annotate("sighting.community.example", SnapshotTime.AddMinutes(10));
            Assert.Equal(DkgContextTier.Community, community.Tier);
            Assert.Equal("Community sighting", community.BadgeLabel);
            Assert.Equal(1, community.DistinctReporters);
            Assert.False(community.EnforcesBlock);

            var unknown = annotator.Annotate("benign.unknown.example", SnapshotTime.AddHours(8));
            Assert.Equal(DkgContextTier.Unknown, unknown.Tier);
            Assert.Equal("Unknown", unknown.BadgeLabel);
            Assert.DoesNotContain("Clean", unknown.BadgeLabel, StringComparison.OrdinalIgnoreCase);
            Assert.True(unknown.IsStaleCache);
            Assert.False(unknown.EnforcesBlock);

            annotator.MarkLocalFalsePositive("sighting.community.example", "Internal lab endpoint");
            var reloaded = new DkgContextAnnotator(threats, SnapshotTime, fpPath);
            var fp = reloaded.Annotate("sighting.community.example", SnapshotTime.AddMinutes(5));
            Assert.Equal(DkgContextTier.LocalFalsePositive, fp.Tier);
            Assert.Equal("Marked false positive (local)", fp.BadgeLabel);
            Assert.Equal("Internal lab endpoint", fp.LocalNote);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void Batch_lookup_deduplicates_and_respects_bound()
    {
        var annotator = new DkgContextAnnotator(
            [new BlackboxGraphThreat("bad.example", "Bad", "ioc", "high", "", "verified")],
            SnapshotTime);

        var batch = annotator.AnnotateBatch(
            ["bad.example", "BAD.EXAMPLE", "one.example", "two.example"],
            maxBatch: 2,
            now: SnapshotTime);

        Assert.Equal(2, batch.Count);
        Assert.Equal(DkgContextTier.Verified, batch[0].Tier);
        Assert.Equal(DkgContextTier.Unknown, batch[1].Tier);
    }

    [Fact]
    public async Task QueryLiveContextAsync_PopulatesAssertionUriRespectsFpAndHandlesOffline()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"ironshroud-live-ctx-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var fpPath = Path.Combine(tempDir, "fp.json");

        try
        {
            var annotator = new DkgContextAnnotator(falsePositivesPath: fpPath);
            annotator.MarkLocalFalsePositive("ignored.example", "Operator override");

            using var handler = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """
                    {
                      "result": {
                        "results": {
                          "bindings": [
                            {
                              "subject": { "value": "urn:t1" },
                              "indicator": { "value": "beacon.example" },
                              "indicatorType": { "value": "domain" },
                              "category": { "value": "c2" },
                              "severity": { "value": "high" },
                              "summary": { "value": "Confirmed C2 beacon" },
                              "assertionUri": { "value": "urn:dkg:swm:1" },
                              "publisher": { "value": "did:dkg:node:1" }
                            },
                            {
                              "subject": { "value": "urn:t2" },
                              "indicator": { "value": "ignored.example" },
                              "indicatorType": { "value": "domain" },
                              "category": { "value": "noise" },
                              "severity": { "value": "low" },
                              "summary": { "value": "Benign" }
                            }
                          ]
                        }
                      }
                    }
                    """,
                    Encoding.UTF8,
                    "application/json"),
            });
            using var http = new HttpClient(handler);
            using var client = new DkgMemoryClient(new Uri("http://127.0.0.1:9200"), "tok", http);

            var result = await annotator.QueryLiveContextAsync(
                client,
                "ironshroud-cg",
                ["beacon.example", "ignored.example", "missing.example"]);

            Assert.Equal(2, result.Count);
            Assert.Equal(DkgContextTier.Community, result["beacon.example"].Tier);
            Assert.Equal("urn:dkg:swm:1", result["beacon.example"].KnowledgeAssetUal);
            Assert.Equal("did:dkg:node:1", result["beacon.example"].Publisher);
            Assert.False(result["beacon.example"].EnforcesBlock);
            Assert.Equal(DkgContextTier.LocalFalsePositive, result["ignored.example"].Tier);
            Assert.False(result.ContainsKey("missing.example"));

            using var failingHandler = new StubHandler(_ => throw new HttpRequestException("offline"));
            using var failingHttp = new HttpClient(failingHandler);
            using var failingClient = new DkgMemoryClient(new Uri("http://127.0.0.1:9200"), "tok", failingHttp);
            var offline = await annotator.QueryLiveContextAsync(failingClient, "ironshroud-cg", ["beacon.example"]);
            Assert.Empty(offline);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }
}
