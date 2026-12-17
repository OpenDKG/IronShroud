// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Globalization;
using System.IO;
using System.Threading.Tasks;
using Ironshroud.Contracts.Blackbox;
using Ironshroud.Contracts.Dkg;
using Xunit;

namespace Ironshroud.Presentation.Tests;

/// <summary>
/// Live integration test against a running local OriginTrail DKG v10 Edge Node.
/// Opt-in via <c>IRONSHROUD_DKG_LIVE_TEST=1</c> (returns cleanly in offline CI).
/// Exercises Working Memory write/finalize, quad readback, Shared Working Memory share,
/// and scoped SPARQL query without performing any on-chain Verifiable Memory writes.
/// </summary>
public sealed class DkgMemoryLiveIntegrationTests
{
    [Fact]
    public async Task EndToEnd_WmWrite_SwmShare_And_ScopedQuery_AgainstLocalDkgNode()
    {
        if (!string.Equals(Environment.GetEnvironmentVariable("IRONSHROUD_DKG_LIVE_TEST"), "1", StringComparison.Ordinal))
        {
            return;
        }

        var dkgHome = ResolveDkgHome();
        Assert.False(string.IsNullOrWhiteSpace(dkgHome), "Could not locate local DKG home. Set IRONSHROUD_DKG_HOME or start DKG.");

        using var client = new DkgMemoryClient(dkgHome!);
        var identity = await client.GetIdentityAsync();
        Assert.True(identity.Verified, $"DKG identity verification failed: {identity.Detail}");

        const string contextGraphId = "ironshroud-live-test-cg";
        var cgReady = await client.EnsureContextGraphAsync(
            contextGraphId,
            "Ironshroud Live Integration Test",
            "Integration test context graph for WM and SWM round-trip");
        Assert.True(cgReady, "Failed to ensure local Context Graph exists.");

        var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmssfff", CultureInfo.InvariantCulture);
        var assetName = $"ironshroud-live-{stamp}";
        var indicator = $"live-{stamp}.ironshroud-test.invalid";

        var finding = new DkgThreatFinding(
            FindingId: assetName,
            Indicator: indicator,
            IndicatorType: "domain",
            Category: "integration-smoke",
            Severity: "medium",
            Summary: "Live DKG v10 WM and SWM integration verification finding",
            ObservedUtc: DateTimeOffset.UtcNow,
            SourceComponent: "DkgMemoryLiveIntegrationTests",
            ActionTaken: "advised");

        var writeResult = await client.WriteFindingToWorkingMemoryAsync(contextGraphId, assetName, finding, finalize: true);
        Assert.True(writeResult.Success, $"WM write/finalize failed: {writeResult.Detail}");
        Assert.True(writeResult.Finalized);

        var quads = await client.ReadWorkingMemoryQuadsAsync(contextGraphId, assetName);
        Assert.NotEmpty(quads);

        var shareResult = await client.ShareFindingToSharedWorkingMemoryAsync(contextGraphId, assetName);
        Assert.True(shareResult.Success, $"SWM share failed: {shareResult.Detail}");
        Assert.True(shareResult.SwmShared);

        var queryResult = await client.QueryThreatMemoryAsync(
            contextGraphId,
            indicatorFilter: indicator,
            view: DkgMemoryClient.SharedWorkingMemoryView);
        Assert.True(queryResult.Success, $"SWM query failed: {queryResult.Detail}");
        Assert.Contains(queryResult.Matches, match =>
            string.Equals(match.Indicator, indicator, StringComparison.OrdinalIgnoreCase));
    }

    private static string? ResolveDkgHome()
    {
        foreach (var envName in new[] { "IRONSHROUD_DKG_HOME", "DKG_HOME" })
        {
            var value = Environment.GetEnvironmentVariable(envName);
            if (!string.IsNullOrWhiteSpace(value) && Directory.Exists(value.Trim()))
            {
                return value.Trim();
            }
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            var resolved = DkgHomeResolver.ResolveEffective(
                localAppData,
                static path => File.Exists(path) ? File.ReadAllText(path) : null,
                Directory.Exists);
            if (Directory.Exists(resolved))
            {
                return resolved;
            }
        }

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var dotDkg = string.IsNullOrWhiteSpace(home) ? null : Path.Combine(home, ".dkg");
        return dotDkg is not null && Directory.Exists(dotDkg) ? dotDkg : null;
    }
}
