// SPDX-License-Identifier: GPL-3.0-or-later
using Ironshroud.Contracts.Ipc;
using Ironshroud.Core.Enforcement;
using Ironshroud.Persistence;
using Ironshroud.Service;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Ironshroud.Service.Tests;

public sealed class CircuitBreakerAndCanaryTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        "ironshroud-cb-canary-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public void DenialBudgetTracker_trips_once_at_threshold_and_resets_after_window()
    {
        var tracker = new AgentDenialBudgetTracker(threshold: 3, window: TimeSpan.FromSeconds(30));
        var t0 = new DateTimeOffset(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);

        var r1 = tracker.RecordBlock("claude", "sess-1", t0);
        var r2 = tracker.RecordBlock("claude", "sess-1", t0.AddSeconds(5));
        var r3 = tracker.RecordBlock("claude", "sess-1", t0.AddSeconds(10));
        var r4 = tracker.RecordBlock("claude", "sess-1", t0.AddSeconds(12));

        Assert.False(r1.Tripped);
        Assert.False(r2.Tripped);
        Assert.True(r3.Tripped);
        Assert.True(r3.NewlyTripped);
        Assert.True(r4.Tripped);
        Assert.False(r4.NewlyTripped);

        // Separate session has its own independent budget.
        var otherSession = tracker.RecordBlock("claude", "sess-2", t0.AddSeconds(12));
        Assert.False(otherSession.Tripped);

        // After the 30s window expires, old blocks drop out and budget resets cleanly.
        var afterWindow = tracker.RecordBlock("claude", "sess-1", t0.AddSeconds(45));
        Assert.Equal(1, afterWindow.CountInWindow);
        Assert.False(afterWindow.Tripped);
    }

    [Fact]
    public async Task EnforcementController_invokes_circuit_breaker_when_denial_budget_is_exceeded()
    {
        Directory.CreateDirectory(_tempDir);
        var policyPath = Path.Combine(_tempDir, "enforcement-policy.json");
        var policyJson = """
            {
              "schema": "ironshroud.enforcement.policy.v1",
              "revision": 1,
              "enabled": true,
              "protectedResources": [
                {
                  "resourceId": "cred:ssh",
                  "scope": "C:/Users/alice/.ssh",
                  "kinds": ["readFile"]
                }
              ],
              "agents": [
                {
                  "agentId": "claude",
                  "mode": "protectSelectedOperations",
                  "rules": []
                }
              ]
            }
            """;
        File.WriteAllText(policyPath, policyJson);

        var controller = new EnforcementController(
            policyPath,
            provisionDefaultIfMissing: false,
            denialBudgetThreshold: 3,
            denialBudgetWindow: TimeSpan.FromSeconds(60));

        var tripCount = 0;
        DenialBudgetResult? lastTrip = null;
        controller.RegisterDenialBudgetHandler((budget, _) =>
        {
            tripCount++;
            lastTrip = budget;
            return Task.CompletedTask;
        });

        var t0 = new DateTimeOffset(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);
        for (var i = 1; i <= 4; i++)
        {
            var verdict = await controller.EvaluateAsync(
                new EnforcementEvaluateRequest
                {
                    RequestId = $"req-{i}",
                    AgentId = "claude",
                    SessionId = "run-99",
                    Kind = "readFile",
                    Target = @"C:\Users\alice\.ssh\id_rsa",
                    HostSupportsDeny = true,
                    GuardAvailable = true,
                    GuardBlock = true,
                    UtcTime = t0.AddSeconds(i),
                },
                "S-1-5-21-test",
                CancellationToken.None);

            Assert.Equal("block", verdict.Decision);
        }

        Assert.Equal(1, tripCount);
        Assert.NotNull(lastTrip);
        Assert.Equal("claude::run-99", lastTrip!.BucketKey);
        Assert.Equal(3, lastTrip.CountInWindow);
    }

    [Fact]
    public async Task OsBoundaryCanary_applies_verifies_probes_and_cleans_up_temporary_rule()
    {
        Directory.CreateDirectory(_tempDir);
        var store = new HistoryStore(Path.Combine(_tempDir, "canary-rules.db"));
        await store.InitializeAsync(CancellationToken.None);
        var adapter = new FakeFirewallPolicyAdapter();
        using var coordinator = new FirewallRuleCoordinator(
            adapter,
            store,
            NullLogger<FirewallRuleCoordinator>.Instance);

        var canary = new OsBoundaryCanary(
            coordinator,
            socketProbe: (_, _, _, _) => Task.FromResult<(bool, string?)>((true, "AccessDenied")),
            executablePathProvider: () => @"C:\Program Files\Ironshroud\Service\Ironshroud.Service.exe");

        var result = await canary.RunAsync("S-1-5-21-test", CancellationToken.None);

        Assert.True(result.Passed);
        Assert.True(result.RuleApplied);
        Assert.True(result.VerifiedInOs);
        Assert.True(result.SocketBlockedByOs);
        Assert.True(result.CleanedUp);
        Assert.Equal("AccessDenied", result.SocketError);
        var remaining = await adapter.ListOwnedRulesAsync(CancellationToken.None);
        Assert.Empty(remaining);
    }
}
