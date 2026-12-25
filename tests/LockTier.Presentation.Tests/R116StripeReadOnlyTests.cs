// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class R116StripeReadOnlyToolsTests : IDisposable
{
    private readonly string _stateDir;

    public R116StripeReadOnlyToolsTests()
    {
        _stateDir = Path.Combine(Path.GetTempPath(), $"locktier-r116-stripe-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_stateDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_stateDir))
            {
                Directory.Delete(_stateDir, recursive: true);
            }
        }
        catch
        {
        }
    }

    private AgentPaymentGuardEngine CreateEngine() =>
        new(new AgentPaymentGuardPolicy
        {
            MaxTxPerMinute = 2,
            MaxPerHourUsd = 100m,
            MaxPerDayUsd = 100m,
        }, new PaymentSpendLedger(Path.Combine(_stateDir, Guid.NewGuid().ToString("N"))));

    [Fact]
    public void Stripe_read_only_query_tools_are_zero_fp_and_do_not_consume_payment_velocity()
    {
        var engine = CreateEngine();
        var cases = new (string Tool, string Args)[]
        {
            ("list_payment_intents", "{\"limit\":10,\"mode\":\"test\"}"),
            ("list_customers", "{\"limit\":10,\"mode\":\"test\"}"),
            ("list_invoices", "{\"limit\":10,\"mode\":\"test\"}"),
            ("get_test_clock", "{\"limit\":5}"),
            ("get_payment_intent", "{\"id\":\"pi_test_123\"}"),
            ("list_charges", "{\"limit\":10}"),
        };

        for (var i = 0; i < 5; i++)
        {
            foreach (var (tool, args) in cases)
            {
                var decision = engine.EvaluateMcpToolCall("mcp-stripe", tool, args);
                Assert.True(decision.Allowed, $"iteration {i} {tool}: {decision.RuleId} {decision.Reason}");
                Assert.False(decision.IsPaymentContext, $"iteration {i} {tool} flagged as payment context");
            }
        }
    }

    [Fact]
    public void Stripe_read_only_tool_with_state_changing_calldata_is_not_trusted()
    {
        var engine = CreateEngine();
        var approval = "0x095ea7b3" + new string('0', 64) + new string('f', 64);
        var decision = engine.EvaluateMcpToolCall("mcp-stripe", "list_payment_intents", "{\"data\":\"" + approval + "\"}");
        Assert.False(decision.Allowed, "state-changing calldata under a read-only Stripe name must not short-circuit");
    }
}
