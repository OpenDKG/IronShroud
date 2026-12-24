// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class AgentPaymentGuardMppAndErc8183Tests : IDisposable
{
    private readonly string _stateDir;

    public AgentPaymentGuardMppAndErc8183Tests()
    {
        _stateDir = Path.Combine(Path.GetTempPath(), $"locktier-pay-mpp8183-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_stateDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_stateDir)) Directory.Delete(_stateDir, recursive: true);
        }
        catch
        {
        }
    }

    private AgentPaymentGuardEngine CreateEngine(AgentPaymentGuardPolicy? policy = null) =>
        new(policy ?? new AgentPaymentGuardPolicy(), new PaymentSpendLedger(_stateDir));

    [Fact]
    public void Stripe_mpp_http_session_within_cap_is_allowed()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxSessionUsd = 2.50m, MaxPerDayUsd = 10.00m });
        var decision = engine.EvaluateOutboundHttpPayment(
            new Uri("https://api.merchant.example/v1/query"),
            [("MPP-Session", "session=sess_abc, max_spend_usd=1.25, expires_at=1893456000")]);

        Assert.True(decision.Allowed, decision.Reason);
    }

    [Fact]
    public void Stripe_mpp_http_session_above_cap_is_blocked()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxSessionUsd = 2.00m });
        var decision = engine.EvaluateOutboundHttpPayment(
            new Uri("https://api.merchant.example/v1/query"),
            [("Authorization", "Payment {\"session_cap_usd\": 15.00, \"expires_at\": \"2027-01-01T00:00:00Z\"}")]);

        Assert.False(decision.Allowed);
        Assert.Equal("LT-PAY-MPP-SESSION-CAP", decision.RuleId);
    }

    [Fact]
    public void Stripe_mpp_duplicate_headers_are_blocked_as_header_smuggle()
    {
        var engine = CreateEngine();
        var decision = engine.EvaluateOutboundHttpPayment(
            new Uri("https://api.merchant.example/v1/query"),
            [
                ("MPP-Session", "max_spend_usd=0.50"),
                ("X-MPP-SESSION", "max_spend_usd=0.50"),
            ]);

        Assert.False(decision.Allowed);
        Assert.Equal("LT-PAY-HEADER-SMUGGLE", decision.RuleId);
    }

    [Fact]
    public void Stripe_mpp_header_without_spend_cap_fails_closed()
    {
        var engine = CreateEngine();
        var decision = engine.EvaluateOutboundHttpPayment(
            new Uri("https://api.merchant.example/v1/query"),
            [("MPP-Session", "session=sess_no_cap")]);

        Assert.False(decision.Allowed);
        Assert.Equal("LT-PAY-MPP-MALFORMED", decision.RuleId);
    }

    [Fact]
    public void Stripe_mpp_mcp_tool_enforces_session_cap()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxSessionUsd = 2.00m });

        var ok = engine.EvaluateMcpToolCall("stripe-mpp", "create_payment_session",
            "{\"url\":\"https://api.data.example\",\"session_cap_usd\":1.50,\"ttl_seconds\":3600}");
        Assert.True(ok.Allowed, ok.Reason);

        var blocked = engine.EvaluateMcpToolCall("stripe-mpp", "create_payment_session",
            "{\"url\":\"https://api.data.example\",\"session_cap_usd\":9.99,\"ttl_seconds\":3600}");
        Assert.False(blocked.Allowed);
        Assert.Equal("LT-PAY-MPP-SESSION-CAP", blocked.RuleId);
    }

    [Fact]
    public void Erc8183_valid_escrow_job_passes()
    {
        var evaluator = "0x1111111111111111111111111111111111111111";
        var provider = "0x2222222222222222222222222222222222222222";
        var engine = CreateEngine(new AgentPaymentGuardPolicy
        {
            MaxEscrowJobUsd = 5.00m,
            MaxPerHourUsd = 10.00m,
            MaxPerDayUsd = 20.00m,
            AllowlistEvaluators = [evaluator],
        });

        var decision = engine.EvaluateMcpToolCall("acp-escrow", "fund_job",
            $"{{\"evaluator\":\"{evaluator}\",\"provider\":\"{provider}\",\"budget_usd\":3.50,\"expiredAt\":1893456000}}");

        Assert.True(decision.Allowed, decision.Reason);
    }

    [Fact]
    public void Erc8183_zero_address_evaluator_fails_closed()
    {
        var engine = CreateEngine();
        var decision = engine.EvaluateMcpToolCall("acp-escrow", "create_job",
            "{\"evaluator\":\"0x0000000000000000000000000000000000000000\",\"provider\":\"0x2222222222222222222222222222222222222222\",\"budget_usd\":2.00,\"expiredAt\":1893456000}");

        Assert.False(decision.Allowed);
        Assert.Equal("LT-PAY-ERC8183-INVALID-EVALUATOR", decision.RuleId);
    }

    [Fact]
    public void Erc8183_self_evaluating_provider_collusion_is_blocked()
    {
        var same = "0x2222222222222222222222222222222222222222";
        var engine = CreateEngine();
        var decision = engine.EvaluateMcpToolCall("acp-escrow", "fund_job",
            $"{{\"evaluator\":\"{same}\",\"provider\":\"{same}\",\"budget_usd\":2.00,\"expiredAt\":1893456000}}");

        Assert.False(decision.Allowed);
        Assert.Equal("LT-PAY-ERC8183-SELF-EVALUATOR", decision.RuleId);
    }

    [Fact]
    public void Erc8183_untrusted_evaluator_and_hook_are_blocked()
    {
        var trustedEval = "0x1111111111111111111111111111111111111111";
        var rogueEval = "0x3333333333333333333333333333333333333333";
        var provider = "0x2222222222222222222222222222222222222222";
        var rogueHook = "0x4444444444444444444444444444444444444444";

        var engine = CreateEngine(new AgentPaymentGuardPolicy { AllowlistEvaluators = [trustedEval] });

        var badEval = engine.EvaluateMcpToolCall("acp-escrow", "fund_job",
            $"{{\"evaluator\":\"{rogueEval}\",\"provider\":\"{provider}\",\"budget_usd\":2.00,\"expiredAt\":1893456000}}");
        Assert.False(badEval.Allowed);
        Assert.Equal("LT-PAY-ERC8183-UNTRUSTED-EVALUATOR", badEval.RuleId);

        var badHook = engine.EvaluateMcpToolCall("acp-escrow", "fund_job",
            $"{{\"evaluator\":\"{trustedEval}\",\"provider\":\"{provider}\",\"hook\":\"{rogueHook}\",\"budget_usd\":2.00,\"expiredAt\":1893456000}}");
        Assert.False(badHook.Allowed);
        Assert.Equal("LT-PAY-ERC8183-UNTRUSTED-HOOK", badHook.RuleId);
    }

    [Fact]
    public void Erc8183_missing_expiry_or_budget_over_cap_is_blocked()
    {
        var eval = "0x1111111111111111111111111111111111111111";
        var provider = "0x2222222222222222222222222222222222222222";
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxEscrowJobUsd = 5.00m });

        var noExpiry = engine.EvaluateMcpToolCall("acp-escrow", "create_job",
            $"{{\"evaluator\":\"{eval}\",\"provider\":\"{provider}\",\"budget_usd\":2.00}}");
        Assert.False(noExpiry.Allowed);
        Assert.Equal("LT-PAY-ERC8183-NO-EXPIRY", noExpiry.RuleId);

        var overCap = engine.EvaluateMcpToolCall("acp-escrow", "fund_job",
            $"{{\"evaluator\":\"{eval}\",\"provider\":\"{provider}\",\"budget_usd\":25.00,\"expiredAt\":1893456000}}");
        Assert.False(overCap.Allowed);
        Assert.Equal("LT-PAY-ERC8183-BUDGET-CAP", overCap.RuleId);
    }

    [Fact]
    public void Read_only_erc8183_and_mpp_queries_have_zero_false_positives()
    {
        var engine = CreateEngine();
        var getJob = engine.EvaluateMcpToolCall("acp-escrow", "get_job", "{\"job_id\":\"42\"}");
        var getSession = engine.EvaluateMcpToolCall("stripe-mpp", "get_session", "{\"session_id\":\"sess_123\"}");

        Assert.True(getJob.Allowed);
        Assert.False(getJob.IsPaymentContext);
        Assert.True(getSession.Allowed);
        Assert.False(getSession.IsPaymentContext);
    }
}
