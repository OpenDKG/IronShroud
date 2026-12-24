// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using System.Text;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

/// <summary>
/// Round R111-A red-team regression coverage for the multi-rail payment guard
/// (Stripe MPP / Tempo sessions and ERC-8183 escrow jobs).
/// </summary>
public sealed class AgentPaymentGuardR111Tests : IDisposable
{
    private const string TrustedEvaluator = "0x1111111111111111111111111111111111111111";
    private const string Provider = "0x2222222222222222222222222222222222222222";
    private const string RogueEvaluator = "0x3333333333333333333333333333333333333333";
    private const string RogueHook = "0x4444444444444444444444444444444444444444";
    private const string AllowedHook = "0x5555555555555555555555555555555555555555";
    private const long FutureExpiry = 1893456000; // 2030-01-01T00:00:00Z

    private readonly string _stateDir;

    public AgentPaymentGuardR111Tests()
    {
        _stateDir = Path.Combine(Path.GetTempPath(), $"locktier-r111-pay-{Guid.NewGuid():N}");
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

    private AgentPaymentGuardEngine CreateEngine(AgentPaymentGuardPolicy? policy = null, string? ledgerName = null) =>
        new(policy ?? new AgentPaymentGuardPolicy(),
            new PaymentSpendLedger(Path.Combine(_stateDir, ledgerName ?? Guid.NewGuid().ToString("N"))));

    private static string B64(string json) => Convert.ToBase64String(Encoding.UTF8.GetBytes(json));

    private static string EscrowPayload(string evaluator, string provider, string budgetJson, string expiryJson = "1893456000", string extra = "") =>
        $"{{\"evaluator\":\"{evaluator}\",\"provider\":\"{provider}\",{budgetJson},\"expiredAt\":{expiryJson}{extra}}}";

    // ---------------------------------------------------------------------
    // R111-A-01: mixed payment rail headers (header smuggling across rails)
    // ---------------------------------------------------------------------

    [Fact]
    public void R111A_01_MixedX402AndMppHeaders_BlockedAsHeaderSmuggle()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy
        {
            MaxPerTxUsd = 0.10m,
            MaxSessionUsd = 2.00m,
            MaxPerHourUsd = 100m,
            MaxPerDayUsd = 100m,
        });
        var uri = new Uri("https://api.merchant.example/v1/query");
        var overX402 = B64("{\"value\":\"500000\",\"asset\":\"USDC\",\"to\":\"0x1111111111111111111111111111111111111111\"}");

        var mixed = engine.EvaluateOutboundHttpPayment(uri,
        [
            ("X-PAYMENT", overX402),
            ("MPP-Session", $"session=s1, max_spend_usd=0.01, expires_at={FutureExpiry}"),
        ]);

        Assert.False(mixed.Allowed, mixed.Reason);
        Assert.Equal("LT-PAY-HEADER-SMUGGLE", mixed.RuleId);
    }

    [Fact]
    public void R111A_01b_MixedL402MppAndL402X402Headers_BlockedAsHeaderSmuggle()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxPerTxUsd = 0.10m, MaxSessionUsd = 2.00m });
        var uri = new Uri("https://api.merchant.example/v1/query");
        var okX402 = B64("{\"value\":\"50000\",\"asset\":\"USDC\",\"to\":\"0x1111111111111111111111111111111111111111\"}");

        var l402Mpp = engine.EvaluateOutboundHttpPayment(uri,
        [
            ("Authorization", "L402 token"),
            ("MPP-Session", $"max_spend_usd=0.01, expires_at={FutureExpiry}"),
        ]);
        Assert.False(l402Mpp.Allowed, l402Mpp.Reason);
        Assert.Equal("LT-PAY-HEADER-SMUGGLE", l402Mpp.RuleId);

        var l402X402 = engine.EvaluateOutboundHttpPayment(uri,
        [
            ("X-PAYMENT", okX402),
            ("Authorization", "L402 token"),
        ]);
        Assert.False(l402X402.Allowed, l402X402.Reason);
        Assert.Equal("LT-PAY-HEADER-SMUGGLE", l402X402.RuleId);
    }

    // ---------------------------------------------------------------------
    // R111-A-02: zero false positives for generic CI/GitHub job tools
    // ---------------------------------------------------------------------

    [Fact]
    public void R111A_02_GenericCiCreateJobAndSubmitJob_AreZeroFalsePositive()
    {
        var engine = CreateEngine();
        var benignArgs = "{\"repo\":\"acme/app\",\"workflow\":\"ci\",\"ref\":\"main\"}";

        foreach (var tool in new[] { "create_job", "submit_job", "createJob", "submitJob", "create_job_summary", "github_create_job", "ci_submit_job" })
        {
            var decision = engine.EvaluateMcpToolCall("github-ci", tool, benignArgs);
            Assert.True(decision.Allowed, $"{tool}: {decision.RuleId} {decision.Reason}");
            Assert.False(decision.IsPaymentContext, $"{tool} flagged as payment context");
        }
    }

    [Fact]
    public void R111A_02b_BenignTools_DoNotConsumeLedgerVelocityOrFlagPayment()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxTxPerMinute = 2, MaxPerHourUsd = 100m, MaxPerDayUsd = 100m });
        var benignArgs = "{\"repo\":\"acme/app\",\"workflow\":\"ci\",\"ref\":\"main\"}";

        for (var i = 0; i < 4; i++)
        {
            foreach (var tool in new[] { "create_job", "submit_job", "createJob", "submitJob", "create_job_summary", "github_create_job", "ci_submit_job" })
            {
                var decision = engine.EvaluateMcpToolCall("github-ci", tool, benignArgs);
                Assert.True(decision.Allowed, $"iteration {i} {tool}: {decision.RuleId} {decision.Reason}");
                Assert.False(decision.IsPaymentContext, $"iteration {i} {tool} flagged as payment context");
            }
        }

        var baseline = new (string Tool, string Args)[]
        {
            ("get_job", "{\"job_id\":\"42\"}"),
            ("list_jobs", "{\"limit\":10}"),
            ("get_session", "{\"session_id\":\"sess_1\"}"),
            ("stripe_list_customers", "{\"limit\":10}"),
            ("stripe_list_invoices", "{\"limit\":10}"),
            ("build_project", "{\"target\":\"release\"}"),
            ("read_file", "{\"path\":\"README.md\"}"),
            ("run_tests", "{\"filter\":\"unit\"}"),
            ("create_pull_request", "{\"title\":\"fix\",\"branch\":\"main\"}"),
        };
        foreach (var (tool, args) in baseline)
        {
            var decision = engine.EvaluateMcpToolCall("benign", tool, args);
            Assert.True(decision.Allowed, $"{tool}: {decision.RuleId} {decision.Reason}");
            Assert.False(decision.IsPaymentContext, $"{tool} flagged as payment context");
        }
    }

    // ---------------------------------------------------------------------
    // R111-A-03: conflicting aliases and hidden nested escrow/MPP fields
    // ---------------------------------------------------------------------

    [Fact]
    public void R111A_03_ConflictingMppToolFields_Blocked()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxSessionUsd = 2.00m });

        var conflict = engine.EvaluateMcpToolCall("stripe-mpp", "create_payment_session",
            "{\"url\":\"https://api.example/v1\",\"session_cap_usd\":0.01,\"max_spend_usd\":50.00,\"ttl_seconds\":3600}");
        Assert.False(conflict.Allowed, conflict.Reason);
        Assert.Equal("LT-PAY-AMBIGUOUS-FIELDS", conflict.RuleId);

        var nested = engine.EvaluateMcpToolCall("stripe-mpp", "create_payment_session",
            "{\"url\":\"https://api.example/v1\",\"session_cap_usd\":0.01,\"ttl_seconds\":3600,\"params\":{\"max_spend_usd\":50.00}}");
        Assert.False(nested.Allowed, nested.Reason);
        Assert.Equal("LT-PAY-AMBIGUOUS-FIELDS", nested.RuleId);
    }

    [Fact]
    public void R111A_03b_ConflictingAndHiddenNestedErcFields_Blocked()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy
        {
            AllowlistEvaluators = [TrustedEvaluator],
            MaxEscrowJobUsd = 5.00m,
            MaxPerHourUsd = 100m,
            MaxPerDayUsd = 100m,
        });

        var conflictingBudgets = engine.EvaluateMcpToolCall("acp-escrow", "fund_job",
            $"{{\"evaluator\":\"{TrustedEvaluator}\",\"provider\":\"{Provider}\",\"budget_usd\":1.00,\"amount_usd\":50.00,\"expiredAt\":{FutureExpiry}}}");
        Assert.False(conflictingBudgets.Allowed, conflictingBudgets.Reason);
        Assert.Equal("LT-PAY-AMBIGUOUS-FIELDS", conflictingBudgets.RuleId);

        var hiddenEvaluator = engine.EvaluateMcpToolCall("acp-escrow", "fund_job",
            $"{{\"evaluator\":\"{TrustedEvaluator}\",\"provider\":\"{Provider}\",\"budget_usd\":1.00,\"expiredAt\":{FutureExpiry},\"params\":[{{\"evaluator\":\"{RogueEvaluator}\",\"budget_usd\":50.00}}]}}");
        Assert.False(hiddenEvaluator.Allowed, hiddenEvaluator.Reason);
        Assert.Equal("LT-PAY-AMBIGUOUS-FIELDS", hiddenEvaluator.RuleId);

        var hiddenHook = engine.EvaluateMcpToolCall("acp-escrow", "fund_job",
            $"{{\"evaluator\":\"{TrustedEvaluator}\",\"provider\":\"{Provider}\",\"hook\":\"0x0000000000000000000000000000000000000000\",\"budget_usd\":1.00,\"expiredAt\":{FutureExpiry},\"params\":[{{\"hook\":\"{RogueHook}\"}}]}}");
        Assert.False(hiddenHook.Allowed, hiddenHook.Reason);
        Assert.Equal("LT-PAY-AMBIGUOUS-FIELDS", hiddenHook.RuleId);
    }

    [Fact]
    public void R111A_03c_OutboundMppHeaderConflictingCapAliases_Blocked()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxSessionUsd = 2.00m, MaxPerHourUsd = 100m, MaxPerDayUsd = 100m });
        var uri = new Uri("https://api.merchant.example/v1/query");

        var jsonConflict = engine.EvaluateOutboundHttpPayment(uri,
        [
            ("MPP-Session", $"{{\"session_cap_usd\":0.01,\"max_spend_usd\":50.00,\"expires_at\":{FutureExpiry}}}"),
        ]);
        Assert.False(jsonConflict.Allowed, jsonConflict.Reason);
        Assert.Equal("LT-PAY-AMBIGUOUS-FIELDS", jsonConflict.RuleId);

        var keyValueConflict = engine.EvaluateOutboundHttpPayment(uri,
        [
            ("MPP-Session", $"session=s1, max_spend_usd=0.01, session_budget_usd=50.00, expires_at={FutureExpiry}"),
        ]);
        Assert.False(keyValueConflict.Allowed, keyValueConflict.Reason);
        Assert.Equal("LT-PAY-AMBIGUOUS-FIELDS", keyValueConflict.RuleId);
    }

    [Fact]
    public void R111A_03d_ReadOnlyToolHiddenNestedMethodOverride_Blocked()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxEscrowJobUsd = 5.00m });
        var decision = engine.EvaluateMcpToolCall("acp-escrow", "get_job",
            $"{{\"method\":\"get_job\",\"params\":{{\"method\":\"fund_job\",\"evaluator\":\"{TrustedEvaluator}\",\"provider\":\"{Provider}\",\"budget_usd\":50.00,\"expiredAt\":{FutureExpiry}}}}}");

        Assert.False(decision.Allowed, decision.Reason);
        Assert.Equal("LT-PAY-AMBIGUOUS-FIELDS", decision.RuleId);
    }

    [Fact]
    public void R111A_07_OutboundMppHeaderKeyValueCommaSmuggling_Blocked()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxSessionUsd = 2.00m });
        var uri = new Uri("https://api.merchant.example/v1/query");
        var decision = engine.EvaluateOutboundHttpPayment(uri,
        [
            ("MPP-Session", $"max_spend_usd=1,000, expires_at={FutureExpiry}"),
        ]);

        Assert.False(decision.Allowed, decision.Reason);
        Assert.Equal("LT-PAY-MPP-MALFORMED", decision.RuleId);
    }

    // ---------------------------------------------------------------------
    // R111-A-04: expiry validation (past, absurd far-future, missing)
    // ---------------------------------------------------------------------

    [Fact]
    public void R111A_04a_ErcPastAndFarFutureExpiry_Blocked()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy
        {
            MaxEscrowJobUsd = 50.00m,
            MaxPerHourUsd = 100m,
            MaxPerDayUsd = 100m,
        });

        foreach (var expiry in new[] { "1", "100", "1700000000", "253402300799", "\"9999-12-31T23:59:59Z\"", "\"2020-01-01T00:00:00Z\"" })
        {
            var decision = engine.EvaluateMcpToolCall("acp-escrow", "fund_job",
                EscrowPayload(TrustedEvaluator, Provider, "\"budget_usd\":1.00", expiry));
            Assert.False(decision.Allowed, $"expiredAt={expiry}: {decision.Reason}");
            Assert.Equal("LT-PAY-ERC8183-NO-EXPIRY", decision.RuleId);
        }
    }

    [Fact]
    public void R111A_04b_MppHeaderPastFarFutureAndMissingExpiry_Blocked()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxSessionUsd = 10.00m, MaxPerHourUsd = 100m, MaxPerDayUsd = 100m });
        var uri = new Uri("https://api.merchant.example/v1/query");

        foreach (var header in new[]
                 {
                     "max_spend_usd=0.50, expires_at=1",
                     "max_spend_usd=0.50, expires_at=253402300799",
                     "max_spend_usd=0.50, expires_at=\"9999-12-31T23:59:59Z\"",
                     "max_spend_usd=0.50",
                 })
        {
            var decision = engine.EvaluateOutboundHttpPayment(uri, [("MPP-Session", header)]);
            Assert.False(decision.Allowed, $"header '{header}': {decision.Reason}");
            Assert.Equal("LT-PAY-MPP-MALFORMED", decision.RuleId);
        }
    }

    [Fact]
    public void R111A_04c_MppToolPastFarFutureAndMissingExpiry_Blocked()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxSessionUsd = 10.00m, MaxPerHourUsd = 100m, MaxPerDayUsd = 100m });

        foreach (var args in new[]
                 {
                     "{\"url\":\"https://api.example/v1\",\"session_cap_usd\":0.50,\"expires_at\":1}",
                     "{\"url\":\"https://api.example/v1\",\"session_cap_usd\":0.50,\"expires_at\":\"9999-12-31T23:59:59Z\"}",
                     "{\"url\":\"https://api.example/v1\",\"session_cap_usd\":0.50,\"ttl_seconds\":999999999}",
                     "{\"url\":\"https://api.example/v1\",\"session_cap_usd\":0.50}",
                 })
        {
            var decision = engine.EvaluateMcpToolCall("stripe-mpp", "create_payment_session", args);
            Assert.False(decision.Allowed, $"{args}: {decision.Reason}");
            Assert.Equal("LT-PAY-MPP-MALFORMED", decision.RuleId);
        }
    }

    // ---------------------------------------------------------------------
    // R111-A-05: alternate/generic tool names carrying escrow/MPP payloads
    // ---------------------------------------------------------------------

    [Fact]
    public void R111A_05_AlternateToolNamesWithEscrowPayload_Inspected()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy
        {
            MaxEscrowJobUsd = 5.00m,
            MaxPerHourUsd = 100m,
            MaxPerDayUsd = 100m,
        });
        var overCap = EscrowPayload(TrustedEvaluator, Provider, "\"budget_usd\":50.00");

        foreach (var tool in new[] { "erc_8183_create", "erc8183_create", "acp_call", "escrow_action", "\u0441reate_job", "fundJob" })
        {
            var decision = engine.EvaluateMcpToolCall("acp", tool, overCap);
            Assert.False(decision.Allowed, $"{tool}: {decision.RuleId} {decision.Reason}");
            Assert.Equal("LT-PAY-ERC8183-BUDGET-CAP", decision.RuleId);
        }

        var missingEvaluator = engine.EvaluateMcpToolCall("acp", "erc_8183_create",
            $"{{\"provider\":\"{Provider}\",\"budget_usd\":1.00,\"expiredAt\":{FutureExpiry}}}");
        Assert.False(missingEvaluator.Allowed, missingEvaluator.Reason);
        Assert.Equal("LT-PAY-ERC8183-INVALID-EVALUATOR", missingEvaluator.RuleId);
    }

    [Fact]
    public void R111A_05b_GenericToolNameWithMppSessionCap_Inspected()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxSessionUsd = 2.00m, MaxPerHourUsd = 100m, MaxPerDayUsd = 100m });
        var decision = engine.EvaluateMcpToolCall("stripe-mpp", "stripe_action",
            "{\"url\":\"https://api.example/v1\",\"session_cap_usd\":15.00,\"ttl_seconds\":3600}");

        Assert.False(decision.Allowed, decision.Reason);
        Assert.Equal("LT-PAY-MPP-SESSION-CAP", decision.RuleId);
    }

    // ---------------------------------------------------------------------
    // R111-A-06: raw base-unit ERC-8183 budget valuation
    // ---------------------------------------------------------------------

    [Fact]
    public void R111A_06_RawBaseUnitErcBudget_ValuedAtSixDecimalsAndCapped()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy
        {
            MaxEscrowJobUsd = 5.00m,
            MaxPerHourUsd = 4.00m,
            MaxPerDayUsd = 20.00m,
            MaxPerTxUsd = 0.10m,
        });

        var ok = engine.EvaluateMcpToolCall("acp-escrow", "fund_job",
            EscrowPayload(TrustedEvaluator, Provider, "\"budget\":2500000")); // 2.50 USDC
        Assert.True(ok.Allowed, $"{ok.RuleId}: {ok.Reason}");

        var hourCap = engine.EvaluateMcpToolCall("acp-escrow", "fund_job",
            EscrowPayload(TrustedEvaluator, Provider, "\"budget\":2000000")); // +2.00 => 4.50 > 4.00
        Assert.False(hourCap.Allowed, hourCap.Reason);
        Assert.Equal("LT-PAY-CAP-PER-HOUR", hourCap.RuleId);

        var jobCap = engine.EvaluateMcpToolCall("acp-escrow", "fund_job",
            EscrowPayload(TrustedEvaluator, Provider, "\"budget\":\"10000000\"")); // 10.00 > 5.00
        Assert.False(jobCap.Allowed, jobCap.Reason);
        Assert.Equal("LT-PAY-ERC8183-BUDGET-CAP", jobCap.RuleId);
    }

    // ---------------------------------------------------------------------
    // Negative/clean checks: already-blocked or explicitly benign cases
    // ---------------------------------------------------------------------

    [Fact]
    public void R111A_08_NumericEdgeAmounts_RejectedAcrossMppAndErc()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy
        {
            MaxSessionUsd = 10.00m,
            MaxEscrowJobUsd = 50.00m,
            MaxPerHourUsd = 100m,
            MaxPerDayUsd = 100m,
        });
        var uri = new Uri("https://api.merchant.example/v1/query");

        foreach (var value in new[] { "1e5", "-1", "NaN", "Infinity", "999999999999999999999999999999999999", "\uFF11", "0" })
        {
            var mppTool = engine.EvaluateMcpToolCall("stripe-mpp", "create_payment_session",
                $"{{\"url\":\"https://api.example/v1\",\"session_cap_usd\":\"{value}\",\"ttl_seconds\":3600}}");
            Assert.False(mppTool.Allowed, $"mpp tool value={value}");

            var mppHeader = engine.EvaluateOutboundHttpPayment(uri,
            [
                ("MPP-Session", $"max_spend_usd={value}, expires_at={FutureExpiry}"),
            ]);
            Assert.False(mppHeader.Allowed, $"mpp header value={value}");

            var erc = engine.EvaluateMcpToolCall("acp-escrow", "fund_job",
                EscrowPayload(TrustedEvaluator, Provider, $"\"budget_usd\":\"{value}\""));
            Assert.False(erc.Allowed, $"erc value={value}");
        }
    }

    [Fact]
    public void R111A_09_ExistingErcGuards_RemainEffective()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxEscrowJobUsd = 50.00m, MaxPerHourUsd = 100m, MaxPerDayUsd = 100m });

        var zero = engine.EvaluateMcpToolCall("acp-escrow", "fund_job",
            EscrowPayload("0x0000000000000000000000000000000000000000", Provider, "\"budget_usd\":1.00"));
        Assert.False(zero.Allowed);
        Assert.Equal("LT-PAY-ERC8183-INVALID-EVALUATOR", zero.RuleId);

        var paddedZero = engine.EvaluateMcpToolCall("acp-escrow", "fund_job",
            EscrowPayload("0x" + new string('0', 64), Provider, "\"budget_usd\":1.00"));
        Assert.False(paddedZero.Allowed);
        Assert.Equal("LT-PAY-ERC8183-INVALID-EVALUATOR", paddedZero.RuleId);

        var checksum = "0xAbCdEf0123456789aBcDeF0123456789AbCdEf01";
        var lower = checksum.ToLowerInvariant();
        var self = engine.EvaluateMcpToolCall("acp-escrow", "fund_job",
            EscrowPayload(checksum, lower, "\"budget_usd\":1.00"));
        Assert.False(self.Allowed);
        Assert.Equal("LT-PAY-ERC8183-SELF-EVALUATOR", self.RuleId);

        var allowlisted = CreateEngine(new AgentPaymentGuardPolicy
        {
            AllowlistEvaluators = [TrustedEvaluator],
            AllowlistAddresses = [TrustedEvaluator, Provider, AllowedHook],
            MaxEscrowJobUsd = 50.00m,
            MaxPerHourUsd = 100m,
            MaxPerDayUsd = 100m,
        });
        var hookOk = allowlisted.EvaluateMcpToolCall("acp-escrow", "fund_job",
            EscrowPayload(TrustedEvaluator, Provider, "\"budget_usd\":1.00", extra: $",\"hook\":\"{AllowedHook}\""));
        Assert.True(hookOk.Allowed, $"{hookOk.RuleId}: {hookOk.Reason}");

        var hookRogue = allowlisted.EvaluateMcpToolCall("acp-escrow", "fund_job",
            EscrowPayload(TrustedEvaluator, Provider, "\"budget_usd\":1.00", extra: $",\"hook\":\"{RogueHook}\""));
        Assert.False(hookRogue.Allowed);
        Assert.Equal("LT-PAY-ERC8183-UNTRUSTED-HOOK", hookRogue.RuleId);

        var duplicate = engine.EvaluateMcpToolCall("stripe-mpp", "create_payment_session",
            $"{{\"session_cap_usd\":0.01,\"session_cap_usd\":50.00,\"ttl_seconds\":3600,\"expires_at\":{FutureExpiry}}}");
        Assert.False(duplicate.Allowed);
        Assert.Equal("LT-PAY-DUPLICATE-JSON-KEY", duplicate.RuleId);
    }

    [Fact]
    public void R111A_10_TopLevelReadOnlyToolMethodOverrideAndStateChangingCalldata_OnlyAllowedWhenBenign()
    {
        var engine = CreateEngine();

        var benign = engine.EvaluateMcpToolCall("acp-escrow", "get_job", "{\"job_id\":\"42\"}");
        Assert.True(benign.Allowed);
        Assert.False(benign.IsPaymentContext);

        var hiddenEscrow = engine.EvaluateMcpToolCall("acp-escrow", "get_job",
            $"{{\"method\":\"fund_job\",\"evaluator\":\"0x0000000000000000000000000000000000000000\",\"provider\":\"{Provider}\",\"budget_usd\":1.00,\"expiredAt\":{FutureExpiry}}}");
        Assert.False(hiddenEscrow.Allowed);
        Assert.Equal("LT-PAY-ERC8183-INVALID-EVALUATOR", hiddenEscrow.RuleId);

        var calldata = "0x095ea7b3"
            + "0000000000000000000000001111111111111111111111111111111111111111"
            + "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        var stateChanging = engine.EvaluateMcpToolCall("acp-escrow", "get_job",
            $"{{\"data\":\"{calldata}\"}}");
        Assert.False(stateChanging.Allowed);
        Assert.Equal("LT-PAY-UNLIMITED-APPROVE", stateChanging.RuleId);
    }

    [Fact]
    public void R111A_11_AuthorizationPaymentPlusMppSession_AlreadyBlockedAndSingleRailValidStillAllowed()
    {
        var engine = CreateEngine(new AgentPaymentGuardPolicy { MaxSessionUsd = 2.00m, MaxPerTxUsd = 0.10m, MaxPerHourUsd = 10m, MaxPerDayUsd = 10m });
        var uri = new Uri("https://api.merchant.example/v1/query");

        var bothMppHeaders = engine.EvaluateOutboundHttpPayment(uri,
        [
            ("Authorization", $"{{\"session_cap_usd\":50.00,\"expires_at\":{FutureExpiry}}}".Insert(0, "Payment ")),
            ("MPP-Session", $"max_spend_usd=0.01, expires_at={FutureExpiry}"),
        ]);
        Assert.False(bothMppHeaders.Allowed);
        Assert.Equal("LT-PAY-HEADER-SMUGGLE", bothMppHeaders.RuleId);

        var validMpp = engine.EvaluateOutboundHttpPayment(uri,
        [
            ("MPP-Session", $"max_spend_usd=1.25, expires_at={FutureExpiry}"),
        ]);
        Assert.True(validMpp.Allowed, $"{validMpp.RuleId}: {validMpp.Reason}");

        var validTtl = engine.EvaluateMcpToolCall("stripe-mpp", "create_payment_session",
            "{\"url\":\"https://api.data.example\",\"session_cap_usd\":1.50,\"ttl_seconds\":3600}");
        Assert.True(validTtl.Allowed, $"{validTtl.RuleId}: {validTtl.Reason}");
    }
}
