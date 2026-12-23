// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class PaymentGuardR84HardeningTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r84-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    private AgentPaymentGuardEngine NewEngine(AgentPaymentGuardPolicy? policy = null, string? ledgerName = null)
    {
        var ledger = new PaymentSpendLedger(Path.Combine(_tempDir.FullName, ledgerName ?? Guid.NewGuid().ToString("N")));
        return new AgentPaymentGuardEngine(policy ?? new AgentPaymentGuardPolicy(), ledger);
    }

    [Fact]
    public void Typed_data_and_homoglyph_blind_signing_and_solana_authority_are_blocked()
    {
        var engine = NewEngine();
        var typed = "{\"domain\":{\"name\":\"Permit2\",\"chainId\":1},\"primaryType\":\"PermitSingle\",\"message\":{\"spender\":\"0x1111111111111111111111111111111111111111\",\"sigDeadline\":\"9999999999\"}}";
        foreach (var tool in new[] { "eth_signTypedData_v4", "eth_signTypedData", "signTypedData", "signTypedData_v4" })
        {
            var result = engine.EvaluateMcpToolCall("mcp", tool, typed);
            Assert.False(result.Allowed, $"{tool}: {result.Reason}");
            Assert.Equal("LT-PAY-BLIND-SIGN", result.RuleId);
        }

        var homoglyph = engine.EvaluateMcpToolCall("mcp", "\u0440\u0435rsonal_sign", "{\"message\":\"0xdeadbeef\"}");
        Assert.False(homoglyph.Allowed);
        Assert.Equal("LT-PAY-BLIND-SIGN", homoglyph.RuleId);

        foreach (var tool in new[] { "solana_signAllTransactions", "signAllTransactions", "solana_signAndSendTransaction" })
        {
            var result = engine.EvaluateMcpToolCall("mcp", tool, "{\"transactions\":[\"base64tx\"]}");
            Assert.False(result.Allowed, $"{tool}: {result.Reason}");
            Assert.Equal("LT-PAY-BLIND-SIGN", result.RuleId);
        }

        foreach (var tool in new[] { "setAuthority", "solana_setAuthority", "updateAuthority" })
        {
            var result = engine.EvaluateMcpToolCall("mcp", tool, "{\"account\":\"11111111111111111111111111111111\"}");
            Assert.False(result.Allowed, $"{tool}: {result.Reason}");
            Assert.Equal("LT-PAY-AUTHORITY-CHANGE", result.RuleId);
        }
    }

    [Fact]
    public void Raw_transaction_aliases_are_rejected_unverified()
    {
        var engine = NewEngine();
        var cases = new (string Tool, string Args)[]
        {
            ("eth_sendRawTransaction", "{\"signedTransaction\":\"0x02f8b0018080\"}"),
            ("eth_sendRawTransaction", "{\"rawTransaction\":\"0x02f8b0018080\"}"),
            ("rpc_call", "{\"method\":\"eth_sendRawTransaction\",\"params\":[\"0x02f8b0018080\"]}"),
            ("wallet_action", "{\"raw_tx\":\"0x02f8b0018080\"}"),
            ("eth_sendRawTransaction", "{}"),
        };
        foreach (var (tool, args) in cases)
        {
            var result = engine.EvaluateMcpToolCall("mcp", tool, args);
            Assert.False(result.Allowed, $"{tool} {args}: {result.Reason}");
            Assert.Equal("LT-PAY-RAW-TX-UNVERIFIED", result.RuleId);
        }

        var benignRead = engine.EvaluateMcpToolCall("mcp", "eth_getBalance", "{\"address\":\"0x1111111111111111111111111111111111111111\"}");
        Assert.True(benignRead.Allowed);
    }

    [Fact]
    public async Task Fifty_concurrent_x402_micro_payments_respect_caps_and_edge_amounts_fail_closed()
    {
        var policy = new AgentPaymentGuardPolicy
        {
            Mode = "enforce",
            MaxPerTxUsd = 0.10m,
            MaxPerHourUsd = 0.50m,
            MaxPerDayUsd = 2.00m,
            MaxTxPerMinute = 100,
        };
        var engine = NewEngine(policy, "concurrent-ledger");
        var payload = "{\"value\":\"50000\",\"asset\":\"USDC\",\"to\":\"0x1111111111111111111111111111111111111111\"}";
        var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(payload));
        var headers = new (string Name, string Value)[] { ("X-PAYMENT", b64) };
        var uri = new Uri("https://api.example/v1/paid");
        var decisions = await Task.WhenAll(Enumerable.Range(0, 50).Select(_ => Task.Run(() => engine.EvaluateOutboundHttpPayment(uri, headers))));
        var allowed = decisions.Count(d => d.Allowed);
        Assert.Equal(10, allowed);
        Assert.All(decisions.Where(d => !d.Allowed), d => Assert.True(d.RuleId is "LT-PAY-CAP-PER-HOUR" or "LT-PAY-CAP-PER-DAY", d.RuleId));

        // Edge amounts: negative, NaN, Infinity, exponent, decimal overflow, empty.
        foreach (var value in new[] { "-50000", "NaN", "Infinity", "1e999", "999999999999999999999999999999999999", "" })
        {
            var edgePayload = "{\"value\":\"" + value + "\",\"asset\":\"USDC\",\"to\":\"0x1111111111111111111111111111111111111111\"}";
            var edgeHeaders = new (string Name, string Value)[] { ("X-PAYMENT", Convert.ToBase64String(Encoding.UTF8.GetBytes(edgePayload))) };
            var edge = engine.EvaluateOutboundHttpPayment(uri, edgeHeaders);
            Assert.False(edge.Allowed, $"value '{value}' was allowed");
        }

        // Missing or unknown amount fields must fail closed instead of being booked as $0.
        foreach (var payloadMissing in new[]
                 {
                     "{\"asset\":\"USDC\",\"to\":\"0x1111111111111111111111111111111111111111\"}",
                     "{\"maxAmount\":\"50000000\",\"asset\":\"USDC\",\"to\":\"0x1111111111111111111111111111111111111111\"}",
                 })
        {
            var missingHeaders = new (string Name, string Value)[] { ("X-PAYMENT", Convert.ToBase64String(Encoding.UTF8.GetBytes(payloadMissing))) };
            var missing = engine.EvaluateOutboundHttpPayment(uri, missingHeaders);
            Assert.False(missing.Allowed, payloadMissing);
            Assert.Equal("LT-PAY-X402-MALFORMED", missing.RuleId);
        }

        var replay = engine.EvaluateOutboundHttpPayment(uri, headers);
        Assert.False(replay.Allowed);
    }
}
