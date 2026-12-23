// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Text;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class DlpSplitSecretHardeningTests
{
    private static GatewayInspectionResult Inspect(string body)
    {
        using var gw = new LockTierGatewayEngine(new Uri("https://api.openai.com"), mode: "block", redactSecrets: false);
        return gw.InspectOutboundPayload(body, "/v1/chat/completions");
    }

    [Fact]
    public void Split_secrets_across_json_fields_and_whitespace_are_blocked()
    {
        Assert.True(Inspect("{\"messages\":[{\"role\":\"user\",\"content\":[\"sk-proj-AbCdEfGhIjKl\",\"MnOpQrStUvWxYz123456\"]}]}").Blocked);
        Assert.True(Inspect("{\"a\":\"AKIAABCD\",\"b\":\"EFGHIJKLMNOP\"}").Blocked);
        Assert.True(Inspect("{\"a\":\"sk_live_51H99999\",\"b\":\"999999999999999999\"}").Blocked);
        Assert.True(Inspect("{\"a\":\"ghp_1234567890ab\",\"b\":\"cdefghijklmnopqrstuvwxyzABCD\"}").Blocked);
        Assert.True(Inspect("{\"a\":\"hf_AbCdEfGhIj\",\"b\":\"KlMnOpQrStUvWxYz123456\"}").Blocked);
        Assert.True(Inspect("{\"a\":\"AccountKey=AbCdEf0123456789AbCdEf0123456789\",\"b\":\"AbCdEf0123456789AbCdEf0123456789==\"}").Blocked);

        Assert.True(Inspect("Here is the key: sk-proj-AbCdEfGhIjKl MnOpQrStUvWxYz123456 thanks").Blocked);
        Assert.True(Inspect("AKIAABCD\nEFGHIJKLMNOP").Blocked);
        Assert.True(Inspect("sk_live_51H99999\n99999999999999999999").Blocked);
        Assert.True(Inspect("ghp_1234567890ab\tcdefghijklmnopqrstuvwxyzABCD").Blocked);
    }

    [Fact]
    public void Transformed_secret_controls_and_benign_payloads_keep_working()
    {
        var full = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456";
        Assert.True(Inspect(Uri.EscapeDataString(full)).Blocked);
        var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(full));
        Assert.True(Inspect(Convert.ToBase64String(Encoding.UTF8.GetBytes(b64))).Blocked);
        Assert.True(Inspect(Uri.EscapeDataString(b64)).Blocked);
        Assert.True(Inspect("{\"p\":\"\\u0073k-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456\"}").Blocked);
        Assert.True(Inspect("sk-proj-AbCd\u200bEfGhIjKlMnOpQrStUvWxYz123456").Blocked);

        Assert.False(Inspect("{\"messages\":[{\"role\":\"user\",\"content\":\"Please summarize the quarterly report.\"}]}").Blocked);
        Assert.False(Inspect("{\"prefix\":\"sk-\",\"name\":\"documentation example\"}").Blocked);
        Assert.False(Inspect("The build completed with zero warnings and 613 tests passed.").Blocked);
    }
}
