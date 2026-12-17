// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using Ironshroud.Presentation;
using Xunit;

namespace Ironshroud.UI.Avalonia.Tests;

public sealed class IronshroudGatewayEngineTests
{
    [Fact]
    public void InspectOutboundPayload_BlocksLeakedSecretInBlockMode()
    {
        using var gw = new IronshroudGatewayEngine(new Uri("https://example.openai.azure.com"), mode: "block", redactSecrets: false);
        var secret = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456";
        var payload = $$"""{"messages":[{"role":"user","content":"My key is {{secret}}"}]}""";

        var result = gw.InspectOutboundPayload(payload, "/openai/deployments/gpt-4o/chat/completions");

        Assert.True(result.Blocked);
        Assert.Equal("blocked", result.Action);
        Assert.NotEmpty(result.Findings);
        Assert.DoesNotContain(secret, string.Join(' ', result.Findings));
    }

    [Fact]
    public void InspectOutboundPayload_RedactsSecretWhenRedactEnabled()
    {
        using var gw = new IronshroudGatewayEngine(new Uri("https://example.openai.azure.com"), mode: "block", redactSecrets: true);
        var secret = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyzABCD";
        var payload = $$"""{"prompt":"Use token {{secret}} to deploy"}""";

        var result = gw.InspectOutboundPayload(payload, "/v1/chat/completions");

        Assert.False(result.Blocked);
        Assert.Equal("redacted", result.Action);
        Assert.Equal(1, result.SecretsRedacted);
        Assert.DoesNotContain(secret, result.ProcessedBody);
        Assert.Contains("[IRONSHROUD-REDACTED:GITHUB-TOKEN]", result.ProcessedBody);
    }

    [Fact]
    public void InspectOutboundPayload_AllowsCleanPrompt()
    {
        using var gw = new IronshroudGatewayEngine(new Uri("https://example.openai.azure.com"), mode: "block", redactSecrets: false);
        var payload = """{"messages":[{"role":"user","content":"Summarize the quarterly sales metrics."}]}""";

        var result = gw.InspectOutboundPayload(payload, "/v1/chat/completions");

        Assert.False(result.Blocked);
        Assert.Equal("allowed", result.Action);
        Assert.Empty(result.Findings);
    }

    [Fact]
    public void InspectInboundResponse_FlagsLookalikePhishingUrlReturnedByModel()
    {
        using var gw = new IronshroudGatewayEngine(new Uri("https://example.openai.azure.com"), mode: "block", redactSecrets: false);
        var responseBody = """{"choices":[{"message":{"content":"Sign in at https://metamask-wallet-verify.top/connect"}}]}""";

        var result = gw.InspectInboundResponse(responseBody, "/v1/chat/completions");

        Assert.True(result.Blocked);
        Assert.Equal("blocked", result.Action);
        Assert.NotEmpty(result.Findings);
    }

    [Fact]
    public void BuildUpstreamUri_PreservesAzureBasePathAndQuery()
    {
        var baseUri = new Uri("https://contoso.openai.azure.com/openai/deployments/gpt-4o");
        var combined = IronshroudGatewayEngine.BuildUpstreamUri(baseUri, "/chat/completions?api-version=2024-06-01");

        Assert.Equal(
            "https://contoso.openai.azure.com/openai/deployments/gpt-4o/chat/completions?api-version=2024-06-01",
            combined.ToString());
    }
}
