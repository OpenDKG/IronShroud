// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text.Json;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

[Collection("R112DWarmEndpoint")]
public sealed class R112DTokenValidationTests
{
    [Theory]
    [InlineData("x")]
    [InlineData("weak-token")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")] // 63 hex chars
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")] // 65 hex chars
    [InlineData("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")] // 64 non-hex
    public async Task R112D_02_rejects_weak_or_malformed_endpoint_tokens(string token)
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.BenignScoreJson));
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            R112DTestSupport.WriteDescriptor(descriptorPath, server.Port, token: token);

            var result = await NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                R112DTestSupport.NewEvent(),
                timeoutMs: 500,
                descriptorPath: descriptorPath);

            Assert.Null(result);
            Assert.Equal(0, server.RequestCount);
        }
        finally
        {
            R112DTestSupport.ClearProcessResolverHook();
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task R112D_02_token_with_crlf_returns_null_without_throwing_format_exception()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.BenignScoreJson));
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            var rawJson = JsonSerializer.Serialize(new
            {
                port = server.Port,
                token = "abcd\r\nX-Injected: 1",
                processId = Environment.ProcessId,
                startedUtc = R112DTestSupport.FreshStartedUtc().ToString("O"),
            });
            R112DTestSupport.WriteDescriptor(descriptorPath, server.Port, rawJsonOverride: rawJson);

            var result = await NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                R112DTestSupport.NewEvent(),
                timeoutMs: 500,
                descriptorPath: descriptorPath);

            Assert.Null(result);
            Assert.Equal(0, server.RequestCount);
        }
        finally
        {
            R112DTestSupport.ClearProcessResolverHook();
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task R112D_02_accepts_lowercase_64_hex_token_generated_by_sidecar()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.BenignScoreJson));
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            R112DTestSupport.WriteDescriptor(descriptorPath, server.Port, token: R112DTestSupport.ValidToken);

            var result = await NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                R112DTestSupport.NewEvent(),
                timeoutMs: 500,
                descriptorPath: descriptorPath);

            Assert.NotNull(result);
            Assert.Equal(1, server.RequestCount);
        }
        finally
        {
            R112DTestSupport.ClearProcessResolverHook();
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }
}
