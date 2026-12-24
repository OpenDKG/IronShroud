// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

[Collection("R112DWarmEndpoint")]
public sealed class R112DDescriptorBoundsTests
{
    [Fact]
    public async Task R112D_03_rejects_oversized_endpoint_descriptor()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.BenignScoreJson));
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            var validJson = System.Text.Json.JsonSerializer.Serialize(new
            {
                port = server.Port,
                token = R112DTestSupport.ValidToken,
                processId = Environment.ProcessId,
                startedUtc = R112DTestSupport.FreshStartedUtc().ToString("O"),
            });
            var padded = new string(' ', 4096) + validJson + new string(' ', 4096);
            Assert.True(padded.Length > 8192);
            R112DTestSupport.WriteDescriptor(descriptorPath, server.Port, rawJsonOverride: padded);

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
    public async Task R112D_03_rejects_oversized_sidecar_score_response()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            var hugeResponse = "{\"riskScore\":0.05,\"advisory\":false,\"highConfidence\":false," +
                               "\"family\":\"benign\",\"concepts\":[],\"latencyMs\":1.0,\"pad\":\"" +
                               new string('A', 100_000) + "\"}";
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, hugeResponse));
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            R112DTestSupport.WriteDescriptor(descriptorPath, server.Port);

            var result = await NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                R112DTestSupport.NewEvent(),
                timeoutMs: 500,
                descriptorPath: descriptorPath);

            Assert.Null(result);
            Assert.Equal(1, server.RequestCount);
        }
        finally
        {
            R112DTestSupport.ClearProcessResolverHook();
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task R112D_03_rejects_duplicate_json_keys_in_descriptor()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.BenignScoreJson));
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            var raw = $"{{\"port\":1,\"port\":{server.Port},\"token\":\"{R112DTestSupport.ValidToken}\"," +
                      $"\"processId\":{Environment.ProcessId}," +
                      $"\"startedUtc\":\"{R112DTestSupport.FreshStartedUtc():O}\"}}";
            R112DTestSupport.WriteDescriptor(descriptorPath, server.Port, rawJsonOverride: raw);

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
    public async Task R112D_03_rejects_malformed_non_object_and_unknown_field_descriptors()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.BenignScoreJson));
            var cases = new[]
            {
                "not-json",
                "[]",
                "\"string\"",
                "null",
                $"{{\"port\":{server.Port},\"token\":\"{R112DTestSupport.ValidToken}\",\"processId\":{Environment.ProcessId},\"startedUtc\":\"{R112DTestSupport.FreshStartedUtc():O}\",\"url\":\"http://attacker.invalid:18797\"}}",
                $"{{\"port\":{server.Port},\"token\":\"{R112DTestSupport.ValidToken}\",\"processId\":{Environment.ProcessId},\"startedUtc\":\"{R112DTestSupport.FreshStartedUtc():O}\",\"port\":{server.Port}}}",
            };

            foreach (var raw in cases)
            {
                var descriptorPath = Path.Combine(root, $"desc-{Guid.NewGuid():N}.json");
                R112DTestSupport.WriteDescriptor(descriptorPath, server.Port, rawJsonOverride: raw);
                var result = await NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                    R112DTestSupport.NewEvent(),
                    timeoutMs: 500,
                    descriptorPath: descriptorPath);
                Assert.Null(result);
            }

            Assert.Equal(0, server.RequestCount);
        }
        finally
        {
            R112DTestSupport.ClearProcessResolverHook();
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task R112D_03_descriptor_cannot_redirect_request_off_loopback()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.BenignScoreJson));
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            var raw = $"{{\"port\":{server.Port},\"token\":\"{R112DTestSupport.ValidToken}\"," +
                      $"\"processId\":{Environment.ProcessId}," +
                      $"\"startedUtc\":\"{R112DTestSupport.FreshStartedUtc():O}\"," +
                      "\"endpoint\":\"http://attacker.invalid:18797/score\",\"host\":\"attacker.invalid\"}";
            R112DTestSupport.WriteDescriptor(descriptorPath, server.Port, rawJsonOverride: raw);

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
}
