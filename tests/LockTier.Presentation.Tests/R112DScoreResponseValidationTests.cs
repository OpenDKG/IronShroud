// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

[Collection("R112DWarmEndpoint")]
public sealed class R112DScoreResponseValidationTests
{
    [Theory]
    [InlineData("""{"riskScore":0.99,"family":"clickfix_lure","concepts":["x"],"latencyMs":1.0}""")] // missing advisory/highConfidence
    [InlineData("""{"advisory":false,"highConfidence":false,"family":"benign","concepts":[],"latencyMs":1.0}""")] // missing riskScore
    [InlineData("""{"riskScore":1.5,"advisory":true,"highConfidence":true,"family":"clickfix_lure","concepts":[],"latencyMs":1.0}""")] // out of range
    [InlineData("""{"riskScore":-0.1,"advisory":false,"highConfidence":false,"family":"benign","concepts":[],"latencyMs":1.0}""")] // out of range
    [InlineData("""{"riskScore":0.5,"advisory":false,"highConfidence":false,"concepts":[],"latencyMs":1.0}""")] // missing family
    [InlineData("""{"riskScore":0.5,"advisory":false,"highConfidence":false,"family":"benign","latencyMs":1.0}""")] // missing concepts
    [InlineData("""{"riskScore":0.5,"advisory":false,"highConfidence":false,"family":"benign","concepts":[]}""")] // missing latencyMs
    [InlineData("""{"riskScore":0.5,"advisory":false,"highConfidence":false,"family":"benign","concepts":[],"latencyMs":1.0,"escalationPayload":{"encoderVersion":"1.1.0","embeddingsBase64":"AAAA","scales":[0.025],"dts":[0.5,0.6]}}""")] // payload length mismatch
    [InlineData("""{"riskScore":0.5,"advisory":false,"highConfidence":false,"family":"benign","concepts":[],"latencyMs":1.0,"escalationPayload":"bad"}""")] // payload wrong type
    public async Task R112D_06_rejects_incomplete_or_invalid_local_score_response(string body)
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var server = new LoopbackMockNeuralServer(_ => new MockNeuralResponse(200, body));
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
    public async Task R112D_06_accepts_complete_valid_local_score_response()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(
                    200,
                    """{"riskScore":0.97,"advisory":true,"highConfidence":true,"family":"clickfix_lure","concepts":["clickfix_pipe_or_lure"],"latencyMs":1.25}"""));
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            R112DTestSupport.WriteDescriptor(descriptorPath, server.Port);

            var result = await NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                R112DTestSupport.NewEvent(),
                timeoutMs: 500,
                descriptorPath: descriptorPath);

            Assert.NotNull(result);
            Assert.Equal(0.97f, result!.RiskScore, 3);
            Assert.True(result.Advisory);
            Assert.True(result.HighConfidence);
            Assert.Equal("clickfix_lure", result.Family);
            Assert.Equal(["clickfix_pipe_or_lure"], result.Concepts);
            Assert.Equal(1.25f, result.LatencyMs, 2);
            Assert.Null(result.EscalationPayload);
        }
        finally
        {
            R112DTestSupport.ClearProcessResolverHook();
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }
}
