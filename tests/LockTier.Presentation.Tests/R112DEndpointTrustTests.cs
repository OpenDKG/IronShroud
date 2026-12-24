// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

[Collection("R112DWarmEndpoint")]
public sealed class R112DEndpointTrustTests
{
    [Fact]
    public async Task R112D_01_rejects_descriptor_for_process_that_is_not_neurald()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.HighConfidenceScoreJson));
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            R112DTestSupport.WriteDescriptor(descriptorPath, server.Port);

            // No process-image hook: the current PID is the test host, not locktier-neurald.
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
    public async Task R112D_01_rejects_descriptor_with_stale_started_utc()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.HighConfidenceScoreJson));
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            R112DTestSupport.WriteDescriptor(
                descriptorPath,
                server.Port,
                startedUtc: DateTimeOffset.UtcNow.AddDays(-3));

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
    public async Task R112D_01_rejects_descriptor_whose_timestamp_does_not_bind_to_process_start()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.HighConfidenceScoreJson));
            using var process = System.Diagnostics.Process.GetCurrentProcess();
            var processStart = new DateTimeOffset(process.StartTime.ToUniversalTime(), TimeSpan.Zero);
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            // Within the 24h TTL, but wildly earlier than the referenced process start:
            // simulates a stale descriptor whose PID was recycled by an unrelated process.
            R112DTestSupport.WriteDescriptor(
                descriptorPath,
                server.Port,
                startedUtc: processStart.AddHours(-1));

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
    public async Task R112D_01_rejects_descriptor_when_process_image_name_is_unrelated()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.SetProcessResolverHook(_ => "cmd.exe");
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.HighConfidenceScoreJson));
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            R112DTestSupport.WriteDescriptor(descriptorPath, server.Port);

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

    [Theory]
    [InlineData("locktier-neurald.exe", true)]
    [InlineData(@"C:\Program Files\LockTier\locktier-neurald.exe", true)]
    [InlineData("/usr/local/bin/locktier-neurald", true)]
    [InlineData("locktier-neura", true)] // Linux comm / ProcessName 15-char truncation
    [InlineData("cmd.exe", false)]
    [InlineData("locktier-neurald-evil.exe", false)]
    [InlineData("python3", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void R112D_01_process_image_name_matches_only_neurald(string? image, bool expected)
    {
        Assert.Equal(expected, NeuralGuardClient.IsNeuraldProcessImageName(image));
    }

    [Fact]
    public async Task R112D_01_accepts_fresh_descriptor_for_verified_neurald_process()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.BenignScoreJson));
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            R112DTestSupport.WriteDescriptor(descriptorPath, server.Port);

            var result = await NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                R112DTestSupport.NewEvent(),
                timeoutMs: 500,
                descriptorPath: descriptorPath);

            Assert.NotNull(result);
            Assert.Equal("benign", result!.Family);
            Assert.Equal(1, server.RequestCount);
            var request = Assert.Single(server.Requests);
            Assert.Equal("/score", request.Path);
            Assert.Equal(R112DTestSupport.ValidToken, request.Token);
        }
        finally
        {
            R112DTestSupport.ClearProcessResolverHook();
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }
}
