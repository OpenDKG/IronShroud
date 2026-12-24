// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using LockTier.Contracts;
using LockTier.Contracts.Neural;
using LockTier.Core;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

[Collection("R95StrictOffline")]
public sealed class NeuralEdgeJudgeHybridTests
{
    private sealed class StubEdgeHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, string, HttpResponseMessage> _responder;
        public int CallCount { get; private set; }
        public string? LastBody { get; private set; }
        public string? LastLicenseHeader { get; private set; }

        public StubEdgeHandler(Func<HttpRequestMessage, string, HttpResponseMessage> responder)
            => _responder = responder;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            CallCount++;
            LastBody = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            LastLicenseHeader = request.Headers.TryGetValues("X-LockTier-License", out var vals)
                ? vals.FirstOrDefault()
                : null;
            return _responder(request, LastBody ?? string.Empty);
        }
    }

    private static NeuralScoreResult MakeSuspiciousLocalScore()
    {
        var rawBytes = new byte[128];
        for (var i = 0; i < 128; i++) rawBytes[i] = (byte)(i - 64);
        var esc = new NeuralEscalationPayload(
            EncoderVersion: "1.1.0",
            EmbeddingsBase64: Convert.ToBase64String(rawBytes),
            Scales: [0.025f],
            Dts: [0.5f]);
        return new NeuralScoreResult(
            RiskScore: 0.62f,
            Advisory: false,
            HighConfidence: false,
            Family: "clickfix_lolbin",
            Concepts: ["remote_download_exec"],
            LatencyMs: 1.8f,
            EscalationPayload: esc);
    }

    [Fact]
    public async Task Escalation_BlockedByStrictOffline_SendsZeroRequests()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lt-edge-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var prevEnv = Environment.GetEnvironmentVariable("LOCKTIER_OFFLINE");
        try
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", "1");
            var store = new NeuralGuardSettingsStore(tempDir);
            store.Save(new NeuralGuardSettings(Enabled: true, EdgeJudgeEnabled: true));
            using var client = new NeuralGuardClient(store);
            var stub = new StubEdgeHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK));
            client.EdgeJudgeHandlerFactoryForTests = () => stub;

            var local = MakeSuspiciousLocalScore();
            var result = await client.TryEscalateToEdgeJudgeAsync(local, "https://guard.opendkg.org/v1/neural/judge");

            Assert.Equal(0, stub.CallCount);
            Assert.False(result.EdgeVerified);
            Assert.Equal(local.RiskScore, result.RiskScore);
            Assert.Null(result.EscalationPayload);
        }
        finally
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", prevEnv);
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task Escalation_BlockedByManagedForceStrictOffline_SendsZeroRequests()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lt-edge-mdm-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var prevEnv = Environment.GetEnvironmentVariable("LOCKTIER_OFFLINE");
        try
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", null);
            LockTierGuardModeStore.ManagedPolicyLoaderForTests = () => new EnterpriseManagedPolicy
            {
                IsEnforced = true,
                ForceStrictOffline = true,
                StatusMessage = "Test MDM Strict Offline",
            };

            var store = new NeuralGuardSettingsStore(tempDir);
            store.Save(new NeuralGuardSettings(Enabled: true, EdgeJudgeEnabled: true));
            using var client = new NeuralGuardClient(store);
            var stub = new StubEdgeHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK));
            client.EdgeJudgeHandlerFactoryForTests = () => stub;

            var result = await client.TryEscalateToEdgeJudgeAsync(MakeSuspiciousLocalScore(), "https://guard.opendkg.org/v1/neural/judge");

            Assert.Equal(0, stub.CallCount);
            Assert.False(result.EdgeVerified);
        }
        finally
        {
            LockTierGuardModeStore.ManagedPolicyLoaderForTests = null;
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", prevEnv);
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task Escalation_DisabledByUserToggle_SendsZeroRequests()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lt-edge-off-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var prevEnv = Environment.GetEnvironmentVariable("LOCKTIER_OFFLINE");
        try
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", null);
            var store = new NeuralGuardSettingsStore(tempDir);
            store.Save(new NeuralGuardSettings(Enabled: true, EdgeJudgeEnabled: false));
            using var client = new NeuralGuardClient(store);
            var stub = new StubEdgeHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK));
            client.EdgeJudgeHandlerFactoryForTests = () => stub;

            var result = await client.TryEscalateToEdgeJudgeAsync(MakeSuspiciousLocalScore(), "https://guard.opendkg.org/v1/neural/judge");

            Assert.Equal(0, stub.CallCount);
            Assert.False(result.EdgeVerified);
        }
        finally
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", prevEnv);
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task Escalation_SendsStrictlyNumericPayload_AndMergesEdgeVerdict()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lt-edge-ok-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var prevEnv = Environment.GetEnvironmentVariable("LOCKTIER_OFFLINE");
        try
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", null);
            var store = new NeuralGuardSettingsStore(tempDir);
            store.Save(new NeuralGuardSettings(Enabled: true, EdgeJudgeEnabled: true));
            using var client = new NeuralGuardClient(store);
            var stub = new StubEdgeHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """{"riskScore":0.94,"verdict":"block","advisory":true,"highConfidence":true,"family":"clickfix_lolbin","concepts":["remote_download_exec","encoded_or_obfuscated_shell"],"judgeVersion":"1.1.0-edge","tier":"enterprise"}""",
                    Encoding.UTF8,
                    "application/json"),
            });
            client.EdgeJudgeHandlerFactoryForTests = () => stub;

            var result = await client.TryEscalateToEdgeJudgeAsync(
                MakeSuspiciousLocalScore(),
                "https://guard.opendkg.org/v1/neural/judge",
                licenseKeyOverride: "islic1.eyJ0aWVyIjoiZW50ZXJwcmlzZSJ9.AAAA");

            Assert.Equal(1, stub.CallCount);
            Assert.Equal("islic1.eyJ0aWVyIjoiZW50ZXJwcmlzZSJ9.AAAA", stub.LastLicenseHeader);
            Assert.NotNull(stub.LastBody);

            // Verify zero-PII contract: payload contains ONLY the 4 numeric/version fields
            using var sent = JsonDocument.Parse(stub.LastBody!);
            var props = sent.RootElement.EnumerateObject().Select(p => p.Name).OrderBy(n => n).ToArray();
            Assert.Equal(["dts", "embeddingsBase64", "encoderVersion", "scales"], props);

            Assert.True(result.EdgeVerified);
            Assert.Equal("1.1.0-edge", result.EdgeJudgeVersion);
            Assert.Equal("enterprise", result.EdgeTier);
            Assert.Equal(0.94f, result.RiskScore, 3);
            Assert.True(result.HighConfidence);
            Assert.Contains("encoded_or_obfuscated_shell", result.Concepts);
            Assert.Null(result.EscalationPayload);
        }
        finally
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", prevEnv);
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task Escalation_OnRateLimitOrError_FailsSafeToLocalVerdict()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lt-edge-429-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var prevEnv = Environment.GetEnvironmentVariable("LOCKTIER_OFFLINE");
        try
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", null);
            var store = new NeuralGuardSettingsStore(tempDir);
            store.Save(new NeuralGuardSettings(Enabled: true, EdgeJudgeEnabled: true));
            using var client = new NeuralGuardClient(store);
            var stub = new StubEdgeHandler((_, _) => new HttpResponseMessage(HttpStatusCode.TooManyRequests));
            client.EdgeJudgeHandlerFactoryForTests = () => stub;

            var local = MakeSuspiciousLocalScore();
            var result = await client.TryEscalateToEdgeJudgeAsync(local, "https://guard.opendkg.org/v1/neural/judge");

            Assert.Equal(1, stub.CallCount);
            Assert.False(result.EdgeVerified);
            Assert.Equal(local.RiskScore, result.RiskScore);
            Assert.Equal(local.Family, result.Family);
            Assert.Null(result.EscalationPayload);
        }
        finally
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", prevEnv);
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
