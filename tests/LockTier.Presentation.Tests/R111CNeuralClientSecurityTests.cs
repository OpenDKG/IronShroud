// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using LockTier.Contracts;
using LockTier.Contracts.Neural;
using LockTier.Core;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

/// <summary>
/// R111-C regressions for the Hybrid Edge Neural Judge bridge: strict offline gates,
/// zero-PII escalation payload, bounded response handling and fail-safe Stage-1 fallback.
/// </summary>
[Collection("R95StrictOffline")]
public sealed class R111CNeuralClientSecurityTests
{
    private sealed class StubEdgeHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;
        public int CallCount { get; private set; }
        public string? LastBody { get; private set; }

        public StubEdgeHandler(Func<HttpRequestMessage, HttpResponseMessage> responder)
            => _responder = responder;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            CallCount++;
            LastBody = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            return _responder(request);
        }
    }

    private sealed class OversizeReadStream : Stream
    {
        private readonly long _length;
        private long _position;
        public long BytesRead { get; private set; }

        public OversizeReadStream(long length) => _length = length;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => _length;
        public override long Position { get => _position; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        private int Fill(byte[] buffer, int offset, int count)
        {
            var remaining = _length - _position;
            if (remaining <= 0) return 0;
            var n = (int)Math.Min(count, remaining);
            Array.Fill(buffer, (byte)'A', offset, n);
            _position += n;
            BytesRead += n;
            return n;
        }

        public override int Read(byte[] buffer, int offset, int count) => Fill(buffer, offset, count);
    }

    private sealed class StalledResponseStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            return 0;
        }
    }

    private static NeuralScoreResult MakeLocalScore(
        string family = "clickfix_lure",
        IReadOnlyList<string>? concepts = null,
        NeuralEscalationPayload? escalation = null)
    {
        if (escalation is null)
        {
            var rawBytes = new byte[128];
            for (var i = 0; i < rawBytes.Length; i++) rawBytes[i] = (byte)(i - 64);
            escalation = new NeuralEscalationPayload(
                EncoderVersion: "1.2.0",
                EmbeddingsBase64: Convert.ToBase64String(rawBytes),
                Scales: [0.025f],
                Dts: [0.5f]);
        }

        return new NeuralScoreResult(
            RiskScore: 0.62f,
            Advisory: true,
            HighConfidence: false,
            Family: family,
            Concepts: concepts ?? ["obfuscated_shell"],
            LatencyMs: 1.8f,
            EscalationPayload: escalation);
    }

    private static string CreateTempDir(string prefix)
    {
        var dir = Path.Combine(Path.GetTempPath(), $"{prefix}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void TryDelete(string dir)
    {
        try { Directory.Delete(dir, recursive: true); } catch { }
    }

    [Fact]
    public async Task R111C_Escalation_BlockedByOfflineConfigFileOfflineModeTrue_SendsZeroRequests()
    {
        var tempDir = CreateTempDir("r111c-offline-config");
        var modePath = Path.Combine(tempDir, "locktierguard-mode.json");
        File.WriteAllText(modePath, "{\"mode\":\"audit\",\"offlineMode\":true}\n");
        var prevOffline = Environment.GetEnvironmentVariable("LOCKTIER_OFFLINE");
        var prevConfig = Environment.GetEnvironmentVariable("LOCKTIER_OFFLINE_CONFIG");
        var prevPolicy = LockTierGuardModeStore.ManagedPolicyLoaderForTests;
        try
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", null);
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE_CONFIG", modePath);
            LockTierGuardModeStore.ManagedPolicyLoaderForTests = null;

            Assert.True(StrictOfflineGate.IsActive());
            Assert.True(LockTierGuardModeStore.IsStrictOfflineActive());

            var store = new NeuralGuardSettingsStore(tempDir);
            store.Save(new NeuralGuardSettings(Enabled: true, EdgeJudgeEnabled: true));
            using var client = new NeuralGuardClient(store);
            var stub = new StubEdgeHandler(_ => new HttpResponseMessage(HttpStatusCode.OK));
            client.EdgeJudgeHandlerFactoryForTests = () => stub;

            var local = MakeLocalScore();
            var result = await client.TryEscalateToEdgeJudgeAsync(local, "https://guard.opendkg.org/v1/neural/judge");

            Assert.Equal(0, stub.CallCount);
            Assert.False(result.EdgeVerified);
            Assert.Equal(local.RiskScore, result.RiskScore);
            Assert.Equal(local.Family, result.Family);
            Assert.Null(result.EscalationPayload);
            Assert.False(NeuralGuardClient.CanUseEdgeJudge(new NeuralGuardSettings(EdgeJudgeEnabled: true), out var reason));
            Assert.Contains("Strict Offline", reason, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            LockTierGuardModeStore.ManagedPolicyLoaderForTests = prevPolicy;
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", prevOffline);
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE_CONFIG", prevConfig);
            TryDelete(tempDir);
        }
    }

    [Fact]
    public async Task R111C_Escalation_BlockedByOfflineEnvTrue_SendsZeroRequests()
    {
        var tempDir = CreateTempDir("r111c-offline-env");
        var prevOffline = Environment.GetEnvironmentVariable("LOCKTIER_OFFLINE");
        var prevConfig = Environment.GetEnvironmentVariable("LOCKTIER_OFFLINE_CONFIG");
        try
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE_CONFIG", null);
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", "true");
            var store = new NeuralGuardSettingsStore(tempDir);
            store.Save(new NeuralGuardSettings(Enabled: true, EdgeJudgeEnabled: true));
            using var client = new NeuralGuardClient(store);
            var stub = new StubEdgeHandler(_ => new HttpResponseMessage(HttpStatusCode.OK));
            client.EdgeJudgeHandlerFactoryForTests = () => stub;

            var result = await client.TryEscalateToEdgeJudgeAsync(MakeLocalScore(), "https://guard.opendkg.org/v1/neural/judge");

            Assert.Equal(0, stub.CallCount);
            Assert.False(result.EdgeVerified);
            Assert.Null(result.EscalationPayload);
        }
        finally
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", prevOffline);
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE_CONFIG", prevConfig);
            TryDelete(tempDir);
        }
    }

    [Fact]
    public async Task R111C_Escalation_PayloadContainsOnlyFourZeroPiiFields()
    {
        var tempDir = CreateTempDir("r111c-payload");
        var prevOffline = Environment.GetEnvironmentVariable("LOCKTIER_OFFLINE");
        try
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", null);
            var store = new NeuralGuardSettingsStore(tempDir);
            store.Save(new NeuralGuardSettings(Enabled: true, EdgeJudgeEnabled: true));
            using var client = new NeuralGuardClient(store);
            var stub = new StubEdgeHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    "{\"riskScore\":0.94,\"advisory\":true,\"highConfidence\":true,\"family\":\"clickfix_lure\",\"concepts\":[\"obfuscated_shell\"],\"judgeVersion\":\"1.2.0-edge\",\"tier\":\"community\"}",
                    Encoding.UTF8,
                    "application/json"),
            });
            client.EdgeJudgeHandlerFactoryForTests = () => stub;

            var local = MakeLocalScore(
                family: @"C:\Users\alice\secret-family",
                concepts: ["concept-ENTITY-SENTINEL-42"]);
            var result = await client.TryEscalateToEdgeJudgeAsync(local, "https://guard.opendkg.org/v1/neural/judge");

            Assert.Equal(1, stub.CallCount);
            Assert.NotNull(stub.LastBody);
            using var doc = JsonDocument.Parse(stub.LastBody!);
            var root = doc.RootElement;
            var names = root.EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal).ToArray();
            Assert.Equal(["dts", "embeddingsBase64", "encoderVersion", "scales"], names);
            Assert.Equal("1.2.0", root.GetProperty("encoderVersion").GetString());
            Assert.Equal(local.EscalationPayload!.EmbeddingsBase64, root.GetProperty("embeddingsBase64").GetString());
            Assert.Equal(JsonValueKind.Array, root.GetProperty("scales").ValueKind);
            Assert.Equal(JsonValueKind.Array, root.GetProperty("dts").ValueKind);
            Assert.Equal(1, root.GetProperty("scales").GetArrayLength());
            Assert.Equal(1, root.GetProperty("dts").GetArrayLength());
            Assert.DoesNotContain(@"C:\Users\alice", stub.LastBody!, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("alice", stub.LastBody!, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("secret-family", stub.LastBody!, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("ENTITY-SENTINEL-42", stub.LastBody!, StringComparison.OrdinalIgnoreCase);
            Assert.True(result.EdgeVerified);
            Assert.Equal("1.2.0-edge", result.EdgeJudgeVersion);
            Assert.Null(result.EscalationPayload);
        }
        finally
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", prevOffline);
            TryDelete(tempDir);
        }
    }

    [Fact]
    public async Task R111C_Escalation_OnHttpErrorsAndMalformedJson_FailsSafeToLocalVerdict()
    {
        var responses = new (HttpStatusCode Status, string Body)[]
        {
            (HttpStatusCode.InternalServerError, "{\"error\":\"boom\"}"),
            (HttpStatusCode.TooManyRequests, "{\"error\":\"rate limit\"}"),
            (HttpStatusCode.OK, "not json at all"),
            (HttpStatusCode.OK, "{}"),
            (HttpStatusCode.OK, "[]"),
            (HttpStatusCode.OK, "{\"riskScore\":\"0.99\"}"),
            (HttpStatusCode.OK, "{\"riskScore\":null}"),
            (HttpStatusCode.OK, "{\"riskScore\":1e400}"),
            (HttpStatusCode.OK, "{\"riskScore\":-0.01}"),
            (HttpStatusCode.OK, "{\"riskScore\":1.01}"),
            (HttpStatusCode.OK, "{\"riskScore\":0.9,\"matrices\":{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":{\"g\":{\"h\":{\"i\":{\"j\":{\"k\":{\"l\":{\"m\":{\"n\":{\"o\":{\"p\":1}}}}}}}}}}}}}}}}}"),
            (HttpStatusCode.OK, ""),
        };

        foreach (var (status, body) in responses)
        {
            var tempDir = CreateTempDir("r111c-edge-error");
            var prevOffline = Environment.GetEnvironmentVariable("LOCKTIER_OFFLINE");
            try
            {
                Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", null);
                var store = new NeuralGuardSettingsStore(tempDir);
                store.Save(new NeuralGuardSettings(Enabled: true, EdgeJudgeEnabled: true));
                using var client = new NeuralGuardClient(store);
                var stub = new StubEdgeHandler(_ => new HttpResponseMessage(status)
                {
                    Content = new StringContent(body, Encoding.UTF8, "application/json"),
                });
                client.EdgeJudgeHandlerFactoryForTests = () => stub;
                var local = MakeLocalScore();

                var result = await client.TryEscalateToEdgeJudgeAsync(local, "https://guard.opendkg.org/v1/neural/judge");

                Assert.Equal(1, stub.CallCount);
                Assert.False(result.EdgeVerified, $"Malformed edge response {status} {body} must fail safe.");
                Assert.Equal(local.RiskScore, result.RiskScore);
                Assert.Equal(local.Family, result.Family);
                Assert.Equal(local.Advisory, result.Advisory);
                Assert.Equal(local.Concepts, result.Concepts);
                Assert.Null(result.EscalationPayload);
            }
            finally
            {
                Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", prevOffline);
                TryDelete(tempDir);
            }
        }
    }

    [Fact]
    public async Task R111C_Escalation_OnStalledResponseBody_TimesOutAndFailsSafe()
    {
        var tempDir = CreateTempDir("r111c-edge-stall");
        var prevOffline = Environment.GetEnvironmentVariable("LOCKTIER_OFFLINE");
        try
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", null);
            var store = new NeuralGuardSettingsStore(tempDir);
            store.Save(new NeuralGuardSettings(Enabled: true, EdgeJudgeEnabled: true));
            using var client = new NeuralGuardClient(store);
            var stub = new StubEdgeHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(new StalledResponseStream()),
            });
            client.EdgeJudgeHandlerFactoryForTests = () => stub;
            var local = MakeLocalScore();

            var sw = Stopwatch.StartNew();
            var result = await client.TryEscalateToEdgeJudgeAsync(local, "https://guard.opendkg.org/v1/neural/judge");
            sw.Stop();

            Assert.Equal(1, stub.CallCount);
            Assert.False(result.EdgeVerified);
            Assert.Equal(local.RiskScore, result.RiskScore);
            Assert.Null(result.EscalationPayload);
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(6), $"Stalled response took {sw.Elapsed}.");
        }
        finally
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", prevOffline);
            TryDelete(tempDir);
        }
    }

    [Fact]
    public async Task R111C_Escalation_OnHangingLoopbackEdgeServer_TimesOutAndFailsSafe()
    {
        var tempDir = CreateTempDir("r111c-edge-hang");
        var prevOffline = Environment.GetEnvironmentVariable("LOCKTIER_OFFLINE");
        var listener = new TcpListener(IPAddress.Loopback, 0);
        try
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", null);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var acceptTask = listener.AcceptTcpClientAsync();
            var store = new NeuralGuardSettingsStore(tempDir);
            store.Save(new NeuralGuardSettings(Enabled: true, EdgeJudgeEnabled: true));
            using var client = new NeuralGuardClient(store);
            var local = MakeLocalScore();

            var sw = Stopwatch.StartNew();
            var result = await client.TryEscalateToEdgeJudgeAsync(local, $"http://127.0.0.1:{port}/v1/neural/judge");
            sw.Stop();

            Assert.False(result.EdgeVerified);
            Assert.Equal(local.RiskScore, result.RiskScore);
            Assert.Null(result.EscalationPayload);
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(6), $"Hanging server took {sw.Elapsed}.");
            if (acceptTask.IsCompletedSuccessfully)
            {
                using var accepted = await acceptTask;
            }
        }
        finally
        {
            listener.Stop();
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", prevOffline);
            TryDelete(tempDir);
        }
    }

    [Fact]
    public async Task R111C_Escalation_OversizedEdgeResponse_IsBoundedAndFailsSafe()
    {
        foreach (var declareContentLength in new[] { false, true })
        {
            var tempDir = CreateTempDir("r111c-edge-oversize");
            var prevOffline = Environment.GetEnvironmentVariable("LOCKTIER_OFFLINE");
            OversizeReadStream? stream = null;
            try
            {
                Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", null);
                var store = new NeuralGuardSettingsStore(tempDir);
                store.Save(new NeuralGuardSettings(Enabled: true, EdgeJudgeEnabled: true));
                using var client = new NeuralGuardClient(store);
                var stub = new StubEdgeHandler(_ =>
                {
                    stream = new OversizeReadStream(1024 * 1024);
                    var content = new StreamContent(stream);
                    if (declareContentLength)
                    {
                        content.Headers.ContentLength = stream.Length;
                    }
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
                });
                client.EdgeJudgeHandlerFactoryForTests = () => stub;
                var local = MakeLocalScore();

                var result = await client.TryEscalateToEdgeJudgeAsync(local, "https://guard.opendkg.org/v1/neural/judge");

                Assert.Equal(1, stub.CallCount);
                Assert.False(result.EdgeVerified);
                Assert.Equal(local.RiskScore, result.RiskScore);
                Assert.Null(result.EscalationPayload);
                Assert.NotNull(stream);
                Assert.True(
                    stream!.BytesRead <= 64 * 1024,
                    $"Client read {stream.BytesRead} bytes of an oversized edge response (declareContentLength={declareContentLength}).");
                if (declareContentLength)
                {
                    Assert.Equal(0, stream.BytesRead);
                }
            }
            finally
            {
                Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", prevOffline);
                TryDelete(tempDir);
            }
        }
    }

    [Fact]
    public async Task R111C_Escalation_NonFiniteOrMismatchedPayload_IsNotSent()
    {
        var tempDir = CreateTempDir("r111c-payload-invalid");
        var prevOffline = Environment.GetEnvironmentVariable("LOCKTIER_OFFLINE");
        try
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", null);
            var store = new NeuralGuardSettingsStore(tempDir);
            store.Save(new NeuralGuardSettings(Enabled: true, EdgeJudgeEnabled: true));
            using var client = new NeuralGuardClient(store);
            var stub = new StubEdgeHandler(_ => new HttpResponseMessage(HttpStatusCode.OK));
            client.EdgeJudgeHandlerFactoryForTests = () => stub;

            var nanPayload = new NeuralEscalationPayload("1.2.0", Convert.ToBase64String(new byte[128]), [float.NaN], [0.5f]);
            var nanResult = await client.TryEscalateToEdgeJudgeAsync(MakeLocalScore(escalation: nanPayload), "https://guard.opendkg.org/v1/neural/judge");
            Assert.Equal(0, stub.CallCount);
            Assert.False(nanResult.EdgeVerified);
            Assert.Null(nanResult.EscalationPayload);

            var mismatched = new NeuralEscalationPayload("1.2.0", Convert.ToBase64String(new byte[128]), [0.025f, 0.025f], [0.5f]);
            var mismatchResult = await client.TryEscalateToEdgeJudgeAsync(MakeLocalScore(escalation: mismatched), "https://guard.opendkg.org/v1/neural/judge");
            Assert.Equal(0, stub.CallCount);
            Assert.False(mismatchResult.EdgeVerified);
            Assert.Null(mismatchResult.EscalationPayload);
        }
        finally
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", prevOffline);
            TryDelete(tempDir);
        }
    }
}
