// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class GatewaySseDlpHardeningTests
{
    private sealed class FnHandler(Func<HttpResponseMessage> factory) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(factory());
    }

    private sealed class ChunkedStream(byte[] data, int chunkSize) : Stream
    {
        private int _pos;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => data.Length;
        public override long Position { get => _pos; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = Math.Min(Math.Min(count, chunkSize), data.Length - _pos);
            if (n <= 0) return 0;
            Buffer.BlockCopy(data, _pos, buffer, offset, n);
            _pos += n;
            return n;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var n = Math.Min(Math.Min(buffer.Length, chunkSize), data.Length - _pos);
            if (n <= 0) return ValueTask.FromResult(0);
            data.AsSpan(_pos, n).CopyTo(buffer.Span);
            _pos += n;
            return ValueTask.FromResult(n);
        }
    }

    private static int FreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static async Task<(int Status, string Body)> RunAsync(Func<HttpResponseMessage> responseFactory)
    {
        using var handler = new FnHandler(responseFactory);
        using var gw = new LockTierGatewayEngine(
            new Uri("https://mock.upstream.local"),
            mode: "block",
            redactSecrets: false,
            upstreamHttp: new HttpClient(handler));
        var port = FreePort();
        var prefix = $"http://127.0.0.1:{port}/";
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var serverTask = gw.RunHttpListenerAsync(prefix, TextWriter.Null, cts.Token);
        await Task.Delay(180);
        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
        using var resp = await client.GetAsync(prefix + "v1/chat/completions");
        var body = await resp.Content.ReadAsStringAsync();
        cts.Cancel();
        try { await serverTask; } catch { }
        return ((int)resp.StatusCode, body);
    }

    private static HttpResponseMessage Sse(string body)
    {
        var msg = new HttpResponseMessage(HttpStatusCode.OK);
        msg.Content = new StreamContent(new ChunkedStream(Encoding.UTF8.GetBytes(body), 7));
        msg.Content.Headers.TryAddWithoutValidation("Content-Type", "text/event-stream");
        return msg;
    }

    [Fact]
    public async Task Sse_cross_field_filler_and_unlisted_vendor_field_splits_are_blocked()
    {
        var key = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456";
        var prefix = key[..14];
        var suffix = key[14..];
        var filler = new string('x', 600);
        var bigFiller = new string('y', 800);
        var body = "data: {\"choices\":[{\"delta\":{\"content\":\"" + prefix + "\",\"reasoning_content\":\"" + filler + "\"}}]}\n\n";
        for (var i = 0; i < 6; i++)
        {
            body += "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"" + bigFiller + "\"}}]}\n\n";
        }

        body += "data: {\"choices\":[{\"delta\":{\"content\":\"" + suffix + "\"}}]}\n\ndata: [DONE]\n\n";
        var crossField = await RunAsync(() => Sse(body));
        Assert.Contains("locktier_gateway_response_blocked", crossField.Body, StringComparison.Ordinal);
        Assert.DoesNotContain(suffix, crossField.Body, StringComparison.Ordinal);

        var custom =
            "data: {\"custom_vendor\":{\"answer_fragment\":\"" + prefix + "\"}}\n\n" +
            "data: {\"custom_vendor\":{\"answer_fragment\":\"" + suffix + "\"}}\n\ndata: [DONE]\n\n";
        var customResult = await RunAsync(() => Sse(custom));
        Assert.Contains("locktier_gateway_response_blocked", customResult.Body, StringComparison.Ordinal);
        Assert.DoesNotContain(suffix, customResult.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sse_gzip_content_encoding_is_routed_through_bounded_inspection()
    {
        var key = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456";
        byte[] gzipBytes;
        using (var ms = new MemoryStream())
        {
            using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
            {
                var plain = Encoding.UTF8.GetBytes($"data: {{\"choices\":[{{\"delta\":{{\"content\":\"{key}\"}}}}]}}\n\ndata: [DONE]\n\n");
                gz.Write(plain, 0, plain.Length);
            }

            gzipBytes = ms.ToArray();
        }

        var result = await RunAsync(() =>
        {
            var msg = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(new MemoryStream(gzipBytes)),
            };
            msg.Content.Headers.TryAddWithoutValidation("Content-Type", "text/event-stream");
            msg.Content.Headers.ContentEncoding.Add("gzip");
            return msg;
        });

        Assert.Equal(502, result.Status);
    }
}
