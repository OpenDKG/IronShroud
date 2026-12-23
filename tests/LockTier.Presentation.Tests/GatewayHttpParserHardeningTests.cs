// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class GatewayHttpParserHardeningTests
{
    private sealed class RecordingHandler : HttpMessageHandler
    {
        public Dictionary<string, string> LastHeaders { get; } = new(StringComparer.OrdinalIgnoreCase);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastHeaders.Clear();
            foreach (var header in request.Headers)
            {
                LastHeaders[header.Key] = string.Join(",", header.Value);
            }

            if (request.Content is not null)
            {
                foreach (var header in request.Content.Headers)
                {
                    LastHeaders[header.Key] = string.Join(",", header.Value);
                }

                _ = await request.Content.ReadAsStringAsync(cancellationToken);
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"ok\":true}", Encoding.UTF8, "application/json"),
            };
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

    [Fact]
    public async Task Gateway_strips_connection_nominated_and_proxy_connection_headers()
    {
        var handler = new RecordingHandler();
        using var gw = new LockTierGatewayEngine(
            new Uri("https://mock.upstream.local"),
            mode: "block",
            redactSecrets: false,
            upstreamHttp: new HttpClient(handler));
        var port = FreePort();
        var prefix = $"http://127.0.0.1:{port}/";
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var serverTask = gw.RunHttpListenerAsync(prefix, TextWriter.Null, cts.Token);
        await Task.Delay(200);

        using var client = new HttpClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, prefix + "v1/chat/completions")
        {
            Content = new StringContent("{}", Encoding.UTF8, "application/json"),
        };
        request.Headers.TryAddWithoutValidation("Connection", "X-Internal-Auth, X-Forwarded-For");
        request.Headers.TryAddWithoutValidation("X-Internal-Auth", "forged-admin");
        request.Headers.TryAddWithoutValidation("X-Forwarded-For", "10.9.8.7");
        request.Headers.TryAddWithoutValidation("Proxy-Connection", "X-Proxy-Token");
        request.Headers.TryAddWithoutValidation("X-Proxy-Token", "secret-hop");
        request.Headers.TryAddWithoutValidation("X-Keep-Me", "yes");
        using var _ = await client.SendAsync(request);

        cts.Cancel();
        try
        {
            await serverTask;
        }
        catch
        {
        }

        Assert.False(handler.LastHeaders.ContainsKey("X-Internal-Auth"));
        Assert.False(handler.LastHeaders.ContainsKey("X-Forwarded-For"));
        Assert.False(handler.LastHeaders.ContainsKey("Proxy-Connection"));
        Assert.False(handler.LastHeaders.ContainsKey("X-Proxy-Token"));
        Assert.True(handler.LastHeaders.ContainsKey("X-Keep-Me"));
    }
}
