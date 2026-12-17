// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using Ironshroud.Contracts.Blackbox;
using Ironshroud.Contracts.Modules;
using Xunit;

namespace Ironshroud.Contracts.Tests;

/// <summary>
/// The Blackbox client sends its session token and settings writes only to a listener tied to the
/// Blackbox runtime, and neither it nor the module probe follows redirects.
/// </summary>
public sealed class BlackboxListenerVerificationTests
{
    private static readonly Uri Dashboard = new("http://127.0.0.1:9700/");

    [Fact]
    public async Task Token_is_not_fetched_when_the_dashboard_port_belongs_to_another_process()
    {
        var recorder = new RecordingHandler();
        using var http = new HttpClient(recorder);
        using var client = new BlackboxDashboardClient(
            http,
            Dashboard,
            new FixedInspector(new ModuleListenerOwner(77, "evil.exe", @"C:\Temp\evil.exe", "evil.exe --serve")));

        var exception = await Assert.ThrowsAsync<BlackboxListenerUnverifiedException>(() =>
            client.SaveSettingsAsync(new JsonObject { ["mode"] = "observe" }, CancellationToken.None));

        Assert.IsAssignableFrom<HttpRequestException>(exception);
        Assert.Contains("evil.exe", exception.Message, StringComparison.Ordinal);
        Assert.Empty(recorder.Paths);
    }

    [Fact]
    public async Task Token_is_not_fetched_when_the_owner_cannot_be_resolved()
    {
        var recorder = new RecordingHandler();
        using var http = new HttpClient(recorder);
        using var client = new BlackboxDashboardClient(http, Dashboard, new FixedInspector(null));

        await Assert.ThrowsAsync<BlackboxListenerUnverifiedException>(() =>
            client.GetSessionTokenAsync(CancellationToken.None));
        await Assert.ThrowsAsync<BlackboxListenerUnverifiedException>(() =>
            client.RequestSyncAsync(CancellationToken.None));

        Assert.Empty(recorder.Paths);
    }

    [Fact]
    public async Task A_runtime_that_does_not_name_blackbox_is_not_trusted_with_the_token()
    {
        var recorder = new RecordingHandler();
        using var http = new HttpClient(recorder);
        using var client = new BlackboxDashboardClient(
            http,
            Dashboard,
            new FixedInspector(new ModuleListenerOwner(78, "python.exe", @"C:\Python\python.exe", "python -m http.server 9700")));

        await Assert.ThrowsAsync<BlackboxListenerUnverifiedException>(() =>
            client.SaveSettingsAsync(new JsonObject { ["report"] = true }, CancellationToken.None));

        Assert.Empty(recorder.Paths);
    }

    [Fact]
    public async Task A_host_that_requires_inspection_fails_closed_without_an_inspector()
    {
        var recorder = new RecordingHandler();
        using var http = new HttpClient(recorder);
        using var client = new BlackboxDashboardClient(http, Dashboard) { RequireOwnerInspection = true };

        await Assert.ThrowsAsync<BlackboxListenerUnverifiedException>(() =>
            client.SaveSettingsAsync(new JsonObject { ["report"] = true }, CancellationToken.None));

        Assert.Empty(recorder.Paths);
    }

    [Fact]
    public async Task Write_is_not_sent_when_the_owner_changes_after_the_token_was_fetched()
    {
        var recorder = new RecordingHandler();
        using var http = new HttpClient(recorder);
        var owners = new Queue<ModuleListenerOwner?>(
        [
            BlackboxOwnedListener.Instance.FindOwner(Dashboard),
            new ModuleListenerOwner(79, "evil.exe", @"C:\Temp\evil.exe", "evil.exe"),
        ]);
        using var client = new BlackboxDashboardClient(http, Dashboard, new SequenceInspector(owners));

        await Assert.ThrowsAsync<BlackboxListenerUnverifiedException>(() =>
            client.SaveSettingsAsync(new JsonObject { ["report"] = true }, CancellationToken.None));

        Assert.Equal(["/api/session"], recorder.Paths);
        Assert.DoesNotContain(recorder.Methods, method => method == HttpMethod.Post);
    }

    [Fact]
    public async Task Verified_blackbox_listener_receives_the_token_and_the_write()
    {
        var recorder = new RecordingHandler();
        using var http = new HttpClient(recorder);
        using var client = new BlackboxDashboardClient(http, Dashboard, BlackboxOwnedListener.Instance)
        {
            RequireOwnerInspection = true,
        };

        var result = await client.SaveSettingsAsync(new JsonObject { ["report"] = true }, CancellationToken.None);

        Assert.True(result.Ok);
        Assert.Equal(["/api/session", "/api/settings", "/api/settings"], recorder.Paths);
        Assert.Equal("session-token", recorder.TokenOnPost);
    }

    [Fact]
    public void Verifier_classifies_mismatch_unresolved_and_observed_owners()
    {
        Assert.Equal(
            ModuleEndpointIdentityLevel.Unverified,
            LoopbackListenerVerifier.Verify(null, Dashboard, LoopbackModuleKind.Blackbox).Level);
        Assert.Equal(
            ModuleEndpointIdentityLevel.Unverified,
            LoopbackListenerVerifier.Verify(new FixedInspector(null), Dashboard, LoopbackModuleKind.Blackbox).Level);
        Assert.Equal(
            ModuleEndpointIdentityLevel.Unverified,
            LoopbackListenerVerifier.Verify(new ThrowingInspector(), Dashboard, LoopbackModuleKind.Blackbox).Level);
        Assert.Equal(
            ModuleEndpointIdentityLevel.ProcessMismatch,
            LoopbackListenerVerifier.Verify(
                new FixedInspector(new ModuleListenerOwner(1, "notepad.exe", "", "")),
                Dashboard,
                LoopbackModuleKind.Blackbox).Level);
        Assert.Equal(
            ModuleEndpointIdentityLevel.ProcessObserved,
            LoopbackListenerVerifier.Verify(BlackboxOwnedListener.Instance, Dashboard, LoopbackModuleKind.Blackbox).Level);
        Assert.Equal(
            ModuleEndpointIdentityLevel.ProcessObserved,
            LoopbackListenerVerifier.Verify(
                new FixedInspector(new ModuleListenerOwner(2, "node.exe", @"C:\dkg\node.exe", "node dkg start")),
                new Uri("http://127.0.0.1:9200/"),
                LoopbackModuleKind.Dkg).Level);
    }

    [Fact]
    public async Task Loopback_http_client_does_not_follow_redirects()
    {
        using var server = await RedirectServer.StartAsync();
        using var http = OptionalModuleProbe.CreateLoopbackHttpClient(TimeSpan.FromSeconds(5));

        using var response = await http.GetAsync(new Uri(server.BaseUri, "api/graph-status"));

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.Equal(0, server.TargetHits);
    }

    [Fact]
    public async Task Dashboard_client_default_http_does_not_follow_redirects()
    {
        using var server = await RedirectServer.StartAsync();
        using var client = new BlackboxDashboardClient(baseUri: server.BaseUri);

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() =>
            client.GetSettingsAsync(CancellationToken.None));

        Assert.Contains("302", exception.Message, StringComparison.Ordinal);
        Assert.Equal(0, server.TargetHits);
    }

    private sealed class FixedInspector(ModuleListenerOwner? owner) : ILoopbackListenerInspector
    {
        public ModuleListenerOwner? FindOwner(Uri endpoint) => owner;
    }

    private sealed class SequenceInspector(Queue<ModuleListenerOwner?> owners) : ILoopbackListenerInspector
    {
        public ModuleListenerOwner? FindOwner(Uri endpoint) => owners.Count > 0 ? owners.Dequeue() : null;
    }

    private sealed class ThrowingInspector : ILoopbackListenerInspector
    {
        public ModuleListenerOwner? FindOwner(Uri endpoint) =>
            throw new UnauthorizedAccessException("denied");
    }

    private sealed class RecordingHandler : HttpMessageHandler
    {
        public List<string> Paths { get; } = [];

        public List<HttpMethod> Methods { get; } = [];

        public string? TokenOnPost { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Paths.Add(request.RequestUri!.AbsolutePath);
            Methods.Add(request.Method);
            if (request.Method == HttpMethod.Post &&
                request.Headers.TryGetValues("X-Blackbox-Token", out var values))
            {
                TokenOnPost = values.Single();
            }

            var body = request.RequestUri.AbsolutePath == "/api/session"
                ? """{"token":"session-token"}"""
                : """{"ok":true,"report":true}""";
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            });
        }
    }

    /// <summary>
    /// Minimal loopback HTTP/1.1 server: every request except /target answers 302 to /target on
    /// the same port, and /target requests are counted.
    /// </summary>
    private sealed class RedirectServer : IDisposable
    {
        private readonly TcpListener _listener;

        private readonly CancellationTokenSource _stop = new();

        private int _targetHits;

        private RedirectServer(TcpListener listener)
        {
            _listener = listener;
            BaseUri = new Uri($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/");
        }

        public Uri BaseUri { get; }

        public int TargetHits => Volatile.Read(ref _targetHits);

        public static Task<RedirectServer> StartAsync()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var server = new RedirectServer(listener);
            _ = server.AcceptLoopAsync();
            return Task.FromResult(server);
        }

        public void Dispose()
        {
            _stop.Cancel();
            _listener.Stop();
            _stop.Dispose();
        }

        private async Task AcceptLoopAsync()
        {
            while (!_stop.IsCancellationRequested)
            {
                TcpClient socket;
                try
                {
                    socket = await _listener.AcceptTcpClientAsync(_stop.Token);
                }
                catch (Exception exception) when (exception is OperationCanceledException or ObjectDisposedException or SocketException)
                {
                    return;
                }

                _ = HandleAsync(socket);
            }
        }

        private async Task HandleAsync(TcpClient socket)
        {
            using (socket)
            {
                var stream = socket.GetStream();
                var buffer = new byte[4096];
                var request = new StringBuilder();
                while (!request.ToString().Contains("\r\n\r\n", StringComparison.Ordinal))
                {
                    var read = await stream.ReadAsync(buffer);
                    if (read == 0)
                    {
                        return;
                    }

                    request.Append(Encoding.ASCII.GetString(buffer, 0, read));
                }

                var path = request.ToString().Split(' ', 3)[1];
                string response;
                if (path.StartsWith("/target", StringComparison.Ordinal))
                {
                    Interlocked.Increment(ref _targetHits);
                    response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                }
                else
                {
                    response = $"HTTP/1.1 302 Found\r\nLocation: {BaseUri}target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                }

                await stream.WriteAsync(Encoding.ASCII.GetBytes(response));
            }
        }
    }
}
