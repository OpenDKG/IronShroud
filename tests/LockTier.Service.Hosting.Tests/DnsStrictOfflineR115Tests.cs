// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using LockTier.Contracts;
using LockTier.Contracts.Privacy;
using LockTier.Core;
using LockTier.Service.Hosting.Dns;
using Xunit;

namespace LockTier.Service.Hosting.Tests;

[CollectionDefinition("R115DnsStrictOfflineSerial", DisableParallelization = true)]
public sealed class R115DnsStrictOfflineSerialDefinition
{
}

/// <summary>
/// SO-03: Privacy Shield DNS must fail closed to a local SERVFAIL while Strict Offline Mode is
/// active (environment, config file, or managed ForceStrictOffline policy) and open no upstream
/// DoH/UDP/TCP sockets. Local blocklist blocking stays local.
/// </summary>
[Collection("R115DnsStrictOfflineSerial")]
public sealed class DnsStrictOfflineR115Tests
{
    private const int NoError = 0;
    private const int ServFail = 2;
    private const int NxDomain = 3;

    private static readonly PrivacyShieldSettings OpenSettings = new() { Categories = PrivacyCategory.None };

    [Fact]
    public async Task Offline_env_returns_servfail_without_contacting_doh_or_plain_upstreams()
    {
        using var scope = new DnsGateScope(offlineEnv: "1", configOffline: false, managedOffline: false);
        Assert.True(StrictOfflineGate.IsActive());

        await AssertOfflineBlockingAsync();

        // Local blocklist decisions still work while offline and never touch an upstream.
        using var doh = new CountingDohHandler();
        var blockedPolicy = PrivacyShieldPolicy.Create(new PrivacyShieldSettings
        {
            Categories = PrivacyCategory.None,
            BlockedDomains = ["blocked.example"],
        });
        await using var blockedServer = await CreateServerAsync(blockedPolicy, [DohTarget()], doh);
        var blocked = await QueryUdpAsync(blockedServer.Port, "ads.blocked.example");
        Assert.Equal(NxDomain, blocked[3] & 0x0F);
        Assert.Equal(0, doh.Calls);
        Assert.Equal(1, blockedServer.Snapshot(new PrivacyShieldSettings()).Blocked);
    }

    [Fact]
    public async Task Offline_config_returns_servfail_without_contacting_doh_or_plain_upstreams()
    {
        using var scope = new DnsGateScope(offlineEnv: null, configOffline: true, managedOffline: false);
        Assert.True(StrictOfflineGate.IsActive());

        await AssertOfflineBlockingAsync();
    }

    [Fact]
    public async Task Managed_force_strict_offline_returns_servfail_without_contacting_doh_or_plain_upstreams()
    {
        using var scope = new DnsGateScope(offlineEnv: null, configOffline: false, managedOffline: true);
        Assert.True(StrictOfflineGate.IsActive());

        await AssertOfflineBlockingAsync();
    }

    [Fact]
    public async Task Online_allowed_queries_still_forward_to_doh_and_plain_upstreams()
    {
        using var scope = new DnsGateScope(offlineEnv: null, configOffline: false, managedOffline: false);
        Assert.False(StrictOfflineGate.IsActive());

        using var doh = new CountingDohHandler();
        await using var dohServer = await CreateServerAsync(OpenPolicy(), [DohTarget()], doh);
        var dohReply = await QueryUdpAsync(dohServer.Port, "allowed.example");
        Assert.Equal(NoError, dohReply[3] & 0x0F);
        Assert.Equal(1, doh.Calls);
        Assert.Equal(1, dohServer.Snapshot(OpenSettings).Allowed);

        await using var sink = PlainUpstreamSink.Create();
        await using var plainServer = await CreateServerAsync(
            OpenPolicy(),
            [new DnsUpstreamTarget(new IPEndPoint(IPAddress.Loopback, sink.Port))],
            dohHandler: null);
        var plainUdpReply = await QueryUdpAsync(plainServer.Port, "allowed.example");
        Assert.Equal(NoError, plainUdpReply[3] & 0x0F);
        Assert.Equal(1, sink.UdpQueries);

        var plainTcpReply = await QueryTcpAsync(plainServer.Port, "allowed.example");
        Assert.Equal(NoError, plainTcpReply[3] & 0x0F);
        Assert.Equal(1, sink.TcpQueries);
    }

    private static async Task AssertOfflineBlockingAsync()
    {
        using var doh = new CountingDohHandler();
        await using var dohServer = await CreateServerAsync(OpenPolicy(), [DohTarget()], doh);
        var dohUdp = await QueryUdpAsync(dohServer.Port, "allowed.example");
        var dohTcp = await QueryTcpAsync(dohServer.Port, "allowed.example");
        Assert.Equal(ServFail, dohUdp[3] & 0x0F);
        Assert.Equal(ServFail, dohTcp[3] & 0x0F);
        Assert.Equal(0, doh.Calls);
        var dohStatus = dohServer.Snapshot(OpenSettings);
        Assert.Equal(0, dohStatus.Allowed);
        Assert.Equal(2, dohStatus.Errors);

        await using var sink = PlainUpstreamSink.Create();
        await using var plainServer = await CreateServerAsync(
            OpenPolicy(),
            [new DnsUpstreamTarget(new IPEndPoint(IPAddress.Loopback, sink.Port))],
            dohHandler: null);
        var plainUdp = await QueryUdpAsync(plainServer.Port, "allowed.example");
        var plainTcp = await QueryTcpAsync(plainServer.Port, "allowed.example");
        Assert.Equal(ServFail, plainUdp[3] & 0x0F);
        Assert.Equal(ServFail, plainTcp[3] & 0x0F);
        Assert.Equal(0, sink.UdpQueries);
        Assert.Equal(0, sink.TcpQueries);
        Assert.Equal(0, plainServer.Snapshot(OpenSettings).Allowed);
    }

    private static DnsUpstreamTarget DohTarget() => new(
        PlainEndpoint: null,
        DohUri: new Uri("https://1.1.1.1/dns-query"),
        BootstrapAddress: IPAddress.Parse("1.1.1.1"),
        FallbackToPlainAllowed: false);

    private static PrivacyShieldPolicy OpenPolicy() => PrivacyShieldPolicy.Create(OpenSettings);

    private static async Task<DnsProxyServer> CreateServerAsync(
        PrivacyShieldPolicy policy,
        IReadOnlyList<DnsUpstreamTarget> targets,
        HttpMessageHandler? dohHandler)
    {
        const int attempts = 10;
        for (var attempt = 1; attempt <= attempts; attempt++)
        {
            var port = FindFreeTcpPort();
            try
            {
                var server = new DnsProxyServer(
                    policy,
                    targets,
                    port,
                    dohHandler: dohHandler);
                if (HasIpv4TcpListener(server))
                {
                    return server;
                }

                await server.DisposeAsync();
            }
            catch (SocketException) when (attempt < attempts)
            {
            }

            await Task.Delay(25);
        }

        throw new InvalidOperationException("The DNS proxy could not bind a TCP listener.");
    }

    private static bool HasIpv4TcpListener(DnsProxyServer server) =>
        typeof(DnsProxyServer)
            .GetField("_tcp4", BindingFlags.Instance | BindingFlags.NonPublic)!
            .GetValue(server) is not null;

    private static int FindFreeTcpPort()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        try
        {
            return ((IPEndPoint)probe.LocalEndpoint).Port;
        }
        finally
        {
            probe.Stop();
        }
    }

    private static async Task<byte[]> QueryUdpAsync(int port, string domain)
    {
        var query = BuildQuery(domain);
        using var client = new UdpClient(AddressFamily.InterNetwork);
        client.Connect(IPAddress.Loopback, port);
        await client.SendAsync(query, query.Length);

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var response = await client.ReceiveAsync(timeout.Token);
        Assert.Equal(query[0], response.Buffer[0]);
        Assert.Equal(query[1], response.Buffer[1]);
        return response.Buffer;
    }

    private static async Task<byte[]> QueryTcpAsync(int port, string domain)
    {
        var query = BuildQuery(domain);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var client = new TcpClient(AddressFamily.InterNetwork);
        await client.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
        using var stream = client.GetStream();
        await stream.WriteAsync(new byte[] { (byte)(query.Length >> 8), (byte)query.Length }, timeout.Token);
        await stream.WriteAsync(query, timeout.Token);
        await stream.FlushAsync(timeout.Token);

        var lengthBytes = new byte[2];
        await stream.ReadExactlyAsync(lengthBytes, timeout.Token);
        var responseLength = (lengthBytes[0] << 8) | lengthBytes[1];
        var response = new byte[responseLength];
        await stream.ReadExactlyAsync(response, timeout.Token);
        Assert.Equal(query[0], response[0]);
        Assert.Equal(query[1], response[1]);
        return response;
    }

    private static byte[] BuildQuery(string domain)
    {
        var labels = domain.Split('.');
        var length = 12 + labels.Sum(label => label.Length + 1) + 1 + 4;
        var query = new byte[length];
        BinaryPrimitives.WriteUInt16BigEndian(query.AsSpan(0, 2), 0x1234);
        BinaryPrimitives.WriteUInt16BigEndian(query.AsSpan(4, 2), 1);

        var offset = 12;
        foreach (var label in labels)
        {
            query[offset++] = (byte)label.Length;
            Encoding.ASCII.GetBytes(label).CopyTo(query, offset);
            offset += label.Length;
        }

        query[offset++] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(query.AsSpan(offset, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(query.AsSpan(offset + 2, 2), 1);
        return query;
    }

    private sealed class CountingDohHandler : HttpMessageHandler
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _calls);
            var wire = await request.Content!.ReadAsByteArrayAsync(cancellationToken);
            var reply = DnsProtocol.BuildResponse(wire, wire.Length, NoError);
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(reply),
            };
            response.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
            return response;
        }
    }

    /// <summary>Counting plain DNS upstream that answers UDP and TCP on one loopback port.</summary>
    private sealed class PlainUpstreamSink : IAsyncDisposable
    {
        private readonly UdpClient _udp;

        private readonly TcpListener _tcp;

        private readonly CancellationTokenSource _cancellation = new();

        private readonly Task _udpLoop;

        private readonly Task _tcpLoop;

        private int _udpQueries;

        private int _tcpQueries;

        private PlainUpstreamSink(UdpClient udp, TcpListener tcp)
        {
            _udp = udp;
            _tcp = tcp;
            Port = ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;
            _udpLoop = Task.Run(RunUdpAsync);
            _tcpLoop = Task.Run(RunTcpAsync);
        }

        public int Port { get; }

        public int UdpQueries => Volatile.Read(ref _udpQueries);

        public int TcpQueries => Volatile.Read(ref _tcpQueries);

        public static PlainUpstreamSink Create()
        {
            for (var attempt = 0; attempt < 20; attempt++)
            {
                var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
                var port = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
                try
                {
                    var tcp = new TcpListener(IPAddress.Loopback, port);
                    tcp.Start();
                    return new PlainUpstreamSink(udp, tcp);
                }
                catch (SocketException)
                {
                    udp.Dispose();
                }
            }

            throw new InvalidOperationException("Could not bind a plain DNS upstream sink.");
        }

        public async ValueTask DisposeAsync()
        {
            await _cancellation.CancelAsync();
            _udp.Dispose();
            _tcp.Stop();
            try
            {
                await Task.WhenAll(_udpLoop, _tcpLoop);
            }
            catch (Exception exception) when (exception is OperationCanceledException or ObjectDisposedException or SocketException)
            {
            }

            _cancellation.Dispose();
        }

        private async Task RunUdpAsync()
        {
            while (!_cancellation.IsCancellationRequested)
            {
                UdpReceiveResult request;
                try
                {
                    request = await _udp.ReceiveAsync(_cancellation.Token);
                }
                catch (Exception exception) when (exception is OperationCanceledException or ObjectDisposedException or SocketException)
                {
                    return;
                }

                Interlocked.Increment(ref _udpQueries);
                var reply = DnsProtocol.BuildResponse(request.Buffer, request.Buffer.Length, NoError);
                try
                {
                    await _udp.SendAsync(reply, reply.Length, request.RemoteEndPoint);
                }
                catch (Exception exception) when (exception is OperationCanceledException or ObjectDisposedException or SocketException)
                {
                    return;
                }
            }
        }

        private async Task RunTcpAsync()
        {
            while (!_cancellation.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _tcp.AcceptTcpClientAsync(_cancellation.Token);
                }
                catch (Exception exception) when (exception is OperationCanceledException or ObjectDisposedException or SocketException)
                {
                    return;
                }

                Interlocked.Increment(ref _tcpQueries);
                using (client)
                {
                    try
                    {
                        using var stream = client.GetStream();
                        var lengthBytes = new byte[2];
                        await stream.ReadExactlyAsync(lengthBytes, _cancellation.Token);
                        var length = (lengthBytes[0] << 8) | lengthBytes[1];
                        var query = new byte[length];
                        await stream.ReadExactlyAsync(query, _cancellation.Token);
                        var response = DnsProtocol.BuildResponse(query, query.Length, NoError);
                        await stream.WriteAsync(new byte[] { (byte)(response.Length >> 8), (byte)response.Length }, _cancellation.Token);
                        await stream.WriteAsync(response, _cancellation.Token);
                        await stream.FlushAsync(_cancellation.Token);
                    }
                    catch (Exception exception) when (exception is IOException or OperationCanceledException or ObjectDisposedException or SocketException)
                    {
                    }
                }
            }
        }
    }

    /// <summary>Serializes Strict Offline state changes (env, config path, managed policy seam).</summary>
    private sealed class DnsGateScope : IDisposable
    {
        private readonly string? _previousOffline =
            Environment.GetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable);

        private readonly string? _previousConfig =
            Environment.GetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable);

        private readonly PropertyInfo _policyProperty;

        private readonly object? _previousLoader;

        private readonly string _configPath;

        public DnsGateScope(string? offlineEnv, bool configOffline, bool managedOffline)
        {
            _configPath = Path.Combine(
                Path.GetTempPath(),
                $"locktier-r115-dns-offline-{Guid.NewGuid():N}.json");
            File.WriteAllText(
                _configPath,
                configOffline
                    ? """{"mode":"block","offlineMode":true}"""
                    : """{"mode":"block","offlineMode":false}""");
            Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, offlineEnv);
            Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, _configPath);

            var bridgeType = Type.GetType("LockTier.Core.StrictOfflineManagedPolicyBridge, LockTier.Core");
            Assert.NotNull(bridgeType);
            _policyProperty = bridgeType!.GetProperty(
                "ManagedPolicyLoaderForTests",
                BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public)!;
            Assert.NotNull(_policyProperty);
            _previousLoader = _policyProperty.GetValue(null);
            _policyProperty.SetValue(null, (Func<EnterpriseManagedPolicy>)(() =>
                new EnterpriseManagedPolicy
                {
                    IsEnforced = managedOffline,
                    ForceStrictOffline = managedOffline,
                }));
        }

        public void Dispose()
        {
            _policyProperty.SetValue(null, _previousLoader);
            Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, _previousOffline);
            Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, _previousConfig);
            try
            {
                File.Delete(_configPath);
            }
            catch (IOException)
            {
            }
        }
    }
}
