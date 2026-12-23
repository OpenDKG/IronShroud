// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using LockTier.Contracts.Privacy;
using LockTier.Service.Hosting.Dns;
using Xunit;

namespace LockTier.Service.Hosting.Tests;

public sealed class DnsPacketFuzzHardeningTests
{
    private static byte[] Header(ushort id, ushort flags, ushort qd, ushort an = 0) =>
    [
        (byte)(id >> 8), (byte)id,
        (byte)(flags >> 8), (byte)flags,
        (byte)(qd >> 8), (byte)qd,
        (byte)(an >> 8), (byte)an,
        0, 0, 0, 0,
    ];

    private static byte[] BuildQuery(string domain, ushort qtype = 1, ushort qclass = 1, ushort id = 0x1234)
    {
        var bytes = new List<byte>(Header(id, 0x0100, 1));
        foreach (var label in domain.Split('.'))
        {
            bytes.Add((byte)label.Length);
            bytes.AddRange(Encoding.ASCII.GetBytes(label));
        }

        bytes.Add(0);
        bytes.Add((byte)(qtype >> 8));
        bytes.Add((byte)qtype);
        bytes.Add((byte)(qclass >> 8));
        bytes.Add((byte)qclass);
        return bytes.ToArray();
    }

    private static byte[] ValidResponseFor(byte[] query, ushort idOverride = 0, byte rcode = 0)
    {
        Assert.True(DnsProtocol.TryParseQuery(query, out var parsed));
        var questionEnd = parsed!.QuestionEnd;
        var response = new byte[questionEnd + 16];
        query.AsSpan(0, questionEnd).CopyTo(response);
        response[0] = (byte)(idOverride >> 8);
        response[1] = (byte)idOverride;
        response[2] = 0x81;
        response[3] = (byte)(0x80 | (rcode & 0x0F));
        response[6] = 0;
        response[7] = 1; // ANCOUNT=1
        response[8] = 0; response[9] = 0; response[10] = 0; response[11] = 0;
        var answer = response.AsSpan(questionEnd);
        answer[0] = 0xC0;
        answer[1] = 0x0C;
        answer[2] = 0; answer[3] = 1; // A
        answer[4] = 0; answer[5] = 1; // IN
        answer[6] = 0; answer[7] = 0; answer[8] = 0; answer[9] = 60;
        answer[10] = 0; answer[11] = 4;
        answer[12] = 1; answer[13] = 2; answer[14] = 3; answer[15] = 4;
        return response;
    }

    [Fact]
    public void Dns_parser_rejects_malformed_pointer_loop_oversized_and_truncated_packets()
    {
        var valid = BuildQuery("blocked.example");
        var malformed = new List<byte[]>
        {
            Array.Empty<byte>(),
            new byte[11],
            Header(1, 0x0100, 0),
            Header(1, 0x0100, 2),
            Header(1, 0x0100, 1).Concat(new byte[] { 0x05, (byte)'a', (byte)'b' }).ToArray(),
            Header(1, 0x0100, 1).Concat(new byte[] { 0x40, (byte)'a' }).ToArray(),
            Header(1, 0x0100, 1).Concat(new byte[] { 0xC0, 0x0C, 0, 1, 0, 1 }).ToArray(),
            Header(1, 0x0100, 1).Concat(new byte[] { 0x03, (byte)'a', (byte)'b', (byte)'c', 0, 0, 1, 0 }).ToArray(),
            Header(1, 0x0100, 1).Concat(new byte[] { 0x03, (byte)'a', 0x01, (byte)'b', 0 }).ToArray(),
            Header(1, 0x0100, 1).Concat(new byte[] { 0x03, (byte)'a', (byte)'b', (byte)'c', 0, 0, 1 }).ToArray(),
            Header(1, 0x0100, 1).Concat(new byte[] { 0x00, 0, 1, 0, 1 }).ToArray(),
        };
        // Name longer than 253 bytes in wire form.
        var longName = new List<byte>(Header(1, 0x0100, 1));
        for (var i = 0; i < 5; i++)
        {
            longName.Add(63);
            longName.AddRange(Enumerable.Repeat((byte)'a', 63));
        }

        longName.Add(0);
        longName.AddRange(new byte[] { 0, 1, 0, 1 });
        malformed.Add(longName.ToArray());

        foreach (var packet in malformed)
        {
            Assert.False(DnsProtocol.TryParseQuery(packet, out _));
        }

        // Truncated final question byte of an otherwise valid query must be rejected.
        Assert.False(DnsProtocol.TryParseQuery(valid.AsSpan(0, valid.Length - 1), out _));
    }

    [Fact]
    public void Dns_parser_bounded_fuzz_corpus_never_throws_and_accepts_only_single_question()
    {
        var random = new Random(20261223);
        for (var i = 0; i < 2000; i++)
        {
            var length = random.Next(0, 64);
            var packet = new byte[length];
            random.NextBytes(packet);
            if (DnsProtocol.TryParseQuery(packet, out var parsed))
            {
                Assert.NotNull(parsed);
                Assert.InRange(parsed!.QuestionEnd, 13, packet.Length);
                Assert.InRange(parsed.Domain.Length, 1, 253);
                Assert.Equal(1, BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(4, 2)));
            }
        }
    }

    [Fact]
    public void Dns_blocked_response_and_error_builders_do_not_echo_trailing_additional_records()
    {
        var baseQuery = BuildQuery("Blocked.Example", qtype: 28, qclass: 1);
        var withEdns = baseQuery.Concat(new byte[] { 0x00, 0x00, 0x29, 0x10, 0x00, 0, 0, 0, 0, 0, 0, 0 }).ToArray();
        Assert.True(DnsProtocol.TryParseQuery(withEdns, out var parsed));
        Assert.Equal("blocked.example", parsed!.Domain);
        Assert.Equal(baseQuery.Length, parsed.QuestionEnd);

        var nxdomain = DnsProtocol.BuildResponse(withEdns, parsed.QuestionEnd, 3);
        Assert.Equal(parsed.QuestionEnd, nxdomain.Length);
        Assert.Equal(3, nxdomain[3] & 0x0F);
        Assert.True((nxdomain[2] & 0x80) != 0);
        Assert.Equal(1, BinaryPrimitives.ReadUInt16BigEndian(nxdomain.AsSpan(4, 2)));
        Assert.Equal(0, BinaryPrimitives.ReadUInt16BigEndian(nxdomain.AsSpan(10, 2)));

        var error = DnsProtocol.BuildError(withEdns, 1);
        Assert.Equal(12, error.Length);
        Assert.Equal(1, error[3] & 0x0F);
        Assert.Equal(0, BinaryPrimitives.ReadUInt16BigEndian(error.AsSpan(4, 2)));
        Assert.Empty(DnsProtocol.BuildError(new byte[] { 1, 2, 3 }, 1));
    }

    [Fact]
    public void Dns_response_matching_rejects_wrong_id_qr_question_or_length()
    {
        var query = BuildQuery("safe.example", id: 0xABCD);
        Assert.True(DnsProtocol.TryParseQuery(query, out var parsed));
        var questionEnd = parsed!.QuestionEnd;
        var good = ValidResponseFor(query, 0xABCD);
        Assert.True(DnsProtocol.IsMatchingResponse(query, questionEnd, good));
        Assert.False(DnsProtocol.IsMatchingResponse(query, questionEnd, good.AsSpan(0, questionEnd - 1)));
        var wrongId = (byte[])good.Clone();
        wrongId[1] ^= 0xFF;
        Assert.False(DnsProtocol.IsMatchingResponse(query, questionEnd, wrongId));
        var notResponse = (byte[])good.Clone();
        notResponse[2] &= 0x7F;
        Assert.False(DnsProtocol.IsMatchingResponse(query, questionEnd, notResponse));
        var zeroQuestions = (byte[])good.Clone();
        zeroQuestions[4] = 0;
        zeroQuestions[5] = 0;
        Assert.False(DnsProtocol.IsMatchingResponse(query, questionEnd, zeroQuestions));
        var twoQuestions = (byte[])good.Clone();
        twoQuestions[5] = 2;
        Assert.False(DnsProtocol.IsMatchingResponse(query, questionEnd, twoQuestions));
        var otherQuestion = (byte[])good.Clone();
        otherQuestion[15] = (byte)'x';
        Assert.False(DnsProtocol.IsMatchingResponse(query, questionEnd, otherQuestion));
        Assert.False(DnsProtocol.IsMatchingResponse(query, 12, good));
        Assert.False(DnsProtocol.IsMatchingResponse(query, questionEnd + 1, good));
    }

    [Fact]
    public void Privacy_shield_blocks_idn_punycode_case_and_trailing_dot_variants()
    {
        var policy = PrivacyShieldPolicy.Create(new PrivacyShieldSettings
        {
            Categories = PrivacyCategory.None,
            BlockedDomains = ["bücher.example"],
        });

        Assert.True(policy.Evaluate("xn--bcher-kva.example").Blocked);
        Assert.True(policy.Evaluate("XN--BCHER-KVA.EXAMPLE.").Blocked);
        Assert.True(policy.Evaluate("sub.xn--bcher-kva.example").Blocked);
        Assert.True(policy.Evaluate("BÜCHER.EXAMPLE").Blocked);
        Assert.False(policy.Evaluate("apple.com").Blocked);
        Assert.False(policy.Evaluate("xn--bcher-kva.example.evil.test").Blocked);
    }

    private sealed class StubDohHandler(Func<HttpRequestMessage, byte[], HttpResponseMessage> respond) : HttpMessageHandler
    {
        public int Calls { get; private set; }
        public byte[]? LastRequestBytes { get; private set; }
        public string? LastContentType { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            LastContentType = request.Content?.Headers.ContentType?.MediaType;
            LastRequestBytes = request.Content is null ? null : await request.Content.ReadAsByteArrayAsync(cancellationToken);
            return respond(request, LastRequestBytes ?? Array.Empty<byte>());
        }
    }

    private static async Task<(byte[] Response, DnsProxyServer Proxy, StubDohHandler Handler)> QueryDoHAsync(
        Func<HttpRequestMessage, byte[], HttpResponseMessage> respond,
        byte[] query)
    {
        var policy = PrivacyShieldPolicy.Create(new PrivacyShieldSettings { Categories = PrivacyCategory.None });
        var handler = new StubDohHandler(respond);
        var proxy = new DnsProxyServer(
            policy,
            [new DnsUpstreamTarget(PlainEndpoint: null, DohUri: new Uri("https://dns.example.test/dns-query"), BootstrapAddress: IPAddress.Parse("1.1.1.1"))],
            port: 0,
            dohHandler: handler);
        try
        {
            using var client = new UdpClient(AddressFamily.InterNetwork);
            client.Connect(IPAddress.Loopback, proxy.Port);
            await client.SendAsync(query, query.Length);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var received = await client.ReceiveAsync(timeout.Token);
            return (received.Buffer, proxy, handler);
        }
        catch
        {
            await proxy.DisposeAsync();
            throw;
        }
    }

    private static HttpResponseMessage Ok(byte[] body)
    {
        var resp = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(body),
        };
        resp.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
        return resp;
    }

    [Fact]
    public async Task Doh_upstream_errors_fail_closed_and_valid_response_relays_with_original_id()
    {
        var query = BuildQuery("resolve.example", id: 0x4242);

        var errorResp = await QueryDoHAsync((_, _) => new HttpResponseMessage(HttpStatusCode.InternalServerError), query);
        await errorResp.Proxy.DisposeAsync();
        Assert.Equal(2, errorResp.Response[3] & 0x0F);
        Assert.Equal(0, BinaryPrimitives.ReadUInt16BigEndian(errorResp.Response.AsSpan(6, 2)));

        var shortResp = await QueryDoHAsync((_, _) => Ok(new byte[] { 0x00, 0x00, 0x81 }), query);
        await shortResp.Proxy.DisposeAsync();
        Assert.Equal(2, shortResp.Response[3] & 0x0F);

        var oversized = new byte[4097];
        Array.Fill(oversized, (byte)0x41);
        var hugeResp = await QueryDoHAsync((_, _) => Ok(oversized), query);
        await hugeResp.Proxy.DisposeAsync();
        Assert.Equal(2, hugeResp.Response[3] & 0x0F);

        // DoH ID is canonicalized: the gateway sent ID 0 and restores the client's ID itself, so a
        // response that answers the same question is accepted regardless of upstream ID, while a
        // mismatched question or failed body is rejected fail-closed.
        var wrongQuestion = ValidResponseFor(query, 0x0000);
        wrongQuestion[15] = (byte)'x';
        var wrongQuestionResp = await QueryDoHAsync((_, _) => Ok(wrongQuestion), query);
        await wrongQuestionResp.Proxy.DisposeAsync();
        Assert.Equal(2, wrongQuestionResp.Response[3] & 0x0F);

        var valid = await QueryDoHAsync((_, requestBytes) => Ok(ValidResponseFor(requestBytes, 0x0000)), query);
        await valid.Proxy.DisposeAsync();
        Assert.Equal(1, valid.Handler.Calls);
        Assert.Equal("application/dns-message", valid.Handler.LastContentType);
        Assert.NotNull(valid.Handler.LastRequestBytes);
        Assert.Equal(0, valid.Handler.LastRequestBytes![0]);
        Assert.Equal(0, valid.Handler.LastRequestBytes[1]);
        Assert.Equal(0x4242, BinaryPrimitives.ReadUInt16BigEndian(valid.Response.AsSpan(0, 2)));
        Assert.Equal(0, valid.Response[3] & 0x0F);
        Assert.Equal(1, BinaryPrimitives.ReadUInt16BigEndian(valid.Response.AsSpan(6, 2)));
    }
}
