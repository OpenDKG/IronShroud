// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Text;
using LockTier.Contracts.Threat;
using LockTier.Service;
using Xunit;

namespace LockTier.Service.Tests;

[Collection("R105StrictOfflineSerial")]
public sealed class LockTierGuardRelayClientTests
{
    private sealed class CountingHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        public int CallCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            CallCount++;
            return Task.FromResult(responder(request));
        }
    }

    [Fact]
    public void RejectsRemotePlainHttpRelayUrl()
    {
        using var client = new LockTierGuardRelayClient("http://remote.example:8787");
        Assert.False(client.IsConfigured);

        using var unpinnedRemote = new LockTierGuardRelayClient("https://relay.example.workers.dev");
        Assert.False(unpinnedRemote.IsConfigured);

        using var httpsClient = new LockTierGuardRelayClient("https://locktierguard-thin-relay.opendkg.workers.dev");
        Assert.True(httpsClient.IsConfigured);
    }

    [Fact]
    public async Task BloomNegativeMakesZeroNetworkCallsAndBloomHitConfirmsViaRelay()
    {
        // Build a real TBB1 Bloom filter using the exact Python vector for "dep:npm:evil-pkg@*"
        // Header: "TBB1", bits=256, hashes=4, count=1
        var raw = BuildTestBloom(["dep:npm:evil-pkg@*"], bits: 256, hashes: 4);
        var bloom = LockTierGuardBloomFilter.FromBytes(raw);

        Assert.True(bloom.MightContain("dep:npm:evil-pkg@*"));
        Assert.False(bloom.MightContain("dep:npm:definitely-clean-express@4.19.0"));

        var handler = new CountingHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(
                "{\"indicator\":\"dep:npm:evil-pkg@1.0.0\",\"identifier\":\"dep:npm:evil-pkg@*\",\"verdict\":\"block\",\"severity\":\"critical\",\"source\":\"openssf\"}",
                Encoding.UTF8,
                "application/json"),
        });
        using var http = new HttpClient(handler);
        using var client = new LockTierGuardRelayClient(
            "https://locktierguard-thin-relay.opendkg.workers.dev",
            initialBloom: bloom,
            httpClient: http);

        // Clean package: Bloom negative -> 0 network calls!
        var clean = await client.CheckAsync("dep:npm:definitely-clean-express@4.19.0");
        Assert.Equal("unknown", clean.Verdict);
        Assert.True(clean.FromBloomNegative);
        Assert.Equal(0, handler.CallCount);

        // Malicious package version -> matches @* in Bloom -> 1 relay confirmation call!
        var hit = await client.CheckAsync("dep:npm:evil-pkg@1.0.0");
        Assert.Equal("block", hit.Verdict);
        Assert.False(hit.FromBloomNegative);
        Assert.Equal(1, handler.CallCount);
    }

    [Fact]
    public async Task OfflineEnv_DisablesRelayRefreshAndCheckWithZeroNetworkCalls()
    {
        var previous = Environment.GetEnvironmentVariable("LOCKTIER_OFFLINE");
        try
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", "1");
            using var handler = new CountingHandler(_ => new HttpResponseMessage(HttpStatusCode.OK));
            using var http = new HttpClient(handler);
            using var client = new LockTierGuardRelayClient(
                "https://locktierguard-thin-relay.opendkg.workers.dev",
                httpClient: http);

            Assert.False(client.IsConfigured);
            Assert.False(await client.RefreshBloomAsync());
            var result = await client.CheckAsync("ioc:domain:evil.example");
            Assert.Equal("unknown", result.Verdict);
            Assert.Equal(0, handler.CallCount);
        }
        finally
        {
            Environment.SetEnvironmentVariable("LOCKTIER_OFFLINE", previous);
        }
    }

    private static byte[] BuildTestBloom(string[] items, uint bits, uint hashes)
    {
        var data = new byte[(bits + 7) / 8];
        foreach (var item in items)
        {
            var digest = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(item));
            UInt128 first = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(digest.AsSpan(0, 8));
            UInt128 second = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(digest.AsSpan(8, 8)) | 1UL;
            for (uint i = 0; i < hashes; i++)
            {
                var pos = (uint)((first + (UInt128)i * second) % bits);
                data[pos >> 3] |= (byte)(1 << (int)(pos & 7));
            }
        }

        var buf = new byte[LockTierGuardBloomFilter.HeaderSize + data.Length];
        Encoding.ASCII.GetBytes("TBB1").CopyTo(buf, 0);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(4, 4), bits);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(8, 4), hashes);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(buf.AsSpan(12, 8), (ulong)items.Length);
        data.CopyTo(buf, LockTierGuardBloomFilter.HeaderSize);
        return buf;
    }
}
