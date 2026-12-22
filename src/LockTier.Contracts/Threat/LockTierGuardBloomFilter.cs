// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace LockTier.Contracts.Threat;

/// <summary>
/// Read-only C# decoder for LockTierGuard's compact <c>TBB1</c> Bloom filter
/// (<c>bloom.bin</c>, ~307 KB for 256k active threats).
///
/// Matches <c>locktierguard/index.py</c> bit-for-bit using SHA-256 double hashing
/// with <see cref="UInt128"/> arithmetic so 99.9% of clean lookups return
/// immediately in ~0.01 ms without touching the network.
/// </summary>
public sealed class LockTierGuardBloomFilter
{
    public const int HeaderSize = 20;
    public const uint MaxBits = 1u << 28; // 32 MiB
    public const uint MaxHashes = 16;

    private static readonly byte[] Magic = "TBB1"u8.ToArray();

    private readonly byte[] _data;

    public uint Bits { get; }
    public uint Hashes { get; }
    public ulong Count { get; }

    private LockTierGuardBloomFilter(uint bits, uint hashes, ulong count, byte[] data)
    {
        Bits = bits;
        Hashes = hashes;
        Count = count;
        _data = data;
    }

    public static LockTierGuardBloomFilter FromBytes(ReadOnlySpan<byte> raw)
    {
        if (raw.Length < HeaderSize)
        {
            throw new InvalidDataException("LockTierGuard Bloom filter is truncated.");
        }

        if (!raw[..4].SequenceEqual(Magic))
        {
            throw new InvalidDataException("LockTierGuard Bloom filter magic does not match TBB1.");
        }

        var bits = BinaryPrimitives.ReadUInt32BigEndian(raw.Slice(4, 4));
        var hashes = BinaryPrimitives.ReadUInt32BigEndian(raw.Slice(8, 4));
        var count = BinaryPrimitives.ReadUInt64BigEndian(raw.Slice(12, 8));

        if (bits == 0 || bits > MaxBits || hashes == 0 || hashes > MaxHashes)
        {
            throw new InvalidDataException("LockTierGuard Bloom filter header is invalid.");
        }

        var expectedBytes = (int)((bits + 7UL) / 8UL);
        if (raw.Length != HeaderSize + expectedBytes)
        {
            throw new InvalidDataException("LockTierGuard Bloom filter length does not match its header.");
        }

        return new LockTierGuardBloomFilter(bits, hashes, count, raw[HeaderSize..].ToArray());
    }

    public bool MightContain(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(Encoding.UTF8.GetBytes(value), digest);

        UInt128 first = BinaryPrimitives.ReadUInt64BigEndian(digest[..8]);
        UInt128 second = BinaryPrimitives.ReadUInt64BigEndian(digest.Slice(8, 8)) | 1UL;
        UInt128 mod = Bits;

        for (uint i = 0; i < Hashes; i++)
        {
            var pos = (uint)((first + (UInt128)i * second) % mod);
            if ((_data[pos >> 3] & (1 << (int)(pos & 7))) == 0)
            {
                return false;
            }
        }

        return true;
    }
}
