// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Security.Cryptography;
using System.Text;
using LockTier.Contracts.Threat;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class TufManifestHardeningTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r79-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    private sealed class Signer : IDisposable
    {
        private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        public string Spki { get; }

        public Signer()
        {
            Spki = Convert.ToBase64String(_key.ExportSubjectPublicKeyInfo());
        }

        public string Manifest(long sequence, DateTimeOffset expiresUtc, string bloomSha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", string? overrideSignature = null)
        {
            var payload = "{\"expires_utc\":\"" + expiresUtc.ToString("O", System.Globalization.CultureInfo.InvariantCulture)
                + "\",\"sequence\":" + sequence.ToString(System.Globalization.CultureInfo.InvariantCulture)
                + ",\"targets\":{\"bloom.bin\":{\"sha256\":\"" + bloomSha + "\"}}}";
            var sig = overrideSignature ?? Convert.ToBase64String(
                _key.SignData(Encoding.UTF8.GetBytes(payload), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
            return "{\"payload\":" + payload + ",\"signature_b64\":\"" + sig + "\"}";
        }

        public void Dispose() => _key.Dispose();
    }

    private LockTierGuardTrustVerifier Verifier(Signer signer, string stateName = "seq.txt") =>
        new(sequenceStatePath: Path.Combine(_tempDir.FullName, stateName), overrideSpkiBase64: signer.Spki);

    [Fact]
    public void Tuf_manifest_valid_accepted_and_monotonic_sequence_rejects_rollback()
    {
        using var signer = new Signer();
        var verifier = Verifier(signer);
        var expires = DateTimeOffset.UtcNow.AddDays(30);
        var manifest = signer.Manifest(sequence: 5, expires);

        var first = verifier.VerifyManifestJson(manifest);
        Assert.True(first.IsValid, first.Reason);
        Assert.Equal(5, first.Sequence);
        Assert.StartsWith("0123456789abcdef", first.BloomSha256, StringComparison.Ordinal);

        var replaySame = verifier.VerifyManifestJson(manifest);
        Assert.True(replaySame.IsValid, replaySame.Reason);

        var rollback = verifier.VerifyManifestJson(signer.Manifest(sequence: 4, expires));
        Assert.False(rollback.IsValid);
        Assert.Contains("Rollback", rollback.Reason, StringComparison.Ordinal);

        var next = verifier.VerifyManifestJson(signer.Manifest(sequence: 6, expires));
        Assert.True(next.IsValid, next.Reason);
    }

    [Fact]
    public void Tuf_manifest_rejects_expired_and_far_future_timestamps()
    {
        using var signer = new Signer();
        var verifier = Verifier(signer);

        var expired = verifier.VerifyManifestJson(signer.Manifest(1, DateTimeOffset.UtcNow.AddDays(-1)));
        Assert.False(expired.IsValid);

        var farFuture = verifier.VerifyManifestJson(signer.Manifest(2, new DateTimeOffset(9999, 12, 31, 23, 59, 59, TimeSpan.Zero)));
        Assert.False(farFuture.IsValid);
        Assert.Contains("maximum allowed lifetime", farFuture.Reason, StringComparison.Ordinal);

        var boundary = verifier.VerifyManifestJson(signer.Manifest(3, DateTimeOffset.UtcNow.AddDays(360)));
        Assert.True(boundary.IsValid, boundary.Reason);
    }

    [Fact]
    public void Tuf_manifest_rejects_invalid_signature_missing_fields_and_bad_sequence()
    {
        using var signer = new Signer();
        var verifier = Verifier(signer);
        var expires = DateTimeOffset.UtcNow.AddDays(10);

        Assert.False(verifier.VerifyManifestJson(signer.Manifest(1, expires, overrideSignature: Convert.ToBase64String(new byte[64]))).IsValid);
        Assert.False(verifier.VerifyManifestJson("{\"payload\":{},\"signature_b64\":\"AA==\"}").IsValid);
        Assert.False(verifier.VerifyManifestJson("{\"payload\":[],\"signature_b64\":\"AA==\"}").IsValid);
        Assert.False(verifier.VerifyManifestJson("not json").IsValid);
        Assert.False(verifier.VerifyManifestJson("").IsValid);
        Assert.False(verifier.VerifyManifestJson(signer.Manifest(0, expires)).IsValid);
        Assert.False(verifier.VerifyManifestJson(signer.Manifest(-3, expires)).IsValid);
        Assert.False(verifier.VerifyManifestJson(signer.Manifest(1, expires, bloomSha: "not-a-sha")).IsValid);

        using var otherKey = new Signer();
        var wrongKey = verifier.VerifyManifestJson(otherKey.Manifest(1, expires));
        Assert.False(wrongKey.IsValid);
    }

    [Fact]
    public void Tuf_manifest_rejects_oversized_document_and_signature_with_bounded_allocation()
    {
        using var signer = new Signer();
        var verifier = Verifier(signer);

        var huge = new string(' ', 2 * 1024 * 1024) + "{\"payload\":{},\"signature_b64\":\"AA==\"}";
        var before = GC.GetAllocatedBytesForCurrentThread();
        var hugeResult = verifier.VerifyManifestJson(huge);
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.False(hugeResult.IsValid);
        Assert.True(allocated < 2 * 1024 * 1024, $"oversized manifest allocated {allocated} bytes");

        var oversizedSig = signer.Manifest(1, DateTimeOffset.UtcNow.AddDays(1), overrideSignature: new string('A', 10_000));
        Assert.False(verifier.VerifyManifestJson(oversizedSig).IsValid);
    }

    [Fact]
    public void Bloom_filter_parser_rejects_corrupted_headers_and_handles_bitsets()
    {
        byte[] Build(uint bits, uint hashes, ulong count, int dataLen, string magic = "TBB1")
        {
            var bytes = new byte[20 + dataLen];
            Encoding.ASCII.GetBytes(magic).CopyTo(bytes, 0);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(4, 4), bits);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(8, 4), hashes);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(bytes.AsSpan(12, 8), count);
            return bytes;
        }

        Assert.Throws<InvalidDataException>(() => LockTierGuardBloomFilter.FromBytes(new byte[19]));
        Assert.Throws<InvalidDataException>(() => LockTierGuardBloomFilter.FromBytes(Build(1024, 4, 1, 128, magic: "TBB2")));
        Assert.Throws<InvalidDataException>(() => LockTierGuardBloomFilter.FromBytes(Build(0, 4, 1, 1)));
        Assert.Throws<InvalidDataException>(() => LockTierGuardBloomFilter.FromBytes(Build(LockTierGuardBloomFilter.MaxBits + 1, 4, 1, 1)));
        Assert.Throws<InvalidDataException>(() => LockTierGuardBloomFilter.FromBytes(Build(1024, 0, 1, 128)));
        Assert.Throws<InvalidDataException>(() => LockTierGuardBloomFilter.FromBytes(Build(1024, LockTierGuardBloomFilter.MaxHashes + 1, 1, 128)));
        Assert.Throws<InvalidDataException>(() => LockTierGuardBloomFilter.FromBytes(Build(1024, 4, 1, 127)));
        Assert.Throws<InvalidDataException>(() => LockTierGuardBloomFilter.FromBytes(Build(LockTierGuardBloomFilter.MaxBits, 4, 1, 16)));

        var empty = LockTierGuardBloomFilter.FromBytes(Build(1024, 4, 0, 128));
        Assert.False(empty.MightContain("anything"));
        var allOnes = Build(1024, 4, 1, 128);
        for (var i = 20; i < allOnes.Length; i++) allOnes[i] = 0xFF;
        var full = LockTierGuardBloomFilter.FromBytes(allOnes);
        Assert.True(full.MightContain("anything"));
        Assert.False(full.MightContain(""));
        var oneByte = LockTierGuardBloomFilter.FromBytes(Build(1, 4, 0, 1));
        Assert.False(oneByte.MightContain("x"));
    }
}
