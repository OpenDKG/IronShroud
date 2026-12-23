// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class LockTierGuardTrustVerifierTests
{
    private const string ValidBloomSha = "aabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccdd";

    private static string CreateSignedManifest(
        ECDsa key,
        long sequence,
        string? expiresUtc,
        string bloomSha = ValidBloomSha,
        bool tamperAfterSign = false)
    {
        var payload = new SortedDictionary<string, object>(StringComparer.Ordinal)
        {
            ["issued_utc"] = "2026-12-14T00:00:00+00:00",
            ["sequence"] = sequence,
            ["targets"] = new SortedDictionary<string, object>(StringComparer.Ordinal)
            {
                ["bloom.bin"] = new SortedDictionary<string, object>(StringComparer.Ordinal)
                {
                    ["sha256"] = bloomSha,
                },
            },
        };

        if (expiresUtc is not null)
        {
            payload["expires_utc"] = expiresUtc;
        }

        var opts = new JsonSerializerOptions
        {
            WriteIndented = false,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        };
        var canonical = JsonSerializer.Serialize(payload, opts);
        var sig = key.SignData(
            Encoding.UTF8.GetBytes(canonical),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence);

        if (tamperAfterSign)
        {
            payload["sequence"] = sequence + 1;
        }

        var envelope = new Dictionary<string, object>
        {
            ["payload"] = payload,
            ["signature_b64"] = Convert.ToBase64String(sig),
        };
        return JsonSerializer.Serialize(envelope, opts);
    }

    [Fact]
    public void VerifyManifest_AcceptsValidSignature_AndRejectsRollback()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "locktier-tuf-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var spki = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
            var seqFile = Path.Combine(tempDir, "seq.txt");
            var verifier = new LockTierGuardTrustVerifier(seqFile, spki);
            var now = new DateTimeOffset(2026, 12, 14, 12, 0, 0, TimeSpan.Zero);

            var validJson = CreateSignedManifest(key, 2026121402, "2026-12-21T00:00:00+00:00");
            var ok = verifier.VerifyManifestJson(validJson, now);
            Assert.True(ok.IsValid, ok.Reason);
            Assert.Equal(2026121402, ok.Sequence);
            Assert.Equal(ValidBloomSha, ok.BloomSha256);

            var rollbackJson = CreateSignedManifest(key, 2026121401, "2026-12-21T00:00:00+00:00");
            var rollback = verifier.VerifyManifestJson(rollbackJson, now);
            Assert.False(rollback.IsValid);
            Assert.Contains("Rollback", rollback.Reason, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void VerifyManifest_FailsClosed_OnMissingOrExpiredTimestamp_OrTamper()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "locktier-tuf-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var spki = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
            var verifier = new LockTierGuardTrustVerifier(Path.Combine(tempDir, "seq.txt"), spki);
            var now = new DateTimeOffset(2026, 12, 14, 12, 0, 0, TimeSpan.Zero);

            var missingExp = CreateSignedManifest(key, 10, expiresUtc: null);
            Assert.False(verifier.VerifyManifestJson(missingExp, now).IsValid);

            var expired = CreateSignedManifest(key, 10, expiresUtc: "2026-12-13T00:00:00+00:00");
            Assert.False(verifier.VerifyManifestJson(expired, now).IsValid);

            var tampered = CreateSignedManifest(key, 10, expiresUtc: "2026-12-21T00:00:00+00:00", tamperAfterSign: true);
            Assert.False(verifier.VerifyManifestJson(tampered, now).IsValid);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void VerifyTargetSha256_MatchesExactDigest()
    {
        var data = Encoding.UTF8.GetBytes("locktier-bloom-v2.2");
        var expected = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
        Assert.True(LockTierGuardTrustVerifier.VerifyTargetSha256(data, expected));
        Assert.False(LockTierGuardTrustVerifier.VerifyTargetSha256(data, "0000"));
    }

    [Fact]
    public void RuntimeShieldsCatalog_LoadsEmbeddedSignedBaseline_WhenOffline()
    {
        var missingCache = Path.Combine(Path.GetTempPath(), "locktier-offline-shields-" + Guid.NewGuid().ToString("N"), "shields.json");
        var catalog = new RuntimeShieldsCatalog(missingCache);
        Assert.True(catalog.ActiveCount >= 14, $"Expected >=14 embedded signed shields, got {catalog.ActiveCount} ({catalog.StatusSummary})");
        Assert.Contains("embedded signed shields", catalog.StatusSummary, StringComparison.OrdinalIgnoreCase);
    }
}
