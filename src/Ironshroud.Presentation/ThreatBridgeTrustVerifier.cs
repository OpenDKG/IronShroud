// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Ironshroud.Presentation;

public sealed record FeedTrustResult(
    bool IsValid,
    long Sequence,
    string? BloomSha256,
    string? BlackboxSha256,
    string Reason);

/// <summary>
/// TUF-style detached ECDSA P-256 verifier with monotonic anti-rollback sequence tracking
/// and expiration checks for ThreatBridge's /v1/trust/manifest.json.
/// </summary>
public sealed class ThreatBridgeTrustVerifier
{
    public const string PinnedFeedSpkiBase64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErYEzEoZDVWkcoho4W1QsmIYFFKQ3xxb5+oraqkYezPRkOMSy32PWNzkrzhvaZwsjsFn+Oi6X4/OjmE1T8xQVjQ==";

    private readonly string _sequenceStatePath;
    private readonly string _spkiBase64;

    public ThreatBridgeTrustVerifier(string? sequenceStatePath = null, string? overrideSpkiBase64 = null)
    {
        if (!string.IsNullOrWhiteSpace(sequenceStatePath))
        {
            _sequenceStatePath = sequenceStatePath;
        }
        else
        {
            var appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(appData)) appData = Path.GetTempPath();
            _sequenceStatePath = Path.Combine(appData, "Ironshroud", "feed-trust-seq.txt");
        }

        _spkiBase64 = string.IsNullOrWhiteSpace(overrideSpkiBase64) ? PinnedFeedSpkiBase64 : overrideSpkiBase64;
    }

    public FeedTrustResult VerifyManifestJson(string rawJson, DateTimeOffset? nowUtc = null)
    {
        if (string.IsNullOrWhiteSpace(rawJson))
        {
            return new FeedTrustResult(false, 0, null, null, "Empty trust manifest.");
        }

        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            var root = doc.RootElement;
            if (!root.TryGetProperty("payload", out var payloadEl) || payloadEl.ValueKind != JsonValueKind.Object)
            {
                return new FeedTrustResult(false, 0, null, null, "Missing payload object.");
            }

            if (!root.TryGetProperty("signature_b64", out var sigEl) || sigEl.ValueKind != JsonValueKind.String)
            {
                return new FeedTrustResult(false, 0, null, null, "Missing detached ECDSA signature.");
            }

            var sigBytes = Convert.FromBase64String(sigEl.GetString() ?? string.Empty);
            var canonical = CanonicalizeJson(payloadEl);
            var canonicalBytes = Encoding.UTF8.GetBytes(canonical);

            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(_spkiBase64), out _);
            if (!ecdsa.VerifyData(canonicalBytes, sigBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            {
                return new FeedTrustResult(false, 0, null, null, "ECDSA P-256 signature verification failed.");
            }

            var seq = payloadEl.TryGetProperty("sequence", out var seqEl) && seqEl.TryGetInt64(out var s) ? s : 0;
            if (seq <= 0)
            {
                return new FeedTrustResult(false, 0, null, null, "Invalid monotonic sequence number.");
            }

            var now = nowUtc ?? DateTimeOffset.UtcNow;
            if (!payloadEl.TryGetProperty("expires_utc", out var expEl) ||
                expEl.ValueKind != JsonValueKind.String ||
                !DateTimeOffset.TryParse(
                    expEl.GetString(),
                    System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal,
                    out var expiresUtc))
            {
                return new FeedTrustResult(false, seq, null, null, "Missing or invalid expires_utc timestamp (anti-freeze).");
            }

            if (expiresUtc < now)
            {
                return new FeedTrustResult(false, seq, null, null, $"Trust manifest expired at {expiresUtc:O} (anti-freeze).");
            }

            var lastSeq = ReadLastSequence();
            if (seq < lastSeq)
            {
                return new FeedTrustResult(false, seq, null, null, $"Rollback detected: manifest sequence {seq} < pinned {lastSeq}.");
            }

            string? bloomSha = null;
            string? blackboxSha = null;
            if (payloadEl.TryGetProperty("targets", out var targets) && targets.ValueKind == JsonValueKind.Object)
            {
                if (targets.TryGetProperty("bloom.bin", out var b) && b.TryGetProperty("sha256", out var bs))
                {
                    bloomSha = bs.GetString();
                }
                if (targets.TryGetProperty("blackbox-ruleset.json", out var bb) && bb.TryGetProperty("sha256", out var bbs))
                {
                    blackboxSha = bbs.GetString();
                }
            }

            if (seq > lastSeq)
            {
                WriteLastSequence(seq);
            }

            return new FeedTrustResult(true, seq, bloomSha, blackboxSha, $"Verified ECDSA P-256 manifest (seq={seq}).");
        }
        catch (Exception ex)
        {
            return new FeedTrustResult(false, 0, null, null, $"Trust verification error: {ex.Message}");
        }
    }

    private long ReadLastSequence()
    {
        try
        {
            if (File.Exists(_sequenceStatePath) &&
                long.TryParse(File.ReadAllText(_sequenceStatePath).Trim(), out var v))
            {
                return v;
            }
        }
        catch { }
        return 0;
    }

    public static bool VerifyTargetSha256(byte[] payloadBytes, string? expectedHex)
    {
        if (payloadBytes is null || payloadBytes.Length == 0 || string.IsNullOrWhiteSpace(expectedHex))
        {
            return false;
        }

        var actual = Convert.ToHexString(SHA256.HashData(payloadBytes));
        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(actual.ToLowerInvariant()),
            Encoding.ASCII.GetBytes(expectedHex.Trim().ToLowerInvariant()));
    }

    private void WriteLastSequence(long seq)
    {
        try
        {
            var dir = Path.GetDirectoryName(_sequenceStatePath);
            if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
            var tmpPath = _sequenceStatePath + ".tmp";
            File.WriteAllText(tmpPath, seq.ToString(System.Globalization.CultureInfo.InvariantCulture));
            File.Move(tmpPath, _sequenceStatePath, overwrite: true);
        }
        catch { }
    }

    private static string CanonicalizeJson(JsonElement el)
    {
        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions
        {
            Indented = false,
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        }))
        {
            WriteCanonical(writer, el);
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static void WriteCanonical(Utf8JsonWriter writer, JsonElement el)
    {
        switch (el.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var prop in el.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    writer.WritePropertyName(prop.Name);
                    WriteCanonical(writer, prop.Value);
                }
                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in el.EnumerateArray())
                {
                    WriteCanonical(writer, item);
                }
                writer.WriteEndArray();
                break;
            default:
                el.WriteTo(writer);
                break;
        }
    }
}
