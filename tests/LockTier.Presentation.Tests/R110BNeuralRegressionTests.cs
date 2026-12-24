// SPDX-License-Identifier: GPL-3.0-or-later
using System.Formats.Asn1;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LockTier.Contracts.Neural;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

/// <summary>
/// Regression suite for R110-B Layer 13 Neural verifier/redactor/sidecar boundaries.
/// </summary>
public sealed class R110BNeuralRegressionTests : IDisposable
{
    private readonly string _root;
    private readonly ECDsa _key;
    private readonly string _pubPem;

    public R110BNeuralRegressionTests()
    {
        _root = Path.Combine(Path.GetTempPath(), $"r110b-neural-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_root);
        _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        _pubPem = _key.ExportSubjectPublicKeyInfoPem();
    }

    public void Dispose()
    {
        _key.Dispose();
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static Dictionary<string, byte[]> DefaultArtifacts() => new()
    {
        ["event_encoder_int8.onnx"] = Encoding.UTF8.GetBytes("r110b-synthetic-encoder-v1"),
        ["entity_state_int8.onnx"] = Encoding.UTF8.GetBytes("r110b-synthetic-state-v1"),
        ["tokenizer.json"] = Encoding.UTF8.GetBytes("{\"version\":\"1.0\"}"),
        ["calibration.json"] = Encoding.UTF8.GetBytes("{\"temperature\":1.0}"),
    };

    private string CreateSignedBundle(
        string modelVersion,
        Dictionary<string, byte[]>? artifacts = null,
        Dictionary<string, object>? extraInventory = null,
        DateTimeOffset? expiresUtc = null,
        string? directoryName = null)
    {
        var dir = Path.Combine(_root, directoryName ?? $"bundle-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        var files = DefaultArtifacts();
        if (artifacts is not null)
        {
            foreach (var (name, bytes) in artifacts)
            {
                files[name] = bytes;
            }
        }

        var inventory = new Dictionary<string, object>();
        foreach (var (name, content) in files)
        {
            File.WriteAllBytes(Path.Combine(dir, name), content);
            inventory[name] = new
            {
                sha256 = Convert.ToHexStringLower(SHA256.HashData(content)),
                bytes = content.LongLength,
            };
        }

        if (extraInventory is not null)
        {
            foreach (var (name, entry) in extraInventory)
            {
                inventory[name] = entry;
            }
        }

        var payloadObj = new Dictionary<string, object>
        {
            ["schemaVersion"] = "1",
            ["modelVersion"] = modelVersion,
            ["expiresUtc"] = (expiresUtc ?? DateTimeOffset.UtcNow.AddDays(30)).ToString("O"),
            ["files"] = inventory,
        };
        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(payloadObj));
        var canonical = NeuralModelVerifier.CanonicalizeJson(doc.RootElement);
        var sig = _key.SignData(Encoding.UTF8.GetBytes(canonical), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var manifest = JsonSerializer.Serialize(new
        {
            payload = payloadObj,
            signatureAlg = "ECDSA-P256-SHA256",
            signatureBase64 = Convert.ToBase64String(sig),
        });
        File.WriteAllText(Path.Combine(dir, "manifest.json"), manifest);
        return dir;
    }

    private static string ReSignManifest(ECDsa key, string manifest, Action<Dictionary<string, object?>> mutatePayload)
    {
        using var doc = JsonDocument.Parse(manifest);
        var payload = JsonSerializer.Deserialize<Dictionary<string, object?>>(doc.RootElement.GetProperty("payload").GetRawText())!;
        mutatePayload(payload);
        payload.Remove("signatureAlg");
        payload.Remove("signatureBase64");
        using var payloadDoc = JsonDocument.Parse(JsonSerializer.Serialize(payload));
        var canonical = NeuralModelVerifier.CanonicalizeJson(payloadDoc.RootElement);
        var sig = key.SignData(Encoding.UTF8.GetBytes(canonical), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        return JsonSerializer.Serialize(new
        {
            payload,
            signatureAlg = "ECDSA-P256-SHA256",
            signatureBase64 = Convert.ToBase64String(sig),
        });
    }

    [Fact]
    public void R110B_model_verifier_rejects_malformed_manifest_field_types_without_throwing()
    {
        var dir = CreateSignedBundle("1.1.0");
        var manifestPath = Path.Combine(dir, "manifest.json");

        var malformed = new[]
        {
            "{\"payload\":{},\"signatureAlg\":123,\"signatureBase64\":\"AA==\"}",
            "{\"payload\":{},\"signatureAlg\":\"ECDSA-P256-SHA256\",\"signatureBase64\":{}}",
            "{\"payload\":{},\"signatureAlg\":\"ECDSA-P256-SHA256\",\"signatureBase64\":[\"AA==\"]}",
            "{\"payload\":{},\"signatureAlg\":true,\"signatureBase64\":\"AA==\"}",
            "{\"payload\":[],\"signatureAlg\":\"ECDSA-P256-SHA256\",\"signatureBase64\":\"AA==\"}",
            "not json at all",
        };

        foreach (var raw in malformed)
        {
            File.WriteAllText(manifestPath, raw);
            var result = NeuralModelVerifier.VerifyBundle(dir, publicKeyPemOverride: _pubPem);
            Assert.False(result.IsValid, $"Malformed manifest should be rejected: {raw}");
        }
    }

    [Fact]
    public void R110B_model_verifier_rejects_invalid_and_downgraded_model_versions()
    {
        foreach (var badVersion in new[] { "", "0.0.1", "1.0.0", "1.0.9", "1.1", "1.1.0.0", "v1.1.0", "../model.onnx", "1.1.0-rc1", "99999999999999999999.1.0" })
        {
            var dir = CreateSignedBundle(badVersion);
            var result = NeuralModelVerifier.VerifyBundle(dir, publicKeyPemOverride: _pubPem);
            Assert.False(result.IsValid, $"Expected modelVersion '{badVersion}' to be rejected.");
            Assert.Contains("modelVersion", result.Summary, StringComparison.OrdinalIgnoreCase);
        }

        foreach (var goodVersion in new[] { "1.1.0", "1.1.1", "1.2.0", "2.0.0" })
        {
            var dir = CreateSignedBundle(goodVersion);
            var result = NeuralModelVerifier.VerifyBundle(dir, publicKeyPemOverride: _pubPem);
            Assert.True(result.IsValid, result.Summary);
            Assert.Equal(goodVersion, result.ModelVersion);
        }
    }

    [Fact]
    public void R110B_model_verifier_rejects_unsigned_truncated_and_trailing_signature_bytes()
    {
        var dir = CreateSignedBundle("1.1.0");
        var manifestPath = Path.Combine(dir, "manifest.json");
        var original = File.ReadAllText(manifestPath);
        using var doc = JsonDocument.Parse(original);
        var payload = doc.RootElement.GetProperty("payload");
        var sig = Convert.FromBase64String(doc.RootElement.GetProperty("signatureBase64").GetString()!);

        // Unsigned manifest
        File.WriteAllText(manifestPath, JsonSerializer.Serialize(new { payload }));
        Assert.False(NeuralModelVerifier.VerifyBundle(dir, publicKeyPemOverride: _pubPem).IsValid);

        // Wrong algorithm label
        File.WriteAllText(manifestPath, original.Replace("ECDSA-P256-SHA256", "ECDSA-P384-SHA256", StringComparison.Ordinal));
        Assert.False(NeuralModelVerifier.VerifyBundle(dir, publicKeyPemOverride: _pubPem).IsValid);

        // Truncated signature
        var truncated = JsonSerializer.Serialize(new
        {
            payload,
            signatureAlg = "ECDSA-P256-SHA256",
            signatureBase64 = Convert.ToBase64String(sig[..^2]),
        });
        File.WriteAllText(manifestPath, truncated);
        Assert.False(NeuralModelVerifier.VerifyBundle(dir, publicKeyPemOverride: _pubPem).IsValid);

        // DER signature with trailing garbage byte
        var trailing = JsonSerializer.Serialize(new
        {
            payload,
            signatureAlg = "ECDSA-P256-SHA256",
            signatureBase64 = Convert.ToBase64String(sig.Concat(new byte[] { 0x00 }).ToArray()),
        });
        File.WriteAllText(manifestPath, trailing);
        Assert.False(NeuralModelVerifier.VerifyBundle(dir, publicKeyPemOverride: _pubPem).IsValid);

        // Malleable high-S encoding is still a valid signature over the same signed payload;
        // it must never turn a different/tampered payload into a valid bundle.
        var (r, s) = ReadDerSignature(sig);
        var n = BigInteger.Parse("00FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        var sigR = new BigInteger(r, isUnsigned: true, isBigEndian: true);
        var sigS = new BigInteger(s, isUnsigned: true, isBigEndian: true);
        var negS = (n - sigS) % n;
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(sigR);
            writer.WriteInteger(negS);
        }
        var highSManifest = JsonSerializer.Serialize(new
        {
            payload,
            signatureAlg = "ECDSA-P256-SHA256",
            signatureBase64 = Convert.ToBase64String(writer.Encode()),
        });
        File.WriteAllText(manifestPath, highSManifest);
        Assert.True(NeuralModelVerifier.VerifyBundle(dir, publicKeyPemOverride: _pubPem).IsValid);

        // Same malleable signature cannot authenticate modified payload bytes.
        var tampered = highSManifest.Replace("1.1.0", "1.2.0", StringComparison.Ordinal);
        File.WriteAllText(manifestPath, tampered);
        Assert.False(NeuralModelVerifier.VerifyBundle(dir, publicKeyPemOverride: _pubPem).IsValid);
    }

    [Fact]
    public void R110B_model_verifier_does_not_follow_path_traversal_inventory_entries()
    {
        var dir = CreateSignedBundle(
            "1.1.0",
            extraInventory: new Dictionary<string, object>
            {
                ["../escape_outside_bundle.bin"] = new
                {
                    sha256 = new string('a', 64),
                    bytes = 123,
                },
                ["/etc/passwd"] = new
                {
                    sha256 = new string('b', 64),
                    bytes = 456,
                },
                ["..\\..\\model.onnx"] = new
                {
                    sha256 = new string('c', 64),
                    bytes = 789,
                },
            });

        var result = NeuralModelVerifier.VerifyBundle(dir, publicKeyPemOverride: _pubPem);
        Assert.True(result.IsValid, result.Summary);
    }

    [Fact]
    public void R110B_model_verifier_rejects_expired_bundle_and_accepts_before_expiry()
    {
        var expires = DateTimeOffset.UtcNow.AddHours(1);
        var dir = CreateSignedBundle("1.1.0", expiresUtc: expires);
        Assert.True(NeuralModelVerifier.VerifyBundle(dir, publicKeyPemOverride: _pubPem, nowUtc: expires.AddMinutes(-1)).IsValid);
        var expired = NeuralModelVerifier.VerifyBundle(dir, publicKeyPemOverride: _pubPem, nowUtc: expires.AddMinutes(1));
        Assert.False(expired.IsValid);
        Assert.Contains("expired", expired.Summary, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void R110B_feature_extractor_redacts_bare_pkcs8_and_unclosed_pem_private_keys()
    {
        var keyBody = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";
        var bare = $"prefix -----BEGIN PRIVATE KEY-----\n{keyBody}\n-----END PRIVATE KEY----- suffix";
        var redacted = NeuralBehaviorFeatureExtractor.RedactText(bare);
        Assert.Contains("<PEM_KEY>", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("BEGIN PRIVATE KEY", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain(keyBody, redacted, StringComparison.Ordinal);

        // A key block cut off by the sidecar text cap (or an unclosed paste) must still be redacted.
        var truncated = $"run -----BEGIN PRIVATE KEY-----\n{keyBody}";
        var redactedTruncated = NeuralBehaviorFeatureExtractor.RedactText(truncated);
        Assert.Contains("<PEM_KEY>", redactedTruncated, StringComparison.Ordinal);
        Assert.DoesNotContain("BEGIN PRIVATE KEY", redactedTruncated, StringComparison.Ordinal);
        Assert.DoesNotContain(keyBody, redactedTruncated, StringComparison.Ordinal);

        // Previously-covered variants must keep working.
        foreach (var header in new[] { "RSA ", "EC ", "OPENSSH ", "ENCRYPTED " })
        {
            var block = $"-----BEGIN {header}PRIVATE KEY-----\n{keyBody}\n-----END {header}PRIVATE KEY-----";
            var outText = NeuralBehaviorFeatureExtractor.RedactText($"x {block} y");
            Assert.Contains("<PEM_KEY>", outText, StringComparison.Ordinal);
            Assert.DoesNotContain(keyBody, outText, StringComparison.Ordinal);
        }

        // Canonical text sent to the local sidecar must never contain the key material.
        var ev = new NormalizedBehaviorEvent(
            EntityId: "r110b-pem",
            Surface: "clipboard_event",
            AppFamily: "powershell",
            ParentClass: "shell",
            Text: $"powershell -c \"{bare}\"");
        var (canonical, _, _) = NeuralBehaviorFeatureExtractor.Extract(ev);
        Assert.DoesNotContain("BEGIN PRIVATE KEY", canonical, StringComparison.Ordinal);
        Assert.DoesNotContain(keyBody, canonical, StringComparison.Ordinal);
        Assert.Contains("<PEM_KEY>", canonical, StringComparison.Ordinal);
    }

    [Fact]
    public void R110B_feature_extractor_redacts_pgp_and_dangling_pem_private_key_blocks()
    {
        var keyBody = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";
        var headers = new[]
        {
            "PRIVATE KEY",
            "RSA PRIVATE KEY",
            "EC PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
            "PGP PRIVATE KEY BLOCK",
        };

        foreach (var header in headers)
        {
            // Full closed block.
            var full = $"prefix -----BEGIN {header}-----\n{keyBody}\n-----END {header}----- suffix";
            var fullOut = NeuralBehaviorFeatureExtractor.RedactText(full);
            Assert.Contains("<PEM_KEY>", fullOut, StringComparison.Ordinal);
            Assert.DoesNotContain($"BEGIN {header}", fullOut, StringComparison.Ordinal);
            Assert.DoesNotContain(keyBody, fullOut, StringComparison.Ordinal);

            // Dangling/unterminated block with no END line (e.g. truncated clipboard text).
            var dangling = $"prefix -----BEGIN {header}-----\n{keyBody}";
            var danglingOut = NeuralBehaviorFeatureExtractor.RedactText(dangling);
            Assert.Contains("<PEM_KEY>", danglingOut, StringComparison.Ordinal);
            Assert.DoesNotContain($"BEGIN {header}", danglingOut, StringComparison.Ordinal);
            Assert.DoesNotContain(keyBody, danglingOut, StringComparison.Ordinal);

            // Canonical text sent to the sidecar must not retain any private key material.
            var ev = new NormalizedBehaviorEvent(
                EntityId: $"r110b-pgp-{header}",
                Surface: "clipboard_event",
                AppFamily: "powershell",
                ParentClass: "shell",
                Text: $"run {dangling}");
            var (canonical, _, _) = NeuralBehaviorFeatureExtractor.Extract(ev);
            Assert.DoesNotContain($"BEGIN {header}", canonical, StringComparison.Ordinal);
            Assert.DoesNotContain(keyBody, canonical, StringComparison.Ordinal);
            Assert.Contains("<PEM_KEY>", canonical, StringComparison.Ordinal);
        }

        // Non-secret public key / certificate blocks must remain untouched.
        var publicKey = $"-----BEGIN PUBLIC KEY-----\n{keyBody}\n-----END PUBLIC KEY-----";
        var publicKeyOut = NeuralBehaviorFeatureExtractor.RedactText(publicKey);
        Assert.DoesNotContain("<PEM_KEY>", publicKeyOut, StringComparison.Ordinal);
        Assert.Contains("BEGIN PUBLIC KEY", publicKeyOut, StringComparison.Ordinal);
        Assert.Contains(keyBody, publicKeyOut, StringComparison.Ordinal);

        var pgpPublic = $"-----BEGIN PGP PUBLIC KEY BLOCK-----\n{keyBody}\n-----END PGP PUBLIC KEY BLOCK-----";
        var pgpPublicOut = NeuralBehaviorFeatureExtractor.RedactText(pgpPublic);
        Assert.DoesNotContain("<PEM_KEY>", pgpPublicOut, StringComparison.Ordinal);
        Assert.Contains("BEGIN PGP PUBLIC KEY BLOCK", pgpPublicOut, StringComparison.Ordinal);
        Assert.Contains(keyBody, pgpPublicOut, StringComparison.Ordinal);

        var cert = $"-----BEGIN CERTIFICATE-----\n{keyBody}\n-----END CERTIFICATE-----";
        var certOut = NeuralBehaviorFeatureExtractor.RedactText(cert);
        Assert.DoesNotContain("<PEM_KEY>", certOut, StringComparison.Ordinal);
        Assert.Contains("BEGIN CERTIFICATE", certOut, StringComparison.Ordinal);
        Assert.Contains(keyBody, certOut, StringComparison.Ordinal);
    }

    [Fact]
    public void R110B_telemetry_sanitizer_blocks_free_text_paths_hosts_ips_usernames_in_every_field()
    {
        var hostile = new[]
        {
            @"C:\Users\alice\Documents\secret.docx",
            "/home/alice/.ssh/id_rsa",
            "DESKTOP-ABC123.corp.internal",
            "203.0.113.77",
            "alice@example.com",
            "powershell -w hidden -c whoami",
            "api-key-sk-proj-1234567890abcdefghijklmnop",
        };

        foreach (var payload in hostile)
        {
            Assert.Null(NeuralTelemetrySanitizer.TryCreateSanitized(payload, [payload], payload, payload, true));

            var signal = NeuralTelemetrySanitizer.TryCreateSanitized(
                family: "clickfix_lure",
                concepts: [payload, "obfuscated_shell", payload],
                surface: payload,
                modelVersion: payload,
                highConfidence: true);
            Assert.NotNull(signal);
            var json = JsonSerializer.Serialize(signal);
            Assert.DoesNotContain("alice", json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("DESKTOP", json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("203.0.113", json, StringComparison.Ordinal);
            Assert.DoesNotContain("powershell", json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("sk-proj", json, StringComparison.OrdinalIgnoreCase);
            Assert.Equal("clickfix_lure", signal!.Family);
            Assert.Equal("process_spawn", signal.Surface);
            Assert.Equal("1.1.0", signal.ModelVersion);
            Assert.Equal(["obfuscated_shell"], signal.Concepts);
        }

        Assert.False(new NeuralGuardSettings().CommunitySharingEnabled);
    }

    private static (byte[] R, byte[] S) ReadDerSignature(byte[] der)
    {
        var reader = new AsnReader(der, AsnEncodingRules.DER);
        var seq = reader.ReadSequence();
        var r = seq.ReadIntegerBytes().ToArray();
        var s = seq.ReadIntegerBytes().ToArray();
        Assert.False(seq.HasData);
        Assert.False(reader.HasData);
        return (r, s);
    }
}
