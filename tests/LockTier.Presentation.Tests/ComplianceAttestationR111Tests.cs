// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LockTier.Core;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class ComplianceAttestationR111Tests : IDisposable
{
    private static readonly string[] AttestedFrameworks = ["EU-AI-ACT", "NIS2", "DORA"];

    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r111b-test-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        try
        {
            if (_tempDir.Exists)
            {
                _tempDir.Delete(recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    // ---------- Probe 2: ZIP structure & hash smuggling ----------

    [Fact]
    public void Zip_with_case_colliding_entries_is_rejected()
    {
        var bundle = CreateAttackerSignedZip("case-collision.zip",
        [
            ("evidence.json", Encoding.UTF8.GetBytes("{}")),
            ("EVIDENCE.JSON", Encoding.UTF8.GetBytes("{}")),
        ]);

        Assert.False(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(bundle, out var detail), detail);
        Assert.Contains("case", detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Zip_with_path_traversal_entry_is_rejected()
    {
        var bundle = CreateAttackerSignedZip("traversal.zip",
        [
            ("evidence.json", Encoding.UTF8.GetBytes("{}")),
            ("../evil.txt", Encoding.UTF8.GetBytes("owned")),
        ]);

        Assert.False(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(bundle, out var detail), detail);
        Assert.Contains("unsafe", detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Zip_with_backslash_entry_is_rejected()
    {
        var bundle = CreateAttackerSignedZip("backslash.zip",
        [
            ("evidence.json", Encoding.UTF8.GetBytes("{}")),
            ("sub\\evil.txt", Encoding.UTF8.GetBytes("owned")),
        ]);

        Assert.False(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(bundle, out var detail), detail);
    }

    [Fact]
    public void Zip_with_oversized_entry_is_rejected_without_decompressing_unbounded_data()
    {
        var payload = new byte[5 * 1024 * 1024];
        Array.Fill(payload, (byte)'A');
        var bundle = CreateAttackerSignedZip("oversized.zip",
        [
            ("evidence.json", payload),
        ]);

        Assert.False(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(bundle, out var detail), detail);
        Assert.Contains("limit", detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Zip_with_excessive_entry_count_is_rejected()
    {
        var files = new List<(string Name, byte[] Content)>
        {
            ("evidence.json", Encoding.UTF8.GetBytes("{}")),
        };
        for (var i = 0; i < 40; i++)
        {
            files.Add(($"extra-{i:D2}.txt", Encoding.UTF8.GetBytes("ok")));
        }

        var bundle = CreateAttackerSignedZip("too-many.zip", files);

        Assert.False(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(bundle, out var detail), detail);
        Assert.Contains("limit", detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Sums_with_duplicate_entry_is_rejected()
    {
        var evidence = Encoding.UTF8.GetBytes("{}");
        var goodHash = Sha256Hex(evidence);
        var sums = $"{new string('0', 64)}  evidence.json\n{goodHash}  evidence.json\n";
        var bundle = CreateAttackerSignedZip("duplicate-sums.zip",
        [
            ("evidence.json", evidence),
        ], sumsTextOverride: sums);

        Assert.False(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(bundle, out var detail), detail);
        Assert.Contains("duplicate", detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Sums_with_extra_carriage_return_is_rejected()
    {
        var evidence = Encoding.UTF8.GetBytes("{}");
        var sums = $"{Sha256Hex(evidence)}  evidence.json\r\r\n";
        var bundle = CreateAttackerSignedZip("cr-injection.zip",
        [
            ("evidence.json", evidence),
        ], sumsTextOverride: sums);

        Assert.False(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(bundle, out var detail), detail);
        Assert.Contains("Malformed", detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Sums_with_dot_slash_prefix_is_rejected()
    {
        var evidence = Encoding.UTF8.GetBytes("{}");
        var sums = $"{Sha256Hex(evidence)}  ./evidence.json\n";
        var bundle = CreateAttackerSignedZip("dot-prefix.zip",
        [
            ("./evidence.json", evidence),
        ], sumsTextOverride: sums);

        Assert.False(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(bundle, out var detail), detail);
        Assert.Contains("unsafe", detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Sums_with_trailing_space_in_name_is_rejected()
    {
        var evidence = Encoding.UTF8.GetBytes("{}");
        var sums = $"{Sha256Hex(evidence)}  evidence.json \n";
        var bundle = CreateAttackerSignedZip("trailing-space.zip",
        [
            ("evidence.json ", evidence),
        ], sumsTextOverride: sums);

        Assert.False(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(bundle, out var detail), detail);
        Assert.Contains("unsafe", detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Sums_with_consistent_crlf_line_endings_still_verifies()
    {
        var evidence = Encoding.UTF8.GetBytes("{}");
        var sums = $"{Sha256Hex(evidence)}  evidence.json\r\n";
        var bundle = CreateAttackerSignedZip("crlf-valid.zip",
        [
            ("evidence.json", evidence),
        ], sumsTextOverride: sums);

        Assert.True(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(bundle, out var detail), detail);
    }

    // ---------- Probe 3: Key storage & secret leakage ----------

    [Fact]
    public void Exported_bundle_never_contains_private_attestation_key_material()
    {
        var keyDir = Path.Combine(_tempDir.FullName, "keys");
        var outDir = Path.Combine(_tempDir.FullName, "out");
        var result = ComplianceEvidencePackBuilder.ExportZipBundle(BuildInput(), outDir, keyDir);
        Assert.True(result.Succeeded, result.Message);

        var keyPath = Path.Combine(keyDir, "compliance-attestation.p8");
        Assert.True(File.Exists(keyPath));
        var keyBytes = File.ReadAllBytes(keyPath);
        var keyBase64 = Convert.ToBase64String(keyBytes);
        var keyPem = "-----BEGIN PRIVATE KEY-----";

        using (var zip = ZipFile.OpenRead(result.BundlePath))
        {
            Assert.Equal(
                ["COMPLIANCE_REPORT.md", "SHA256SUMS.txt", "attestation.sig.json", "evidence.json", "mcp-receipts-status.json"],
                zip.Entries.Select(e => e.FullName).OrderBy(n => n, StringComparer.Ordinal).ToArray());
            foreach (var entry in zip.Entries)
            {
                using var reader = new StreamReader(entry.Open());
                var content = reader.ReadToEnd();
                Assert.DoesNotContain(keyBase64, content, StringComparison.Ordinal);
                Assert.DoesNotContain(keyPem, content, StringComparison.Ordinal);
                using var raw = new MemoryStream();
                using (var s = entry.Open())
                {
                    s.CopyTo(raw);
                }

                Assert.False(ContainsSubsequence(raw.ToArray(), keyBytes), $"Private key bytes leaked in {entry.FullName}");
            }

            using var attReader = new StreamReader(zip.GetEntry("attestation.sig.json")!.Open());
            using var attDoc = JsonDocument.Parse(attReader.ReadToEnd());
            using var key = ECDsa.Create();
            key.ImportPkcs8PrivateKey(keyBytes, out _);
            Assert.Equal(
                Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()),
                attDoc.RootElement.GetProperty("public_key_spki_base64").GetString());
        }
    }

    [Fact]
    public void Corrupted_attestation_key_file_fails_closed_without_overwriting_key()
    {
        var keyDir = CollectionDir("corrupt-key");
        Directory.CreateDirectory(keyDir);
        var keyPath = Path.Combine(keyDir, "compliance-attestation.p8");
        var corrupt = Encoding.UTF8.GetBytes("not-a-pkcs8-private-key");
        File.WriteAllBytes(keyPath, corrupt);
        var outDir = CollectionDir("corrupt-out");

        var result = ComplianceEvidencePackBuilder.ExportZipBundle(BuildInput(), outDir, keyDir);

        Assert.False(result.Succeeded);
        Assert.Equal(corrupt, File.ReadAllBytes(keyPath));
        Assert.False(Directory.Exists(outDir) && Directory.EnumerateFiles(outDir, "*.zip").Any());
    }

    [Fact]
    public void Oversized_attestation_key_file_with_trailing_data_fails_closed()
    {
        var keyDir = CollectionDir("oversized-key");
        Directory.CreateDirectory(keyDir);
        var keyPath = Path.Combine(keyDir, "compliance-attestation.p8");
        byte[] pkcs8;
        using (var key = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            pkcs8 = key.ExportPkcs8PrivateKey();
        }

        var padded = new byte[pkcs8.Length + (1024 * 1024)];
        pkcs8.CopyTo(padded, 0);
        File.WriteAllBytes(keyPath, padded);
        var outDir = CollectionDir("oversized-out");

        var result = ComplianceEvidencePackBuilder.ExportZipBundle(BuildInput(), outDir, keyDir);

        Assert.False(result.Succeeded, result.Message);
        Assert.False(Directory.Exists(outDir) && Directory.EnumerateFiles(outDir, "*.zip").Any());
    }

    [Fact]
    public void Non_p256_attestation_key_file_is_rejected()
    {
        var keyDir = CollectionDir("p384-key");
        Directory.CreateDirectory(keyDir);
        var keyPath = Path.Combine(keyDir, "compliance-attestation.p8");
        using (var key = ECDsa.Create(ECCurve.NamedCurves.nistP384))
        {
            File.WriteAllBytes(keyPath, key.ExportPkcs8PrivateKey());
        }

        var outDir = CollectionDir("p384-out");
        var result = ComplianceEvidencePackBuilder.ExportZipBundle(BuildInput(), outDir, keyDir);

        Assert.False(result.Succeeded, result.Message);
        Assert.False(Directory.Exists(outDir) && Directory.EnumerateFiles(outDir, "*.zip").Any());
    }

    [Fact]
    public void Verify_rejects_p384_attestation_despite_p256_metadata()
    {
        var evidence = Encoding.UTF8.GetBytes("{}");
        var sums = $"{Sha256Hex(evidence)}  evidence.json\n";
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var bundle = CreateAttackerSignedZip("p384-attestation.zip",
        [
            ("evidence.json", evidence),
        ], sumsTextOverride: sums, signingKey: p384);

        Assert.False(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(bundle, out var detail), detail);
    }

    [Fact]
    public void Key_directory_junction_is_refused_and_writes_nothing_outside()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var outside = CollectionDir("key-junction-outside");
        var junction = Path.Combine(_tempDir.FullName, "key-junction-link");
        CreateJunction(junction, outside);
        try
        {
            var outDir = CollectionDir("key-junction-out-bundles");
            var result = ComplianceEvidencePackBuilder.ExportZipBundle(BuildInput(), outDir, junction);

            Assert.False(result.Succeeded);
            Assert.False(File.Exists(Path.Combine(outside, "compliance-attestation.p8")));
        }
        finally
        {
            RemoveJunction(junction);
        }
    }

    [Fact]
    public void V3_fields_do_not_leak_secrets_or_allow_markdown_json_or_bidi_injection()
    {
        const string secret = "FLEET_R111B_SECRET_CANARY_7c1f";
        var input = BuildInput(
            org: "Acme\r\n## Forged Org \u202E evil",
            dlpPacks: ["engineering\n| Closed |", "finance-pci\u202E"],
            discovered:
            [
                new DiscoveredMcpAsset(
                    "evil-mcp\u202E\n## Forged Section",
                    "Cursor\n| OS Outbound Firewall | ON |",
                    "/tmp/mcp.json",
                    "abc\u202E123",
                    false),
            ],
            fleetToken: secret) with
        {
            NeuralGuardOn = true,
        };

        var outDir = CollectionDir("v3-injection-out");
        var result = ComplianceEvidencePackBuilder.ExportZipBundle(input, outDir, CollectionDir("v3-injection-keys"));
        Assert.True(result.Succeeded, result.Message);
        Assert.DoesNotContain(secret, result.Message, StringComparison.Ordinal);
        Assert.True(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(result.BundlePath, out var detail), detail);

        using var zip = ZipFile.OpenRead(result.BundlePath);
        string Read(string name)
        {
            using var reader = new StreamReader(zip.GetEntry(name)!.Open());
            return reader.ReadToEnd();
        }

        var report = Read("COMPLIANCE_REPORT.md");
        var evidence = Read("evidence.json");
        var attestation = Read("attestation.sig.json");
        var receipts = Read("mcp-receipts-status.json");
        foreach (var content in new[] { report, evidence, attestation, receipts })
        {
            Assert.DoesNotContain(secret, content, StringComparison.Ordinal);
            Assert.DoesNotContain('\u202E', content);
            Assert.DoesNotContain('\r', content.Replace("\r\n", "\n", StringComparison.Ordinal));
        }

        var reportLines = report.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        Assert.DoesNotContain(reportLines, line => line.Trim() is "## Forged Org evil" or "## Forged Section" or "| Closed |" or "| OS Outbound Firewall | ON |");
        using var doc = JsonDocument.Parse(evidence);
        var root = doc.RootElement;
        Assert.Equal(JsonValueKind.True, root.GetProperty("controls").GetProperty("neural_behavioral_ai").ValueKind);
        Assert.Equal(JsonValueKind.True, root.GetProperty("eu_sovereign_compliance").GetProperty("eu_ai_act").GetProperty("art_9_risk_management").ValueKind);
        Assert.Equal(JsonValueKind.True, root.GetProperty("eu_sovereign_compliance").GetProperty("nis2").GetProperty("art_21_supply_chain_and_endpoint").ValueKind);
        Assert.Equal(JsonValueKind.True, root.GetProperty("eu_sovereign_compliance").GetProperty("dora").GetProperty("art_6_9_17_ict_risk_and_incident_logging").ValueKind);
        foreach (var fw in root.GetProperty("frameworks").EnumerateArray())
        {
            Assert.DoesNotContain('\n', fw.GetString() ?? string.Empty);
        }
    }

    // ---------- Probe 1: Key substitution / pinned-key hardening ----------

    [Fact]
    public void Export_reports_key_fingerprint_and_pinned_verification_reports_exact_fingerprint()
    {
        var keyDir = CollectionDir("fingerprint-keys");
        var outDir = CollectionDir("fingerprint-out");
        var result = ComplianceEvidencePackBuilder.ExportZipBundle(BuildInput(), outDir, keyDir);
        Assert.True(result.Succeeded, result.Message);
        Assert.Equal(64, result.AttestationKeyFingerprintSha256.Length);
        Assert.Contains(result.AttestationKeyFingerprintSha256, result.Message, StringComparison.Ordinal);

        string spkiBase64;
        using (var zip = ZipFile.OpenRead(result.BundlePath))
        using (var reader = new StreamReader(zip.GetEntry("attestation.sig.json")!.Open()))
        using (var doc = JsonDocument.Parse(reader.ReadToEnd()))
        {
            spkiBase64 = doc.RootElement.GetProperty("public_key_spki_base64").GetString()!;
            Assert.Equal(result.AttestationKeyFingerprintSha256, doc.RootElement.GetProperty("public_key_sha256").GetString());
        }

        var expectedFingerprint = ComplianceEvidencePackBuilder.ComputePublicKeyFingerprintSha256(spkiBase64);
        Assert.Equal(result.AttestationKeyFingerprintSha256, expectedFingerprint);

        var detailed = ComplianceEvidencePackBuilder.VerifyComplianceBundleZipDetailed(result.BundlePath, spkiBase64);
        Assert.True(detailed.Verified, detailed.Detail);
        Assert.True(detailed.PublicKeyPinned);
        Assert.Equal(expectedFingerprint, detailed.PublicKeyFingerprintSha256);
        Assert.Contains($"key sha256:{expectedFingerprint}", detailed.Detail, StringComparison.Ordinal);
        Assert.Contains("pinned", detailed.Detail, StringComparison.OrdinalIgnoreCase);

        Assert.True(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(result.BundlePath, spkiBase64, out var pinnedDetail), pinnedDetail);

        var unpinned = ComplianceEvidencePackBuilder.VerifyComplianceBundleZipDetailed(result.BundlePath);
        Assert.True(unpinned.Verified, unpinned.Detail);
        Assert.False(unpinned.PublicKeyPinned);
        Assert.Equal(expectedFingerprint, unpinned.PublicKeyFingerprintSha256);
        Assert.Contains("unpinned", unpinned.Detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Pinned_key_rejects_attacker_resigned_bundle_after_evidence_edit()
    {
        var legitOut = CollectionDir("pin-legit-out");
        var legitKeys = CollectionDir("pin-legit-keys");
        var legit = ComplianceEvidencePackBuilder.ExportZipBundle(BuildInput(), legitOut, legitKeys);
        Assert.True(legit.Succeeded, legit.Message);

        string legitSpkiBase64;
        using (var zip = ZipFile.OpenRead(legit.BundlePath))
        using (var reader = new StreamReader(zip.GetEntry("attestation.sig.json")!.Open()))
        using (var doc = JsonDocument.Parse(reader.ReadToEnd()))
        {
            legitSpkiBase64 = doc.RootElement.GetProperty("public_key_spki_base64").GetString()!;
        }

        using var attackerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var attackerSpki = attackerKey.ExportSubjectPublicKeyInfo();
        var attackerFingerprint = Sha256Hex(attackerSpki);
        var attackerZip = CreateAttackerSignedZip("pin-attacker-forged.zip",
        [
            ("evidence.json", Encoding.UTF8.GetBytes("{\"blocks_24h\": 0}")),
        ], signingKey: attackerKey);
        Assert.NotEqual(legit.AttestationKeyFingerprintSha256, attackerFingerprint);

        var pinned = ComplianceEvidencePackBuilder.VerifyComplianceBundleZipDetailed(attackerZip, legitSpkiBase64);
        Assert.False(pinned.Verified, pinned.Detail);
        Assert.True(pinned.PublicKeyPinned);
        Assert.Equal(attackerFingerprint, pinned.PublicKeyFingerprintSha256);
        Assert.Contains("does not match pinned expected key", pinned.Detail, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(legit.AttestationKeyFingerprintSha256, pinned.Detail, StringComparison.Ordinal);
        Assert.Contains(attackerFingerprint, pinned.Detail, StringComparison.Ordinal);

        Assert.False(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(attackerZip, legitSpkiBase64, out var pinnedDetail));
        Assert.Contains("pinned", pinnedDetail, StringComparison.OrdinalIgnoreCase);

        // Backward-compatible unpinned API remains trust-on-first-use and reports the actual key fingerprint.
        var unpinned = ComplianceEvidencePackBuilder.VerifyComplianceBundleZipDetailed(attackerZip);
        Assert.True(unpinned.Verified, unpinned.Detail);
        Assert.False(unpinned.PublicKeyPinned);
        Assert.Equal(attackerFingerprint, unpinned.PublicKeyFingerprintSha256);
    }

    [Fact]
    public void Pinned_key_rejects_malformed_or_non_p256_expected_key()
    {
        var outDir = CollectionDir("pin-invalid-out");
        var result = ComplianceEvidencePackBuilder.ExportZipBundle(BuildInput(), outDir, CollectionDir("pin-invalid-keys"));
        Assert.True(result.Succeeded, result.Message);

        var malformed = ComplianceEvidencePackBuilder.VerifyComplianceBundleZipDetailed(result.BundlePath, "!!!not-base64!!!");
        Assert.False(malformed.Verified);
        Assert.Contains("Invalid pinned expected public key", malformed.Detail, StringComparison.OrdinalIgnoreCase);

        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var p384Spki = Convert.ToBase64String(p384.ExportSubjectPublicKeyInfo());
        var wrongCurve = ComplianceEvidencePackBuilder.VerifyComplianceBundleZipDetailed(result.BundlePath, p384Spki);
        Assert.False(wrongCurve.Verified);
        Assert.Contains("not an ECDSA P-256 SPKI key", wrongCurve.Detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Old_bundle_without_declared_key_fingerprint_field_still_verifies()
    {
        var evidence = Encoding.UTF8.GetBytes("{}");
        var bundle = CreateAttackerSignedZip("legacy-no-fingerprint.zip",
        [
            ("evidence.json", evidence),
        ], omitDeclaredFingerprint: true);

        var detailed = ComplianceEvidencePackBuilder.VerifyComplianceBundleZipDetailed(bundle);
        Assert.True(detailed.Verified, detailed.Detail);
        Assert.Equal(64, detailed.PublicKeyFingerprintSha256.Length);
        Assert.Contains(detailed.PublicKeyFingerprintSha256, detailed.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void Verify_rejects_attestation_with_mismatched_declared_fingerprint()
    {
        var evidence = Encoding.UTF8.GetBytes("{}");
        var bundle = CreateAttackerSignedZip("bad-fingerprint.zip",
        [
            ("evidence.json", evidence),
        ], declaredFingerprintOverride: new string('0', 64));

        Assert.False(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(bundle, out var detail), detail);
        Assert.Contains("fingerprint", detail, StringComparison.OrdinalIgnoreCase);
    }

    // ---------- Additional ZIP bounds regressions ----------

    [Fact]
    public void Zip_with_high_compression_ratio_entry_is_rejected()
    {
        var bomb = new byte[1024 * 1024];
        Array.Fill(bomb, (byte)'A');
        var bundle = CreateAttackerSignedZip("ratio-bomb.zip",
        [
            ("evidence.json", bomb),
        ]);

        Assert.False(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(bundle, out var detail), detail);
        Assert.Contains("compression ratio limit", detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Zip_with_total_uncompressed_size_over_limit_is_rejected()
    {
        var bundle = CreateAttackerSignedZip("total-size.zip",
        [
            ("a.bin", RandomNumberGenerator.GetBytes(3 * 1024 * 1024)),
            ("b.bin", RandomNumberGenerator.GetBytes(3 * 1024 * 1024)),
            ("c.bin", RandomNumberGenerator.GetBytes(3 * 1024 * 1024)),
        ]);

        Assert.False(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(bundle, out var detail), detail);
        Assert.Contains("total uncompressed size exceeds limit", detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Sums_listing_reserved_attestation_file_is_rejected()
    {
        var evidence = Encoding.UTF8.GetBytes("{}");
        var sums = $"{Sha256Hex(evidence)}  evidence.json\n{Sha256Hex([])}  SHA256SUMS.txt\n";
        var bundle = CreateAttackerSignedZip("reserved-sums.zip",
        [
            ("evidence.json", evidence),
        ], sumsTextOverride: sums);

        Assert.False(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(bundle, out var detail), detail);
        Assert.Contains("reserved", detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Key_file_symlink_is_refused_and_target_is_not_read_or_written()
    {
        var keyDir = CollectionDir("symlink-key-dir");
        var outsideKey = Path.Combine(_tempDir.FullName, "outside-target.p8");
        using (var key = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            File.WriteAllBytes(outsideKey, key.ExportPkcs8PrivateKey());
        }

        var outsideBytes = File.ReadAllBytes(outsideKey);
        var keyLink = Path.Combine(keyDir, "compliance-attestation.p8");
        try
        {
            File.CreateSymbolicLink(keyLink, outsideKey);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PlatformNotSupportedException)
        {
            return;
        }

        try
        {
            var outDir = CollectionDir("symlink-key-out");
            var result = ComplianceEvidencePackBuilder.ExportZipBundle(BuildInput(), outDir, keyDir);
            Assert.False(result.Succeeded);
            Assert.Equal(outsideBytes, File.ReadAllBytes(outsideKey));
            Assert.False(Directory.EnumerateFiles(outDir, "*.zip").Any());
        }
        finally
        {
            try
            {
                File.Delete(keyLink);
            }
            catch (IOException)
            {
            }
        }
    }

    [Fact]
    public void Existing_key_file_created_with_owner_only_mode_on_unix()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var keyDir = CollectionDir("unix-mode-keys");
        var outDir = CollectionDir("unix-mode-out");
        var result = ComplianceEvidencePackBuilder.ExportZipBundle(BuildInput(), outDir, keyDir);
        Assert.True(result.Succeeded, result.Message);
        var mode = File.GetUnixFileMode(Path.Combine(keyDir, "compliance-attestation.p8"));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, mode);
    }

    // ---------- Helpers ----------

    private string CollectionDir(string name)
    {
        var path = Path.Combine(_tempDir.FullName, name);
        Directory.CreateDirectory(path);
        return path;
    }

    private static ComplianceEvidenceInput BuildInput(
        string org = "Acme Corp",
        IReadOnlyList<string>? dlpPacks = null,
        IReadOnlyList<DiscoveredMcpAsset>? discovered = null,
        string fleetToken = "FLEET_SECRET_R111B_CANARY")
    {
        var license = new LockTierLicenseInfo(
            IsValid: true,
            Organization: org,
            Tier: "enterprise",
            Seats: 50,
            ExpiresUtc: DateTimeOffset.UtcNow.AddDays(365),
            Features: ["dlp", "siem", "managed-policy"],
            StatusMessage: "Active",
            LicenseId: "LIC-R111B-001");
        var policy = new EnterpriseManagedPolicy
        {
            IsEnforced = true,
            LockProtectionOn = true,
            ForceOutboundPiiDlp = true,
            FleetToken = fleetToken,
            StatusMessage = "Enforced",
        };
        var osPosture = new HardeningPostureSummary(
            ScorePercent: 80,
            PassedCount: 4,
            WarningCount: 1,
            TotalCount: 5,
            Checks: [new HardeningCheckItem("WIN-01", "Windows Defender", "PASS", "Active", "OK")]);
        return new ComplianceEvidenceInput(
            License: license,
            ManagedPolicy: policy,
            FirewallOn: true,
            PrivacyOn: true,
            ThreatBlockOn: true,
            Blocks24h: 7,
            OutboundPiiDlp: true,
            InboundPiiDlp: true,
            SemanticShield: true,
            CircuitBreakerMaxDenials: 5,
            ActiveDlpPacks: dlpPacks ?? ["engineering"],
            McpAllowlist: new ApprovedMcpAllowlistState(true, ["codegraph"]),
            DiscoveredMcpAssets: discovered ?? [new DiscoveredMcpAsset("codegraph", "Cursor", "/tmp/mcp.json", "0123456789abcdef", true)],
            OsPosture: osPosture,
            VaultSecretCount: 3);
    }

    private string CreateAttackerSignedZip(
        string fileName,
        IReadOnlyList<(string Name, byte[] Content)> files,
        string? sumsTextOverride = null,
        ECDsa? signingKey = null,
        string? declaredFingerprintOverride = null,
        bool omitDeclaredFingerprint = false)
    {
        var sumsText = sumsTextOverride;
        if (sumsText is null)
        {
            var sb = new StringBuilder();
            foreach (var (name, content) in files.OrderBy(f => f.Name, StringComparer.Ordinal))
            {
                sb.Append(Sha256Hex(content)).Append("  ").Append(name).Append('\n');
            }

            sumsText = sb.ToString();
        }

        var sumsBytes = Encoding.UTF8.GetBytes(sumsText);
        using var ownedKey = signingKey is null ? ECDsa.Create(ECCurve.NamedCurves.nistP256) : null;
        var key = signingKey ?? ownedKey!;
        var sig = key.SignData(sumsBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var spki = key.ExportSubjectPublicKeyInfo();
        var attestationFields = new Dictionary<string, object?>
        {
            ["schema"] = "locktier.attestation.v1",
            ["algorithm"] = "ECDSA-P256-SHA256",
            ["signed_target"] = "SHA256SUMS.txt",
            ["sha256sums_sha256"] = Sha256Hex(sumsBytes),
            ["public_key_spki_base64"] = Convert.ToBase64String(spki),
            ["signature_base64"] = Convert.ToBase64String(sig),
            ["generated_utc"] = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            ["zero_telemetry"] = true,
            ["frameworks_attested"] = AttestedFrameworks,
        };
        if (!omitDeclaredFingerprint)
        {
            attestationFields["public_key_sha256"] = declaredFingerprintOverride ?? Sha256Hex(spki);
        }

        var attestation = JsonSerializer.Serialize(attestationFields);

        var zipPath = Path.Combine(_tempDir.FullName, fileName);
        using (var archive = ZipFile.Open(zipPath, ZipArchiveMode.Create))
        {
            foreach (var (name, content) in files)
            {
                var entry = archive.CreateEntry(name, CompressionLevel.Optimal);
                using var s = entry.Open();
                s.Write(content, 0, content.Length);
            }

            WriteEntry(archive, "SHA256SUMS.txt", sumsBytes);
            WriteEntry(archive, "attestation.sig.json", Encoding.UTF8.GetBytes(attestation));
        }

        return zipPath;
    }

    private static void WriteEntry(ZipArchive archive, string name, byte[] content)
    {
        var entry = archive.CreateEntry(name, CompressionLevel.Optimal);
        using var s = entry.Open();
        s.Write(content, 0, content.Length);
    }

    private static string Sha256Hex(byte[] data) =>
        Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    private static bool ContainsSubsequence(byte[] haystack, byte[] needle)
    {
        if (needle.Length < 16 || needle.Length > haystack.Length)
        {
            return false;
        }

        return haystack.AsSpan().IndexOf(needle) >= 0;
    }

    private static void CreateJunction(string junction, string target)
    {
        using var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(
            "cmd.exe",
            $"/c mklink /J \"{junction}\" \"{target}\"")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        })!;
        proc.WaitForExit(15000);
        Assert.Equal(0, proc.ExitCode);
    }

    private static void RemoveJunction(string junction)
    {
        using var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(
            "cmd.exe",
            $"/c rmdir \"{junction}\"")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        })!;
        proc.WaitForExit(15000);
    }
}
