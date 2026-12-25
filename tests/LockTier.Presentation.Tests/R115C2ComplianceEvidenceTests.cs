// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LockTier.Core;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class R115C2ComplianceEvidenceTests : IDisposable
{
    private const string PemPrivateKey = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----";
    private const string Jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    private const string OpenAiKey = "sk-live-AbCdEfGhIjKlMnOpQrStUvWxYz012345";
    private static readonly string StripeKey = string.Concat("sk_", "live_", "51HrAbCdEfGhIjKlMnOpQrStUvWxYz");
    private static readonly string GitHubToken = string.Concat("ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
    private const string PasswordCanary = "hunter2CanaryPass";
    private const string BearerCanary = "abcdef1234567890BearerCanary";
    private const string UrlPasswordCanary = "s3cr3tUrlPass";
    private const string ApiKeyCanary = "plainApiKeyCanary12345";

    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r115c2-test-{Guid.NewGuid():N}"));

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

    [Fact]
    public void Evidence_bundle_redacts_secrets_tokens_pem_passwords_and_user_paths_from_every_v3_field()
    {
        var hostileOrg =
            $"Acme {PemPrivateKey} {Jwt} {OpenAiKey} {StripeKey} {GitHubToken} password={PasswordCanary} password is prosePassCanary77 " +
            @"C:\Users\alice\Documents\secret.txt C:/Users/carol/AppData/Roaming/mcp.json /home/bob/.config/mcp.json " +
            $"alice@example.com Authorization: Bearer {BearerCanary} https://admin:{UrlPasswordCanary}@db.internal/app https://onlyuser@example.org/x api_key={ApiKeyCanary}";
        var hostileChecks = new List<HardeningCheckItem>
        {
            new("WIN-01", $"Defender {PemPrivateKey}", "PASS", $"token={PasswordCanary}", "OK"),
            new($"id-{Jwt}", $"Title-{OpenAiKey}", "WARN", @"Scan path C:\Users\dave\AppData\Local\Temp\evil.bin", "fix"),
            new("check-3", "Email check", "PASS", "user alice@example.com from 192.168.44.55", "ok"),
        };
        var input = BuildInput(
            org: hostileOrg,
            tier: $"enterprise password={PasswordCanary}",
            licenseId: $"LIC-{Jwt}-{OpenAiKey}",
            dlpPacks: [$"pack-{GitHubToken}", $"pack /home/bob/work"],
            approvedServers: [$"server-{OpenAiKey}", @"C:\Users\alice\AppData\Roaming\Claude\mcp.json"],
            discovered:
            [
                new DiscoveredMcpAsset(
                    @"C:\Users\alice\AppData\Roaming\Claude\mcp.json",
                    "Cursor alice@example.com",
                    "/home/bob/.config/mcp.json",
                    $"sha-{Jwt}-{PemPrivateKey}",
                    false),
                new DiscoveredMcpAsset($"srv-{OpenAiKey}", $"app-{GitHubToken}", "/home/bob/x", "abc123", true),
            ],
            checks: hostileChecks,
            fleetToken: "FLEET_SECRET_R115C2_CANARY");

        var outDir = Path.Combine(_tempDir.FullName, "secret-out");
        var keyDir = Path.Combine(_tempDir.FullName, "secret-keys");
        var result = ComplianceEvidencePackBuilder.ExportZipBundle(input, outDir, keyDir);
        Assert.True(result.Succeeded, result.Message);
        Assert.True(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(result.BundlePath, out var verifyDetail), verifyDetail);

        using var zip = ZipFile.OpenRead(result.BundlePath);
        string Read(string name)
        {
            using var reader = new StreamReader(zip.GetEntry(name)!.Open());
            return reader.ReadToEnd();
        }

        var evidence = Read("evidence.json");
        var report = Read("COMPLIANCE_REPORT.md");
        var attestation = Read("attestation.sig.json");
        var receipts = Read("mcp-receipts-status.json");
        var sums = Read("SHA256SUMS.txt");
        var combined = report + "\n" + evidence + "\n" + attestation + "\n" + receipts + "\n" + sums;

        foreach (var rawSecret in new[]
                 {
                     PemPrivateKey, "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7", "BEGIN PRIVATE KEY", "END PRIVATE KEY",
                     Jwt, "eyJhbGciOiJIUzI1NiJ9", OpenAiKey, "sk-live-AbCdEf", StripeKey, "sk_live_", GitHubToken, "ghp_AbCdEf",
                     PasswordCanary, BearerCanary, UrlPasswordCanary, ApiKeyCanary, "prosePassCanary77", "onlyuser", "admin:",
                     "alice", "bob", "carol", "dave", "alice@example.com", "192.168.44.55",
                     @"C:\Users\alice", "C:/Users/carol", "C:\\Users\\dave", "/home/bob", @"AppData\Roaming\Claude\mcp.json", "secret.txt",
                 })
        {
            Assert.DoesNotContain(rawSecret, combined, StringComparison.OrdinalIgnoreCase);
        }

        using var doc = JsonDocument.Parse(evidence);
        Assert.Equal("locktier.compliance.bundle.v3", doc.RootElement.GetProperty("schema").GetString());
        Assert.DoesNotContain("alice", doc.RootElement.GetProperty("organization").GetString() ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        Assert.NotNull(result.AttestationKeyFingerprintSha256);
    }

    [Fact]
    public void Evidence_bundle_truncation_is_rune_safe_and_oversized_fields_are_bounded()
    {
        var emoji = "\U0001F600";
        var org = new string('O', 2000) + emoji + "ORG_TAIL_MUST_NOT_APPEAR";
        var licenseId = new string('L', 127) + emoji + "LICENSE_TAIL_MUST_NOT_APPEAR";
        var title = new string('T', 159) + emoji + "TITLE_TAIL_MUST_NOT_APPEAR";
        var input = BuildInput(
            org: org,
            licenseId: licenseId,
            checks: [new HardeningCheckItem("id", title, "PASS", new string('D', 5000) + "DETAIL_TAIL_MUST_NOT_APPEAR", "ok")]);

        var result = ComplianceEvidencePackBuilder.ExportZipBundle(
            input,
            Path.Combine(_tempDir.FullName, "oversize-out"),
            Path.Combine(_tempDir.FullName, "oversize-keys"));

        Assert.True(result.Succeeded, result.Message);
        Assert.True(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(result.BundlePath, out var verifyDetail), verifyDetail);

        using var zip = ZipFile.OpenRead(result.BundlePath);
        foreach (var entry in zip.Entries)
        {
            using var reader = new StreamReader(entry.Open());
            var content = reader.ReadToEnd();
            Assert.True(IsWellFormedUtf16(content), $"Entry {entry.FullName} contains an unpaired UTF-16 surrogate.");
            Assert.DoesNotContain("ORG_TAIL_MUST_NOT_APPEAR", content, StringComparison.Ordinal);
            Assert.DoesNotContain("LICENSE_TAIL_MUST_NOT_APPEAR", content, StringComparison.Ordinal);
            Assert.DoesNotContain("TITLE_TAIL_MUST_NOT_APPEAR", content, StringComparison.Ordinal);
            Assert.DoesNotContain("DETAIL_TAIL_MUST_NOT_APPEAR", content, StringComparison.Ordinal);
        }

        string Read(string name)
        {
            using var reader = new StreamReader(zip.GetEntry(name)!.Open());
            return reader.ReadToEnd();
        }

        var evidence = Read("evidence.json");
        using var doc = JsonDocument.Parse(evidence);
        Assert.True(doc.RootElement.GetProperty("organization").GetString()!.Length <= 256);
        Assert.True(doc.RootElement.GetProperty("license_id").GetString()!.Length <= 128);
        var check = doc.RootElement.GetProperty("os_posture").GetProperty("checks")[0];
        Assert.True(check.GetProperty("title").GetString()!.Length <= 160);
        Assert.True(check.GetProperty("detail").GetString()!.Length <= 256);
    }

    [Fact]
    public void Evidence_report_escapes_markdown_table_code_link_and_heading_injection()
    {
        var input = BuildInput(
            org: "Acme [evil](https://attacker.test) `## Forged` | INJECTED |",
            dlpPacks: ["eng`code` | INJECTED |", "finance\r\n| OS Outbound Firewall | FORGED |"],
            approvedServers: ["srv` | forged | [x](https://evil.test)"],
            discovered:
            [
                new DiscoveredMcpAsset(
                    "srv` | forged | [x](https://evil.test)",
                    "Cursor** | INJECTED |",
                    "/tmp/mcp.json",
                    "abc`def",
                    false),
            ],
            checks:
            [
                new HardeningCheckItem("id`", "Title** [x](https://evil.test)", "PA`SS", "Detail | INJECTED |", "ok"),
            ]);

        var result = ComplianceEvidencePackBuilder.ExportZipBundle(
            input,
            Path.Combine(_tempDir.FullName, "md-out"),
            Path.Combine(_tempDir.FullName, "md-keys"));
        Assert.True(result.Succeeded, result.Message);

        using var zip = ZipFile.OpenRead(result.BundlePath);
        string Read(string name)
        {
            using var reader = new StreamReader(zip.GetEntry(name)!.Open());
            return reader.ReadToEnd();
        }

        var report = Read("COMPLIANCE_REPORT.md");
        var lines = report.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        Assert.DoesNotContain("[evil](https://attacker.test)", report, StringComparison.Ordinal);
        Assert.DoesNotContain("[x](https://evil.test)", report, StringComparison.Ordinal);
        Assert.DoesNotContain("| INJECTED |", report, StringComparison.Ordinal);
        Assert.DoesNotContain("| FORGED |", report, StringComparison.Ordinal);
        Assert.DoesNotContain("`## Forged`", report, StringComparison.Ordinal);
        Assert.DoesNotContain("eng`code`", report, StringComparison.Ordinal);
        Assert.DoesNotContain(lines, line => line.Trim() == "| OS Outbound Firewall | ON |" || line.Trim() == "| OS Outbound Firewall | FORGED |");
        Assert.Contains("## Active Controls Snapshot", report, StringComparison.Ordinal);
        Assert.Contains("## OS Posture Checks", report, StringComparison.Ordinal);
        Assert.Contains("## Discovered MCP Servers", report, StringComparison.Ordinal);
    }

    [Fact]
    public void Evidence_bundle_pinned_key_and_attestation_integrity_hold_after_sanitization()
    {
        var outDir = Path.Combine(_tempDir.FullName, "attest-out");
        var keyDir = Path.Combine(_tempDir.FullName, "attest-keys");
        var input = BuildInput(org: $"Acme {Jwt} {OpenAiKey}");
        var result = ComplianceEvidencePackBuilder.ExportZipBundle(input, outDir, keyDir);
        Assert.True(result.Succeeded, result.Message);

        string spkiBase64;
        using (var zip = ZipFile.OpenRead(result.BundlePath))
        {
            using var reader = new StreamReader(zip.GetEntry("attestation.sig.json")!.Open());
            var rawAtt = reader.ReadToEnd();
            Assert.DoesNotContain("eyJhbGciOiJIUzI1NiJ9", rawAtt, StringComparison.Ordinal);
            Assert.DoesNotContain("sk-live-AbCdEf", rawAtt, StringComparison.Ordinal);
            using var doc = JsonDocument.Parse(rawAtt);
            spkiBase64 = doc.RootElement.GetProperty("public_key_spki_base64").GetString()!;
            Assert.Equal(result.AttestationKeyFingerprintSha256, doc.RootElement.GetProperty("public_key_sha256").GetString());
            Assert.Equal("locktier.attestation.v1", doc.RootElement.GetProperty("schema").GetString());
        }

        var detailed = ComplianceEvidencePackBuilder.VerifyComplianceBundleZipDetailed(result.BundlePath, spkiBase64);
        Assert.True(detailed.Verified, detailed.Detail);
        Assert.True(detailed.PublicKeyPinned);
        Assert.Equal(result.AttestationKeyFingerprintSha256, detailed.PublicKeyFingerprintSha256);

        // Tampered evidence must fail under both unpinned and pinned verification.
        var tampered = Path.Combine(_tempDir.FullName, "tampered-evidence.zip");
        File.Copy(result.BundlePath, tampered, overwrite: true);
        using (var mod = ZipFile.Open(tampered, ZipArchiveMode.Update))
        {
            var ev = mod.GetEntry("evidence.json")!;
            string text;
            using (var sr = new StreamReader(ev.Open()))
            {
                text = sr.ReadToEnd();
            }

            ev.Delete();
            var replacement = mod.CreateEntry("evidence.json");
            using var sw = new StreamWriter(replacement.Open());
            sw.Write(text.Replace("locktier.compliance.bundle.v3", "locktier.compliance.bundle.v3.tampered", StringComparison.Ordinal));
        }

        Assert.False(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(tampered, out var tamperDetail));
        Assert.Contains("mismatch", tamperDetail, StringComparison.OrdinalIgnoreCase);
        var pinnedTampered = ComplianceEvidencePackBuilder.VerifyComplianceBundleZipDetailed(tampered, spkiBase64);
        Assert.False(pinnedTampered.Verified, pinnedTampered.Detail);
        Assert.Contains("mismatch", pinnedTampered.Detail, StringComparison.OrdinalIgnoreCase);

        // Re-signed attacker bundle with a different key must be rejected under the pinned key.
        var attackerZip = Path.Combine(_tempDir.FullName, "attacker-resigned.zip");
        using (var attackerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            var evidence = Encoding.UTF8.GetBytes("{\"schema\":\"locktier.compliance.bundle.v3\"}");
            var sums = $"{Sha256Hex(evidence)}  evidence.json\n";
            var sumsBytes = Encoding.UTF8.GetBytes(sums);
            var sig = attackerKey.SignData(sumsBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            var spki = attackerKey.ExportSubjectPublicKeyInfo();
            var att = JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["schema"] = "locktier.attestation.v1",
                ["algorithm"] = "ECDSA-P256-SHA256",
                ["signed_target"] = "SHA256SUMS.txt",
                ["sha256sums_sha256"] = Sha256Hex(sumsBytes),
                ["public_key_spki_base64"] = Convert.ToBase64String(spki),
                ["public_key_sha256"] = Sha256Hex(spki),
                ["signature_base64"] = Convert.ToBase64String(sig),
                ["generated_utc"] = DateTimeOffset.UtcNow.ToString("O"),
                ["zero_telemetry"] = true,
            });
            using var archive = ZipFile.Open(attackerZip, ZipArchiveMode.Create);
            using (var s = archive.CreateEntry("evidence.json").Open())
            {
                s.Write(evidence, 0, evidence.Length);
            }

            using (var s = archive.CreateEntry("SHA256SUMS.txt").Open())
            {
                s.Write(sumsBytes, 0, sumsBytes.Length);
            }

            var attBytes = Encoding.UTF8.GetBytes(att);
            using (var s = archive.CreateEntry("attestation.sig.json").Open())
            {
                s.Write(attBytes, 0, attBytes.Length);
            }

            var attackerFingerprint = Sha256Hex(spki);
            Assert.NotEqual(result.AttestationKeyFingerprintSha256, attackerFingerprint);
        }

        var pinnedAttacker = ComplianceEvidencePackBuilder.VerifyComplianceBundleZipDetailed(attackerZip, spkiBase64);
        Assert.False(pinnedAttacker.Verified, pinnedAttacker.Detail);
        Assert.True(pinnedAttacker.PublicKeyPinned);
        Assert.Contains("does not match pinned expected key", pinnedAttacker.Detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SanitizeEvidenceField_strips_format_controls_and_never_splits_surrogate_pairs()
    {
        Assert.Equal("A B C", ComplianceEvidencePackBuilder.SanitizeEvidenceField("A\u202E\u200B B\r\nC"));
        Assert.Equal("AB", ComplianceEvidencePackBuilder.SanitizeEvidenceField("A\u2066\u2069\uFEFF\u00ADB"));

        var boundary = new string('a', 255) + "\U0001F600" + "Z";
        var sanitized = ComplianceEvidencePackBuilder.SanitizeEvidenceField(boundary, 256);
        Assert.True(IsWellFormedUtf16(sanitized), "SanitizeEvidenceField split a surrogate pair at the length boundary.");
        Assert.True(sanitized.Length <= 256);
        Assert.Equal(new string('a', 255), sanitized);

        var fits = new string('b', 254) + "\U0001F600" + "Z";
        var fitted = ComplianceEvidencePackBuilder.SanitizeEvidenceField(fits, 256);
        Assert.True(IsWellFormedUtf16(fitted));
        Assert.Equal(new string('b', 254) + "\U0001F600", fitted);
        Assert.Equal(256, fitted.Length);

        var huge = ComplianceEvidencePackBuilder.SanitizeEvidenceField(new string('x', 1_000_000) + "\U0001F600", 16);
        Assert.True(IsWellFormedUtf16(huge));
        Assert.Equal(16, huge.Length);
    }

    private static bool IsWellFormedUtf16(string value)
    {
        for (var i = 0; i < value.Length; i++)
        {
            var ch = value[i];
            if (char.IsHighSurrogate(ch))
            {
                if (i + 1 >= value.Length || !char.IsLowSurrogate(value[i + 1]))
                {
                    return false;
                }

                i++;
            }
            else if (char.IsLowSurrogate(ch))
            {
                return false;
            }
        }

        return true;
    }

    private static string Sha256Hex(byte[] data) =>
        Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    private static ComplianceEvidenceInput BuildInput(
        string org = "Acme Corp",
        string tier = "enterprise",
        string licenseId = "LIC-R115C2-001",
        IReadOnlyList<string>? dlpPacks = null,
        IReadOnlyList<string>? approvedServers = null,
        IReadOnlyList<DiscoveredMcpAsset>? discovered = null,
        IReadOnlyList<HardeningCheckItem>? checks = null,
        string fleetToken = "FLEET_SECRET_R115C2_CANARY")
    {
        var license = new LockTierLicenseInfo(
            IsValid: true,
            Organization: org,
            Tier: tier,
            Seats: 50,
            ExpiresUtc: DateTimeOffset.UtcNow.AddDays(365),
            Features: ["dlp", "siem", "managed-policy"],
            StatusMessage: "Active",
            LicenseId: licenseId);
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
            Checks: checks ?? [new HardeningCheckItem("WIN-01", "Windows Defender", "PASS", "Active", "OK")]);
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
            McpAllowlist: new ApprovedMcpAllowlistState(true, approvedServers ?? ["codegraph"]),
            DiscoveredMcpAssets: discovered ?? [new DiscoveredMcpAsset("codegraph", "Cursor", "/tmp/mcp.json", "0123456789abcdef", true)],
            OsPosture: osPosture,
            VaultSecretCount: 3);
    }
}
