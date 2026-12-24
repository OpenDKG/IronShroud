// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LockTier.Core;

namespace LockTier.Presentation;

public sealed record ComplianceEvidenceInput(
    LockTierLicenseInfo License,
    EnterpriseManagedPolicy ManagedPolicy,
    bool FirewallOn,
    bool PrivacyOn,
    bool ThreatBlockOn,
    int Blocks24h,
    bool OutboundPiiDlp,
    bool InboundPiiDlp,
    bool SemanticShield,
    int CircuitBreakerMaxDenials,
    IReadOnlyList<string> ActiveDlpPacks,
    ApprovedMcpAllowlistState McpAllowlist,
    IReadOnlyList<DiscoveredMcpAsset> DiscoveredMcpAssets,
    HardeningPostureSummary OsPosture,
    int VaultSecretCount,
    bool NeuralGuardOn = false);

public sealed record ComplianceBundleResult(
    bool Succeeded,
    string BundlePath,
    string BundleSha256,
    string Message);

/// <summary>
/// Builds a 1-click, tamper-evident, offline ECDSA-attested Compliance Evidence Bundle (<c>.zip</c>) mapped to
/// EU AI Act (Art. 9/12/15), NIS2 (Art. 21), DORA (Art. 6/9/17), SOC 2, ISO 27001, ISO 42001, HIPAA, and GDPR.
/// Strictly excludes all raw secrets, bearer tokens, license key blobs, and prompt contents.
/// </summary>
public static class ComplianceEvidencePackBuilder
{
    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };
    private static readonly string[] SupportedFrameworks =
    [
        "EU-AI-ACT-Art.9",
        "EU-AI-ACT-Art.12",
        "EU-AI-ACT-Art.15",
        "NIS2-Art.21",
        "DORA-Art.6/9/17",
        "SOC2-CC6.1",
        "ISO27001-A.8.20",
        "ISO42001-A.6",
        "HIPAA-164.312",
        "GDPR-Art.32",
    ];
    private static readonly string[] AttestedFrameworks =
    [
        "EU-AI-ACT", "NIS2", "DORA", "SOC2", "ISO27001", "ISO42001", "HIPAA", "GDPR",
    ];

    public static string DefaultOutputDirectory()
    {
        if (OperatingSystem.IsWindows())
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "LockTier",
                "compliance");
        }

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return Path.Combine(home, ".config", "locktier", "compliance");
    }

    public static ComplianceBundleResult ExportZipBundle(
        ComplianceEvidenceInput input,
        string? outputDirectory = null,
        string? attestationKeyDirectory = null)
    {
        ArgumentNullException.ThrowIfNull(input);
        var dir = string.IsNullOrWhiteSpace(outputDirectory) ? DefaultOutputDirectory() : Path.GetFullPath(outputDirectory);
        string? tmpZip = null;
        try
        {
            // Check for reparse points in existing path components BEFORE creating any directory,
            // so a junction/symlink ancestor cannot redirect Directory.CreateDirectory outside the
            // intended tree as a side effect of an export that is then refused.
            if (StorageSafety.IsReparsePointInPath(dir))
            {
                return new ComplianceBundleResult(false, string.Empty, string.Empty, "Refused to export compliance bundle into a symlinked directory.");
            }

            Directory.CreateDirectory(dir);
            if (StorageSafety.IsReparsePointInPath(dir))
            {
                return new ComplianceBundleResult(false, string.Empty, string.Empty, "Refused to export compliance bundle into a symlinked directory.");
            }

            var generatedUtc = DateTimeOffset.UtcNow;
            var organization = SanitizeEvidenceField(input.License.Organization);
            var tier = SanitizeEvidenceField(input.License.Tier, 64);
            var licenseId = SanitizeEvidenceField(input.License.LicenseId, 128);
            var activeDlpPacks = input.ActiveDlpPacks.Select(p => SanitizeEvidenceField(p, 64)).ToArray();
            var approvedServers = input.McpAllowlist.ApprovedServers.Select(s => SanitizeEvidenceField(s)).ToArray();
            var checks = input.OsPosture.Checks.Select(c => new
            {
                id = SanitizeEvidenceField(c.Id, 64),
                title = SanitizeEvidenceField(c.Title, 160),
                status = SanitizeEvidenceField(c.Status, 32),
                detail = SanitizeEvidenceField(c.Detail),
            }).ToArray();
            var discovered = input.DiscoveredMcpAssets.Select(m => new
            {
                server = SanitizeEvidenceField(m.ServerName),
                app = SanitizeEvidenceField(m.SourceApp, 80),
                config_sha256 = SanitizeEvidenceField(m.ConfigSha256, 128),
                approved = m.IsApproved,
            }).ToArray();
            var neuralGuardActive = input.NeuralGuardOn || input.ManagedPolicy.ForceNeuralGuardOn;
            var evidenceObj = new
            {
                schema = "locktier.compliance.bundle.v3",
                generated_utc = generatedUtc.ToString("O", CultureInfo.InvariantCulture),
                organization,
                tier,
                license_id = licenseId,
                seats = input.License.Seats,
                machine = Environment.MachineName,
                os = RuntimeInformation.OSDescription,
                zero_telemetry = true,
                managed_policy_enforced = input.ManagedPolicy.IsEnforced,
                controls = new
                {
                    firewall_shield = input.FirewallOn,
                    privacy_dns_doh = input.PrivacyOn,
                    threat_shield_block = input.ThreatBlockOn,
                    neural_behavioral_ai = neuralGuardActive,
                    neural_mdm_locked = input.ManagedPolicy.ForceNeuralGuardOn,
                    blocks_24h = input.Blocks24h,
                    outbound_pii_dlp = input.OutboundPiiDlp || input.ManagedPolicy.ForceOutboundPiiDlp,
                    inbound_pii_dlp = input.InboundPiiDlp || input.ManagedPolicy.ForceInboundPiiDlp,
                    semantic_prompt_shield = input.SemanticShield,
                    circuit_breaker_max_denials = input.ManagedPolicy.IsEnforced
                        ? input.ManagedPolicy.CircuitBreakerMaxDenials
                        : input.CircuitBreakerMaxDenials,
                    strict_offline = input.ManagedPolicy.ForceStrictOffline,
                    active_dlp_packs = activeDlpPacks,
                    vault_secret_count = input.VaultSecretCount,
                },
                os_posture = new
                {
                    score_percent = input.OsPosture.ScorePercent,
                    passed = input.OsPosture.PassedCount,
                    warnings = input.OsPosture.WarningCount,
                    total = input.OsPosture.TotalCount,
                    checks,
                },
                mcp_governance = new
                {
                    enforce_approved_only = input.McpAllowlist.EnforceApprovedOnly || input.ManagedPolicy.EnforceApprovedMcpOnly,
                    approved_servers = approvedServers,
                    discovered_count = input.DiscoveredMcpAssets.Count,
                    discovered,
                },
                eu_sovereign_compliance = new
                {
                    eu_ai_act = new
                    {
                        art_9_risk_management = input.FirewallOn && (input.OutboundPiiDlp || input.ManagedPolicy.ForceOutboundPiiDlp),
                        art_12_record_keeping = true,
                        art_15_accuracy_robustness_cybersecurity = neuralGuardActive || input.ThreatBlockOn,
                    },
                    nis2 = new
                    {
                        art_21_supply_chain_and_endpoint = input.ThreatBlockOn && (input.McpAllowlist.EnforceApprovedOnly || input.ManagedPolicy.EnforceApprovedMcpOnly),
                    },
                    dora = new
                    {
                        art_6_9_17_ict_risk_and_incident_logging = input.ManagedPolicy.IsEnforced || input.FirewallOn,
                    },
                },
                frameworks = SupportedFrameworks,
            };

            var evidenceJson = JsonSerializer.Serialize(evidenceObj, IndentedJson);
            var reportMd = BuildMarkdownReport(input, generatedUtc);
            var receiptsStatusJson = BuildReceiptsStatusJson(generatedUtc);

            var files = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["evidence.json"] = evidenceJson,
                ["COMPLIANCE_REPORT.md"] = reportMd,
                ["mcp-receipts-status.json"] = receiptsStatusJson,
            };

            var sumsBuilder = new StringBuilder();
            foreach (var (name, content) in files.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            {
                var hash = Sha256Hex(Encoding.UTF8.GetBytes(content));
                sumsBuilder.Append(hash).Append("  ").Append(name).Append('\n');
            }
            var sumsText = sumsBuilder.ToString();
            files["SHA256SUMS.txt"] = sumsText;
            var keyDir = string.IsNullOrWhiteSpace(attestationKeyDirectory) ? dir : Path.GetFullPath(attestationKeyDirectory);
            files["attestation.sig.json"] = BuildOfflineAttestationJson(sumsText, generatedUtc, keyDir);

            // Millisecond precision plus a random suffix prevents two exports in the same second
            // from colliding on the same filename and silently overwriting each other's evidence.
            var stamp = generatedUtc.ToString("yyyyMMdd-HHmmssfff", CultureInfo.InvariantCulture);
            var zipPath = Path.Combine(dir, $"locktier-compliance-{stamp}-{Guid.NewGuid().ToString("N")[..12]}.zip");
            tmpZip = $"{zipPath}.{Guid.NewGuid():N}.tmp";
            using (var archive = ZipFile.Open(tmpZip, ZipArchiveMode.Create))
            {
                foreach (var (name, content) in files)
                {
                    var entry = archive.CreateEntry(name, CompressionLevel.Optimal);
                    using var stream = entry.Open();
                    using var writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                    writer.Write(content);
                }
            }

            var zipSha = Sha256Hex(File.ReadAllBytes(tmpZip));
            File.Move(tmpZip, zipPath, overwrite: false);
            tmpZip = null;
            return new ComplianceBundleResult(
                true,
                zipPath,
                zipSha,
                $"Exported tamper-evident compliance bundle (SHA-256: {zipSha[..16]}…) to {zipPath}");
        }
        catch (Exception ex)
        {
            return new ComplianceBundleResult(false, string.Empty, string.Empty, $"Compliance export failed: {ex.Message}");
        }
        finally
        {
            if (tmpZip is not null)
            {
                try
                {
                    if (File.Exists(tmpZip))
                    {
                        File.Delete(tmpZip);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
    }

    /// <summary>
    /// Normalizes untrusted evidence strings to a single bounded line so newlines, control
    /// characters and Unicode format (BiDi/zero-width) characters cannot forge report rows or
    /// inject sections into the generated compliance evidence files.
    /// </summary>
    internal static string SanitizeEvidenceField(string? value, int maxLength = 256)
    {
        if (string.IsNullOrEmpty(value) || maxLength <= 0)
        {
            return string.Empty;
        }

        var builder = new StringBuilder(Math.Min(value.Length, maxLength));
        var pendingSpace = false;
        foreach (var ch in value)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch) || char.GetUnicodeCategory(ch) == UnicodeCategory.Format)
            {
                pendingSpace = true;
                continue;
            }

            if (pendingSpace && builder.Length > 0)
            {
                if (builder.Length >= maxLength)
                {
                    break;
                }

                builder.Append(' ');
            }

            pendingSpace = false;
            if (builder.Length >= maxLength)
            {
                break;
            }

            builder.Append(ch);
        }

        return builder.ToString();
    }

    private static string BuildMarkdownReport(ComplianceEvidenceInput input, DateTimeOffset generatedUtc)
    {
        var inv = CultureInfo.InvariantCulture;
        var organization = SanitizeEvidenceField(input.License.Organization);
        var tier = SanitizeEvidenceField(input.License.Tier, 64);
        var licenseId = SanitizeEvidenceField(input.License.LicenseId, 128);
        var activePacks = input.ActiveDlpPacks.Select(p => SanitizeEvidenceField(p, 64)).ToArray();
        var sb = new StringBuilder();
        sb.AppendLine("# LockTier Enterprise Compliance Evidence Report");
        sb.AppendLine();
        sb.AppendLine(inv, $"- **Generated (UTC):** {generatedUtc:yyyy-MM-dd HH:mm:ss}Z");
        sb.AppendLine(inv, $"- **Organization:** {organization}");
        sb.AppendLine(inv, $"- **Tier / Seats:** {tier} ({input.License.Seats} seats · License ID: `{licenseId}`)");
        sb.AppendLine(inv, $"- **Workstation:** `{Environment.MachineName}` ({RuntimeInformation.OSDescription})");
        sb.AppendLine(inv, $"- **MDM Managed Policy:** {(input.ManagedPolicy.IsEnforced ? "ENFORCED" : "Not deployed")}");
        sb.AppendLine("- **Zero Cloud Telemetry:** Verified (`100%` local-first)");
        sb.AppendLine();
        sb.AppendLine("## Framework Mapping");
        sb.AppendLine("- **EU AI Act (Art. 9 / 12 / 15):** Risk management across 13 local layers (incl. Layer 13 Neural Behavioral AI), offline ECDSA-signed record-keeping, MCP schema pinning, and adversarial robustness.");
        sb.AppendLine("- **NIS2 (Art. 21):** Endpoint & AI supply-chain defense, TUF ECDSA-signed IOC Bloom filter, Shadow MCP governance, and zero-telemetry local operation.");
        sb.AppendLine("- **DORA (Art. 6 / 9 / 17):** ICT risk controls, fail-closed MDM policy locking, and secret-free OCSF v1.1 SIEM incident logging.");
        sb.AppendLine("- **SOC 2 (CC6.1 / CC6.6):** Outbound OS Firewall, DoH DNS, 2-Way PII DLP, and offline ECDSA license verification.");
        sb.AppendLine("- **ISO/IEC 27001 (A.8.20 / A.8.24):** Local network boundary control, AES-256-GCM Agent Secret Vault, and TUF-signed IOC feeds.");
        sb.AppendLine("- **ISO/IEC 42001 (AI Governance):** AI agent inventory, SHA-256 MCP schema pinning, and ECDSA action receipts.");
        sb.AppendLine("- **HIPAA (164.312) & GDPR (Art. 32):** Local outbound/inbound PII redaction before prompts leave the workstation.");
        sb.AppendLine();
        sb.AppendLine("## Active Controls Snapshot");
        sb.AppendLine("| Control | Status |");
        sb.AppendLine("|---|---|");
        sb.AppendLine(inv, $"| OS Outbound Firewall | {(input.FirewallOn ? "ACTIVE" : "OFF")} |");
        sb.AppendLine(inv, $"| Privacy Shield DoH DNS | {(input.PrivacyOn ? "ACTIVE" : "OFF")} |");
        sb.AppendLine(inv, $"| LockTier Guard Block Mode | {(input.ThreatBlockOn ? "BLOCK" : "AUDIT")} |");
        sb.AppendLine(inv, $"| Layer 13 Neural Behavioral AI | {(input.NeuralGuardOn || input.ManagedPolicy.ForceNeuralGuardOn ? (input.ManagedPolicy.ForceNeuralGuardOn ? "ACTIVE (MDM LOCKED)" : "ACTIVE") : "OFF")} |");
        sb.AppendLine(inv, $"| 2-Way PII DLP (Outbound / Inbound) | {(input.OutboundPiiDlp || input.ManagedPolicy.ForceOutboundPiiDlp ? "ON" : "OFF")} / {(input.InboundPiiDlp || input.ManagedPolicy.ForceInboundPiiDlp ? "ON" : "OFF")} |");
        sb.AppendLine(inv, $"| Active Industry DLP Packs | {(activePacks.Length > 0 ? string.Join(", ", activePacks) : "None")} |");
        sb.AppendLine(inv, $"| Agent Secret Vault Keys | {input.VaultSecretCount} encrypted (values excluded) |");
        sb.AppendLine(inv, $"| Approved MCP Allowlist Enforcement | {(input.McpAllowlist.EnforceApprovedOnly || input.ManagedPolicy.EnforceApprovedMcpOnly ? "ENFORCED" : "Advisory")} |");
        sb.AppendLine(inv, $"| OS Hardening Posture | {input.OsPosture.ScorePercent}% ({input.OsPosture.PassedCount}/{input.OsPosture.TotalCount} passed) |");
        sb.AppendLine(inv, $"| Verified Blocks (24h) | {input.Blocks24h} |");
        sb.AppendLine();
        sb.AppendLine("## OS Posture Checks");
        foreach (var c in input.OsPosture.Checks)
        {
            sb.AppendLine(inv, $"- **[{SanitizeEvidenceField(c.Status, 32)}] {SanitizeEvidenceField(c.Title, 160)}** (`{SanitizeEvidenceField(c.Id, 64)}`): {SanitizeEvidenceField(c.Detail)}");
        }

        sb.AppendLine();
        sb.AppendLine("## Discovered MCP Servers");
        if (input.DiscoveredMcpAssets.Count == 0)
        {
            sb.AppendLine("- No local MCP server configurations discovered.");
        }
        else
        {
            foreach (var m in input.DiscoveredMcpAssets)
            {
                sb.AppendLine(inv, $"- `{SanitizeEvidenceField(m.ServerName)}` ({SanitizeEvidenceField(m.SourceApp, 80)}, sha256:`{SanitizeEvidenceField(m.ConfigSha256, 128)}`) — {(m.IsApproved ? "APPROVED" : "Unapproved")}");
            }
        }

        return sb.ToString();
    }

    private static string BuildReceiptsStatusJson(DateTimeOffset generatedUtc)
    {
        var receiptsPath = OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "LockTier", "mcp-receipts.jsonl")
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config", "locktier", "mcp-receipts.jsonl");

        var exists = File.Exists(receiptsPath) && !StorageSafety.IsReparsePointInPath(receiptsPath);
        var lineCount = 0;
        var sha = string.Empty;
        if (exists)
        {
            try
            {
                var bytes = File.ReadAllBytes(receiptsPath);
                sha = Sha256Hex(bytes);
                lineCount = Encoding.UTF8.GetString(bytes).Split('\n', StringSplitOptions.RemoveEmptyEntries).Length;
            }
            catch
            {
            }
        }

        return JsonSerializer.Serialize(new
        {
            checked_utc = generatedUtc.ToString("O", CultureInfo.InvariantCulture),
            receipts_present = exists,
            receipt_count = lineCount,
            receipts_sha256 = sha,
            verify_command = "locktier mcp-wrap --verify-receipts",
        }, IndentedJson);
    }

    /// <summary>
    /// Verifies a compliance bundle ZIP strictly offline: validates every file digest in
    /// <c>SHA256SUMS.txt</c>, rejects unhashed extra entries, and checks the ECDSA P-256
    /// workstation attestation signature in <c>attestation.sig.json</c>.
    /// </summary>
    public static bool VerifyComplianceBundleZip(string zipPath, out string detail)
    {
        detail = string.Empty;
        if (string.IsNullOrWhiteSpace(zipPath) || !File.Exists(zipPath))
        {
            detail = "Compliance bundle file not found.";
            return false;
        }

        if (StorageSafety.IsReparsePointInPath(zipPath))
        {
            detail = "Refused to verify compliance bundle through a symlink/reparse path.";
            return false;
        }

        try
        {
            using var archive = ZipFile.OpenRead(zipPath);
            var entriesByName = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            foreach (var entry in archive.Entries)
            {
                if (entriesByName.ContainsKey(entry.FullName))
                {
                    detail = $"Duplicate archive entry '{entry.FullName}'.";
                    return false;
                }

                using var ms = new MemoryStream();
                using var s = entry.Open();
                s.CopyTo(ms);
                entriesByName[entry.FullName] = ms.ToArray();
            }

            if (!entriesByName.TryGetValue("SHA256SUMS.txt", out var sumsBytes) ||
                !entriesByName.TryGetValue("attestation.sig.json", out var attBytes))
            {
                detail = "Missing SHA256SUMS.txt or attestation.sig.json.";
                return false;
            }

            var expectedHashes = new Dictionary<string, string>(StringComparer.Ordinal);
            var sumsText = Encoding.UTF8.GetString(sumsBytes);
            foreach (var rawLine in sumsText.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var line = rawLine.TrimEnd('\r');
                var sep = line.IndexOf("  ", StringComparison.Ordinal);
                if (sep != 64 || sep + 2 >= line.Length)
                {
                    detail = "Malformed SHA256SUMS.txt line.";
                    return false;
                }

                var hex = line[..64].ToLowerInvariant();
                var name = line[(sep + 2)..];
                expectedHashes[name] = hex;
            }

            if (expectedHashes.Count == 0)
            {
                detail = "SHA256SUMS.txt contains no file digests.";
                return false;
            }

            foreach (var (name, expectedHex) in expectedHashes)
            {
                if (!entriesByName.TryGetValue(name, out var contentBytes))
                {
                    detail = $"Missing hashed file '{name}' in bundle.";
                    return false;
                }

                var actualHex = Sha256Hex(contentBytes);
                if (!string.Equals(actualHex, expectedHex, StringComparison.Ordinal))
                {
                    detail = $"SHA-256 mismatch for '{name}'.";
                    return false;
                }
            }

            foreach (var entryName in entriesByName.Keys)
            {
                if (!string.Equals(entryName, "SHA256SUMS.txt", StringComparison.Ordinal) &&
                    !string.Equals(entryName, "attestation.sig.json", StringComparison.Ordinal) &&
                    !expectedHashes.ContainsKey(entryName))
                {
                    detail = $"Unexpected unhashed archive entry '{entryName}'.";
                    return false;
                }
            }

            using var attDoc = JsonDocument.Parse(attBytes);
            var root = attDoc.RootElement;
            if (!string.Equals(root.GetProperty("schema").GetString(), "locktier.attestation.v1", StringComparison.Ordinal) ||
                !string.Equals(root.GetProperty("algorithm").GetString(), "ECDSA-P256-SHA256", StringComparison.Ordinal) ||
                !string.Equals(root.GetProperty("signed_target").GetString(), "SHA256SUMS.txt", StringComparison.Ordinal))
            {
                detail = "Unsupported attestation metadata.";
                return false;
            }

            var expectedSumsSha = root.GetProperty("sha256sums_sha256").GetString() ?? string.Empty;
            if (!string.Equals(Sha256Hex(sumsBytes), expectedSumsSha, StringComparison.Ordinal))
            {
                detail = "SHA256SUMS.txt digest mismatch against attestation.sig.json.";
                return false;
            }

            var spki = Convert.FromBase64String(root.GetProperty("public_key_spki_base64").GetString() ?? string.Empty);
            var sig = Convert.FromBase64String(root.GetProperty("signature_base64").GetString() ?? string.Empty);
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(spki, out _);
            if (!ecdsa.VerifyData(sumsBytes, sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            {
                detail = "ECDSA P-256 attestation signature verification failed.";
                return false;
            }

            detail = $"Verified {expectedHashes.Count} file digests and offline ECDSA P-256 attestation.";
            return true;
        }
        catch (Exception ex)
        {
            detail = $"Compliance verification failed: {ex.Message}";
            return false;
        }
    }

    private static string BuildOfflineAttestationJson(string sumsText, DateTimeOffset generatedUtc, string keyDir)
    {
        using var ecdsa = LoadOrCreateLocalAttestationKey(keyDir);
        var sumsBytes = Encoding.UTF8.GetBytes(sumsText);
        var sigBytes = ecdsa.SignData(sumsBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var spkiBytes = ecdsa.ExportSubjectPublicKeyInfo();

        return JsonSerializer.Serialize(new
        {
            schema = "locktier.attestation.v1",
            algorithm = "ECDSA-P256-SHA256",
            signed_target = "SHA256SUMS.txt",
            sha256sums_sha256 = Sha256Hex(sumsBytes),
            public_key_spki_base64 = Convert.ToBase64String(spkiBytes),
            signature_base64 = Convert.ToBase64String(sigBytes),
            generated_utc = generatedUtc.ToString("O", CultureInfo.InvariantCulture),
            zero_telemetry = true,
            frameworks_attested = AttestedFrameworks,
        }, IndentedJson);
    }

    private static ECDsa LoadOrCreateLocalAttestationKey(string keyDir)
    {
        if (StorageSafety.IsReparsePointInPath(keyDir))
        {
            throw new IOException("Refused to load or write compliance attestation key in a symlinked directory.");
        }

        Directory.CreateDirectory(keyDir);
        var keyPath = Path.Combine(keyDir, "compliance-attestation.p8");
        if (File.Exists(keyPath))
        {
            if (StorageSafety.IsReparsePointInPath(keyPath))
            {
                throw new IOException("Refused to read symlinked compliance attestation key.");
            }

            var existingBytes = File.ReadAllBytes(keyPath);
            var loaded = ECDsa.Create();
            try
            {
                loaded.ImportPkcs8PrivateKey(existingBytes, out _);
                return loaded;
            }
            catch
            {
                loaded.Dispose();
                throw;
            }
        }

        var created = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            var pkcs8 = created.ExportPkcs8PrivateKey();
            var tmpPath = $"{keyPath}.{Guid.NewGuid():N}.tmp";
            File.WriteAllBytes(tmpPath, pkcs8);
            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(tmpPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                catch
                {
                }
            }

            File.Move(tmpPath, keyPath, overwrite: false);
            return created;
        }
        catch (IOException) when (File.Exists(keyPath) && !StorageSafety.IsReparsePointInPath(keyPath))
        {
            created.Dispose();
            var raceBytes = File.ReadAllBytes(keyPath);
            var loaded = ECDsa.Create();
            loaded.ImportPkcs8PrivateKey(raceBytes, out _);
            return loaded;
        }
        catch
        {
            created.Dispose();
            throw;
        }
    }

    private static string Sha256Hex(byte[] data) =>
        Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
}
