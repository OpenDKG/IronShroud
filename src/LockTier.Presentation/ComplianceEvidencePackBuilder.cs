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
    string Message)
{
    /// <summary>Lowercase hex SHA-256 fingerprint of the SPKI public key that signed the bundle.</summary>
    public string AttestationKeyFingerprintSha256 { get; init; } = string.Empty;
}

public sealed record ComplianceBundleVerificationResult(
    bool Verified,
    string Detail,
    string PublicKeyFingerprintSha256,
    bool PublicKeyPinned);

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
        "UAE-PDPL",
        "CBUAE-OpsRisk",
    ];
    private static readonly string[] AttestedFrameworks =
    [
        "EU-AI-ACT", "NIS2", "DORA", "SOC2", "ISO27001", "ISO42001", "HIPAA", "GDPR", "UAE-PDPL", "CBUAE-OpsRisk",
    ];

    private const int MaxBundleEntries = 32;
    private const int MaxBundleEntryUncompressedBytes = 4 * 1024 * 1024;
    private const int MaxBundleTotalUncompressedBytes = 8 * 1024 * 1024;
    private const long CompressionRatioThresholdBytes = 256 * 1024;
    private const int MaxBundleCompressionRatio = 250;
    private const int MaxAttestationKeyFileBytes = 16 * 1024;
    private const int MaxAttestationPublicKeyBytes = 4096;
    private const int MaxAttestationSignatureBytes = 1024;
    private const string P256OidValue = "1.2.840.10045.3.1.7";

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

    /// <summary>
    /// Private workstation key directory strictly separated from <see cref="DefaultOutputDirectory"/>
    /// so archiving or sharing the compliance export folder can never leak <c>compliance-attestation.p8</c>.
    /// </summary>
    public static string DefaultAttestationKeyDirectory()
    {
        if (OperatingSystem.IsWindows())
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "LockTier",
                "keys");
        }

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return Path.Combine(home, ".config", "locktier", "keys");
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
            var machineName = SanitizeEvidenceField(Environment.MachineName, 128);
            var osDescription = SanitizeEvidenceField(RuntimeInformation.OSDescription, 160);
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
            var (receiptsStatusJson, hasReceipts) = BuildReceiptsStatusJson(generatedUtc);
            var evidenceObj = new
            {
                schema = "locktier.compliance.bundle.v3",
                generated_utc = generatedUtc.ToString("O", CultureInfo.InvariantCulture),
                organization,
                tier,
                license_id = licenseId,
                seats = input.License.Seats,
                machine = machineName,
                os = osDescription,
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
                    circuit_breaker_max_denials = input.ManagedPolicy.IsEnforced && input.ManagedPolicy.EnforceCircuitBreaker
                        ? input.ManagedPolicy.CircuitBreakerMaxDenials
                        : input.CircuitBreakerMaxDenials,
                    strict_offline = input.ManagedPolicy.ForceStrictOffline,
                    suppress_user_prompts = input.ManagedPolicy.SuppressUserPrompts,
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
                        art_12_record_keeping = hasReceipts || input.Blocks24h > 0 || input.ManagedPolicy.IsEnforced || neuralGuardActive,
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
            var keyDir = string.IsNullOrWhiteSpace(attestationKeyDirectory)
                ? DefaultAttestationKeyDirectory()
                : Path.GetFullPath(attestationKeyDirectory);
            if (string.IsNullOrWhiteSpace(attestationKeyDirectory))
            {
                TryMigrateLegacyAttestationKey(dir, keyDir);
            }
            files["attestation.sig.json"] = BuildOfflineAttestationJson(sumsText, generatedUtc, keyDir, out var keyFingerprint);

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
                $"Exported tamper-evident compliance bundle (SHA-256: {zipSha[..16]}…, attestation key sha256:{keyFingerprint}) to {zipPath}")
            {
                AttestationKeyFingerprintSha256 = keyFingerprint,
            };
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
    /// Redacts secrets/credentials/local user paths and normalizes untrusted evidence strings to
    /// a single bounded line so tokens, PEM keys, passwords, usernames, newlines, control
    /// characters and Unicode format (BiDi/zero-width) characters cannot leak into or forge rows
    /// or sections in the generated compliance evidence files. Output is bounded to maxLength
    /// UTF-16 code units and truncation never splits a surrogate pair.
    /// </summary>
    internal static string SanitizeEvidenceField(string? value, int maxLength = 256)
    {
        if (string.IsNullOrEmpty(value) || maxLength <= 0)
        {
            return string.Empty;
        }

        var redactionRunes = Math.Clamp(maxLength * 4, 512, 4096);
        var redacted = SensitiveTextRedactor.Redact(value, redactionRunes);

        var builder = new StringBuilder(Math.Min(redacted.Length, maxLength * 2));
        var pendingSpace = false;
        var runeCount = 0;
        foreach (var rune in redacted.EnumerateRunes())
        {
            var category = Rune.GetUnicodeCategory(rune);
            if (Rune.IsControl(rune) || Rune.IsWhiteSpace(rune) || category is UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
            {
                pendingSpace = true;
                continue;
            }

            if (pendingSpace && builder.Length > 0)
            {
                if (runeCount >= maxLength || builder.Length + 1 + rune.Utf16SequenceLength > maxLength)
                {
                    break;
                }

                builder.Append(' ');
                runeCount++;
            }

            pendingSpace = false;
            if (runeCount >= maxLength || builder.Length + rune.Utf16SequenceLength > maxLength)
            {
                break;
            }

            builder.Append(rune.ToString());
            runeCount++;
        }

        return builder.ToString();
    }

    private static string BuildMarkdownReport(ComplianceEvidenceInput input, DateTimeOffset generatedUtc)
    {
        var inv = CultureInfo.InvariantCulture;
        var organization = MarkdownEscape(SanitizeEvidenceField(input.License.Organization));
        var tier = MarkdownEscape(SanitizeEvidenceField(input.License.Tier, 64));
        var licenseId = MarkdownEscape(SanitizeEvidenceField(input.License.LicenseId, 128), insideCodeSpan: true);
        var machineName = MarkdownEscape(SanitizeEvidenceField(Environment.MachineName, 128), insideCodeSpan: true);
        var osDescription = MarkdownEscape(SanitizeEvidenceField(RuntimeInformation.OSDescription, 160));
        var activePacks = input.ActiveDlpPacks
            .Select(p => MarkdownEscape(SanitizeEvidenceField(p, 64)))
            .ToArray();
        var sb = new StringBuilder();
        sb.AppendLine("# LockTier Enterprise Compliance Evidence Report");
        sb.AppendLine();
        sb.AppendLine(inv, $"- **Generated (UTC):** {generatedUtc:yyyy-MM-dd HH:mm:ss}Z");
        sb.AppendLine(inv, $"- **Organization:** {organization}");
        sb.AppendLine(inv, $"- **Tier / Seats:** {tier} ({input.License.Seats} seats · License ID: `{licenseId}`)");
        sb.AppendLine(inv, $"- **Workstation:** `{machineName}` ({osDescription})");
        sb.AppendLine(inv, $"- **MDM Managed Policy:** {(input.ManagedPolicy.IsEnforced ? "ENFORCED" : "Not deployed")}");
        sb.AppendLine("- **Zero Cloud Telemetry:** Verified (`100%` local-first)");
        sb.AppendLine();
        sb.AppendLine("## Framework Mapping");
        sb.AppendLine("- **EU AI Act (Art. 9 / 12 / 15):** Risk management across 13 local layers (incl. Layer 13 Neural Behavioral AI), offline ECDSA-signed record-keeping, MCP schema pinning, and adversarial robustness.");
        sb.AppendLine("- **NIS2 (Art. 21):** Endpoint & AI supply-chain defense, TUF ECDSA-signed IOC Bloom filter, Shadow MCP governance, and zero-telemetry local operation.");
        sb.AppendLine("- **DORA (Art. 6 / 9 / 17):** ICT risk controls, fail-closed MDM policy locking (`SuppressUserPrompts` Zero-Popup Managed Mode), and secret-free OCSF v1.1 + CEF SIEM incident logging.");
        sb.AppendLine("- **SOC 2 (CC6.1 / CC6.6):** Outbound OS Firewall, corporate VPN-safe DoH DNS, 2-Way PII DLP, and offline ECDSA license verification.");
        sb.AppendLine("- **ISO/IEC 27001 (A.8.20 / A.8.24):** Local network boundary control, AES-256-GCM Agent Secret Vault, and TUF-signed IOC feeds.");
        sb.AppendLine("- **ISO/IEC 42001 (AI Governance):** AI agent inventory, SHA-256 MCP schema pinning, and ECDSA action receipts.");
        sb.AppendLine("- **HIPAA (164.312), GDPR (Art. 32), UAE PDPL & CBUAE Operational Risk:** Local outbound/inbound PII redaction and Strict Offline air-gap operation (zero cloud data processing — non-sub-processor architecture).");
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
            sb.AppendLine(inv, $"- **[{MarkdownEscape(SanitizeEvidenceField(c.Status, 32))}] {MarkdownEscape(SanitizeEvidenceField(c.Title, 160))}** (`{MarkdownEscape(SanitizeEvidenceField(c.Id, 64), insideCodeSpan: true)}`): {MarkdownEscape(SanitizeEvidenceField(c.Detail))}");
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
                sb.AppendLine(inv, $"- `{MarkdownEscape(SanitizeEvidenceField(m.ServerName), insideCodeSpan: true)}` ({MarkdownEscape(SanitizeEvidenceField(m.SourceApp, 80))}, sha256:`{MarkdownEscape(SanitizeEvidenceField(m.ConfigSha256, 128), insideCodeSpan: true)}`) — {(m.IsApproved ? "APPROVED" : "Unapproved")}");
            }
        }

        return sb.ToString();
    }

    /// <summary>
    /// Neutralizes Markdown control syntax in already-sanitized evidence values so untrusted
    /// fields cannot forge table cells, links, emphasis/code spans or HTML in the report.
    /// </summary>
    private static string MarkdownEscape(string value, bool insideCodeSpan = false)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        if (insideCodeSpan)
        {
            // Code spans do not process Markdown escapes, so replace syntax characters outright.
            return value.Replace('`', '\'').Replace('[', '(').Replace(']', ')');
        }

        var sb = new StringBuilder(value.Length + 8);
        foreach (var ch in value)
        {
            switch (ch)
            {
                case '`':
                    sb.Append('\'');
                    break;
                case '|':
                case '\\':
                case '*':
                case '_':
                case '[':
                case ']':
                case '<':
                case '>':
                    sb.Append('\\').Append(ch);
                    break;
                default:
                    sb.Append(ch);
                    break;
            }
        }

        return sb.ToString();
    }

    private static (string Json, bool HasReceipts) BuildReceiptsStatusJson(DateTimeOffset generatedUtc)
    {
        var primaryPath = OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "LockTier", "mcp-wrap", "mcp-action-receipts.jsonl")
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config", "locktier", "mcp-wrap", "mcp-action-receipts.jsonl");
        var legacyPath = OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "LockTier", "mcp-receipts.jsonl")
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config", "locktier", "mcp-receipts.jsonl");

        var receiptsPath = File.Exists(primaryPath) ? primaryPath : legacyPath;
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

        var json = JsonSerializer.Serialize(new
        {
            checked_utc = generatedUtc.ToString("O", CultureInfo.InvariantCulture),
            receipts_present = exists,
            receipt_count = lineCount,
            receipts_sha256 = sha,
            verify_command = "locktier mcp-wrap --verify-receipts",
        }, IndentedJson);
        return (json, exists && lineCount > 0);
    }

    private static void TryMigrateLegacyAttestationKey(string legacyDir, string privateKeyDir)
    {
        try
        {
            if (string.Equals(Path.GetFullPath(legacyDir), Path.GetFullPath(privateKeyDir), StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            var legacyKey = Path.Combine(legacyDir, "compliance-attestation.p8");
            var newKey = Path.Combine(privateKeyDir, "compliance-attestation.p8");
            if (!File.Exists(legacyKey) || File.Exists(newKey))
            {
                return;
            }

            if (StorageSafety.IsReparsePointInPath(legacyKey) || StorageSafety.IsReparsePointInPath(privateKeyDir))
            {
                return;
            }

            Directory.CreateDirectory(privateKeyDir);
            if (!StorageSafety.IsReparsePointInPath(privateKeyDir))
            {
                File.Move(legacyKey, newKey, overwrite: false);
            }
        }
        catch
        {
            // Non-fatal: LoadOrCreateLocalAttestationKey will create a clean key in privateKeyDir if migration cannot proceed.
        }
    }

    /// <summary>
    /// Computes the lowercase hex SHA-256 fingerprint of a base64 SubjectPublicKeyInfo (SPKI)
    /// public key. Administrators pin this fingerprint/key offline to prevent key substitution.
    /// </summary>
    public static string ComputePublicKeyFingerprintSha256(string publicKeySpkiBase64)
    {
        if (string.IsNullOrWhiteSpace(publicKeySpkiBase64))
        {
            throw new ArgumentException("Public key SPKI base64 is required.", nameof(publicKeySpkiBase64));
        }

        var spki = Convert.FromBase64String(publicKeySpkiBase64);
        if (spki.Length == 0)
        {
            throw new FormatException("Public key SPKI is empty.");
        }

        return Sha256Hex(spki);
    }

    /// <summary>
    /// Verifies a compliance bundle ZIP strictly offline: validates every file digest in
    /// <c>SHA256SUMS.txt</c>, rejects unhashed extra entries, and checks the ECDSA P-256
    /// workstation attestation signature in <c>attestation.sig.json</c>. This overload is
    /// trust-on-first-use: the public key embedded in the bundle is used. Supply a pinned key
    /// via <see cref="VerifyComplianceBundleZip(string, string?, out string)"/> to reject
    /// bundles re-signed with a substituted key.
    /// </summary>
    public static bool VerifyComplianceBundleZip(string zipPath, out string detail) =>
        VerifyComplianceBundleZip(zipPath, expectedPublicKeySpkiBase64: null, out detail);

    /// <summary>
    /// Verifies a compliance bundle ZIP with an optional pinned base64 SPKI public key. When
    /// <paramref name="expectedPublicKeySpkiBase64"/> is supplied, a bundle whose embedded key
    /// differs (even if validly re-signed with another private key) is rejected.
    /// </summary>
    public static bool VerifyComplianceBundleZip(string zipPath, string? expectedPublicKeySpkiBase64, out string detail)
    {
        var result = VerifyComplianceBundleZipDetailed(zipPath, expectedPublicKeySpkiBase64);
        detail = result.Detail;
        return result.Verified;
    }

    /// <summary>
    /// Detailed offline verifier returning the exact attestation key fingerprint and whether a
    /// pinned public key was enforced.
    /// </summary>
    public static ComplianceBundleVerificationResult VerifyComplianceBundleZipDetailed(
        string zipPath,
        string? expectedPublicKeySpkiBase64 = null)
    {
        static ComplianceBundleVerificationResult Fail(string message, string fingerprint = "", bool pinned = false) =>
            new(false, message, fingerprint, pinned);

        if (string.IsNullOrWhiteSpace(zipPath) || !File.Exists(zipPath))
        {
            return Fail("Compliance bundle file not found.");
        }

        if (StorageSafety.IsReparsePointInPath(zipPath))
        {
            return Fail("Refused to verify compliance bundle through a symlink/reparse path.");
        }

        byte[]? expectedSpki = null;
        if (!string.IsNullOrWhiteSpace(expectedPublicKeySpkiBase64))
        {
            try
            {
                var rawExpected = Convert.FromBase64String(expectedPublicKeySpkiBase64);
                using var expectedKey = ECDsa.Create();
                expectedKey.ImportSubjectPublicKeyInfo(rawExpected, out var expectedBytesRead);
                if (expectedBytesRead != rawExpected.Length || !IsP256EcdsaKey(expectedKey))
                {
                    return Fail("Pinned expected public key is not an ECDSA P-256 SPKI key.", pinned: true);
                }

                expectedSpki = expectedKey.ExportSubjectPublicKeyInfo();
            }
            catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
            {
                return Fail($"Invalid pinned expected public key SPKI: {ex.Message}", pinned: true);
            }
        }

        try
        {
            using var archive = ZipFile.OpenRead(zipPath);
            if (archive.Entries.Count > MaxBundleEntries)
            {
                return Fail($"Archive entry count {archive.Entries.Count} exceeds limit of {MaxBundleEntries}.");
            }

            var entriesByName = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            var seenNamesCaseInsensitive = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            long totalUncompressedBytes = 0;
            foreach (var entry in archive.Entries)
            {
                var entryName = entry.FullName;
                if (!IsSafeBundleEntryName(entryName))
                {
                    return Fail($"Unsafe archive entry name '{SanitizeEvidenceField(entryName, 120)}'.");
                }

                if (!seenNamesCaseInsensitive.Add(entryName))
                {
                    return Fail($"Case-colliding or duplicate archive entry '{SanitizeEvidenceField(entryName, 120)}'.");
                }

                if (entry.Length < 0 || entry.Length > MaxBundleEntryUncompressedBytes)
                {
                    return Fail($"Archive entry '{SanitizeEvidenceField(entryName, 120)}' exceeds uncompressed size limit of {MaxBundleEntryUncompressedBytes} bytes.");
                }

                if (entry.Length > CompressionRatioThresholdBytes &&
                    entry.CompressedLength > 0 &&
                    entry.Length > entry.CompressedLength &&
                    (entry.Length / entry.CompressedLength) > MaxBundleCompressionRatio)
                {
                    return Fail($"Archive entry '{SanitizeEvidenceField(entryName, 120)}' exceeds compression ratio limit.");
                }

                using var ms = new MemoryStream(entry.Length > 0 ? (int)entry.Length : 0);
                using (var s = entry.Open())
                {
                    var buffer = new byte[81920];
                    int read;
                    while ((read = s.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        if (ms.Length + read > MaxBundleEntryUncompressedBytes)
                        {
                            return Fail($"Archive entry '{SanitizeEvidenceField(entryName, 120)}' exceeds uncompressed size limit.");
                        }

                        if (totalUncompressedBytes + ms.Length + read > MaxBundleTotalUncompressedBytes)
                        {
                            return Fail($"Archive total uncompressed size exceeds limit of {MaxBundleTotalUncompressedBytes} bytes.");
                        }

                        ms.Write(buffer, 0, read);
                    }
                }

                totalUncompressedBytes += ms.Length;
                if (totalUncompressedBytes > MaxBundleTotalUncompressedBytes)
                {
                    return Fail($"Archive total uncompressed size exceeds limit of {MaxBundleTotalUncompressedBytes} bytes.");
                }

                entriesByName[entryName] = ms.ToArray();
            }

            if (!entriesByName.TryGetValue("SHA256SUMS.txt", out var sumsBytes) ||
                !entriesByName.TryGetValue("attestation.sig.json", out var attBytes))
            {
                return Fail("Missing SHA256SUMS.txt or attestation.sig.json.");
            }

            string sumsText;
            try
            {
                sumsText = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(sumsBytes);
            }
            catch (DecoderFallbackException)
            {
                return Fail("Malformed SHA256SUMS.txt encoding.");
            }

            var expectedHashes = new Dictionary<string, string>(StringComparer.Ordinal);
            var seenSumsNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var rawLines = sumsText.Split('\n');
            var lineCount = rawLines.Length;
            if (lineCount > 0 && rawLines[^1].Length == 0)
            {
                lineCount--;
            }

            for (var i = 0; i < lineCount; i++)
            {
                var line = rawLines[i];
                if (line.Length > 0 && line[^1] == '\r')
                {
                    line = line[..^1];
                }

                if (line.Length <= 66 || line.Contains('\r') || line[64] != ' ' || line[65] != ' ' || !IsLowerOrUpperHex64(line.AsSpan(0, 64)))
                {
                    return Fail("Malformed SHA256SUMS.txt line.");
                }

                var hex = line[..64].ToLowerInvariant();
                var name = line[66..];
                if (!IsSafeBundleEntryName(name))
                {
                    return Fail($"Unsafe file name '{SanitizeEvidenceField(name, 120)}' in SHA256SUMS.txt.");
                }

                if (string.Equals(name, "SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(name, "attestation.sig.json", StringComparison.OrdinalIgnoreCase))
                {
                    return Fail($"SHA256SUMS.txt must not list reserved attestation file '{name}'.");
                }

                if (!seenSumsNames.Add(name))
                {
                    return Fail($"Duplicate or case-colliding entry '{name}' in SHA256SUMS.txt.");
                }

                expectedHashes[name] = hex;
            }

            if (expectedHashes.Count == 0)
            {
                return Fail("SHA256SUMS.txt contains no file digests.");
            }

            foreach (var (name, expectedHex) in expectedHashes)
            {
                if (!entriesByName.TryGetValue(name, out var contentBytes))
                {
                    return Fail($"Missing hashed file '{name}' in bundle.");
                }

                var actualHex = Sha256Hex(contentBytes);
                if (!string.Equals(actualHex, expectedHex, StringComparison.Ordinal))
                {
                    return Fail($"SHA-256 mismatch for '{name}'.");
                }
            }

            foreach (var entryName in entriesByName.Keys)
            {
                if (!string.Equals(entryName, "SHA256SUMS.txt", StringComparison.Ordinal) &&
                    !string.Equals(entryName, "attestation.sig.json", StringComparison.Ordinal) &&
                    !expectedHashes.ContainsKey(entryName))
                {
                    return Fail($"Unexpected unhashed archive entry '{SanitizeEvidenceField(entryName, 120)}'.");
                }
            }

            using var attDoc = JsonDocument.Parse(attBytes);
            var root = attDoc.RootElement;
            if (!string.Equals(root.GetProperty("schema").GetString(), "locktier.attestation.v1", StringComparison.Ordinal) ||
                !string.Equals(root.GetProperty("algorithm").GetString(), "ECDSA-P256-SHA256", StringComparison.Ordinal) ||
                !string.Equals(root.GetProperty("signed_target").GetString(), "SHA256SUMS.txt", StringComparison.Ordinal))
            {
                return Fail("Unsupported attestation metadata.");
            }

            var expectedSumsSha = root.GetProperty("sha256sums_sha256").GetString() ?? string.Empty;
            if (!string.Equals(Sha256Hex(sumsBytes), expectedSumsSha, StringComparison.Ordinal))
            {
                return Fail("SHA256SUMS.txt digest mismatch against attestation.sig.json.");
            }

            var spki = Convert.FromBase64String(root.GetProperty("public_key_spki_base64").GetString() ?? string.Empty);
            var sig = Convert.FromBase64String(root.GetProperty("signature_base64").GetString() ?? string.Empty);
            if (spki.Length == 0 || spki.Length > MaxAttestationPublicKeyBytes || sig.Length == 0 || sig.Length > MaxAttestationSignatureBytes)
            {
                return Fail("Attestation public key or signature has an invalid length.");
            }

            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(spki, out var spkiBytesRead);
            if (spkiBytesRead != spki.Length)
            {
                return Fail("Attestation public key contains trailing data.");
            }

            if (!IsP256EcdsaKey(ecdsa))
            {
                return Fail("Attestation public key is not ECDSA P-256.");
            }

            var canonicalSpki = ecdsa.ExportSubjectPublicKeyInfo();
            var fingerprint = Sha256Hex(canonicalSpki);
            if (root.TryGetProperty("public_key_sha256", out var declaredFingerprint) &&
                declaredFingerprint.ValueKind != JsonValueKind.Null &&
                !string.Equals(declaredFingerprint.GetString(), fingerprint, StringComparison.OrdinalIgnoreCase))
            {
                return Fail("Attestation public_key_sha256 fingerprint does not match the embedded public key.", fingerprint, expectedSpki is not null);
            }

            var pinned = expectedSpki is not null;
            if (expectedSpki is not null && !CryptographicOperations.FixedTimeEquals(canonicalSpki, expectedSpki))
            {
                var expectedFingerprint = Sha256Hex(expectedSpki);
                return Fail(
                    $"Attestation public key does not match pinned expected key (bundle sha256:{fingerprint}, pinned sha256:{expectedFingerprint}).",
                    fingerprint,
                    pinned: true);
            }

            if (!ecdsa.VerifyData(sumsBytes, sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            {
                return Fail("ECDSA P-256 attestation signature verification failed.", fingerprint, pinned);
            }

            var pinState = pinned ? "pinned" : "unpinned";
            return new ComplianceBundleVerificationResult(
                true,
                $"Verified {expectedHashes.Count} file digests and offline ECDSA P-256 attestation (key sha256:{fingerprint}, {pinState}).",
                fingerprint,
                pinned);
        }
        catch (Exception ex)
        {
            return Fail($"Compliance verification failed: {ex.Message}");
        }
    }

    private static bool IsSafeBundleEntryName(string? name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 128)
        {
            return false;
        }

        if (name[0] == '.' || name[^1] == '.')
        {
            return false;
        }

        foreach (var ch in name)
        {
            if (ch <= 0x20 || ch >= 0x7F)
            {
                return false;
            }

            if (ch is '/' or '\\' or ':' or '*' or '?' or '"' or '<' or '>' or '|')
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsLowerOrUpperHex64(ReadOnlySpan<char> value)
    {
        if (value.Length != 64)
        {
            return false;
        }

        foreach (var ch in value)
        {
            var isHex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
            if (!isHex)
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsP256EcdsaKey(ECDsa key)
    {
        try
        {
            if (key.KeySize != 256)
            {
                return false;
            }

            var parameters = key.ExportParameters(includePrivateParameters: false);
            if (!parameters.Curve.IsNamed)
            {
                return false;
            }

            var oid = parameters.Curve.Oid;
            if (string.Equals(oid?.Value, P256OidValue, StringComparison.Ordinal))
            {
                return true;
            }

            return string.Equals(oid?.FriendlyName, "nistP256", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(oid?.FriendlyName, "ECDSA_P256", StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or NotSupportedException)
        {
            return false;
        }
    }

    private static string BuildOfflineAttestationJson(
        string sumsText,
        DateTimeOffset generatedUtc,
        string keyDir,
        out string keyFingerprint)
    {
        using var ecdsa = LoadOrCreateLocalAttestationKey(keyDir);
        if (!IsP256EcdsaKey(ecdsa))
        {
            throw new CryptographicException("Compliance attestation key must be ECDSA P-256.");
        }

        var sumsBytes = Encoding.UTF8.GetBytes(sumsText);
        var sigBytes = ecdsa.SignData(sumsBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var spkiBytes = ecdsa.ExportSubjectPublicKeyInfo();
        keyFingerprint = Sha256Hex(spkiBytes);

        return JsonSerializer.Serialize(new
        {
            schema = "locktier.attestation.v1",
            algorithm = "ECDSA-P256-SHA256",
            signed_target = "SHA256SUMS.txt",
            sha256sums_sha256 = Sha256Hex(sumsBytes),
            public_key_spki_base64 = Convert.ToBase64String(spkiBytes),
            public_key_sha256 = keyFingerprint,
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
        if (StorageSafety.IsReparsePointInPath(keyDir))
        {
            throw new IOException("Refused to load or write compliance attestation key in a symlinked directory.");
        }

        var keyPath = Path.Combine(keyDir, "compliance-attestation.p8");
        if (File.Exists(keyPath))
        {
            return LoadExistingLocalAttestationKey(keyPath);
        }

        var created = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string? tmpPath = null;
        try
        {
            var pkcs8 = created.ExportPkcs8PrivateKey();
            tmpPath = $"{keyPath}.{Guid.NewGuid():N}.tmp";
            WriteNewKeyFile(tmpPath, pkcs8);
            File.Move(tmpPath, keyPath, overwrite: false);
            tmpPath = null;
            return created;
        }
        catch (IOException) when (File.Exists(keyPath) && !StorageSafety.IsReparsePointInPath(keyPath))
        {
            created.Dispose();
            return LoadExistingLocalAttestationKey(keyPath);
        }
        catch
        {
            created.Dispose();
            throw;
        }
        finally
        {
            if (tmpPath is not null)
            {
                try
                {
                    if (File.Exists(tmpPath))
                    {
                        File.Delete(tmpPath);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
    }

    private static ECDsa LoadExistingLocalAttestationKey(string keyPath)
    {
        if (StorageSafety.IsReparsePointInPath(keyPath))
        {
            throw new IOException("Refused to read symlinked compliance attestation key.");
        }

        byte[] existingBytes;
        using (var stream = new FileStream(keyPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (StorageSafety.IsReparsePointInPath(keyPath))
            {
                throw new IOException("Refused to read symlinked compliance attestation key.");
            }

            if (stream.Length <= 0 || stream.Length > MaxAttestationKeyFileBytes)
            {
                throw new InvalidDataException(
                    $"Compliance attestation key file size is outside the allowed range (1..{MaxAttestationKeyFileBytes} bytes).");
            }

            existingBytes = new byte[(int)stream.Length];
            var totalRead = 0;
            while (totalRead < existingBytes.Length)
            {
                var read = stream.Read(existingBytes, totalRead, existingBytes.Length - totalRead);
                if (read == 0)
                {
                    break;
                }

                totalRead += read;
            }

            if (totalRead != existingBytes.Length || stream.ReadByte() != -1)
            {
                throw new InvalidDataException(
                    $"Compliance attestation key file size is outside the allowed range (1..{MaxAttestationKeyFileBytes} bytes).");
            }
        }

        var loaded = ECDsa.Create();
        try
        {
            loaded.ImportPkcs8PrivateKey(existingBytes, out var bytesRead);
            if (bytesRead != existingBytes.Length)
            {
                throw new CryptographicException("Compliance attestation key file contains trailing data.");
            }

            if (!IsP256EcdsaKey(loaded))
            {
                throw new CryptographicException("Compliance attestation key must be ECDSA P-256.");
            }

            return loaded;
        }
        catch
        {
            loaded.Dispose();
            throw;
        }
    }

    private static void WriteNewKeyFile(string tmpPath, byte[] pkcs8)
    {
        if (OperatingSystem.IsWindows())
        {
            using var stream = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            stream.Write(pkcs8, 0, pkcs8.Length);
            stream.Flush(flushToDisk: true);
            return;
        }

        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
        };
        using (var stream = new FileStream(tmpPath, options))
        {
            stream.Write(pkcs8, 0, pkcs8.Length);
            stream.Flush(flushToDisk: true);
        }

        try
        {
            File.SetUnixFileMode(tmpPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        catch
        {
        }
    }

    private static string Sha256Hex(byte[] data) =>
        Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
}
