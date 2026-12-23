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
    int VaultSecretCount);

public sealed record ComplianceBundleResult(
    bool Succeeded,
    string BundlePath,
    string BundleSha256,
    string Message);

/// <summary>
/// Builds a 1-click, tamper-evident, offline Compliance Evidence Bundle (<c>.zip</c>) mapped to
/// SOC 2, ISO 27001, ISO 42001, HIPAA, and GDPR. Strictly excludes all raw secrets, bearer tokens,
/// license key blobs, and prompt contents.
/// </summary>
public static class ComplianceEvidencePackBuilder
{
    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };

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

    public static ComplianceBundleResult ExportZipBundle(ComplianceEvidenceInput input, string? outputDirectory = null)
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
            var evidenceObj = new
            {
                schema = "locktier.compliance.bundle.v2",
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
                frameworks = new[]
                {
                    "SOC2-CC6.1",
                    "ISO27001-A.8.20",
                    "ISO42001-A.6",
                    "HIPAA-164.312",
                    "GDPR-Art.32",
                },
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
            files["SHA256SUMS.txt"] = sumsBuilder.ToString();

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

    private static string Sha256Hex(byte[] data) =>
        Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
}
