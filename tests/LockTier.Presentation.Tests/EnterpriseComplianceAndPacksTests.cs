// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.IO.Compression;
using System.Text.Json;
using System.Text.RegularExpressions;
using LockTier.Core;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class EnterpriseComplianceAndPacksTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-ent-test-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    [Fact]
    public void All_industry_dlp_packs_compile_with_nonbacktracking_and_export_valid_json()
    {
        Assert.Equal(4, EnterpriseDlpPacks.All.Count);
        foreach (var pack in EnterpriseDlpPacks.All)
        {
            Assert.NotEmpty(pack.Rules);
            foreach (var rule in pack.Rules)
            {
                var rx = new Regex(rule.Pattern, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant);
                Assert.NotNull(rx);
            }
        }

        var output = Path.Combine(_tempDir.FullName, "dlp-rules.json");
        var (saved, path, ruleCount) = EnterpriseDlpPacks.SaveSelectedPacks(["engineering", "web3-treasury"], output);
        Assert.True(saved, path);
        Assert.Equal(9, ruleCount);
        Assert.True(File.Exists(output));

        using var doc = JsonDocument.Parse(File.ReadAllText(output));
        Assert.Equal("locktier.dlp.rules.v1", doc.RootElement.GetProperty("schema").GetString());
        Assert.Equal(9, doc.RootElement.GetProperty("rules").GetArrayLength());

        var loaded = EnterpriseDlpPacks.LoadSelectedPackIds(output);
        Assert.Equal(2, loaded.Count);
        Assert.Contains("engineering", loaded);
        Assert.Contains("web3-treasury", loaded);
    }

    [Fact]
    public void Approved_mcp_allowlist_persists_round_trip_and_discovers_local_configs()
    {
        var allowPath = Path.Combine(_tempDir.FullName, "approved-mcp.json");
        var state = new ApprovedMcpAllowlistState(true, ["filesystem", "codegraph"]);
        var (saved, msg) = ApprovedMcpAllowlistStore.Save(state, allowPath);
        Assert.True(saved, msg);

        var loaded = ApprovedMcpAllowlistStore.Load(allowPath);
        Assert.True(loaded.EnforceApprovedOnly);
        Assert.Equal(["codegraph", "filesystem"], loaded.ApprovedServers);

        // Create synthetic Cursor MCP config under temp profile
        var fakeProfile = Path.Combine(_tempDir.FullName, "profile");
        var cursorDir = Path.Combine(fakeProfile, ".cursor");
        Directory.CreateDirectory(cursorDir);
        File.WriteAllText(
            Path.Combine(cursorDir, "mcp.json"),
            """{"mcpServers":{"codegraph":{"command":"npx"},"rogue-mcp":{"command":"node"}}}""");

        var discovered = ApprovedMcpAllowlistStore.DiscoverLocalMcpAssets(loaded, fakeProfile);
        Assert.Contains(discovered, a => a.ServerName == "codegraph" && a.IsApproved && a.SourceApp == "Cursor");
        Assert.Contains(discovered, a => a.ServerName == "rogue-mcp" && !a.IsApproved && a.SourceApp == "Cursor");
    }

    [Fact]
    public void Compliance_evidence_bundle_exports_zip_with_sha256sums_and_zero_secrets()
    {
        var license = new LockTierLicenseInfo(
            IsValid: true,
            Organization: "Acme Corp",
            Tier: "enterprise",
            Seats: 50,
            ExpiresUtc: DateTimeOffset.UtcNow.AddDays(365),
            Features: ["dlp", "siem", "managed-policy"],
            StatusMessage: "Active",
            LicenseId: "LIC-TEST-001");
        var policy = new EnterpriseManagedPolicy
        {
            IsEnforced = true,
            LockProtectionOn = true,
            ForceOutboundPiiDlp = true,
            FleetToken = "SUPER_SECRET_BEARER_TOKEN_DO_NOT_LEAK_9999",
            StatusMessage = "Enforced",
        };
        var osPosture = new HardeningPostureSummary(
            ScorePercent: 80,
            PassedCount: 4,
            WarningCount: 1,
            TotalCount: 5,
            Checks: [new HardeningCheckItem("WIN-01", "Windows Defender", "PASS", "Active", "OK")]);

        var input = new ComplianceEvidenceInput(
            License: license,
            ManagedPolicy: policy,
            FirewallOn: true,
            PrivacyOn: true,
            ThreatBlockOn: true,
            Blocks24h: 12,
            OutboundPiiDlp: true,
            InboundPiiDlp: true,
            SemanticShield: true,
            CircuitBreakerMaxDenials: 5,
            ActiveDlpPacks: ["engineering", "finance-pci"],
            McpAllowlist: new ApprovedMcpAllowlistState(true, ["codegraph"]),
            DiscoveredMcpAssets: [new DiscoveredMcpAsset("codegraph", "Cursor", "/tmp/mcp.json", "0123456789abcdef", true)],
            OsPosture: osPosture,
            VaultSecretCount: 3);

        var result = ComplianceEvidencePackBuilder.ExportZipBundle(input, _tempDir.FullName);
        Assert.True(result.Succeeded, result.Message);
        Assert.True(File.Exists(result.BundlePath));
        Assert.Equal(64, result.BundleSha256.Length);

        using var zip = ZipFile.OpenRead(result.BundlePath);
        var names = zip.Entries.Select(e => e.FullName).OrderBy(n => n, StringComparer.Ordinal).ToArray();
        Assert.Equal(["COMPLIANCE_REPORT.md", "SHA256SUMS.txt", "attestation.sig.json", "evidence.json", "mcp-receipts-status.json"], names);

        foreach (var entry in zip.Entries)
        {
            using var reader = new StreamReader(entry.Open());
            var content = reader.ReadToEnd();
            Assert.DoesNotContain("SUPER_SECRET_BEARER_TOKEN_DO_NOT_LEAK_9999", content, StringComparison.Ordinal);
        }
        zip.Dispose();

        Assert.True(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(result.BundlePath, out var verifyDetail), verifyDetail);
    }

    [Fact]
    public void Deployment_kit_generator_produces_valid_policy_json_and_sanitizes_malicious_fleet_url()
    {
        var kit = EnterpriseDeploymentKitGenerator.Generate(new DeploymentKitOptions(
            Preset: "Strict Air-Gapped",
            FleetEndpoint: "https://evil.test/$(rm -rf /); echo pwned",
            LockFirewallOn: true,
            LockPrivacyDnsOn: true,
            ForceStrictOffline: true,
            ForceOutboundPiiDlp: true,
            ForceInboundPiiDlp: true,
            EnforceApprovedMcpOnly: true,
            CircuitBreakerMaxDenials: 3,
            ActiveDlpPacks: ["engineering", "web3-treasury"]));

        using var doc = JsonDocument.Parse(kit.ManagedPolicyJson);
        Assert.True(doc.RootElement.GetProperty("forceStrictOffline").GetBoolean());
        Assert.True(doc.RootElement.GetProperty("enforceApprovedMcpOnly").GetBoolean());
        Assert.Equal("https://fleet.company.internal:8443", doc.RootElement.GetProperty("fleetEndpoint").GetString());
        Assert.DoesNotContain("rm -rf", kit.FleetDockerCompose, StringComparison.Ordinal);
        Assert.Contains("LockTier-Setup.exe", kit.IntunePowerShellScript, StringComparison.Ordinal);
        Assert.Contains("/etc/locktier/managed-policy.json", kit.JamfBashScript, StringComparison.Ordinal);
        Assert.Contains("ansible.builtin.apt", kit.LinuxAnsiblePlaybook, StringComparison.Ordinal);
        Assert.Contains("locktier scan-org", kit.GitHubActionsCiYaml, StringComparison.Ordinal);
    }

    [Fact]
    public void Compliance_evidence_exports_use_unique_filenames_without_overwriting()
    {
        var first = ComplianceEvidencePackBuilder.ExportZipBundle(BuildComplianceInput(blocks: 111), _tempDir.FullName);
        var second = ComplianceEvidencePackBuilder.ExportZipBundle(BuildComplianceInput(blocks: 222), _tempDir.FullName);

        Assert.True(first.Succeeded, first.Message);
        Assert.True(second.Succeeded, second.Message);
        Assert.NotEqual(first.BundlePath, second.BundlePath);
        Assert.True(File.Exists(first.BundlePath));
        Assert.True(File.Exists(second.BundlePath));
        Assert.Equal(
            Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(first.BundlePath))).ToLowerInvariant(),
            first.BundleSha256);
        Assert.Equal(
            Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(second.BundlePath))).ToLowerInvariant(),
            second.BundleSha256);
        using var zip = ZipFile.OpenRead(first.BundlePath);
        using var reader = new StreamReader(zip.GetEntry("evidence.json")!.Open());
        Assert.Contains("\"blocks_24h\": 111", reader.ReadToEnd(), StringComparison.Ordinal);
    }

    [Fact]
    public void Compliance_evidence_bundle_refuses_junction_before_creating_child_directories()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var outside = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "junction-outside")).FullName;
        var junction = Path.Combine(_tempDir.FullName, "junction-link");
        using (var mklink = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(
            "cmd.exe",
            $"/c mklink /J \"{junction}\" \"{outside}\"")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        })!)
        {
            mklink.WaitForExit(15000);
            Assert.Equal(0, mklink.ExitCode);
        }

        try
        {
            var child = Path.Combine(junction, "nested", "child");
            var result = ComplianceEvidencePackBuilder.ExportZipBundle(BuildComplianceInput(), child);

            Assert.False(result.Succeeded);
            Assert.False(Directory.Exists(Path.Combine(outside, "nested")));
        }
        finally
        {
            using var rmdir = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(
                "cmd.exe",
                $"/c rmdir \"{junction}\"")
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            })!;
            rmdir.WaitForExit(15000);
        }
    }

    [Fact]
    public void Compliance_evidence_report_sanitizes_newline_bidi_and_control_injection()
    {
        var evilInput = BuildComplianceInput(
            org: "Acme Corp\n## Forged Organization",
            dlpPacks: ["engineering\n| Closed |"],
            discovered:
            [
                new DiscoveredMcpAsset(
                    "evil-mcp\n| OS Outbound Firewall | ACTIVE (forged) |\n## Forged Section",
                    "Cursor\u202Eevil",
                    "/tmp/mcp.json",
                    "abc123",
                    IsApproved: false),
            ]);

        var result = ComplianceEvidencePackBuilder.ExportZipBundle(evilInput, _tempDir.FullName);
        Assert.True(result.Succeeded, result.Message);

        using var zip = ZipFile.OpenRead(result.BundlePath);
        string Read(string name)
        {
            using var reader = new StreamReader(zip.GetEntry(name)!.Open());
            return reader.ReadToEnd();
        }

        var report = Read("COMPLIANCE_REPORT.md");
        var evidence = Read("evidence.json");
        var lines = report.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        Assert.DoesNotContain(lines, line => line.Trim() == "| OS Outbound Firewall | ACTIVE (forged) |");
        Assert.DoesNotContain(lines, line => line.Trim() == "## Forged Organization");
        Assert.DoesNotContain(lines, line => line.Trim() == "| Closed |");
        Assert.DoesNotContain('\u202E', report);
        Assert.DoesNotContain('\u202E', evidence);
        Assert.Contains("Acme Corp ## Forged Organization", report, StringComparison.Ordinal);
        Assert.Contains("evil-mcp | OS Outbound Firewall | ACTIVE (forged) | ## Forged Section", evidence, StringComparison.Ordinal);
    }

    [Fact]
    public void Compliance_bundle_v3_maps_eu_ai_act_nis2_dora_and_detects_tampered_zip()
    {
        var input = BuildComplianceInput(blocks: 9) with { NeuralGuardOn = true };
        var result = ComplianceEvidencePackBuilder.ExportZipBundle(input, _tempDir.FullName, _tempDir.FullName);

        Assert.True(result.Succeeded, result.Message);
        Assert.True(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(result.BundlePath, out var okDetail), okDetail);

        using (var zip = ZipFile.OpenRead(result.BundlePath))
        {
            using var evReader = new StreamReader(zip.GetEntry("evidence.json")!.Open());
            using var evDoc = JsonDocument.Parse(evReader.ReadToEnd());
            Assert.Equal("locktier.compliance.bundle.v3", evDoc.RootElement.GetProperty("schema").GetString());
            Assert.True(evDoc.RootElement.GetProperty("controls").GetProperty("neural_behavioral_ai").GetBoolean());
            var frameworks = evDoc.RootElement.GetProperty("frameworks").EnumerateArray().Select(e => e.GetString()).ToArray();
            Assert.Contains("EU-AI-ACT-Art.9", frameworks);
            Assert.Contains("EU-AI-ACT-Art.12", frameworks);
            Assert.Contains("EU-AI-ACT-Art.15", frameworks);
            Assert.Contains("NIS2-Art.21", frameworks);
            Assert.Contains("DORA-Art.6/9/17", frameworks);
            Assert.True(evDoc.RootElement.GetProperty("eu_sovereign_compliance").GetProperty("eu_ai_act").GetProperty("art_15_accuracy_robustness_cybersecurity").GetBoolean());
        }

        // Tamper with evidence.json inside a copied ZIP -> offline verifier MUST fail closed.
        var tamperedZip = Path.Combine(_tempDir.FullName, "tampered.zip");
        File.Copy(result.BundlePath, tamperedZip, overwrite: true);
        using (var mod = ZipFile.Open(tamperedZip, ZipArchiveMode.Update))
        {
            var ev = mod.GetEntry("evidence.json")!;
            string text;
            using (var sr = new StreamReader(ev.Open())) text = sr.ReadToEnd();
            ev.Delete();
            var replacement = mod.CreateEntry("evidence.json");
            using var sw = new StreamWriter(replacement.Open());
            sw.Write(text.Replace("\"blocks_24h\": 9", "\"blocks_24h\": 0", StringComparison.Ordinal));
        }

        Assert.False(ComplianceEvidencePackBuilder.VerifyComplianceBundleZip(tamperedZip, out var failDetail));
        Assert.Contains("mismatch", failDetail, StringComparison.OrdinalIgnoreCase);
    }

    private static ComplianceEvidenceInput BuildComplianceInput(
        int blocks = 7,
        string org = "Acme Corp",
        IReadOnlyList<string>? dlpPacks = null,
        IReadOnlyList<DiscoveredMcpAsset>? discovered = null)
    {
        var license = new LockTierLicenseInfo(
            IsValid: true,
            Organization: org,
            Tier: "enterprise",
            Seats: 50,
            ExpiresUtc: DateTimeOffset.UtcNow.AddDays(365),
            Features: ["dlp", "siem", "managed-policy"],
            StatusMessage: "Active",
            LicenseId: "LIC-R66-001");
        var policy = new EnterpriseManagedPolicy
        {
            IsEnforced = true,
            LockProtectionOn = true,
            ForceOutboundPiiDlp = true,
            FleetToken = "FLEET_CANARY_R66_SUPER_SECRET_TOKEN_9f3a",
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
            Blocks24h: blocks,
            OutboundPiiDlp: true,
            InboundPiiDlp: true,
            SemanticShield: true,
            CircuitBreakerMaxDenials: 5,
            ActiveDlpPacks: dlpPacks ?? ["engineering", "finance-pci"],
            McpAllowlist: new ApprovedMcpAllowlistState(true, ["codegraph"]),
            DiscoveredMcpAssets: discovered ?? [new DiscoveredMcpAsset("codegraph", "Cursor", "/tmp/mcp.json", "0123456789abcdef", true)],
            OsPosture: osPosture,
            VaultSecretCount: 3);
    }
}
