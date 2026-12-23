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
        Assert.Equal(["COMPLIANCE_REPORT.md", "SHA256SUMS.txt", "evidence.json", "mcp-receipts-status.json"], names);

        foreach (var entry in zip.Entries)
        {
            using var reader = new StreamReader(entry.Open());
            var content = reader.ReadToEnd();
            Assert.DoesNotContain("SUPER_SECRET_BEARER_TOKEN_DO_NOT_LEAK_9999", content, StringComparison.Ordinal);
        }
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
}
