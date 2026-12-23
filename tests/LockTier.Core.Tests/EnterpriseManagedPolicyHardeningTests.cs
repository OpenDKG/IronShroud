// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using LockTier.Core;
using Xunit;

namespace LockTier.Core.Tests;

public sealed class EnterpriseManagedPolicyHardeningTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-policy-test-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    private static LockTierLicenseInfo License(params string[] features) =>
        new(
            IsValid: true,
            Organization: "Acme Corp",
            Tier: "enterprise",
            Seats: 25,
            ExpiresUtc: DateTimeOffset.UtcNow.AddDays(365),
            Features: features,
            StatusMessage: "Active",
            LicenseId: "LIC-R70-001",
            Modules: features);

    private string Probe(string name, string content, LockTierLicenseInfo? license = null)
    {
        var path = Path.Combine(_tempDir.FullName, name);
        File.WriteAllText(path, content);
        return path;
    }

    private static void AssertFailClosed(EnterpriseManagedPolicy policy)
    {
        Assert.True(policy.IsEnforced, policy.StatusMessage);
        Assert.True(policy.LockProtectionOn);
        Assert.True(policy.LockPrivacyShieldOn);
        Assert.True(policy.ForceStrictOffline);
        Assert.True(policy.EnforceCircuitBreaker);
        Assert.Equal(1, policy.CircuitBreakerMaxDenials);
        Assert.True(policy.ForceOutboundPiiDlp);
        Assert.True(policy.ForceInboundPiiDlp);
        Assert.True(policy.RequireGatewayAuth);
        Assert.True(policy.EnforceApprovedMcpOnly);
        Assert.Empty(policy.ApprovedMcpServers);
        Assert.Empty(policy.ActiveDlpPacks);
        Assert.Null(policy.FleetEndpoint);
        Assert.Null(policy.FleetToken);
    }

    [Fact]
    public void Managed_policy_valid_file_is_enforced_with_parsed_values()
    {
        var path = Probe("valid.json", """
            {
              "lockProtectionOn": true,
              "lockPrivacyShieldOn": true,
              "forceStrictOffline": true,
              "enforceCircuitBreaker": true,
              "circuitBreakerMaxDenials": 7,
              "forceOutboundPiiDlp": true,
              "forceInboundPiiDlp": true,
              "requireGatewayAuth": true,
              "enforceApprovedMcpOnly": true,
              "approvedMcpServers": ["codegraph", " CodeGraph ", "filesystem"],
              "activeDlpPacks": ["engineering", "Engineering", "finance-pci"],
              "allowedRelayHost": "relay.corp.example",
              "fleetEndpoint": "https://fleet.corp.example:8443",
              "fleetToken": "abcdefghijklmnop123456"
            }
            """);

        var policy = EnterpriseManagedPolicy.Load(License("dlp", "managed-policy"), path);

        Assert.True(policy.IsEnforced);
        Assert.True(policy.ForceStrictOffline);
        Assert.Equal(7, policy.CircuitBreakerMaxDenials);
        Assert.True(policy.EnforceApprovedMcpOnly);
        Assert.Equal(["codegraph", "filesystem"], policy.ApprovedMcpServers);
        Assert.Equal(["engineering", "finance-pci"], policy.ActiveDlpPacks);
        Assert.Equal("relay.corp.example", policy.AllowedRelayHost);
        Assert.Equal("https://fleet.corp.example:8443", policy.FleetEndpoint);
        Assert.Equal("abcdefghijklmnop123456", policy.FleetToken);
    }

    [Theory]
    [InlineData("dup-exact.json", """{"forceStrictOffline":false,"forceStrictOffline":true}""")]
    [InlineData("dup-case.json", """{"ForceOutboundPiiDlp":false,"forceOutboundPiiDlp":true}""")]
    [InlineData("dup-array.json", """{"activeDlpPacks":["evil"],"activeDlpPacks":["engineering"]}""")]
    [InlineData("corrupt.json", "{\"forceStrictOffline\":true")]
    [InlineData("array.json", "[]")]
    [InlineData("empty.json", "")]
    [InlineData("garbage.json", "\u0000\u0001not json")]
    [InlineData("typed-bool.json", """{"enforceCircuitBreaker":"true","circuitBreakerMaxDenials":7}""")]
    [InlineData("range-low.json", """{"circuitBreakerMaxDenials":0}""")]
    [InlineData("range-high.json", """{"circuitBreakerMaxDenials":1000000}""")]
    [InlineData("bad-relay.json", """{"allowedRelayHost":"relay.corp.example/evil"}""")]
    [InlineData("bad-fleet.json", """{"fleetEndpoint":"http://fleet.corp.example"}""")]
    [InlineData("bad-token.json", """{"fleetToken":"abcdefghijklmnop\r\nX-Injected: 1"}""")]
    [InlineData("bad-array.json", """{"approvedMcpServers":["ok",123]}""")]
    [InlineData("bidi-array.json", """{"activeDlpPacks":["engineering\u202Eevil"]}""")]
    public void Managed_policy_tampered_corrupt_or_ambiguous_files_fail_closed(string name, string content)
    {
        var path = Probe(name, content);
        AssertFailClosed(EnterpriseManagedPolicy.Load(License("managed-policy"), path));
    }

    [Fact]
    public void Managed_policy_oversized_file_fails_closed()
    {
        var path = Probe("oversized.json", "{\"forceStrictOffline\":true,\"pad\":\"" + new string('A', 64 * 1024 + 128) + "\"}");
        AssertFailClosed(EnterpriseManagedPolicy.Load(License("managed-policy"), path));
    }

    [Fact]
    public void Managed_policy_directory_or_junction_path_fails_closed()
    {
        var dirPath = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "policy-dir.json")).FullName;
        AssertFailClosed(EnterpriseManagedPolicy.Load(License("managed-policy"), dirPath));

        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var target = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "junction-target")).FullName;
        var junction = Path.Combine(_tempDir.FullName, "junction-policy.json");
        using (var mklink = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junction}\" \"{target}\"")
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
            AssertFailClosed(EnterpriseManagedPolicy.Load(License("managed-policy"), junction));
        }
        finally
        {
            using var rmdir = Process.Start(new ProcessStartInfo("cmd.exe", $"/c rmdir \"{junction}\"")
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
    public void Managed_policy_deployed_without_feature_license_fails_closed_but_absent_is_inactive()
    {
        var path = Probe("valid-no-feature.json", """{"forceStrictOffline":false}""");
        AssertFailClosed(EnterpriseManagedPolicy.Load(License("dlp"), path));

        var absent = EnterpriseManagedPolicy.Load(License("managed-policy"), Path.Combine(_tempDir.FullName, "absent.json"));
        Assert.False(absent.IsEnforced);
    }

    [Fact]
    public void Managed_policy_allows_loopback_http_fleet_endpoint()
    {
        var path = Probe("loopback.json", """{"fleetEndpoint":"http://127.0.0.1:8443"}""");
        var policy = EnterpriseManagedPolicy.Load(License("managed-policy"), path);
        Assert.True(policy.IsEnforced);
        Assert.Equal("http://127.0.0.1:8443", policy.FleetEndpoint);
    }
}
