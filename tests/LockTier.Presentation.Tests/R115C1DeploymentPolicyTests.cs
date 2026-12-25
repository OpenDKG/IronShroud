// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using LockTier.Core;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class R115C1DeploymentPolicyTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r115c1-kit-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    private const string DefaultFleetEndpoint = "https://fleet.company.internal:8443";

    private static DeploymentKitOptions Make(
        string fleet,
        bool suppressUserPrompts = true,
        IReadOnlyList<string>? packs = null) =>
        new(
            Preset: "Strict Air-Gapped",
            FleetEndpoint: fleet,
            LockFirewallOn: true,
            LockPrivacyDnsOn: true,
            ForceStrictOffline: true,
            ForceOutboundPiiDlp: true,
            ForceInboundPiiDlp: true,
            EnforceApprovedMcpOnly: true,
            CircuitBreakerMaxDenials: 3,
            ActiveDlpPacks: packs ?? ["engineering"],
            SuppressUserPrompts: suppressUserPrompts);

    private static LockTierLicenseInfo PolicyLicense() =>
        new(
            IsValid: true,
            Organization: "Acme Corp",
            Tier: "enterprise",
            Seats: 25,
            ExpiresUtc: DateTimeOffset.UtcNow.AddDays(365),
            Features: ["managed-policy"],
            StatusMessage: "Active",
            LicenseId: "LIC-R115-C1",
            Modules: ["managed-policy"]);

    private EnterpriseManagedPolicy LoadGenerated(string policyJson)
    {
        var path = Path.Combine(_tempDir.FullName, $"{Guid.NewGuid():N}-managed-policy.json");
        File.WriteAllText(path, policyJson);
        return EnterpriseManagedPolicy.Load(PolicyLicense(), path);
    }

    [Theory]
    [InlineData("https:///")]
    [InlineData("https://:8443")]
    [InlineData("https://a.b")]
    [InlineData("https://fleet.company.internal:8443")]
    public void Deployment_kit_policy_is_accepted_by_managed_policy_loader_for_normal_and_malformed_endpoints(string input)
    {
        var kit = EnterpriseDeploymentKitGenerator.Generate(Make(input));
        using var doc = JsonDocument.Parse(kit.ManagedPolicyJson);
        var endpoint = doc.RootElement.GetProperty("fleetEndpoint").GetString();

        Assert.False(string.IsNullOrWhiteSpace(endpoint));
        Assert.True(endpoint!.Length <= 200, $"Generated fleetEndpoint length {endpoint.Length} exceeds loader limit of 200.");
        Assert.True(Uri.TryCreate(endpoint, UriKind.Absolute, out var uri), $"Generated fleetEndpoint '{endpoint}' is not an absolute URI.");
        Assert.Equal(Uri.UriSchemeHttps, uri!.Scheme);
        Assert.False(string.IsNullOrWhiteSpace(uri.Host), $"Generated fleetEndpoint '{endpoint}' has no host.");
    }

    [Fact]
    public void Deployment_kit_long_https_endpoints_fall_back_instead_of_emitting_policy_loader_rejects()
    {
        foreach (var input in new[]
                 {
                     "https://" + new string('a', 193),
                     "https://" + new string('a', 200),
                     "https://" + new string('a', 100) + "." + new string('b', 100),
                 })
        {
            var kit = EnterpriseDeploymentKitGenerator.Generate(Make(input));
            using var doc = JsonDocument.Parse(kit.ManagedPolicyJson);
            var endpoint = doc.RootElement.GetProperty("fleetEndpoint").GetString();
            Assert.Equal(DefaultFleetEndpoint, endpoint);

            var policy = LoadGenerated(kit.ManagedPolicyJson);
            Assert.True(policy.IsEnforced, policy.StatusMessage);
            Assert.DoesNotContain("Failing closed", policy.StatusMessage, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(DefaultFleetEndpoint, policy.FleetEndpoint);
        }
    }

    [Theory]
    [InlineData("https:///")]
    [InlineData("https://:8443")]
    public void Deployment_kit_hostless_endpoints_fall_back_to_a_loader_valid_endpoint(string input)
    {
        var kit = EnterpriseDeploymentKitGenerator.Generate(Make(input));
        using var doc = JsonDocument.Parse(kit.ManagedPolicyJson);
        var endpoint = doc.RootElement.GetProperty("fleetEndpoint").GetString();
        Assert.Equal(DefaultFleetEndpoint, endpoint);

        var policy = LoadGenerated(kit.ManagedPolicyJson);
        Assert.True(policy.IsEnforced, policy.StatusMessage);
        Assert.DoesNotContain("Failing closed", policy.StatusMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(DefaultFleetEndpoint, policy.FleetEndpoint);
    }

    [Fact]
    public void Deployment_kit_accepts_the_maximum_loader_valid_https_endpoint()
    {
        var input = "https://" + new string('a', 192);
        Assert.Equal(200, input.Length);

        var kit = EnterpriseDeploymentKitGenerator.Generate(Make(input));
        var policy = LoadGenerated(kit.ManagedPolicyJson);

        Assert.True(policy.IsEnforced, policy.StatusMessage);
        Assert.DoesNotContain("Failing closed", policy.StatusMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(input, policy.FleetEndpoint);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Deployment_kit_policy_roundtrips_suppress_user_prompts_and_is_enforced(bool suppressUserPrompts)
    {
        var kit = EnterpriseDeploymentKitGenerator.Generate(Make("https://fleet.example.test:8443", suppressUserPrompts));
        var policy = LoadGenerated(kit.ManagedPolicyJson);

        Assert.True(policy.IsEnforced, policy.StatusMessage);
        Assert.DoesNotContain("Failing closed", policy.StatusMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(suppressUserPrompts, policy.SuppressUserPrompts);
        Assert.Equal("https://fleet.example.test:8443", policy.FleetEndpoint);
        Assert.Equal(3, policy.CircuitBreakerMaxDenials);
        Assert.Equal(["engineering"], policy.ActiveDlpPacks);
    }
}
