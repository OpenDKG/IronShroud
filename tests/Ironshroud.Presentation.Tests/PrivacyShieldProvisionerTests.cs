// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using Ironshroud.Contracts.Community;
using Ironshroud.Contracts.Privacy;
using Ironshroud.Presentation;
using Xunit;

namespace Ironshroud.Presentation.Tests;

public sealed class PrivacyShieldProvisionerTests
{
    [Fact]
    public void Complete_profile_uses_strict_every_category_and_every_source()
    {
        var settings = PrivacyShieldProvisioner.CompleteProfileSettings();

        Assert.True(settings.Enabled);
        Assert.Equal(PrivacyShieldProfile.Strict, settings.Profile);
        Assert.True(settings.Categories.HasFlag(PrivacyCategory.Telemetry));
        Assert.True(settings.Categories.HasFlag(PrivacyCategory.Malware));
        Assert.True(settings.Categories.HasFlag(PrivacyCategory.Phishing));
        Assert.True(settings.Categories.HasFlag(PrivacyCategory.Custom));
        Assert.Equal(PrivacyShieldSourceCatalog.All.Count, settings.EnabledSourceIds.Count);
        Assert.Contains("urlhaus-domains", settings.EnabledSourceIds);
        Assert.Equal(53, settings.Port);
        Assert.Equal(PrivacyShieldPolicy.DefaultDohUpstream, settings.UpstreamDns);
        Assert.True(settings.EncryptDnsViaDoh);
        Assert.True(settings.AutoPointAdapterDns);
        Assert.True(settings.AutoUpdateSources);
        Assert.Equal(24, settings.AutoUpdateIntervalHours);
    }

    [Fact]
    public void WriteSettings_creates_files_the_service_reads()
    {
        var root = Path.Combine(Path.GetTempPath(), $"ironshroud-privacy-{Guid.NewGuid():N}");
        try
        {
            PrivacyShieldProvisioner.WriteSettings(root);

            var shield = File.ReadAllText(Path.Combine(root, "Ironshroud", "privacy-shield.json"));
            var feed = File.ReadAllText(Path.Combine(root, "Ironshroud", "community-feed.json"));

            Assert.True(PrivacyShieldProvisioner.IsCompleteProfile(shield));
            Assert.Contains("ironshroud://starter", feed, StringComparison.Ordinal);
            Assert.Contains(CommunityFeedCatalog.RecommendedBundleUrl, feed, StringComparison.Ordinal);
            Assert.Contains("\"enabled\": true", feed, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Theory]
    [InlineData("", false)]
    [InlineData("{}", false)]
    [InlineData("""{"enabled":true,"profile":1,"enabledSourceIds":["x"]}""", false)]
    [InlineData("""{"enabled":true,"profile":2,"enabledSourceIds":["x"]}""", true)]
    [InlineData("""{"enabled":false,"profile":2,"enabledSourceIds":["x"]}""", false)]
    public void IsCompleteProfile_requires_strict_enabled_with_sources(string json, bool expected)
    {
        Assert.Equal(expected, PrivacyShieldProvisioner.IsCompleteProfile(json));
    }

    [Fact]
    public void ApplySeamlessDefaultsIfUnconfigured_upgrades_empty_enabled_request_and_preserves_custom_selection()
    {
        var unconfigured = new PrivacyShieldSettings { Enabled = true };
        var upgraded = PrivacyShieldProvisioner.ApplySeamlessDefaultsIfUnconfigured(unconfigured);

        Assert.True(upgraded.Enabled);
        Assert.Equal(PrivacyShieldProfile.Strict, upgraded.Profile);
        Assert.Equal(PrivacyShieldSourceCatalog.All.Count, upgraded.EnabledSourceIds.Count);
        Assert.True(upgraded.AutoPointAdapterDns);
        Assert.True(upgraded.AutoUpdateSources);
        Assert.True(upgraded.EncryptDnsViaDoh);
        Assert.Equal(PrivacyShieldPolicy.DefaultDohUpstream, upgraded.UpstreamDns);

        var custom = new PrivacyShieldSettings
        {
            Enabled = true,
            Profile = PrivacyShieldProfile.Balanced,
            EnabledSourceIds = ["hagezi-pro"],
            AutoPointAdapterDns = false,
        };
        var preserved = PrivacyShieldProvisioner.ApplySeamlessDefaultsIfUnconfigured(custom);
        Assert.Equal(PrivacyShieldProfile.Balanced, preserved.Profile);
        Assert.Equal(["hagezi-pro"], preserved.EnabledSourceIds);
        Assert.False(preserved.AutoPointAdapterDns);

        var disabled = new PrivacyShieldSettings { Enabled = false };
        Assert.Same(disabled, PrivacyShieldProvisioner.ApplySeamlessDefaultsIfUnconfigured(disabled));
    }
}
