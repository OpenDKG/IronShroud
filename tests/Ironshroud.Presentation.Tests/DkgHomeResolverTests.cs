// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using Ironshroud.Contracts.Blackbox;
using Xunit;

namespace Ironshroud.Presentation.Tests;

public sealed class DkgHomeResolverTests
{
    [Fact]
    public void Reads_the_configured_home_from_the_hermes_config()
    {
        const string yaml = """
            plugins:
              entries:
                blackbox:
                  dkg_home: C:\Users\lab\AppData\Local\Ironshroud\modules\blackbox\agent-blackbox\.dkg
                  mode: block
            """;

        Assert.Equal(
            @"C:\Users\lab\AppData\Local\Ironshroud\modules\blackbox\agent-blackbox\.dkg",
            DkgHomeResolver.ReadConfiguredHome(yaml));
    }

    [Fact]
    public void Quoted_and_indented_values_are_trimmed()
    {
        Assert.Equal(@"D:\dkg home", DkgHomeResolver.ReadConfiguredHome("    dkg_home: \"D:\\dkg home\""));
        Assert.Null(DkgHomeResolver.ReadConfiguredHome("plugins:\n  entries: {}\n"));
        Assert.Null(DkgHomeResolver.ReadConfiguredHome(""));
    }

    [Fact]
    public void Resolve_prefers_the_configured_home()
    {
        var local = Path.Combine("C:", "Users", "lab", "AppData", "Local");
        var config = Path.Combine(local, "hermes", "config.yaml");
        var configured = Path.Combine("C:", "lab", ".dkg");

        var resolved = DkgHomeResolver.Resolve(
            local,
            path => path == config ? "    dkg_home: " + configured : null);

        Assert.Equal(configured, resolved);
    }

    [Fact]
    public void Resolve_falls_back_to_the_ironshroud_managed_home()
    {
        var local = Path.Combine("C:", "Users", "lab", "AppData", "Local");

        var resolved = DkgHomeResolver.Resolve(local, _ => null);

        Assert.Equal(Path.Combine(local, "Ironshroud", "modules", "dkg"), resolved);
    }

    [Fact]
    public void ReadToken_skips_the_comment_line_the_node_writes_above_the_token()
    {
        Assert.Equal("abc123", DkgHomeResolver.ReadToken("# bearer token for the local API\nabc123\r\n"));
        Assert.Equal("abc123", DkgHomeResolver.ReadToken("abc123"));
        Assert.Null(DkgHomeResolver.ReadToken("# only a comment\n\n"));
        Assert.Null(DkgHomeResolver.ReadToken(""));
    }

    [Fact]
    public void ReadApiPort_accepts_a_trimmed_port_and_rejects_invalid_text()
    {
        Assert.Equal(9320, DkgHomeResolver.ReadApiPort("9320\r\n"));
        Assert.Equal(9200, DkgHomeResolver.ReadApiPort(" 9200 "));
        Assert.Null(DkgHomeResolver.ReadApiPort("not-a-port"));
        Assert.Null(DkgHomeResolver.ReadApiPort("0"));
        Assert.Null(DkgHomeResolver.ReadApiPort(null));
    }

    [Fact]
    public void ResolveEffective_prefers_an_existing_configured_home()
    {
        var local = Path.Combine("C:", "Users", "lab", "AppData", "Local");
        var config = Path.Combine(local, "hermes", "config.yaml");
        var configured = Path.Combine("C:", "lab", ".dkg");

        var resolved = DkgHomeResolver.ResolveEffective(
            local,
            path => path == config ? "    dkg_home: " + configured : null,
            path => path == configured);

        Assert.Equal(configured, resolved);
    }

    [Fact]
    public void ResolveEffective_uses_the_bundled_blackbox_home_when_the_config_is_missing()
    {
        var local = Path.Combine("C:", "Users", "lab", "AppData", "Local");
        var bundled = DkgHomeResolver.BundledBlackboxHome(local);

        var resolved = DkgHomeResolver.ResolveEffective(local, _ => null, path => path == bundled);

        Assert.Equal(bundled, resolved);
        Assert.Equal(
            Path.Combine(local, "Ironshroud", "modules", "blackbox", "agent-blackbox", ".dkg"),
            bundled);
    }

    [Fact]
    public void ResolveEffective_falls_back_to_the_standalone_home_when_only_it_exists()
    {
        var local = Path.Combine("C:", "Users", "lab", "AppData", "Local");
        var standalone = DkgHomeResolver.StandaloneHome(local);

        var resolved = DkgHomeResolver.ResolveEffective(local, _ => null, path => path == standalone);

        Assert.Equal(standalone, resolved);
    }

    [Fact]
    public void HasConfigFile_detects_a_config_json_in_the_home()
    {
        var temp = Path.Combine(Path.GetTempPath(), "ironshroud-dkg-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(temp);

            Assert.False(DkgHomeResolver.HasConfigFile(temp));

            File.WriteAllText(Path.Combine(temp, "config.json"), "{\"name\":\"ironshroud-edge-node\"}");

            Assert.True(DkgHomeResolver.HasConfigFile(temp));
        }
        finally
        {
            if (Directory.Exists(temp))
            {
                Directory.Delete(temp, recursive: true);
            }
        }
    }

    [Fact]
    public void HasConfigFile_rejects_null_or_whitespace()
    {
        Assert.False(DkgHomeResolver.HasConfigFile(null));
        Assert.False(DkgHomeResolver.HasConfigFile(string.Empty));
        Assert.False(DkgHomeResolver.HasConfigFile("   "));
    }

    [Fact]
    public void HermesBlackboxHome_points_at_the_hermes_blackbox_dkg_folder()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var local = Path.Combine("C:", "Users", "lab", "AppData", "Local");

        Assert.Equal(
            Path.Combine(local, "hermes", "blackbox", "dkg"),
            DkgHomeResolver.HermesBlackboxHome(local));
    }

    [Fact]
    public void CandidateHomes_lists_bundled_first_then_hermes_blackbox_then_standalone_then_managed()
    {
        var local = Path.Combine("C:", "Users", "lab", "AppData", "Local");
        var homes = DkgHomeResolver.CandidateHomes(local);

        Assert.Equal(DkgHomeResolver.BundledBlackboxHome(local), homes[0]);
        Assert.Contains(DkgHomeResolver.HermesBlackboxHome(local), homes);

        var standalone = DkgHomeResolver.StandaloneHome(local);
        var managed = DkgHomeResolver.IronshroudManagedHome(local);
        var standaloneIndex = -1;
        var managedIndex = -1;
        for (var i = 0; i < homes.Count; i++)
        {
            if (homes[i] == standalone)
            {
                standaloneIndex = i;
            }

            if (homes[i] == managed)
            {
                managedIndex = i;
            }
        }

        Assert.True(standaloneIndex >= 0, "StandaloneHome must be a candidate home.");
        Assert.True(managedIndex >= 0, "IronshroudManagedHome must be a candidate home.");
        Assert.True(standaloneIndex < managedIndex, "StandaloneHome must come before IronshroudManagedHome.");
    }

    [Fact]
    public void CandidateHomes_includes_the_unix_hermes_blackbox_homes()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var local = Path.Combine(profile, ".local", "share");
        var homes = DkgHomeResolver.CandidateHomes(local);

        Assert.Contains(Path.Combine(profile, ".local", "share", "hermes", "blackbox", "dkg"), homes);
        Assert.Contains(Path.Combine(profile, ".hermes", "blackbox", "dkg"), homes);
    }

    [Fact]
    public void Resolve_reads_the_unix_hermes_config_discovery_path()
    {
        var local = Path.Combine("C:", "Users", "lab", "AppData", "Local");
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var unixConfig = Path.Combine(userProfile, ".hermes", "config.yaml");
        var configured = Path.Combine("C:", "lab", ".dkg");

        var resolved = DkgHomeResolver.Resolve(
            local,
            path => path == unixConfig ? "    dkg_home: " + configured : null);

        Assert.Equal(configured, resolved);
    }

    [Fact]
    public void ResolveEffective_prefers_an_existing_configured_home_from_the_unix_config_path()
    {
        var local = Path.Combine("C:", "Users", "lab", "AppData", "Local");
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var unixConfig = Path.Combine(userProfile, ".hermes", "config.yaml");
        var configured = Path.Combine("C:", "lab", ".dkg");

        var resolved = DkgHomeResolver.ResolveEffective(
            local,
            path => path == unixConfig ? "    dkg_home: " + configured : null,
            path => path == configured);

        Assert.Equal(configured, resolved);
    }
}
