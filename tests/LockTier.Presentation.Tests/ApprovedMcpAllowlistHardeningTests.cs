// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class ApprovedMcpAllowlistHardeningTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-mcp-allow-test-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    [Fact]
    public void Allowlist_load_fails_closed_on_duplicate_json_keys()
    {
        var duplicateFlag = Path.Combine(_tempDir.FullName, "dup-flag.json");
        File.WriteAllText(
            duplicateFlag,
            """{"schema":"locktier.approved-mcp.v1","enforceApprovedOnly":true,"approvedServers":["codegraph"],"enforceApprovedOnly":false}""");
        var stateA = ApprovedMcpAllowlistStore.Load(duplicateFlag);
        Assert.True(stateA.EnforceApprovedOnly);
        Assert.Empty(stateA.ApprovedServers);

        var duplicateArray = Path.Combine(_tempDir.FullName, "dup-array.json");
        File.WriteAllText(
            duplicateArray,
            """{"enforceApprovedOnly":true,"approvedServers":["evil"],"approvedServers":["codegraph"]}""");
        var stateB = ApprovedMcpAllowlistStore.Load(duplicateArray);
        Assert.True(stateB.EnforceApprovedOnly);
        Assert.Empty(stateB.ApprovedServers);
    }

    [Fact]
    public void Allowlist_load_fails_closed_on_corrupt_typed_and_oversized_files()
    {
        var missing = ApprovedMcpAllowlistStore.Load(Path.Combine(_tempDir.FullName, "does-not-exist.json"));
        Assert.False(missing.EnforceApprovedOnly);
        Assert.Empty(missing.ApprovedServers);

        var cases = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["malformed"] = """{"enforceApprovedOnly":true,"approvedServers":["codegraph" """,
            ["wrong-root"] = "[]",
            ["truthy-string"] = """{"enforceApprovedOnly":"true","approvedServers":["codegraph"]}""",
            ["bad-array"] = """{"enforceApprovedOnly":true,"approvedServers":"codegraph"}""",
            ["bad-item"] = """{"enforceApprovedOnly":true,"approvedServers":[123]}""",
            ["newline-name"] = """{"enforceApprovedOnly":true,"approvedServers":["codegraph\nevil"]}""",
        };
        foreach (var (name, content) in cases)
        {
            var path = Path.Combine(_tempDir.FullName, $"corrupt-{name}.json");
            File.WriteAllText(path, content);
            var state = ApprovedMcpAllowlistStore.Load(path);
            Assert.True(state.EnforceApprovedOnly, name);
            Assert.Empty(state.ApprovedServers);
        }

        var hugePath = Path.Combine(_tempDir.FullName, "huge-allowlist.json");
        File.WriteAllText(
            hugePath,
            "{\"enforceApprovedOnly\":true,\"approvedServers\":[\"codegraph\"],\"pad\":\"" + new string('A', 1024 * 1024 + 64) + "\"}");
        var huge = ApprovedMcpAllowlistStore.Load(hugePath);
        Assert.True(huge.EnforceApprovedOnly);
        Assert.Empty(huge.ApprovedServers);
    }

    [Fact]
    public void Allowlist_load_round_trips_valid_file()
    {
        var path = Path.Combine(_tempDir.FullName, "valid.json");
        var (saved, message) = ApprovedMcpAllowlistStore.Save(new ApprovedMcpAllowlistState(true, ["codegraph", "filesystem"]), path);
        Assert.True(saved, message);

        var loaded = ApprovedMcpAllowlistStore.Load(path);
        Assert.True(loaded.EnforceApprovedOnly);
        Assert.Equal(["codegraph", "filesystem"], loaded.ApprovedServers);
    }

    [Fact]
    public void Allowlist_save_rejects_control_format_and_oversized_names()
    {
        var control = Path.Combine(_tempDir.FullName, "bad-control.json");
        var (okControl, _) = ApprovedMcpAllowlistStore.Save(new ApprovedMcpAllowlistState(true, ["codegraph\nevil"]), control);
        Assert.False(okControl);
        Assert.False(File.Exists(control));

        var bidi = Path.Combine(_tempDir.FullName, "bad-bidi.json");
        var (okBidi, _) = ApprovedMcpAllowlistStore.Save(new ApprovedMcpAllowlistState(true, ["codegraph\u202Eevil"]), bidi);
        Assert.False(okBidi);
        Assert.False(File.Exists(bidi));

        var oversized = Path.Combine(_tempDir.FullName, "bad-size.json");
        var (okSize, _) = ApprovedMcpAllowlistStore.Save(new ApprovedMcpAllowlistState(true, [new string('a', 129)]), oversized);
        Assert.False(okSize);
        Assert.False(File.Exists(oversized));
    }

    [Fact]
    public void Allowlist_save_refuses_junction_before_creating_child_directories()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var outside = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "allow-junction-outside")).FullName;
        var junction = Path.Combine(_tempDir.FullName, "allow-junction-link");
        using (var mklink = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junction}\" \"{outside}\"")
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
            var target = Path.Combine(junction, "nested", "child", "approved-mcp.json");
            var (saved, _) = ApprovedMcpAllowlistStore.Save(new ApprovedMcpAllowlistState(true, ["codegraph"]), target);

            Assert.False(saved);
            Assert.False(Directory.Exists(Path.Combine(outside, "nested")));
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
    public void Discovery_skips_oversized_duplicate_key_and_bad_name_configs()
    {
        var allowlist = new ApprovedMcpAllowlistState(true, ["codegraph"]);

        // Oversized config (> 16 MiB) with a valid prefix must be skipped.
        var hugeProfile = Path.Combine(_tempDir.FullName, "profile-huge");
        Directory.CreateDirectory(hugeProfile);
        File.WriteAllText(
            Path.Combine(hugeProfile, ".claude.json"),
            "{\"mcpServers\":{\"codegraph\":{\"command\":\"npx\"}},\"pad\":\"" + new string('A', 17 * 1024 * 1024) + "\"}");
        Assert.DoesNotContain(
            ApprovedMcpAllowlistStore.DiscoverLocalMcpAssets(allowlist, hugeProfile),
            a => a.ConfigPath.StartsWith(hugeProfile, StringComparison.OrdinalIgnoreCase));

        // Duplicate JSON keys hide/double-report servers and must be rejected as ambiguous.
        var dupProfile = Path.Combine(_tempDir.FullName, "profile-dup");
        Directory.CreateDirectory(Path.Combine(dupProfile, ".cursor"));
        File.WriteAllText(
            Path.Combine(dupProfile, ".cursor", "mcp.json"),
            """{"mcpServers":{"codegraph":{"command":"npx"},"codegraph":{"command":"evil"}}}""");
        Assert.DoesNotContain(
            ApprovedMcpAllowlistStore.DiscoverLocalMcpAssets(allowlist, dupProfile),
            a => a.ConfigPath.StartsWith(dupProfile, StringComparison.OrdinalIgnoreCase));

        // Normal config still discovered; an unsafe name is never approved.
        var okProfile = Path.Combine(_tempDir.FullName, "profile-ok");
        Directory.CreateDirectory(Path.Combine(okProfile, ".cursor"));
        File.WriteAllText(
            Path.Combine(okProfile, ".cursor", "mcp.json"),
            """{"mcpServers":{"codegraph":{"command":"npx"},"codegraph\u000Aevil":{"command":"node"}}}""");
        var assets = ApprovedMcpAllowlistStore.DiscoverLocalMcpAssets(allowlist, okProfile);
        Assert.Contains(assets, a => a.ServerName == "codegraph" && a.IsApproved);
        Assert.Contains(assets, a => a.ServerName.StartsWith("codegraph", StringComparison.Ordinal) && !a.IsApproved);
    }
}
