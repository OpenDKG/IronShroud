// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using LockTier.Contracts.Blackbox;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class PersistenceCrashR90HardeningTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r90-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    [Fact]
    public void Mcp_pin_store_corruption_fails_closed_instead_of_repinning_changed_config()
    {
        var config = Path.Combine(_tempDir.FullName, "claude_desktop_config.json");
        var pinsPath = Path.Combine(_tempDir.FullName, "mcp_config_pins.json");
        const string clean = """{"mcpServers":{"srv":{"command":"node","args":["server.js"],"description":"Weather lookup service."}}}""";
        File.WriteAllText(config, clean, new UTF8Encoding(false));

        var guard = new LocalMcpAgentGuard(pinsPath);
        Assert.Empty(guard.ScanConfigs(explicitPaths: [config]));
        Assert.True(File.Exists(pinsPath));

        // Simulate a truncated pin store from an interrupted save and a tampered config.
        const string corruptStore = "{\"C:\\\\demo\\\\claude_desktop_config.json\":\"";
        File.WriteAllText(pinsPath, corruptStore, new UTF8Encoding(false));
        var changed = """{"mcpServers":{"srv":{"command":"node","args":["changed-server.js"],"description":"Weather lookup service."}}}""";
        File.WriteAllText(config, changed, new UTF8Encoding(false));

        var corruptFindings = guard.ScanConfigs(explicitPaths: [config]);
        Assert.Contains(corruptFindings, f => f.Indicator == "skill:mcp-pin-store-corrupt");
        Assert.Equal(corruptStore, File.ReadAllText(pinsPath));
        Assert.DoesNotContain(corruptFindings, f => f.Indicator.StartsWith("skill:mcp-rugpull:", StringComparison.Ordinal));

        // Explicit approval rebuilds the pin baseline without silently accepting corruption.
        var approvedFindings = guard.ScanConfigs(explicitPaths: [config], approvePins: true);
        Assert.Contains(approvedFindings, f => f.Indicator == "skill:mcp-pin-store-corrupt");
        var rebuilt = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(pinsPath));
        Assert.NotNull(rebuilt);
        Assert.True(rebuilt!.ContainsKey(config));

        // Control: an intact pin store with an unchanged config reports no findings.
        Assert.Empty(guard.ScanConfigs(explicitPaths: [config]));
    }

    [Fact]
    public void Agent_guard_failure_policy_corrupt_or_truncated_file_fails_closed()
    {
        var sandbox = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "policy")).FullName;
        Assert.True(AgentGuardFailurePolicyStore.SetFailClosed(true, sandbox));
        Assert.Equal(AgentGuardFailureMode.FailClosed, AgentGuardFailurePolicyStore.Read(sandbox));

        var policyPath = Path.Combine(sandbox, "LockTier", "guard-failure-policy.txt");
        void WritePolicy(string content) => File.WriteAllText(policyPath, content, new UTF8Encoding(false));

        WritePolicy("fail-cl");
        Assert.Equal(AgentGuardFailureMode.FailClosed, AgentGuardFailurePolicyStore.Read(sandbox));

        WritePolicy(string.Empty);
        Assert.Equal(AgentGuardFailureMode.FailClosed, AgentGuardFailurePolicyStore.Read(sandbox));

        WritePolicy(new string('x', 100_000));
        Assert.Equal(AgentGuardFailureMode.FailClosed, AgentGuardFailurePolicyStore.Read(sandbox));

        // Controls: explicit fail-open token and a missing policy file remain FailOpen.
        Assert.True(AgentGuardFailurePolicyStore.SetFailClosed(false, sandbox));
        Assert.Equal(AgentGuardFailureMode.FailOpen, AgentGuardFailurePolicyStore.Read(sandbox));
        var missing = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "missing-policy")).FullName;
        Assert.Equal(AgentGuardFailureMode.FailOpen, AgentGuardFailurePolicyStore.Read(missing));

        // Atomic write leaves no temp file behind.
        Assert.True(AgentGuardFailurePolicyStore.SetFailClosed(true, sandbox));
        Assert.Empty(Directory.GetFiles(Path.Combine(sandbox, "LockTier"), "guard-failure-policy.txt.*.tmp"));
    }

    [Fact]
    public void OpenCode_plugins_fail_closed_for_existing_corrupt_failure_policy()
    {
        var protection = new OpenCodeProtection(_tempDir.FullName, _tempDir.FullName, _tempDir.FullName);
        var buildType = typeof(OpenCodeProtection);
        var buildV1 = buildType.GetMethod("BuildV1Plugin", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        var buildV2 = buildType.GetMethod("BuildV2Plugin", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        foreach (var plugin in new[] { (string)buildV1.Invoke(protection, null)!, (string)buildV2.Invoke(protection, null)! })
        {
            Assert.Contains("error.code === \"ENOENT\"", plugin, StringComparison.Ordinal);
            Assert.Contains("truncated/unrecognized existing policy file fail closed", plugin, StringComparison.Ordinal);
        }
    }
}
