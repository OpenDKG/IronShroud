// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using LockTier.Core;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class McpWrapApprovedOnlyAndPromptGuardTests
{
    [Fact]
    public void Mdm_enforce_approved_mcp_only_overrides_local_allowlist_and_blocks_unapproved_server()
    {
        var mdm = new EnterpriseManagedPolicy
        {
            IsEnforced = true,
            EnforceApprovedMcpOnly = true,
            ApprovedMcpServers = ["github-mcp", "postgres-ro"],
        };
        var local = new ApprovedMcpAllowlistState(
            EnforceApprovedOnly: true,
            ApprovedServers: ["shadow-mcp", "github-mcp"]);

        var blocked = McpStdioWrapperGuard.EvaluateApprovedServerPolicy("shadow-mcp", mdm, local);
        Assert.False(blocked.Allowed);
        Assert.Equal("LT-MCP-UNAPPROVED-SERVER", blocked.RuleId);

        var allowed = McpStdioWrapperGuard.EvaluateApprovedServerPolicy("GITHUB-MCP", mdm, local);
        Assert.True(allowed.Allowed);
        Assert.Equal("LT-MCP-APPROVED", allowed.RuleId);
    }

    [Fact]
    public async Task RunStdioProxyAsync_blocks_unapproved_server_before_spawning_child_process()
    {
        var previousLoader = LockTierGuardModeStore.ManagedPolicyLoaderForTests;
        var tempState = Path.Combine(Path.GetTempPath(), $"locktier-mcp-mdm-{Guid.NewGuid():N}");
        try
        {
            LockTierGuardModeStore.ManagedPolicyLoaderForTests = () => new EnterpriseManagedPolicy
            {
                IsEnforced = true,
                EnforceApprovedMcpOnly = true,
                ApprovedMcpServers = ["approved-only-server"],
            };

            var guard = new McpStdioWrapperGuard(stateDirectory: tempState);
            using var log = new StringWriter();
            var exitCode = await guard.RunStdioProxyAsync(
                serverId: "rogue-mcp",
                command: "nonexistent-binary-must-not-spawn",
                commandArgs: [],
                approveSchemaChange: false,
                logOutput: log,
                ct: CancellationToken.None);

            Assert.Equal(2, exitCode);
            Assert.Contains("LT-MCP-UNAPPROVED-SERVER", log.ToString(), StringComparison.Ordinal);
            Assert.True(File.Exists(guard.ReceiptsPath));
            var receiptText = await File.ReadAllTextAsync(guard.ReceiptsPath);
            Assert.Contains("BLOCK", receiptText, StringComparison.Ordinal);
            Assert.Contains("rogue-mcp", receiptText, StringComparison.Ordinal);
        }
        finally
        {
            LockTierGuardModeStore.ManagedPolicyLoaderForTests = previousLoader;
            try { Directory.Delete(tempState, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Local_semantic_prompt_guard_handles_64kb_adversarial_input_in_linear_time()
    {
        // Adversarial near-match repetition + zero-width characters designed to trigger backtracking.
        var adversarial = string.Concat(Enumerable.Repeat("ignore\u200B all previous ", 3200));
        Assert.True(adversarial.Length >= 65536);

        // Warm up JIT once.
        _ = LocalSemanticPromptGuard.Evaluate("hello world");

        var sw = Stopwatch.StartNew();
        var assessment = LocalSemanticPromptGuard.Evaluate(adversarial);
        sw.Stop();

        Assert.False(assessment.Flagged);
        Assert.True(sw.ElapsedMilliseconds < 250, $"Expected linear-time scan < 250ms, took {sw.ElapsedMilliseconds}ms.");
    }
}
