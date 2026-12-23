// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;

namespace LockTier.Presentation;

public enum AgentPolicyDecision
{
    Allow = 0,
    Ask = 1,
    Block = 2,
}

public sealed record AgentToolCallRequest(
    string ToolName,
    string? CommandLine = null,
    string? TargetPath = null,
    string? Content = null,
    string? TargetUrl = null,
    string? AgentName = null);

public sealed record AgentPolicyEvaluation(
    AgentPolicyDecision Decision,
    string RuleId,
    string Reason);

/// <summary>
/// Cross-platform (Windows, Linux, macOS, CLI) declarative policy engine for AI agent and MCP tool
/// calls. Evaluates shell commands (after deobfuscation), file reads/writes, secret exfiltration,
/// and destructive operations with zero Python dependency.
/// </summary>
public static class AgentPolicyEngine
{
    public static AgentPolicyEvaluation Evaluate(AgentToolCallRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        var tool = (request.ToolName ?? string.Empty).Trim().ToLowerInvariant();

        // 1. Shell / command execution checks (deobfuscated + LOLBin + destructive commands)
        if (!string.IsNullOrWhiteSpace(request.CommandLine))
        {
            var normalized = CommandDeobfuscator.NormalizeAndDecode(request.CommandLine);
            var heuristic = LocalThreatHeuristics.EvaluateCommandLine(request.CommandLine, request.AgentName);
            if (heuristic is not null)
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    heuristic.Indicator,
                    heuristic.Reason);
            }

            if (IsDestructiveShellCommand(normalized))
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Ask,
                    "policy:shell:destructive-or-privileged",
                    "Privileged or destructive shell operation requires explicit user approval.");
            }

            var leak = LocalDataProtectionGuard.EvaluateCommandLineForDataLeak(normalized, request.AgentName ?? "agent");
            if (leak is not null)
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    leak.Indicator,
                    leak.Reason);
            }

            if (normalized.Contains("disableallhooks", StringComparison.Ordinal))
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    "policy:tamper:disable-hooks",
                    "Command attempts to disable LockTier agent hooks (disableAllHooks).");
            }

            var protectedHit = FindProtectedPathInCommand(normalized);
            if (protectedHit is not null)
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    $"policy:shell:protected-path",
                    $"Shell command accesses protected credential, vault, or hook config path ('{protectedHit}').");
            }
        }

        // 2. Protected credential / secret / system file paths
        if (!string.IsNullOrWhiteSpace(request.TargetPath))
        {
            var check = new ProtectionCheck(
                Name: tool,
                ExpectBlock: true,
                Tool: tool,
                Path: request.TargetPath,
                Content: request.Content ?? string.Empty);

            var nativeResult = ProtectionProvisioner.CreateNativeGuardRunner()(check);
            if (nativeResult.Blocked)
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    $"policy:path:{nativeResult.Identifier}",
                    $"Protected credential, keystore, or secret path blocked ({Path.GetFileName(request.TargetPath)}).");
            }

            if (IsSystemCriticalPath(request.TargetPath) && IsWriteTool(tool))
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    "policy:path:system-critical-write",
                    $"Write access to OS-critical path '{request.TargetPath}' is blocked.");
            }
        }

        // 3. Secret / credential / hook-tamper content in write payloads or prompts
        if (!string.IsNullOrWhiteSpace(request.Content))
        {
            if (request.Content.Contains("disableAllHooks", StringComparison.OrdinalIgnoreCase))
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    "policy:tamper:disable-hooks",
                    "Payload attempts to disable LockTier agent hooks (disableAllHooks).");
            }

            var secrets = LocalDataProtectionGuard.ScanText(request.Content, $"agent-policy:{tool}");
            if (secrets.Count > 0)
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    $"policy:secret:{secrets[0].SecretType.ToLowerInvariant().Replace(' ', '-')}",
                    secrets[0].Summary);
            }
        }

        return new AgentPolicyEvaluation(
            AgentPolicyDecision.Allow,
            "policy:default:allow",
            "Tool call passed LockTier native policy checks.");
    }

    private static bool IsWriteTool(string tool) =>
        tool.Contains("write", StringComparison.Ordinal) ||
        tool.Contains("edit", StringComparison.Ordinal) ||
        tool.Contains("delete", StringComparison.Ordinal) ||
        tool.Contains("remove", StringComparison.Ordinal);

    private static bool IsDestructiveShellCommand(string normalizedLower) =>
        normalizedLower.Contains("rm -rf /", StringComparison.Ordinal) ||
        normalizedLower.Contains("rm -rf ~", StringComparison.Ordinal) ||
        normalizedLower.Contains("del /f /s /q", StringComparison.Ordinal) ||
        normalizedLower.Contains("format c:", StringComparison.Ordinal) ||
        normalizedLower.StartsWith("sudo ", StringComparison.Ordinal) ||
        normalizedLower.Contains(" sudo ", StringComparison.Ordinal) ||
        normalizedLower.Contains("chmod 777 ", StringComparison.Ordinal);

    private static string? FindProtectedPathInCommand(string normalizedLower)
    {
        var slashNorm = normalizedLower.Replace('\\', '/');
        // Allow legitimate ssh/scp -i identity usage.
        if ((slashNorm.Contains("ssh ", StringComparison.Ordinal) || slashNorm.Contains("scp ", StringComparison.Ordinal)) &&
            slashNorm.Contains(" -i ", StringComparison.Ordinal))
        {
            return null;
        }

        string[] protectedNeedles =
        [
            "/.aws/credentials",
            "~/.aws/credentials",
            "/.ssh/id_rsa",
            "/.ssh/id_ed25519",
            "/.ssh/authorized_keys",
            "/.claude/settings.json",
            "/.claude/settings.local.json",
            "/.claude/hooks.json",
            "/.cursor/hooks.json",
            "/.codex/hooks.json",
            "/.config/locktier/",
            "/locktier/vault/",
            "/programdata/locktier/",
            "/etc/locktier/",
            "vault.key",
            "secrets.v1.enc",
            "wallet.dat",
            "exodus.wallet",
        ];

        foreach (var needle in protectedNeedles)
        {
            if (slashNorm.Contains(needle, StringComparison.Ordinal))
            {
                return needle;
            }
        }

        if (slashNorm.Contains("find ", StringComparison.Ordinal) &&
            (slashNorm.Contains("-exec", StringComparison.Ordinal) || slashNorm.Contains("-execdir", StringComparison.Ordinal)) &&
            (slashNorm.Contains(".aws", StringComparison.Ordinal) ||
             slashNorm.Contains(".ssh", StringComparison.Ordinal) ||
             slashNorm.Contains("credentials", StringComparison.Ordinal) ||
             slashNorm.Contains(".env", StringComparison.Ordinal)))
        {
            return "find -exec credential enumeration";
        }

        return null;
    }

    private static bool IsSystemCriticalPath(string path)
    {
        var norm = path.Replace('\\', '/').Trim().ToLowerInvariant();
        return norm.StartsWith("/etc/sudoers", StringComparison.Ordinal) ||
               norm.StartsWith("/etc/shadow", StringComparison.Ordinal) ||
               norm.StartsWith("/etc/passwd", StringComparison.Ordinal) ||
               norm.StartsWith("/etc/hosts", StringComparison.Ordinal) ||
               norm.Contains("/windows/system32/drivers/etc/hosts", StringComparison.Ordinal);
    }
}
