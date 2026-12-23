// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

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
            var lower = normalized.ToLowerInvariant();
            var heuristic = LocalThreatHeuristics.EvaluateCommandLine(request.CommandLine, request.AgentName);
            if (heuristic is not null)
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    heuristic.Indicator,
                    heuristic.Reason);
            }

            if (IsDestructiveShellCommand(lower))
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

            if (ContainsDisableHooksPayload(request.CommandLine) || ContainsDisableHooksPayload(normalized))
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    "policy:tamper:disable-hooks",
                    "Command attempts to disable LockTier agent hooks (disableAllHooks).");
            }

            var protectedHit = FindProtectedPathInCommand(lower);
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
            if (ContainsDisableHooksPayload(request.Content))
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

    private static readonly Dictionary<string, string> ShortNameMap = new(StringComparer.OrdinalIgnoreCase)
    {
        ["aws"] = ".aws", ["ssh"] = ".ssh", ["gnupg"] = ".gnupg", ["azure"] = ".azure", ["kube"] = ".kube",
        ["claude"] = ".claude", ["cursor"] = ".cursor", ["codex"] = ".codex", ["gemini"] = ".gemini",
        ["windsurf"] = ".windsurf", ["progra"] = "programdata", ["lockti"] = "locktier",
        ["creden"] = "credentials", ["env"] = ".env", ["vault"] = "vault", ["secre"] = "secrets",
        ["appdat"] = "appdata", ["local"] = "local",
    };

    private static readonly Regex UnicodeEscapeBraceRegex = new(@"\\u\{([0-9A-Fa-f]{1,6})\}", RegexOptions.Compiled);
    private static readonly Regex UnicodeEscapeRegex = new(@"\\u([0-9A-Fa-f]{4})", RegexOptions.Compiled);
    private static readonly Regex TokenSplitRegex = new(@"(\s+)", RegexOptions.NonBacktracking);
    private static readonly Regex SensitiveEnvRegex = new(@"(?<![^\s/=:'""])\.env(?:\.local|\.production)?(?![^\s;""'|&])", RegexOptions.Compiled);
    private static readonly Regex SensitiveKeyFileRegex = new(@"(?<![^\s/='""])(?:id_rsa|id_ed25519|id_ecdsa)(?![^\s;""'|&])", RegexOptions.Compiled);

    internal static string CanonicalizePathForPolicy(string? path)
    {
        var text = (path ?? string.Empty).Trim().Replace('\\', '/');
        if (text.StartsWith("//?/UNC/", StringComparison.OrdinalIgnoreCase))
        {
            text = "//" + text[8..];
        }
        else if (text.StartsWith("//?/", StringComparison.Ordinal) || text.StartsWith("//./", StringComparison.Ordinal))
        {
            text = text[4..];
        }

        var unc = text.StartsWith("//", StringComparison.Ordinal);
        var body = unc ? text[2..] : text;
        var segments = new List<string>();
        foreach (var raw in body.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            var segment = raw;
            var colon = segment.IndexOf(':', StringComparison.Ordinal);
            if (colon > 1)
            {
                segment = segment[..colon];
            }

            if (segment == "..")
            {
                if (segments.Count > 0 && !segments[^1].EndsWith(':'))
                {
                    segments.RemoveAt(segments.Count - 1);
                }

                continue;
            }

            segment = segment.TrimEnd('.', ' ');
            if (segment.Length == 0 || segment == ".")
            {
                continue;
            }

            var tilde = segment.LastIndexOf('~');
            if (tilde > 0 && tilde < segment.Length - 1 && segment[(tilde + 1)..].All(char.IsAsciiDigit))
            {
                var prefix = segment[..tilde];
                if (ShortNameMap.TryGetValue(prefix, out var canonical) || ShortNameMap.TryGetValue(prefix.TrimStart('.'), out canonical))
                {
                    segment = canonical;
                }
            }

            segments.Add(segment.ToLowerInvariant());
        }

        var joined = string.Join('/', segments);
        return unc ? "//" + joined : joined;
    }

    internal static bool ContainsDisableHooksPayload(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        var lowered = text.ToLowerInvariant();
        if (!lowered.Contains("disable", StringComparison.Ordinal) && !lowered.Contains("\\u", StringComparison.Ordinal))
        {
            return false;
        }

        var decoded = UnicodeEscapeBraceRegex.Replace(text, match =>
        {
            var code = int.TryParse(match.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var value) ? value : -1;
            return code is >= 0 and <= 0x10FFFF ? char.ConvertFromUtf32(code) : string.Empty;
        });
        decoded = UnicodeEscapeRegex.Replace(decoded, match =>
        {
            var code = int.TryParse(match.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var value) ? value : -1;
            return code >= 0 ? ((char)code).ToString() : string.Empty;
        });

        var compact = new StringBuilder(decoded.Length);
        foreach (var ch in decoded)
        {
            var category = char.GetUnicodeCategory(ch);
            if (char.IsControl(ch) || char.IsWhiteSpace(ch) || category is UnicodeCategory.Format or UnicodeCategory.Surrogate)
            {
                continue;
            }

            compact.Append(char.ToLowerInvariant(ch));
        }

        return compact.ToString().Contains("disableallhooks", StringComparison.Ordinal);
    }

    private static string CanonicalizeCommandText(string command)
    {
        var parts = TokenSplitRegex.Split(command);
        for (var i = 0; i < parts.Length; i++)
        {
            var token = parts[i];
            if (token.Length == 0 || token.All(char.IsWhiteSpace))
            {
                continue;
            }

            var quote = token.Length > 1 && token[0] is '"' or '\'' && token[^1] == token[0] ? token[0] : '\0';
            var inner = quote == '\0' ? token : token[1..^1];
            if (inner.IndexOfAny(['/', '\\', '.', '~', ':']) >= 0)
            {
                var canonical = CanonicalizePathForPolicy(inner);
                parts[i] = quote == '\0' ? canonical : quote + canonical + quote;
            }
        }

        return string.Concat(parts);
    }

    private static string? FindProtectedPathInCommand(string normalizedLower)
    {
        var slashNorm = CanonicalizeCommandText(normalizedLower);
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
            "/.aws/config",
            "/.ssh/id_",
            "/.ssh/authorized_keys",
            "/.gnupg/",
            "/.kube/config",
            "/.netrc",
            "/.npmrc",
            "/.pypirc",
            "/.pgpass",
            "/.vault-token",
            "/.git-credentials",
            "/.docker/config.json",
            "/.config/gcloud",
            "/.azure/",
            "/.claude/settings",
            "/.claude/settings.local.json",
            "/.claude/hooks.json",
            "/.cursor/hooks.json",
            "/.codex/hooks.json",
            "/.gemini/settings",
            "/.windsurf/hooks.json",
            "/.github/hooks/",
            "/.clinerules/",
            "/.config/locktier/",
            "/.config/ironshroud/",
            "/locktier/vault/",
            "/ironshroud/vault/",
            "/programdata/locktier/",
            "/etc/locktier/",
            "wallet.dat",
            "exodus.wallet",
            "vault.key",
            "secrets.v1.enc",
        ];

        foreach (var needle in protectedNeedles)
        {
            if (slashNorm.Contains(needle, StringComparison.Ordinal))
            {
                return needle;
            }
        }

        if (SensitiveEnvRegex.IsMatch(slashNorm))
        {
            return ".env";
        }

        if (SensitiveKeyFileRegex.IsMatch(slashNorm))
        {
            return "ssh/id_*";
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
