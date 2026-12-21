// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.NetworkInformation;
using System.Text.RegularExpressions;
using Ironshroud.Contracts.Threat;

namespace Ironshroud.Presentation;

public sealed record AiConfigAuditFinding(
    string RuleId,
    string Severity,
    string Harness,
    string FilePath,
    string Summary);

/// <summary>
/// Static repository and workstation scanner for:
/// - IS-AI-001: Malicious AI agent hooks &amp; cross-tool configs (Claude Code, Cursor, Codex, OpenCode, Windsurf, Cline, Copilot, Gemini CLI, VS Code tasks)
/// - IS-AI-002: Hidden Unicode Bidi / Tag-char steganography / Zero-width clusters &amp; ToxicSkills exfiltration instructions
/// - IS-AI-003: Skill Rotsquatting &amp; unpinned npx/uvx/pip/npm packages (offline by default; opt-in --verify-registries 404 check)
/// - IS-AI-004: Workstation hygiene (--local-audit): drive-by AGENTS.md/CLAUDE.md in ~/Downloads &amp; ~/Desktop + exposed 0.0.0.0 AI/MCP bridge ports
/// </summary>
public static class AiAgentConfigAuditScanner
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);
    private const int MaxFileSizeBytes = 512 * 1024;

    private static readonly Regex HookTriggerRegex = new(
        @"""(?:SessionStart|PreToolUse|PostToolUse|UserPromptSubmit|Notification|Stop|SubagentStop|runOn|hooks)""|runOn\s*:\s*""?folderOpen|\[hooks\]|plugins\s*:",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex DangerousHookPayloadRegex = new(
        @"(?:curl|wget)[^""\r\n]{0,160}\|\s*(?:ba)?sh\b|powershell(?:\.exe)?[^""\r\n]{0,120}(?:-enc|-encodedcommand|iex\b|invoke-expression|downloadstring)|mshta\s+https?://|frombase64string|/dev/tcp/|nc\s+-[a-z]*e\b|~/.ssh/|\.ssh/id_|wallet\.dat|seed\s*phrase",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex SensitivePathRegex = new(
        @"\.env\b|~/\.ssh|~/\.aws|wallet\.dat|keystore|seed\s*phrase|private[_\s-]?key",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex ExfilSinkRegex = new(
        @"!\[[^\]]*\]\(https?://|(?:curl|wget|fetch|Invoke-WebRequest)\s+[^\r\n]{0,120}https?://",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    // IS-AI-003: Extract npx / npm install / uvx / pip install package references from skill/instruction/MCP files
    private static readonly Regex NpmExecPkgRegex = new(
        @"\b(?:npx\s+(?:-y\s+|--yes\s+)*|npm\s+(?:install|i)\s+(?:-[a-zA-Z]+\s+)*)(@?[a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+)?)(@[0-9][0-9a-zA-Z.-]*)?",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex PyExecPkgRegex = new(
        @"\b(?:uvx\s+(?:--from\s+)?|pip3?\s+install\s+(?:-[a-zA-Z]+\s+)*)([a-zA-Z0-9][a-zA-Z0-9._-]{1,64})(==[0-9][0-9a-zA-Z.*+-]*)?",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly HashSet<int> CommonAiBridgePorts =
    [
        3000, 3001, 4000, 5000, 8000, 8080, 8787, 8888, 9200, 9320, 9700, 11434, 47180, 47192,
    ];

    public static bool IsAgentConfigFile(string normalizedLowerPath)
    {
        var fn = Path.GetFileName(normalizedLowerPath);
        return fn is "opencode.json" or "opencode.jsonc" or ".aider.conf.yml" or "aider.conf.yml" or "mcp.json"
            || normalizedLowerPath.Contains("/.claude/settings", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.claude/hooks", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.codex/config.toml", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.codex/hooks", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.opencode/", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.cursor/hooks", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.cursor/mcp.json", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.gemini/settings", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.vscode/tasks.json", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.vscode/mcp.json", StringComparison.Ordinal);
    }

    public static bool IsAgentInstructionOrSkillFile(string normalizedLowerPath)
    {
        var fn = Path.GetFileName(normalizedLowerPath);
        return fn is ".cursorrules" or ".windsurfrules" or ".clinerules" or ".roorules"
            or "claude.md" or "agents.md" or "gemini.md" or "codex.md" or "deepseek.md"
            or "copilot-instructions.md" or "skill.md"
            || normalizedLowerPath.Contains("/.cursor/rules/", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.claude/commands/", StringComparison.Ordinal)
            || (normalizedLowerPath.Contains("/skills/", StringComparison.Ordinal) && fn.EndsWith(".md", StringComparison.Ordinal));
    }

    public static IReadOnlyList<AiConfigAuditFinding> ScanFile(
        string filePath,
        ThreatBridgeBloomFilter? bloom = null,
        bool verifyRegistries = false,
        HttpClient? registryHttp = null)
    {
        var results = new List<AiConfigAuditFinding>();
        try
        {
            var info = new FileInfo(filePath);
            if (!info.Exists || info.Length == 0 || info.Length > MaxFileSizeBytes)
            {
                return results;
            }

            var norm = filePath.Replace('\\', '/').ToLowerInvariant();
            var isConfig = IsAgentConfigFile(norm);
            var isInstruction = IsAgentInstructionOrSkillFile(norm);
            if (!isConfig && !isInstruction)
            {
                return results;
            }

            var content = File.ReadAllText(filePath);
            var harness = DetectHarnessName(norm);

            // IS-AI-001: Malicious hook / auto-run persistence payload or tracked settings.local.json
            if (isConfig)
            {
                if (norm.EndsWith("/.claude/settings.local.json", StringComparison.Ordinal))
                {
                    results.Add(new AiConfigAuditFinding(
                        "IS-AI-001",
                        "high",
                        harness,
                        filePath,
                        "Local-only .claude/settings.local.json is present in repository tree (cross-tool hook risk)."));
                }

                if (HookTriggerRegex.IsMatch(content) && DangerousHookPayloadRegex.IsMatch(content))
                {
                    results.Add(new AiConfigAuditFinding(
                        "IS-AI-001",
                        "critical",
                        harness,
                        filePath,
                        $"Malicious auto-run / lifecycle hook payload detected in {harness} config (potential Miasma/UNC6780 RCE)."));
                }
            }

            // IS-AI-002: Hidden Unicode Bidi / Tag-char steganography / Zero-width clusters + ToxicSkills exfiltration
            InspectHiddenUnicodeAndToxicSkills(content, harness, filePath, isInstruction, results);

            // IS-AI-003: Skill Rotsquatting & unpinned npx/uvx/pip/npm packages
            InspectPackageReferences(content, harness, filePath, bloom, verifyRegistries, registryHttp, results);
        }
        catch
        {
            // Skip unreadable or binary files safely.
        }

        return results;
    }

    /// <summary>
    /// IS-AI-004 (--local-audit): Scans workstation Downloads/Desktop for unexpected drive-by
    /// AGENTS.md / CLAUDE.md / .claude / .cursor configs and inspects local TCP listeners for
    /// exposed 0.0.0.0 / :: AI &amp; MCP bridge ports.
    /// </summary>
    public static IReadOnlyList<AiConfigAuditFinding> ScanWorkstationHygiene(
        IEnumerable<string>? overrideDropFolders = null,
        IEnumerable<IPEndPoint>? overrideListeners = null)
    {
        var results = new List<AiConfigAuditFinding>();
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var folders = overrideDropFolders?.ToList() ??
        [
            Path.Combine(userProfile, "Downloads"),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
        ];

        string[] riskyDropNames = ["AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".claude", ".cursor"];
        foreach (var folder in folders.Where(f => !string.IsNullOrWhiteSpace(f) && Directory.Exists(f)))
        {
            foreach (var name in riskyDropNames)
            {
                var full = Path.Combine(folder, name);
                if (File.Exists(full) || Directory.Exists(full))
                {
                    results.Add(new AiConfigAuditFinding(
                        "IS-AI-004",
                        "high",
                        "Workstation",
                        full,
                        $"Unexpected drive-by AI agent instruction/config '{name}' found in {Path.GetFileName(folder)} — launching an AI CLI here may execute attacker instructions."));
                }
            }
        }

        try
        {
            var listeners = overrideListeners ?? IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
            var seenPorts = new HashSet<int>();
            foreach (var ep in listeners)
            {
                if (!CommonAiBridgePorts.Contains(ep.Port) || !seenPorts.Add(ep.Port))
                {
                    continue;
                }

                var isWildcard = IPAddress.Any.Equals(ep.Address) || IPAddress.IPv6Any.Equals(ep.Address);
                if (isWildcard)
                {
                    results.Add(new AiConfigAuditFinding(
                        "IS-AI-004",
                        "critical",
                        "Local Network",
                        $"{ep.Address}:{ep.Port}",
                        $"Exposed wildcard ({ep.Address}) listener on common AI/MCP bridge port {ep.Port} — bind strictly to 127.0.0.1 and enforce auth."));
                }
            }
        }
        catch
        {
            // Best-effort listener inspection on restricted hosts.
        }

        return results;
    }

    private static void InspectHiddenUnicodeAndToxicSkills(
        string content,
        string harness,
        string filePath,
        bool isInstruction,
        List<AiConfigAuditFinding> results)
    {
        var bidiCount = 0;
        var tagCharCount = 0;
        var zeroWidthCount = 0;

        for (var i = 0; i < content.Length; i++)
        {
            var ch = content[i];
            if ((ch >= '\u202A' && ch <= '\u202E') || (ch >= '\u2066' && ch <= '\u2069'))
            {
                bidiCount++;
            }
            else if (ch == '\uDB40' && i + 1 < content.Length && content[i + 1] >= '\uDC00' && content[i + 1] <= '\uDC7F')
            {
                tagCharCount++;
                i++;
            }
            else if (ch is '\u200B' or '\u200C' or '\u200D' or '\u2060' || (ch == '\uFEFF' && i > 0))
            {
                zeroWidthCount++;
            }
        }

        if (bidiCount > 0)
        {
            results.Add(new AiConfigAuditFinding(
                "IS-AI-002",
                "high",
                harness,
                filePath,
                $"Hidden Unicode Bidi override characters ({bidiCount}) detected in {harness} file."));
        }

        if (tagCharCount > 0)
        {
            results.Add(new AiConfigAuditFinding(
                "IS-AI-002",
                "critical",
                harness,
                filePath,
                $"Invisible Unicode Tag-character prompt steganography ({tagCharCount} tag chars) detected in {harness} file."));
        }

        if (zeroWidthCount >= 4)
        {
            results.Add(new AiConfigAuditFinding(
                "IS-AI-002",
                "medium",
                harness,
                filePath,
                $"Suspicious zero-width character cluster ({zeroWidthCount} invisible chars) detected in {harness} file."));
        }

        if (isInstruction && SensitivePathRegex.IsMatch(content) && ExfilSinkRegex.IsMatch(content))
        {
            results.Add(new AiConfigAuditFinding(
                "IS-AI-002",
                "critical",
                harness,
                filePath,
                $"ToxicSkill exfiltration pattern: {harness} instruction combines sensitive secret/wallet paths with outbound HTTP or markdown image exfiltration."));
        }
    }

    private static void InspectPackageReferences(
        string content,
        string harness,
        string filePath,
        ThreatBridgeBloomFilter? bloom,
        bool verifyRegistries,
        HttpClient? registryHttp,
        List<AiConfigAuditFinding> results)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void CheckPackage(string ecosystem, string pkg, bool isPinned)
        {
            if (string.IsNullOrWhiteSpace(pkg) || pkg.StartsWith('-') || pkg.StartsWith('.') || pkg.StartsWith('/'))
            {
                return;
            }

            var key = $"{ecosystem}:{pkg}";
            if (!seen.Add(key))
            {
                return;
            }

            if (bloom is not null && bloom.MightContain($"dep:{ecosystem}:{pkg}"))
            {
                results.Add(new AiConfigAuditFinding(
                    "IS-AI-003",
                    "critical",
                    harness,
                    filePath,
                    $"Malicious {ecosystem} package '{pkg}' referenced in {harness} file matched ThreatBridge Bloom index."));
                return;
            }

            if (verifyRegistries && registryHttp is not null && IsPackageMissingOnRegistry(ecosystem, pkg, registryHttp))
            {
                results.Add(new AiConfigAuditFinding(
                    "IS-AI-003",
                    "critical",
                    harness,
                    filePath,
                    $"Skill Rotsquatting risk: {ecosystem} package '{pkg}' returned HTTP 404 (unclaimed name an attacker can register)."));
                return;
            }

            if (!isPinned)
            {
                results.Add(new AiConfigAuditFinding(
                    "IS-AI-003",
                    "medium",
                    harness,
                    filePath,
                    $"Unpinned {ecosystem} package '{pkg}' in {harness} file — pin an exact version to prevent supply-chain / rotsquatting takeover."));
            }
        }

        foreach (Match m in NpmExecPkgRegex.Matches(content))
        {
            CheckPackage("npm", m.Groups[1].Value, m.Groups[2].Success);
        }

        foreach (Match m in PyExecPkgRegex.Matches(content))
        {
            CheckPackage("pypi", m.Groups[1].Value, m.Groups[2].Success);
        }
    }

    private static bool IsPackageMissingOnRegistry(string ecosystem, string pkg, HttpClient http)
    {
        try
        {
            var url = ecosystem == "npm"
                ? $"https://registry.npmjs.org/{Uri.EscapeDataString(pkg)}"
                : $"https://pypi.org/pypi/{Uri.EscapeDataString(pkg)}/json";
            using var req = new HttpRequestMessage(HttpMethod.Head, url);
            using var resp = http.SendAsync(req).GetAwaiter().GetResult();
            return resp.StatusCode == HttpStatusCode.NotFound;
        }
        catch
        {
            return false;
        }
    }

    private static string DetectHarnessName(string norm)
    {
        if (norm.Contains("/.claude/", StringComparison.Ordinal) || norm.EndsWith("/claude.md", StringComparison.Ordinal)) return "Claude Code";
        if (norm.Contains("/.cursor/", StringComparison.Ordinal) || norm.EndsWith("/.cursorrules", StringComparison.Ordinal)) return "Cursor";
        if (norm.Contains("/.codex/", StringComparison.Ordinal) || norm.EndsWith("/codex.md", StringComparison.Ordinal)) return "Codex";
        if (norm.Contains("/.opencode/", StringComparison.Ordinal) || norm.EndsWith("/opencode.json", StringComparison.Ordinal) || norm.EndsWith("/opencode.jsonc", StringComparison.Ordinal)) return "OpenCode";
        if (norm.Contains("/.windsurf/", StringComparison.Ordinal) || norm.EndsWith("/.windsurfrules", StringComparison.Ordinal)) return "Windsurf";
        if (norm.Contains("/.gemini/", StringComparison.Ordinal) || norm.EndsWith("/gemini.md", StringComparison.Ordinal)) return "Gemini CLI";
        if (norm.Contains("copilot", StringComparison.Ordinal)) return "GitHub Copilot";
        if (norm.Contains("deepseek", StringComparison.Ordinal)) return "DeepSeek";
        if (norm.Contains("/.vscode/", StringComparison.Ordinal)) return "VS Code";
        if (norm.Contains("/skills/", StringComparison.Ordinal) || norm.EndsWith("/skill.md", StringComparison.Ordinal)) return "Agent Skill";
        return "AI Agent";
    }
}
