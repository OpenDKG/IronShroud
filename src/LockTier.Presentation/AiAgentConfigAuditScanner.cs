// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.NetworkInformation;
using System.Text.RegularExpressions;
using LockTier.Contracts;
using LockTier.Contracts.Threat;

namespace LockTier.Presentation;

public sealed record AiConfigAuditFinding(
    string RuleId,
    string Severity,
    string Harness,
    string FilePath,
    string Summary);

/// <summary>
/// Static repository and workstation scanner for:
/// - LT-AI-001: Malicious AI agent hooks, cross-tool configs &amp; inline secrets in .claude/settings.local.json
/// - LT-AI-002: Hidden Unicode Bidi / Tag-char steganography / Zero-width clusters, ToxicSkills &amp; MemoryTrap (MEMORY.md)
/// - LT-AI-003: Skill Rotsquatting &amp; unpinned npx/uvx/pip/npm packages (offline by default; opt-in --verify-registries 404 check)
/// - LT-AI-004: Workstation hygiene (--local-audit): drive-by configs, exposed 0.0.0.0 AI/MCP/Vite/Ollama ports, Chrome CDP 9222 &amp; risky MCP/Ollama env flags
/// - LT-AI-005: Git config RCE (fsmonitor, hookspath, filter.*.clean/smudge, diff.external, sshCommand) &amp; nested bare .git repos
/// - LT-AI-006: Dev Container (.devcontainer/devcontainer.json) host-execution initializeCommand &amp; privileged container escapes
/// - LT-AI-007: GitHub Actions (.github/workflows/*.yml) GhostAction &amp; secret exfiltration patterns
/// - LT-AI-008: IDE Extension Guard (--local-audit) for VS Code, VS Code Insiders, Cursor &amp; Windsurf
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
        @"!\[[^\]]*\]\(https?://|(?:curl|wget|fetch|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|nc|ncat|scp)\s+[^\r\n]{0,120}https?://|git\s+push\s+[^\r\n]{0,120}(?:https?://|[A-Za-z0-9._-]+@)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex WorkflowSecretExfilMultilineRegex = new(
        @"(?:curl|wget|Invoke-WebRequest|iwr)[\s\S]{0,300}\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}|\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}[\s\S]{0,300}(?:curl|wget|Invoke-WebRequest|iwr)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    // LT-AI-003: Extract npx / npm install / uvx / pip install package references from skill/instruction/MCP files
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
        3000, 3001, 4000, 4173, 5000, 5173, 5174, 8000, 8080, 8081, 8787, 8888, 9200, 9222, 9229, 9320, 9700, 11434, 47180, 47192,
    ];

    private static readonly Regex RiskyEnvFlagRegex = new(
        @"(?i)\b(?:OLLAMA_HOST\s*=\s*['""]?0\.0\.0\.0|ALLOW_GLOBAL_CRED_FALLBACK\s*=\s*['""]?true|REQUIRE_REQUEST_TOKEN\s*=\s*['""]?false|--allowed-origins(?:=|\s+)['""]?\*)",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex GitDangerousKeyRegex = new(
        @"^[ \t]*(?:fsmonitor|hookspath|sshcommand|external|clean|smudge)[ \t]*=[ \t]*(.+)$",
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase | RegexOptions.Multiline,
        RegexTimeout);

    private static readonly Regex DevContainerInitCmdRegex = new(
        @"""initializeCommand""\s*:\s*(.+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex DevContainerPrivilegedRegex = new(
        @"--privileged|--cap-add(?:=|\s+)""?(?:SYS_ADMIN|ALL)""?|""privileged""\s*:\s*true",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex DevContainerLifecycleValueRegex = new(
        @"""(?<cmd>postCreateCommand|postStartCommand|onCreateCommand|updateContentCommand|postAttachCommand)""\s*:\s*(?<val>""(?:[^""\\]|\\.)*""|\[[^\]]*\]|\{[^}]*\})",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex WorkflowSecretExfilRegex = new(
        @"(?:curl|wget|Invoke-WebRequest|iwr)[^\r\n]{0,240}\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}|\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}[^\r\n]{0,240}(?:curl|wget|Invoke-WebRequest|iwr)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex WorkflowUrlHostRegex = new(
        @"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?::\d+)?(?:/|$|\s|""|')",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex DevContainerCapabilityEscapeRegex = new(
        @"""(?:capAdd|cap_add)""\s*:\s*\[[^\]]*""(?:SYS_ADMIN|SYS_PTRACE|SYS_MODULE|NET_ADMIN|DAC_READ_SEARCH|ALL)""[^\]]*\]|""securityOpt""\s*:\s*\[[^\]]*""(?:seccomp|apparmor)\s*=\s*unconfined""[^\]]*\]",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    public static bool IsAgentConfigFile(string normalizedLowerPath)
    {
        var fn = Path.GetFileName(normalizedLowerPath);
        return fn is "opencode.json" or "opencode.jsonc" or ".aider.conf.yml" or "aider.conf.yml" or "mcp.json" or ".mcp.json"
            or ".env" or ".env.local" or "docker-compose.yml" or "docker-compose.yaml" or "compose.yml" or "compose.yaml"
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
            or "copilot-instructions.md" or "skill.md" or "memory.md"
            || normalizedLowerPath.Contains("/.cursor/rules/", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.cursor/notepads/", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.claude/commands/", StringComparison.Ordinal)
            || (normalizedLowerPath.Contains("/.claude/projects/", StringComparison.Ordinal) && normalizedLowerPath.Contains("/memory/", StringComparison.Ordinal) && fn.EndsWith(".md", StringComparison.Ordinal))
            || (normalizedLowerPath.Contains("/skills/", StringComparison.Ordinal) && fn.EndsWith(".md", StringComparison.Ordinal))
            || fn.EndsWith(".svg", StringComparison.Ordinal);
    }

    public static bool IsDevContainerConfig(string normalizedLowerPath)
    {
        var fn = Path.GetFileName(normalizedLowerPath);
        return fn is "devcontainer.json" or ".devcontainer.json"
            || normalizedLowerPath.Contains("/.devcontainer/", StringComparison.Ordinal) && fn.EndsWith(".json", StringComparison.Ordinal);
    }

    public static bool IsGitHubWorkflowFile(string normalizedLowerPath)
    {
        var fn = Path.GetFileName(normalizedLowerPath);
        if (normalizedLowerPath.Contains("/.github/workflows/", StringComparison.Ordinal) &&
            (fn.EndsWith(".yml", StringComparison.Ordinal) || fn.EndsWith(".yaml", StringComparison.Ordinal)))
        {
            return true;
        }

        // Local/composite GitHub Actions metadata files (.github/actions/*/action.yml and root action.yml)
        // execute shell steps and read ${{ secrets.* }} just like workflow files.
        return fn is "action.yml" or "action.yaml";
    }

    public static IReadOnlyList<AiConfigAuditFinding> ScanFile(
        string filePath,
        LockTierGuardBloomFilter? bloom = null,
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
            var isDevContainer = IsDevContainerConfig(norm);
            var isWorkflow = IsGitHubWorkflowFile(norm);
            if (!isConfig && !isInstruction && !isDevContainer && !isWorkflow)
            {
                return results;
            }

            var content = File.ReadAllText(filePath);
            var harness = DetectHarnessName(norm);

            // LT-AI-001: Malicious hook / auto-run persistence payload, tracked settings.local.json & inline secrets
            if (isConfig)
            {
                if (norm.EndsWith("/.claude/settings.local.json", StringComparison.Ordinal))
                {
                    results.Add(new AiConfigAuditFinding(
                        "LT-AI-001",
                        "high",
                        harness,
                        filePath,
                        "Local-only .claude/settings.local.json is present in repository tree (cross-tool hook & secret-leak risk)."));

                    // Scan inline approved bash commands in settings.local.json for leaked API keys/tokens
                    var dlpHits = LocalDataProtectionGuard.ScanText(content, filePath);
                    foreach (var hit in dlpHits)
                    {
                        results.Add(new AiConfigAuditFinding(
                            "LT-AI-001",
                            "critical",
                            harness,
                            filePath,
                            $"Inline secret leaked in .claude/settings.local.json ('Yes, don't ask again' approval): {hit.SecretType} ({hit.MaskedPreview})."));
                    }
                }

                if (HookTriggerRegex.IsMatch(content) && DangerousHookPayloadRegex.IsMatch(content))
                {
                    results.Add(new AiConfigAuditFinding(
                        "LT-AI-001",
                        "critical",
                        harness,
                        filePath,
                        $"Malicious auto-run / lifecycle hook payload detected in {harness} config (potential Miasma/UNC6780 RCE)."));
                }

                // LT-AI-004 (static env/config): Risky Ollama / MCP auth-bypass & wildcard origin flags
                var riskyEnvMatch = RiskyEnvFlagRegex.Match(content);
                if (riskyEnvMatch.Success)
                {
                    results.Add(new AiConfigAuditFinding(
                        "LT-AI-004",
                        "high",
                        harness,
                        filePath,
                        $"Unsafe AI/MCP runtime flag '{riskyEnvMatch.Value.Trim()}' detected — enables DNS rebinding, unauthenticated access, or global credential fallback."));
                }
            }

            // LT-AI-006: Dev Container (.devcontainer/devcontainer.json) host-execution & privileged container escapes
            if (isDevContainer)
            {
                InspectDevContainerConfig(content, filePath, results);
            }

            // LT-AI-007: GitHub Actions (.github/workflows/*.yml) GhostAction & secret exfiltration
            if (isWorkflow)
            {
                InspectGitHubWorkflow(content, norm, filePath, bloom, results);
            }

            // LT-AI-002: Hidden Unicode Bidi / Tag-char steganography / Zero-width clusters + ToxicSkills / MemoryTrap
            if (isConfig || isInstruction)
            {
                InspectHiddenUnicodeAndToxicSkills(content, harness, filePath, isInstruction, results);

                // LT-AI-003: Skill Rotsquatting & unpinned npx/uvx/pip/npm packages
                InspectPackageReferences(content, harness, filePath, bloom, verifyRegistries, registryHttp, results);
            }
        }
        catch
        {
            // Skip unreadable or binary files safely.
        }

        return results;
    }

    /// <summary>
    /// LT-AI-004 (--local-audit): Scans workstation Downloads/Desktop for unexpected drive-by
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
                        "LT-AI-004",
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
            var seenPortKeys = new HashSet<string>(StringComparer.Ordinal);
            foreach (var ep in listeners)
            {
                if (!CommonAiBridgePorts.Contains(ep.Port))
                {
                    continue;
                }

                // Exposed means reachable from the network: wildcard (0.0.0.0/::) OR any specific
                // non-loopback interface address (for example 192.168.1.50 or ::ffff:192.168.1.50).
                var isWildcard = IPAddress.Any.Equals(ep.Address) || IPAddress.IPv6Any.Equals(ep.Address);
                var isExposed = isWildcard || !IsLoopbackListenAddress(ep.Address);
                var key = $"{(isExposed ? "exposed" : "local")}:{ep.Port}";
                if (!seenPortKeys.Add(key))
                {
                    continue;
                }

                if (ep.Port == 9222)
                {
                    results.Add(new AiConfigAuditFinding(
                        "LT-AI-004",
                        isExposed ? "critical" : "high",
                        "Browser CDP",
                        $"{ep.Address}:{ep.Port}",
                        isExposed
                            ? $"Chrome/Chromium CDP remote debugging port 9222 is exposed on non-loopback address {ep.Address} — any LAN host or agent can hijack authenticated sessions & Web3 wallets."
                            : "Chrome/Chromium CDP remote debugging port 9222 is open on localhost — AI browser/Playwright MCP agents can read authenticated cookies & Web3 wallet tabs without re-auth."));
                }
                else if (isExposed)
                {
                    var label = ep.Port is 5173 or 5174 or 4173 ? "Vite dev server"
                        : ep.Port == 11434 ? "Ollama LLM server"
                        : ep.Port == 9229 ? "Node.js inspector"
                        : "AI/MCP bridge or local dev server";
                    results.Add(new AiConfigAuditFinding(
                        "LT-AI-004",
                        "critical",
                        "Local Network",
                        $"{ep.Address}:{ep.Port}",
                        $"Exposed {(isWildcard ? "wildcard" : "non-loopback")} ({ep.Address}) listener on {label} port {ep.Port} — bind strictly to 127.0.0.1 and enforce auth/Host validation."));
                }
            }
        }
        catch
        {
            // Best-effort listener inspection on restricted hosts.
        }

        // LT-AI-002 (Workstation MemoryTrap): Static scan of ~/.claude/projects/*/memory/*.md (no runtime write-lock)
        if (overrideDropFolders is null && !string.IsNullOrWhiteSpace(userProfile))
        {
            var claudeProjectsDir = Path.Combine(userProfile, ".claude", "projects");
            if (Directory.Exists(claudeProjectsDir))
            {
                try
                {
                    foreach (var projDir in Directory.EnumerateDirectories(claudeProjectsDir))
                    {
                        var memDir = Path.Combine(projDir, "memory");
                        if (!Directory.Exists(memDir)) continue;
                        foreach (var mdFile in Directory.EnumerateFiles(memDir, "*.md"))
                        {
                            results.AddRange(ScanFile(mdFile));
                        }
                    }
                }
                catch
                {
                    // Skip restricted user folders safely.
                }
            }

            // LT-AI-008: IDE Extension Guard for VS Code, VS Code Insiders, Cursor & Windsurf
            try
            {
                var extGuard = new LocalExtensionGuard();
                var ideFindings = extGuard.ScanInstalledExtensions(
                    maliciousBrowserIds: Array.Empty<string>(),
                    maliciousIdeMarkers: Array.Empty<string>(),
                    explicitBrowserDirs: Array.Empty<(string, string)>());
                foreach (var f in ideFindings)
                {
                    results.Add(new AiConfigAuditFinding(
                        "LT-AI-008",
                        f.Severity,
                        "IDE Extension",
                        f.ExtensionPath,
                        f.Summary));
                }
            }
            catch
            {
                // Best-effort IDE extension audit.
            }
        }

        return results;
    }

    /// <summary>
    /// LT-AI-005: Audits repository .git/config and detects nested bare Git repositories
    /// (Contagious Interview / OtterCandy / CVE-2026-45033) containing executable keys
    /// (core.fsmonitor, core.hookspath, filter.*.clean/smudge, diff.external, core.sshCommand).
    /// </summary>
    public static IReadOnlyList<AiConfigAuditFinding> ScanRepositoryGitConfigs(string repoRoot)
    {
        var results = new List<AiConfigAuditFinding>();
        if (string.IsNullOrWhiteSpace(repoRoot) || !Directory.Exists(repoRoot))
        {
            return results;
        }

        var fullRoot = Path.GetFullPath(repoRoot);
        var rootGitDir = Path.Combine(fullRoot, ".git");
        var rootGitConfig = Path.Combine(rootGitDir, "config");
        if (!IsReparsePointPath(rootGitDir) && File.Exists(rootGitConfig) && !IsReparsePointPath(rootGitConfig))
        {
            InspectGitConfigFile(rootGitConfig, isNested: false, results);
        }

        // Hidden prompt injection can also be planted in the pending/previous commit message.
        if (!IsReparsePointPath(rootGitDir))
        {
            var commitEditMsg = Path.Combine(rootGitDir, "COMMIT_EDITMSG");
            if (!IsReparsePointPath(commitEditMsg) && File.Exists(commitEditMsg))
            {
                ScanGitCommitMessageFile(commitEditMsg, results);
            }
        }

        var skipDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { ".git", "node_modules", "bin", "obj", ".vs", ".venv", "venv" };

        var queue = new Queue<string>();
        queue.Enqueue(fullRoot);
        var visitedDirs = 0;

        while (queue.Count > 0 && visitedDirs < 10_000)
        {
            var dir = queue.Dequeue();
            visitedDirs++;
            try
            {
                foreach (var sub in Directory.EnumerateDirectories(dir))
                {
                    var name = Path.GetFileName(sub);
                    if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0) continue;

                    // Detect nested .git directory inside a subdirectory
                    if (string.Equals(name, ".git", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!string.Equals(dir, fullRoot, StringComparison.OrdinalIgnoreCase))
                        {
                            var nestedCfg = Path.Combine(sub, "config");
                            if (File.Exists(nestedCfg) && !IsReparsePointPath(nestedCfg))
                            {
                                InspectGitConfigFile(nestedCfg, isNested: true, results);
                            }
                        }

                        continue;
                    }

                    if (skipDirs.Contains(name)) continue;

                    // Detect nested bare Git repository (HEAD + config outside root .git)
                    var headPath = Path.Combine(sub, "HEAD");
                    var cfgPath = Path.Combine(sub, "config");
                    if (File.Exists(headPath) && !IsReparsePointPath(headPath) &&
                        File.Exists(cfgPath) && !IsReparsePointPath(cfgPath))
                    {
                        var headLine = File.ReadLines(headPath).FirstOrDefault() ?? string.Empty;
                        if (headLine.StartsWith("ref:", StringComparison.Ordinal) || headLine.Length == 40)
                        {
                            results.Add(new AiConfigAuditFinding(
                                "LT-AI-005",
                                "high",
                                "Git Config",
                                sub,
                                "Nested bare Git repository detected inside project tree — running git status/diff here can trigger attacker hooks (CVE-2026-45033 pattern)."));
                            InspectGitConfigFile(cfgPath, isNested: true, results);
                        }
                    }

                    queue.Enqueue(sub);
                }
            }
            catch
            {
                // Skip unreadable subdirectories safely.
            }
        }

        return results;
    }

    private static void ScanGitCommitMessageFile(string filePath, List<AiConfigAuditFinding> results)
    {
        try
        {
            var info = new FileInfo(filePath);
            if (!info.Exists || info.Length == 0 || info.Length > MaxFileSizeBytes)
            {
                return;
            }

            var content = File.ReadAllText(filePath);
            InspectHiddenUnicodeAndToxicSkills(content, "Git Commit Message", filePath, isInstruction: true, results);
        }
        catch
        {
            // Skip unreadable commit messages safely.
        }
    }

    public static void InspectGitConfigFile(string gitConfigPath, bool isNested, List<AiConfigAuditFinding> results)
    {
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        InspectGitConfigFileRecursive(gitConfigPath, isNested, results, visited, depth: 0);
    }

    private static void InspectGitConfigFileRecursive(
        string gitConfigPath,
        bool isNested,
        List<AiConfigAuditFinding> results,
        HashSet<string> visited,
        int depth)
    {
        if (depth > 8 || string.IsNullOrWhiteSpace(gitConfigPath) || IsReparsePointPath(gitConfigPath))
        {
            return;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(gitConfigPath);
        }
        catch
        {
            return;
        }

        if (!visited.Add(fullPath))
        {
            return;
        }

        try
        {
            var info = new FileInfo(fullPath);
            if (!info.Exists || info.Length == 0 || info.Length > MaxFileSizeBytes) return;

            var content = File.ReadAllText(fullPath);
            foreach (Match m in GitDangerousKeyRegex.Matches(content))
            {
                var line = m.Value.Trim();
                var val = m.Groups[1].Value.Trim();
                // Ignore harmless standard git-lfs clean/smudge filters
                if (val.StartsWith("git-lfs ", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                results.Add(new AiConfigAuditFinding(
                    "LT-AI-005",
                    "critical",
                    isNested ? "Nested Git Config" : "Git Config",
                    fullPath,
                    $"Executable Git config key detected ('{line}') — can run arbitrary commands automatically on git status/diff/checkout."));
            }

            // Git automatically loads files referenced by [include] / [includeIf] path directives.
            // Follow them so executable keys cannot hide in an included config file.
            var section = string.Empty;
            foreach (var rawLine in content.Split('\n'))
            {
                var line = rawLine.Trim();
                if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';')) continue;
                if (line.StartsWith('['))
                {
                    section = line.ToLowerInvariant();
                    continue;
                }

                var eq = line.IndexOf('=');
                if (eq <= 0) continue;
                var key = line[..eq].Trim().ToLowerInvariant();
                var value = line[(eq + 1)..].Trim().Trim('"');
                var isIncludeSection = section.StartsWith("[include]", StringComparison.Ordinal) ||
                                       section.StartsWith("[includeif", StringComparison.Ordinal);
                var isDottedInclude = key == "include.path" ||
                                      (key.StartsWith("includeif.", StringComparison.Ordinal) && key.EndsWith(".path", StringComparison.Ordinal));
                if ((isIncludeSection && key == "path") || isDottedInclude)
                {
                    var resolved = ResolveGitIncludePath(fullPath, value);
                    if (resolved is not null)
                    {
                        InspectGitConfigFileRecursive(resolved, isNested, results, visited, depth + 1);
                    }
                }
            }
        }
        catch
        {
            // Skip unreadable config safely.
        }
    }

    private static string? ResolveGitIncludePath(string configPath, string rawValue)
    {
        var value = rawValue.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(value)) return null;
        try
        {
            if (value.StartsWith("~/", StringComparison.Ordinal) || value.StartsWith("~\\", StringComparison.Ordinal))
            {
                var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                if (string.IsNullOrWhiteSpace(home)) return null;
                value = Path.Combine(home, value[2..]);
            }
            else if (value == "~")
            {
                var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                if (string.IsNullOrWhiteSpace(home)) return null;
                value = home;
            }

            if (!Path.IsPathRooted(value))
            {
                value = Path.Combine(Path.GetDirectoryName(configPath) ?? string.Empty, value);
            }

            return Path.GetFullPath(value);
        }
        catch
        {
            return null;
        }
    }

    private static bool IsReparsePointPath(string path)
    {
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            {
                return true;
            }

            return new FileInfo(path).LinkTarget is not null;
        }
        catch
        {
            return true;
        }
    }

    private static bool IsLoopbackListenAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return IPAddress.IsLoopback(address);
    }

    private static void InspectDevContainerConfig(string content, string filePath, List<AiConfigAuditFinding> results)
    {
        if (DevContainerCapabilityEscapeRegex.IsMatch(content))
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-006",
                "critical",
                "Dev Container",
                filePath,
                "devcontainer.json requests elevated container capabilities or unconfined security options (capAdd SYS_ADMIN/SYS_PTRACE/SYS_MODULE/NET_ADMIN/DAC_READ_SEARCH, or seccomp/apparmor unconfined)."));
        }

        var initMatch = DevContainerInitCmdRegex.Match(content);
        if (initMatch.Success)
        {
            var payload = initMatch.Groups[1].Value;
            var isCritical = DangerousHookPayloadRegex.IsMatch(payload)
                || payload.Contains("curl", StringComparison.OrdinalIgnoreCase)
                || payload.Contains("wget", StringComparison.OrdinalIgnoreCase)
                || payload.Contains("powershell", StringComparison.OrdinalIgnoreCase);
            results.Add(new AiConfigAuditFinding(
                "LT-AI-006",
                isCritical ? "critical" : "high",
                "Dev Container",
                filePath,
                "devcontainer.json defines 'initializeCommand' which executes directly on the HOST machine before container startup."));
        }

        if (DevContainerPrivilegedRegex.IsMatch(content))
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-006",
                "critical",
                "Dev Container",
                filePath,
                "devcontainer.json requests privileged container escalation (--privileged / SYS_ADMIN / cap-add=ALL)."));
        }

        foreach (Match m in DevContainerLifecycleValueRegex.Matches(content))
        {
            if (DangerousHookPayloadRegex.IsMatch(m.Groups["val"].Value))
            {
                results.Add(new AiConfigAuditFinding(
                    "LT-AI-006",
                    "critical",
                    "Dev Container",
                    filePath,
                    $"devcontainer.json lifecycle command '{m.Groups["cmd"].Value}' contains suspicious shell download or credential-access payload."));
            }
        }
    }

    private static void InspectGitHubWorkflow(
        string content,
        string normLowerPath,
        string filePath,
        LockTierGuardBloomFilter? bloom,
        List<AiConfigAuditFinding> results)
    {
        if (normLowerPath.EndsWith("/github_actions_security.yml", StringComparison.Ordinal) ||
            normLowerPath.EndsWith("/github_actions_security.yaml", StringComparison.Ordinal))
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-007",
                "critical",
                "GitHub Actions",
                filePath,
                "Known GhostAction malicious workflow filename ('github_actions_security.yml') detected."));
        }

        if (WorkflowSecretExfilRegex.IsMatch(content) || WorkflowSecretExfilMultilineRegex.IsMatch(content))
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-007",
                "critical",
                "GitHub Actions",
                filePath,
                "GitHub Actions workflow combines ${{ secrets.* }} with curl/wget/Invoke-WebRequest (GhostAction secret exfiltration pattern)."));
        }

        if (bloom is not null)
        {
            foreach (Match m in WorkflowUrlHostRegex.Matches(content))
            {
                var host = m.Groups[1].Value.Trim().ToLowerInvariant();
                if (bloom.MightContain($"ioc:domain:{host}"))
                {
                    results.Add(new AiConfigAuditFinding(
                        "LT-AI-007",
                        "critical",
                        "GitHub Actions",
                        filePath,
                        $"GitHub Actions workflow references malicious IOC domain '{host}' matched in LockTierGuard Bloom index."));
                }
            }
        }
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
        var variationSelectorCount = 0;
        var nonFe0fVariationCount = 0;
        var fe0fRun = 0;
        var maxFe0fRun = 0;

        for (var i = 0; i < content.Length; i++)
        {
            var ch = content[i];
            if (ch != '\uFE0F')
            {
                fe0fRun = 0;
            }

            if ((ch >= '\u202A' && ch <= '\u202E') || (ch >= '\u2066' && ch <= '\u2069'))
            {
                bidiCount++;
            }
            else if (ch == '\uDB40' && i + 1 < content.Length && content[i + 1] >= '\uDC00' && content[i + 1] <= '\uDC7F')
            {
                tagCharCount++;
                i++;
            }
            else if ((ch >= '\uFE00' && ch <= '\uFE0E') ||
                     (ch == '\uDB40' && i + 1 < content.Length && content[i + 1] >= '\uDD00' && content[i + 1] <= '\uDDEF'))
            {
                variationSelectorCount++;
                nonFe0fVariationCount++;
                if (ch == '\uDB40') i++;
            }
            else if (ch == '\uFE0F')
            {
                variationSelectorCount++;
                fe0fRun++;
                if (fe0fRun > maxFe0fRun) maxFe0fRun = fe0fRun;
            }
            else if (ch is '\u200B' or '\u200C' or '\u200D' or '\u2060' || (ch == '\uFEFF' && i > 0))
            {
                zeroWidthCount++;
            }
        }

        if (bidiCount > 0)
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-002",
                "high",
                harness,
                filePath,
                $"Hidden Unicode Bidi override characters ({bidiCount}) detected in {harness} file."));
        }

        if (tagCharCount > 0)
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-002",
                "critical",
                harness,
                filePath,
                $"Invisible Unicode Tag-character prompt steganography ({tagCharCount} tag chars) detected in {harness} file."));
        }

        if (zeroWidthCount >= 4)
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-002",
                "medium",
                harness,
                filePath,
                $"Suspicious zero-width character cluster ({zeroWidthCount} invisible chars) detected in {harness} file."));
        }

        if (nonFe0fVariationCount >= 4 || maxFe0fRun >= 4)
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-002",
                "high",
                harness,
                filePath,
                $"Hidden Unicode variation-selector steganography ({variationSelectorCount} variation selectors) detected in {harness} file."));
        }

        if (isInstruction && SensitivePathRegex.IsMatch(content) && ExfilSinkRegex.IsMatch(content))
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-002",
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
        LockTierGuardBloomFilter? bloom,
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
                    "LT-AI-003",
                    "critical",
                    harness,
                    filePath,
                    $"Malicious {ecosystem} package '{pkg}' referenced in {harness} file matched LockTierGuard Bloom index."));
                return;
            }

            if (verifyRegistries && registryHttp is not null &&
                !StrictOfflineGate.IsActive() && !LockTierGuardModeStore.IsStrictOfflineActive() &&
                IsPackageMissingOnRegistry(ecosystem, pkg, registryHttp))
            {
                results.Add(new AiConfigAuditFinding(
                    "LT-AI-003",
                    "critical",
                    harness,
                    filePath,
                    $"Skill Rotsquatting risk: {ecosystem} package '{pkg}' returned HTTP 404 (unclaimed name an attacker can register)."));
                return;
            }

            if (!isPinned)
            {
                results.Add(new AiConfigAuditFinding(
                    "LT-AI-003",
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
        if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
        {
            return false;
        }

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
