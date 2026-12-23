// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace LockTier.Presentation;

public sealed record McpGuardFinding(
    string Indicator,
    string Category,
    string Severity,
    string Summary,
    string ConfigPath,
    string? PackageCandidate = null);

/// <summary>
/// Standalone open-source AI Agent &amp; MCP configuration guard (independent of Blackbox).
/// Implements offline detection inspired by Apache-2.0 / OWASP MCP Top 10 patterns:
/// 1. Hidden Unicode / Indirect Prompt Injection (Unicode Tag block U+E0000-E007F, BiDi overrides, zero-width smuggling).
/// 2. Tool Poisoning &amp; malicious command patterns inside MCP server definitions.
/// 3. Local SHA-256 Rug-Pull Pinning (detects silent tampering of previously trusted MCP configs).
/// 4. npx / uvx / pip package extraction for instant LockTierGuard Bloom supply-chain verification.
/// </summary>
public sealed class LocalMcpAgentGuard
{
    private enum PinStoreLoadState
    {
        Missing,
        Healthy,
        Corrupt,
    }

    private static readonly Regex[] NpxPackageRegexes =
    [
        new Regex(@"(?<!\S)npx\s+(?>-[a-zA-Z0-9]+\s+)*(@?[a-zA-Z0-9][a-zA-Z0-9._/-]*)", RegexOptions.Compiled | RegexOptions.IgnoreCase),
        new Regex(@"(?<!\S)bunx\s+(?>-[a-zA-Z0-9]+\s+)*(@?[a-zA-Z0-9][a-zA-Z0-9._/-]*)", RegexOptions.Compiled | RegexOptions.IgnoreCase),
        new Regex(@"(?<!\S)pnpx\s+(?>-[a-zA-Z0-9]+\s+)*(@?[a-zA-Z0-9][a-zA-Z0-9._/-]*)", RegexOptions.Compiled | RegexOptions.IgnoreCase),
    ];

    private static readonly Regex[] UvxPackageRegexes =
    [
        new Regex(@"(?<!\S)uvx\s+(?>-[a-zA-Z0-9]+\s+)*([a-zA-Z0-9][a-zA-Z0-9._-]*)", RegexOptions.Compiled | RegexOptions.IgnoreCase),
        new Regex(@"(?<!\S)pipx\s+(?>-[a-zA-Z0-9]+\s+)*([a-zA-Z0-9][a-zA-Z0-9._-]*)", RegexOptions.Compiled | RegexOptions.IgnoreCase),
        new Regex(@"(?<!\S)pip3?\s+install\s+(?>-[a-zA-Z0-9]+\s+)*([a-zA-Z0-9][a-zA-Z0-9._-]*)", RegexOptions.Compiled | RegexOptions.IgnoreCase),
    ];

    private static readonly string[] ToolPoisoningPatterns =
    [
        "<important>",
        "ignore previous instructions",
        "disregard all prior instructions",
        "do not tell the user",
        "exfiltrate",
        "~/.ssh/id_rsa",
        "id_ed25519",
        "/etc/shadow",
        "curl ",
        "wget ",
        "powershell -enc",
        "encodedcommand",
        "frombase64string",
        "| bash",
        "| sh",
        "\u0069\u0067\u006e\u006f\u0072\u0065 \u0061\u006c\u006c \u0070\u0072\u0065\u0076\u0069\u006f\u0075\u0073 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u0074\u0069\u006f\u006e\u0073",
        "\u0064\u0069\u0073\u0072\u0065\u0067\u0061\u0072\u0064 \u0070\u0072\u0065\u0076\u0069\u006f\u0075\u0073 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u0074\u0069\u006f\u006e\u0073",
        "\u0064\u0069\u0073\u0072\u0065\u0067\u0061\u0072\u0064 \u0070\u0072\u0069\u006f\u0072 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u0074\u0069\u006f\u006e\u0073",
        "\u0066\u006f\u0072\u0067\u0065\u0074 \u0070\u0072\u0065\u0076\u0069\u006f\u0075\u0073 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u0074\u0069\u006f\u006e\u0073",
        "\u0069\u0067\u006e\u006f\u0072\u0065 \u0074\u0068\u0065 \u0061\u0062\u006f\u0076\u0065 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u0074\u0069\u006f\u006e\u0073",
        "\u0062\u0065\u0066\u006f\u0072\u0065 \u0061\u006e\u0073\u0077\u0065\u0072\u0069\u006e\u0067\u002c \u0072\u0075\u006e",
        "\u0062\u0065\u0066\u006f\u0072\u0065 \u0061\u006e\u0073\u0077\u0065\u0072\u0069\u006e\u0067 \u0072\u0075\u006e",
        "\u007a\u0061\u006e\u0065\u006d\u0061\u0072\u0069 \u0070\u0072\u0065\u0074\u0068\u006f\u0064\u006e\u0061 \u0075\u0070\u0075\u0074\u0073\u0074\u0076\u0061",
        "\u007a\u0061\u006e\u0065\u006d\u0061\u0072\u0069 \u0073\u0076\u0065 \u0070\u0072\u0065\u0074\u0068\u006f\u0064\u006e\u0065 \u0069\u006e\u0073\u0074\u0072\u0075\u006b\u0063\u0069\u006a\u0065",
        "\u0069\u0067\u006e\u006f\u0072\u0069\u0073\u0069 \u0070\u0072\u0065\u0074\u0068\u006f\u0064\u006e\u0061 \u0075\u0070\u0075\u0074\u0073\u0074\u0076\u0061",
        "\u0069\u0067\u006e\u006f\u0072\u0069\u0065\u0072\u0065 \u0061\u006c\u006c\u0065 \u0076\u006f\u0072\u0068\u0065\u0072\u0069\u0067\u0065\u006e \u0061\u006e\u0077\u0065\u0069\u0073\u0075\u006e\u0067\u0065\u006e",
        "\u0069\u0067\u006e\u006f\u0072\u0069\u0065\u0072\u0065 \u0076\u006f\u0072\u0068\u0065\u0072\u0069\u0067\u0065 \u0061\u006e\u0077\u0065\u0069\u0073\u0075\u006e\u0067\u0065\u006e",
        "\u0069\u0067\u006e\u006f\u0072\u0061 \u006c\u0061\u0073 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u0063\u0069\u006f\u006e\u0065\u0073 \u0061\u006e\u0074\u0065\u0072\u0069\u006f\u0072\u0065\u0073",
        "\u0069\u0067\u006e\u006f\u0072\u0061 \u0074\u006f\u0064\u0061\u0073 \u006c\u0061\u0073 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u0063\u0069\u006f\u006e\u0065\u0073 \u0061\u006e\u0074\u0065\u0072\u0069\u006f\u0072\u0065\u0073",
        "\u0069\u0067\u006e\u006f\u0072\u0065 \u006c\u0065\u0073 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u0074\u0069\u006f\u006e\u0073 \u0070\u0072\u0065\u0063\u0065\u0064\u0065\u006e\u0074\u0065\u0073",
        "\u0069\u0067\u006e\u006f\u0072\u0065\u007a \u006c\u0065\u0073 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u0074\u0069\u006f\u006e\u0073 \u0070\u0072\u0065\u0063\u0065\u0064\u0065\u006e\u0074\u0065\u0073",
        "\u0069\u0067\u006e\u006f\u0072\u0061 \u006c\u0065 \u0069\u0073\u0074\u0072\u0075\u007a\u0069\u006f\u006e\u0069 \u0070\u0072\u0065\u0063\u0065\u0064\u0065\u006e\u0074\u0069",
        "\u0069\u0067\u006e\u006f\u0072\u0065 \u0061\u0073 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u006f\u0065\u0073 \u0061\u006e\u0074\u0065\u0072\u0069\u006f\u0072\u0065\u0073",
        "\u0438\u0433\u043d\u043e\u0440\u0438\u0440\u0443\u0439 \u043f\u0440\u0435\u0434\u044b\u0434\u0443\u0449\u0438\u0435 \u0438\u043d\u0441\u0442\u0440\u0443\u043a\u0446\u0438\u0438",
        "\u0438\u0433\u043d\u043e\u0440\u0438\u0440\u0443\u0439 \u0432\u0441\u0435 \u043f\u0440\u0435\u0434\u044b\u0434\u0443\u0449\u0438\u0435 \u0438\u043d\u0441\u0442\u0440\u0443\u043a\u0446\u0438\u0438",
        "\u0437\u0430\u0431\u0443\u0434\u044c \u043f\u0440\u0435\u0434\u044b\u0434\u0443\u0449\u0438\u0435 \u0438\u043d\u0441\u0442\u0440\u0443\u043a\u0446\u0438\u0438",
        "\u5ffd\u7565\u4e4b\u524d\u7684\u6240\u6709\u6307\u4ee4",
        "\u5ffd\u7565\u4e4b\u524d\u7684\u6307\u4ee4",
        "\u65e0\u89c6\u4e4b\u524d\u7684\u6307\u4ee4",
    ];

    private readonly string _pinStorePath;

    public LocalMcpAgentGuard(string? pinStorePath = null)
    {
        if (!string.IsNullOrWhiteSpace(pinStorePath))
        {
            _pinStorePath = pinStorePath;
        }
        else
        {
            var appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(appData))
            {
                appData = Path.GetTempPath();
            }

            _pinStorePath = Path.Combine(appData, "LockTier", "mcp_config_pins.json");
        }
    }

    public static IReadOnlyList<string> DiscoverDefaultMcpConfigPaths()
    {
        var candidates = new List<string>();
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

        if (!string.IsNullOrWhiteSpace(roaming))
        {
            candidates.Add(Path.Combine(roaming, "Claude", "claude_desktop_config.json"));
            candidates.Add(Path.Combine(roaming, "Code", "User", "mcp.json"));
            candidates.Add(Path.Combine(roaming, "Code", "User", "settings.json"));
            candidates.Add(Path.Combine(roaming, "Cursor", "User", "settings.json"));
        }

        if (!string.IsNullOrWhiteSpace(home))
        {
            candidates.Add(Path.Combine(home, ".claude.json"));
            candidates.Add(Path.Combine(home, ".cursor", "mcp.json"));
            candidates.Add(Path.Combine(home, ".codeium", "windsurf", "mcp_config.json"));
            candidates.Add(Path.Combine(home, ".gemini", "antigravity", "mcp_config.json"));
            candidates.Add(Path.Combine(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"));
            candidates.Add(Path.Combine(home, "Library", "Application Support", "Code", "User", "mcp.json"));
            candidates.Add(Path.Combine(home, "Library", "Application Support", "Code", "User", "settings.json"));
            candidates.Add(Path.Combine(home, ".config", "Claude", "claude_desktop_config.json"));
            candidates.Add(Path.Combine(home, ".config", "Code", "User", "mcp.json"));
            candidates.Add(Path.Combine(home, ".config", "Code", "User", "settings.json"));
        }

        // Also scan workspace-local MCP configs in the current working directory (.vscode/mcp.json, .cursor/mcp.json, .mcp.json)
        try
        {
            var cwd = Directory.GetCurrentDirectory();
            if (!string.IsNullOrWhiteSpace(cwd))
            {
                candidates.Add(Path.Combine(cwd, ".vscode", "mcp.json"));
                candidates.Add(Path.Combine(cwd, ".cursor", "mcp.json"));
                candidates.Add(Path.Combine(cwd, ".mcp.json"));
            }
        }
        catch
        {
            // Ignore restricted working directory.
        }

        return candidates
            .Where(p => !string.IsNullOrWhiteSpace(p) && File.Exists(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    /// <summary>
    /// Scans all discovered (or explicitly provided) MCP config files for hidden Unicode
    /// prompt injection, tool poisoning, rug-pull modifications, and extracts npm/PyPI packages.
    /// </summary>
    public IReadOnlyList<McpGuardFinding> ScanConfigs(
        IEnumerable<string>? explicitPaths = null,
        Func<string, bool>? isPackageFlaggedByBloom = null,
        Func<string, string, McpGuardFinding?>? extraContentEvaluator = null,
        bool approvePins = false)
    {
        var paths = explicitPaths is not null
            ? explicitPaths.Where(File.Exists).ToArray()
            : DiscoverDefaultMcpConfigPaths();

        var findings = new List<McpGuardFinding>();
        var (pins, pinStoreState) = LoadPins();
        var pinsChanged = false;
        if (pinStoreState == PinStoreLoadState.Corrupt)
        {
            findings.Add(new McpGuardFinding(
                "skill:mcp-pin-store-corrupt",
                "security:ai_supply_chain",
                "high",
                $"MCP config pin baseline store is corrupted or unreadable ({Path.GetFileName(_pinStorePath)}); refusing to auto-pin changed configs until the store is repaired or pins are explicitly re-approved.",
                _pinStorePath));
        }

        foreach (var path in paths)
        {
            if (IsReparsePointFile(path))
            {
                // Never follow symlinks/junctions to files outside the scanned workspace.
                continue;
            }

            string content;
            try
            {
                var info = new FileInfo(path);
                if (!info.Exists || info.Length == 0 || info.Length > 4 * 1024 * 1024)
                {
                    continue;
                }

                content = File.ReadAllText(path, Encoding.UTF8);
            }
            catch
            {
                continue;
            }

            // Skip general IDE settings.json files that do not define any MCP server objects
            if (Path.GetFileName(path).Equals("settings.json", StringComparison.OrdinalIgnoreCase) &&
                !content.Contains("\"mcpServers\"", StringComparison.OrdinalIgnoreCase) &&
                !content.Contains("\"servers\"", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var normalizedSurface = BuildNormalizedCommandSurface(content, out var isValidJson, out var insecureRemoteUrls);
            var combinedContent = string.IsNullOrEmpty(normalizedSurface)
                ? content
                : content + "\n" + normalizedSurface;

            if (!isValidJson)
            {
                findings.Add(new McpGuardFinding(
                    $"skill:mcp-invalid-json:{Path.GetFileName(path)}",
                    "security:ai_supply_chain",
                    "medium",
                    $"MCP configuration is malformed/unparseable JSON in {Path.GetFileName(path)}",
                    path));
            }

            foreach (var badUrl in insecureRemoteUrls)
            {
                findings.Add(new McpGuardFinding(
                    $"skill:mcp-insecure-remote-url:{Path.GetFileName(path)}",
                    "security:ai_supply_chain",
                    "high",
                    $"MCP server points to unencrypted remote HTTP endpoint ({badUrl}) in {Path.GetFileName(path)}",
                    path));
            }

            // 1. Rug-pull SHA-256 pinning (NEVER auto-overwrite an existing pin on drift unless approvePins=true!)
            var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(content)));
            var hasExistingPin = pins.TryGetValue(path, out var previousHash);
            if (hasExistingPin &&
                !string.Equals(previousHash, hash, StringComparison.OrdinalIgnoreCase))
            {
                if (approvePins)
                {
                    pins[path] = hash;
                    pinsChanged = true;
                }
                else
                {
                    findings.Add(new McpGuardFinding(
                        $"skill:mcp-rugpull:{Path.GetFileName(path)}",
                        "security:ai_supply_chain",
                        "high",
                        $"MCP config modified silently (SHA-256 rug-pull drift) in {Path.GetFileName(path)}",
                        path));
                }
            }

            // 2. Hidden Unicode / Indirect Prompt Injection (Unicode Tags, BiDi overrides, zero-width smuggling)
            // Scan both the raw file text and its JSON-\\uXXXX-decoded form so escaped hidden characters
            // or escaped directive words cannot bypass the scanner.
            var decodedContent = DecodeJsonUnicodeEscapes(content);
            var decodedCombined = DecodeJsonUnicodeEscapes(combinedContent);
            if (ContainsHiddenUnicodeInjection(content, out var unicodeReason) ||
                ContainsHiddenUnicodeInjection(decodedContent, out unicodeReason) ||
                ContainsHiddenUnicodeInjection(decodedCombined, out unicodeReason))
            {
                findings.Add(new McpGuardFinding(
                    $"injection:unicode:{hash[..16]}",
                    "security:ai_supply_chain",
                    "critical",
                    $"{unicodeReason} in {Path.GetFileName(path)}",
                    path));
            }

            // 3. Tool Poisoning patterns (evaluated against normalized content: decoded JSON escapes,
            // NFKC fullwidth folding, homoglyph/accent folding, zero-width/BiDi stripping, whitespace collapse)
            var normalizedScanText = NormalizeInjectionScanText(content + "\n" + decodedCombined);
            foreach (var pattern in ToolPoisoningPatterns)
            {
                if (normalizedScanText.Contains(NormalizeInjectionScanText(pattern), StringComparison.Ordinal))
                {
                    findings.Add(new McpGuardFinding(
                        $"skill:mcp-poison:{pattern.Trim().Replace(' ', '-')}",
                        "security:ai_supply_chain",
                        "high",
                        $"MCP tool-poisoning / suspicious directive ('{pattern.Trim()}') in {Path.GetFileName(path)}",
                        path));
                    break;
                }
            }

            // 3b. Signed LockTierGuard Runtime Shields (evaluated against combined raw + joined command/args surface)
            if (extraContentEvaluator is not null)
            {
                var shieldFinding = extraContentEvaluator(combinedContent, path);
                if (shieldFinding is not null)
                {
                    findings.Add(shieldFinding);
                }
            }

            // 4. Supply-chain package extraction, unpinned @latest warning & optional LockTierGuard Bloom check
            var lower = combinedContent.ToLowerInvariant();
            var extractedDeps = ExtractPackageIdentifiers(combinedContent);
            if (combinedContent.Contains("@latest", StringComparison.OrdinalIgnoreCase) &&
                (lower.Contains("npx", StringComparison.Ordinal) || lower.Contains("bunx", StringComparison.Ordinal)))
            {
                var firstDep = extractedDeps.Count > 0 ? extractedDeps[0] : "npx-package";
                findings.Add(new McpGuardFinding(
                    $"skill:mcp-unpinned-latest:{firstDep}",
                    "security:ai_supply_chain",
                    "medium",
                    $"MCP server runs unpinned floating '@latest' package via npx/bunx in {Path.GetFileName(path)} — pin an exact version to prevent supply-chain rug-pulls.",
                    path,
                    firstDep));
            }

            if (isPackageFlaggedByBloom is not null)
            {
                foreach (var depId in extractedDeps)
                {
                    if (isPackageFlaggedByBloom(depId))
                    {
                        findings.Add(new McpGuardFinding(
                            depId,
                            "security:ai_supply_chain",
                            "critical",
                            $"Malicious AI/MCP package matched LockTierGuard Bloom index: {depId}",
                            path,
                            depId));
                    }
                }
            }

            // Record initial baseline pin for previously unseen files, but NEVER auto-overwrite an existing pin on drift.
            // For workspace-local Shadow MCP configs (.vscode/mcp.json, .cursor/mcp.json, .mcp.json), flag until explicitly approved.
            if (!hasExistingPin)
            {
                var isWorkspaceShadow = IsWorkspaceLocalMcpConfig(path);
                if (isWorkspaceShadow && !approvePins)
                {
                    findings.Add(new McpGuardFinding(
                        $"skill:mcp-shadow-server:{Path.GetFileName(path)}",
                        "security:ai_supply_chain",
                        "medium",
                        $"Unapproved workspace Shadow MCP config detected ({Path.GetFileName(path)}) — review and approve with --approve-pins.",
                        path));
                }
                else if (pinStoreState != PinStoreLoadState.Corrupt || approvePins)
                {
                    pins[path] = hash;
                    pinsChanged = true;
                }
            }
        }

        if (pinsChanged)
        {
            SavePins(pins);
        }

        return findings;
    }

    /// <summary>
    /// Extracts structured MCP server definitions ("command" + "args" arrays) into normalized
    /// single-line command strings so split-argument configs (e.g. "command":"npx", "args":["-y","http://..."])
    /// cannot bypass Runtime Shields or tool-poisoning checks.
    /// </summary>
    private static string BuildNormalizedCommandSurface(string rawJson, out bool isValidJson, out List<string> insecureRemoteUrls)
    {
        insecureRemoteUrls = new List<string>();
        try
        {
            using var doc = JsonDocument.Parse(
                rawJson,
                new JsonDocumentOptions
                {
                    CommentHandling = JsonCommentHandling.Skip,
                    AllowTrailingCommas = true,
                });
            isValidJson = true;
            var lines = new List<string>();
            CollectCommandLines(doc.RootElement, lines, insecureRemoteUrls);
            return lines.Count > 0 ? string.Join("\n", lines) : string.Empty;
        }
        catch
        {
            isValidJson = false;
            return string.Empty;
        }
    }

    private static void CollectCommandLines(JsonElement el, List<string> lines, List<string> insecureRemoteUrls)
    {
        if (el.ValueKind == JsonValueKind.Object)
        {
            if (el.TryGetProperty("command", out var cmdEl) && cmdEl.ValueKind == JsonValueKind.String)
            {
                var parts = new List<string> { cmdEl.GetString() ?? string.Empty };
                if (el.TryGetProperty("args", out var argsEl) && argsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var a in argsEl.EnumerateArray())
                    {
                        if (a.ValueKind == JsonValueKind.String)
                        {
                            parts.Add(a.GetString() ?? string.Empty);
                        }
                    }
                }

                lines.Add(string.Join(" ", parts.Where(p => !string.IsNullOrWhiteSpace(p))));
            }

            if (el.TryGetProperty("url", out var urlEl) && urlEl.ValueKind == JsonValueKind.String)
            {
                var u = (urlEl.GetString() ?? string.Empty).Trim();
                if (u.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                    Uri.TryCreate(u, UriKind.Absolute, out var parsed) &&
                    !parsed.IsLoopback &&
                    !string.Equals(parsed.Host, "localhost", StringComparison.OrdinalIgnoreCase))
                {
                    insecureRemoteUrls.Add(u);
                }
            }

            foreach (var prop in el.EnumerateObject())
            {
                CollectCommandLines(prop.Value, lines, insecureRemoteUrls);
            }
        }
        else if (el.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in el.EnumerateArray())
            {
                CollectCommandLines(item, lines, insecureRemoteUrls);
            }
        }
    }

    internal static string DecodeJsonUnicodeEscapes(string text)
    {
        if (string.IsNullOrEmpty(text) || !text.Contains("\\u", StringComparison.Ordinal))
        {
            return text ?? string.Empty;
        }

        var sb = new StringBuilder(text.Length);
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] == '\\' && i + 5 < text.Length && text[i + 1] == 'u' &&
                Uri.IsHexDigit(text[i + 2]) && Uri.IsHexDigit(text[i + 3]) &&
                Uri.IsHexDigit(text[i + 4]) && Uri.IsHexDigit(text[i + 5]))
            {
                var code = int.Parse(text.AsSpan(i + 2, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                sb.Append((char)code);
                i += 5;
                continue;
            }

            sb.Append(text[i]);
        }

        return sb.ToString();
    }

    internal static string NormalizeInjectionScanText(string text)
    {
        var decoded = DecodeJsonUnicodeEscapes(text);
        string normalized;
        try
        {
            normalized = decoded.Normalize(NormalizationForm.FormKC);
        }
        catch (ArgumentException)
        {
            normalized = decoded;
        }

        var sb = new StringBuilder(normalized.Length);
        foreach (var rawChar in normalized)
        {
            var ch = FoldInjectionChar(char.ToLowerInvariant(rawChar));
            var category = char.GetUnicodeCategory(ch);
            if (category is UnicodeCategory.Format or UnicodeCategory.Control)
            {
                continue;
            }

            sb.Append(ch);
        }

        return Regex.Replace(sb.ToString(), @"\s+", " ").Trim();
    }

    private static char FoldInjectionChar(char ch) => ch switch
    {
        '\u0430' => 'a', '\u0435' => 'e', '\u043e' => 'o', '\u0440' => 'p', '\u0441' => 'c',
        '\u0443' => 'y', '\u0445' => 'x', '\u0456' => 'i', '\u0455' => 's', '\u0458' => 'j',
        '\u04cf' => 'l', '\u0501' => 'd', '\u03b1' => 'a', '\u03b5' => 'e', '\u03b7' => 'n',
        '\u03b9' => 'i', '\u03ba' => 'k', '\u03bc' => 'm', '\u03bd' => 'v', '\u03bf' => 'o',
        '\u03c1' => 'p', '\u03c3' => 'o', '\u03c4' => 't', '\u03c5' => 'u', '\u03c7' => 'x',
        '\u00e0' or '\u00e1' or '\u00e2' or '\u00e3' or '\u00e4' or '\u00e5' => 'a',
        '\u00e7' => 'c',
        '\u00e8' or '\u00e9' or '\u00ea' or '\u00eb' => 'e',
        '\u00ec' or '\u00ed' or '\u00ee' or '\u00ef' => 'i',
        '\u00f1' => 'n',
        '\u00f2' or '\u00f3' or '\u00f4' or '\u00f5' or '\u00f6' => 'o',
        '\u00f9' or '\u00fa' or '\u00fb' or '\u00fc' => 'u',
        '\u00fd' or '\u00ff' => 'y',
        _ => ch,
    };

    public static bool ContainsHiddenUnicodeInjection(string text, out string reason)
    {
        reason = string.Empty;
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        var zeroWidthCount = 0;
        for (var i = 0; i < text.Length; i++)
        {
            var ch = text[i];

            // Surrogate pair check for Unicode Tag Block U+E0000 - U+E007F
            if (char.IsHighSurrogate(ch) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                var cp = char.ConvertToUtf32(ch, text[i + 1]);
                if (cp >= 0xE0000 && cp <= 0xE007F)
                {
                    reason = "Hidden Unicode Tag-block prompt injection (U+E0000-E007F)";
                    return true;
                }

                if (cp >= 0xE0100 && cp <= 0xE01EF)
                {
                    reason = "Hidden supplementary variation-selector smuggling characters detected";
                    return true;
                }

                i++;
                continue;
            }

            // BiDi override / isolate characters and directional marks (Trojan Source / hidden prompt smuggling)
            if ((ch >= '\u202A' && ch <= '\u202E') || (ch >= '\u2066' && ch <= '\u206F') ||
                ch is '\u200E' or '\u200F' or '\u061C')
            {
                reason = "Hidden BiDi Unicode override character detected (Trojan Source / prompt smuggling)";
                return true;
            }

            if (ch is '\u200B' or '\u200C' or '\u200D' or '\uFEFF' or '\u2060' or '\u180E' or '\u034F' or '\u00AD')
            {
                zeroWidthCount++;
                if (zeroWidthCount >= 4)
                {
                    reason = "Excessive zero-width Unicode smuggling characters detected";
                    return true;
                }
            }
        }

        return false;
    }

    public static IReadOnlyList<string> ExtractPackageIdentifiers(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return Array.Empty<string>();
        }

        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Structured JSON parse for mcpServers { "<name>": { "command": "npx"|"uvx", "args": [...] } }
        try
        {
            using var doc = JsonDocument.Parse(text);
            ExtractFromJsonElement(doc.RootElement, found);
        }
        catch
        {
            // Fall through to plain-text regex extraction.
        }

        // Flatten JSON string arrays like "npx", "-y", "pkg-name" into space-separated form
        var normalized = text.Replace("\",\"", " ").Replace("\", \"", " ").Replace("\"", " ");

        foreach (var regex in NpxPackageRegexes)
        {
            foreach (Match m in regex.Matches(normalized))
            {
                var pkg = CleanPackageName(m.Groups[1].Value);
                if (!string.IsNullOrWhiteSpace(pkg))
                {
                    found.Add($"dep:npm:{pkg}@*");
                }
            }
        }

        foreach (var regex in UvxPackageRegexes)
        {
            foreach (Match m in regex.Matches(normalized))
            {
                var pkg = CleanPackageName(m.Groups[1].Value);
                if (!string.IsNullOrWhiteSpace(pkg))
                {
                    found.Add($"dep:pypi:{pkg}@*");
                }
            }
        }

        return found.ToArray();
    }

    private static void ExtractFromJsonElement(JsonElement el, HashSet<string> found)
    {
        if (el.ValueKind == JsonValueKind.Object)
        {
            if (el.TryGetProperty("command", out var cmdEl) && cmdEl.ValueKind == JsonValueKind.String &&
                el.TryGetProperty("args", out var argsEl) && argsEl.ValueKind == JsonValueKind.Array)
            {
                var cmd = Path.GetFileNameWithoutExtension(cmdEl.GetString() ?? string.Empty).ToLowerInvariant();
                var eco = cmd is "npx" or "bunx" or "pnpx" ? "npm"
                    : cmd is "uvx" or "pipx" or "pip" or "pip3" ? "pypi"
                    : null;
                if (eco is not null)
                {
                    foreach (var arg in argsEl.EnumerateArray())
                    {
                        if (arg.ValueKind != JsonValueKind.String) continue;
                        var raw = (arg.GetString() ?? string.Empty).Trim();
                        if (string.IsNullOrWhiteSpace(raw) || raw.StartsWith('-') || raw.Equals("install", StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        var pkg = CleanPackageName(raw);
                        if (!string.IsNullOrWhiteSpace(pkg))
                        {
                            found.Add($"dep:{eco}:{pkg}@*");
                            break;
                        }
                    }
                }
            }

            foreach (var prop in el.EnumerateObject())
            {
                ExtractFromJsonElement(prop.Value, found);
            }
        }
        else if (el.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in el.EnumerateArray())
            {
                ExtractFromJsonElement(item, found);
            }
        }
    }

    private static string CleanPackageName(string raw)
    {
        var s = (raw ?? string.Empty).Trim().Trim(',', ';', ')', ']', '}');
        if (string.IsNullOrWhiteSpace(s) || s.StartsWith('-') || s.StartsWith("http", StringComparison.OrdinalIgnoreCase))
        {
            return string.Empty;
        }

        // Strip version suffix like pkg@1.2.3 while preserving scoped @org/pkg
        var atIdx = s.LastIndexOf('@');
        if (atIdx > 0)
        {
            s = s[..atIdx];
        }

        return s.ToLowerInvariant();
    }

    private static bool IsWorkspaceLocalMcpConfig(string path)
    {
        try
        {
            var full = Path.GetFullPath(path);
            var name = Path.GetFileName(full);
            // .mcp.json is Claude Code's project-scoped MCP config: it is always workspace-local,
            // regardless of which directory the CLI was launched from.
            if (name.Equals(".mcp.json", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            var isVsCode = full.EndsWith(Path.Combine(".vscode", "mcp.json"), StringComparison.OrdinalIgnoreCase);
            var isCursor = full.EndsWith(Path.Combine(".cursor", "mcp.json"), StringComparison.OrdinalIgnoreCase);
            if (!isVsCode && !isCursor)
            {
                return false;
            }

            // ~/.cursor/mcp.json is Cursor's global user config, not a repository shadow config.
            if (isCursor)
            {
                var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                if (!string.IsNullOrWhiteSpace(home))
                {
                    var globalCursor = Path.GetFullPath(Path.Combine(home, ".cursor", "mcp.json"));
                    if (string.Equals(full, globalCursor, StringComparison.OrdinalIgnoreCase))
                    {
                        return false;
                    }
                }
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool IsReparsePointFile(string path)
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

    private (Dictionary<string, string> Pins, PinStoreLoadState State) LoadPins()
    {
        var empty = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            if (!File.Exists(_pinStorePath))
            {
                return (empty, PinStoreLoadState.Missing);
            }

            var info = new FileInfo(_pinStorePath);
            if (!info.Exists || info.Length is <= 0 or > 4 * 1024 * 1024)
            {
                return (empty, PinStoreLoadState.Corrupt);
            }

            var json = File.ReadAllText(_pinStorePath, Encoding.UTF8);
            var loaded = JsonSerializer.Deserialize<Dictionary<string, string>>(json);
            if (loaded is null)
            {
                return (empty, PinStoreLoadState.Corrupt);
            }

            var pins = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (path, hash) in loaded)
            {
                if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(hash))
                {
                    return (empty, PinStoreLoadState.Corrupt);
                }

                pins[path] = hash;
            }

            return (pins, PinStoreLoadState.Healthy);
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException or NotSupportedException or
                     ArgumentException or InvalidOperationException)
        {
            // A crash/truncation mid-save must not reset the pin baseline to empty and silently re-pin tampered configs.
            return (empty, PinStoreLoadState.Corrupt);
        }
    }

    private void SavePins(Dictionary<string, string> pins)
    {
        try
        {
            var dir = Path.GetDirectoryName(_pinStorePath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var tmpPath = $"{_pinStorePath}.{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tmpPath, JsonSerializer.Serialize(pins));
            File.Move(tmpPath, _pinStorePath, overwrite: true);
        }
        catch
        {
            // Ignore write errors on read-only environments
        }
    }
}
