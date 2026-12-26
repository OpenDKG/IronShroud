// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LockTier.Contracts.Neural;
using LockTier.Contracts.Threat;
using LockTier.Core;
using LockTier.Presentation;

namespace LockTier.Cli;

internal static class Program
{
    private static readonly JsonSerializerOptions PrettyJson = new() { WriteIndented = true };

    public static async Task<int> Main(string[] args)
    {
        if (args.Length == 0 ||
            args[0] is "-h" or "--help" or "help")
        {
            PrintUsage();
            return 0;
        }

        var cmd = args[0].Trim().ToLowerInvariant();
        var rest = args.Skip(1).ToArray();

        return cmd switch
        {
            "version" or "--version" or "-v" => PrintVersion(),
            "scan-secrets" => RunScanSecrets(rest),
            "breach-check" => await RunBreachCheckAsync(rest),
            "check" => await RunCheckIndicatorAsync(rest),
            "scan-mcp" => await RunScanMcpAsync(rest),
            "scan-org" => RunScanOrg(rest),
            "scan-extensions" => await RunScanExtensionsAsync(rest),
            "policy-check" => RunPolicyCheck(rest),
            "clipboard-check" => RunClipboardCheck(rest),
            "vault" => RunVaultCommand(rest),
            "harden" => RunHardenAudit(rest),
            "neural" => await RunNeuralCommandAsync(rest),
            "total-scan" => RunTotalScanCommand(rest),
            "gateway" => await RunGatewayAsync(rest),
            "mcp-wrap" => await RunMcpWrapAsync(rest),
            "license-info" => RunLicenseInfo(rest),
            "remove-hooks" => RunRemoveHooks(),
            _ => UnknownCommand(args[0]),
        };
    }

    private static int PrintVersion()
    {
        var ver = typeof(Program).Assembly.GetName().Version?.ToString(3) ?? "1.0.6";
        Console.WriteLine($"locktier {ver} (cross-platform CLI & AI Security Gateway)");
        return 0;
    }

    private static int RunRemoveHooks()
    {
        try
        {
            new CodexProtection().Remove();
            new ClaudeProtection().Remove();
            new AntigravityProtection().Remove();
            new CursorProtection().Remove();
            new CopilotProtection().Remove();
            new GeminiProtection().Remove();
            new WindsurfProtection().Remove();
            new ClineProtection().Remove();
            new ZCodeProtection().Remove();
            new DeepSeekProtection().Remove();
            _ = new OptionalModuleUninstaller().RemoveManagedOpenCodePlugin();
            Console.WriteLine("Removed LockTier-managed AI agent guard hooks (existing user hooks preserved).");
            return 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Could not remove some LockTier agent hooks: {ex.Message}");
            return 1;
        }
    }

    private static void PrintUsage()
    {
        var ver = typeof(Program).Assembly.GetName().Version?.ToString(3) ?? "1.0.6";
        Console.WriteLine($$"""
            LockTier CLI v{{ver}} — Cross-Platform Security CLI, Local DLP & AI Security Gateway
            https://opendkg.org/locktier/ | https://github.com/OpenDKG/LockTier

            Usage:
              locktier <command> [options]

            Commands:
              scan-secrets <dir> [--json]       Audit a local repo/folder for exposed API keys, private keys, and tokens
              breach-check [--secret <val>]     Anonymous HIBP k-anonymity check (sends ONLY 5-char SHA-1 prefix; reads stdin if omitted)
              check <indicator> [--relay <url>] Check a domain, IP, SHA-256 hash, or package against LockTierGuard + heuristics
              scan-mcp [<dir|file>] [--json]    Audit local AI/MCP configs or a specific workspace folder/file (Claude, Cursor, Windsurf, VS Code)
              scan-org <dir> [--json|--format md] Shadow AI, MCP, Git/DevContainer/Workflow & Workstation Scanner (LT-AI-001..008; --local-audit, --verify-registries)
              scan-extensions [--json]          Audit installed browser (12 browsers) & IDE (VS Code/Cursor/Windsurf) extensions
              policy-check [opts] [--json]      Evaluate an AI agent tool call (--tool, --cmd, --path, --content) via native Policy Engine
              clipboard-check [--text <v>]      Layer 10: Inspect clipboard (or --text) for ClickFix lures, crypto-clippers & exposed secrets
              vault <set|list|delete> [opts]    Layer 11: Manage encrypted Agent Secret Vault placeholders (lt_vault_<alias>) for Zero-Knowledge Gateway
              harden [--apply <id>] [--json]    Layer 12: Cross-platform OS security posture score & safe 1-click hardening with rollback
              neural <status|verify|sync|enable|disable> [--json]
                                                Layer 13: Manage local CPU ONNX LockTier Neural AI, verify ECDSA P-256 bundle & sync models
              total-scan [--json]               Unified local audit: OS hardening, browser/IDE extensions, MCP configs, Neural AI & profile
              gateway --upstream <url> [opts]   Run LockTier AI Security Gateway (HTTP reverse proxy for Azure AI / OpenAI / Anthropic)
              mcp-wrap --server <id> -- <cmd>   Fail-closed stdio MCP wrapper with SHA-256 schema pinning, PreToolUse guard & signed action receipts
              license-info [--license <key>]    Verify an offline ECDSA-signed LockTier Enterprise license key (or LOCKTIER_LICENSE_KEY env)
              version                           Print CLI version

            Gateway options:
              --upstream <url>                  Upstream AI API base URL (e.g. https://<resource>.openai.azure.com)
              --listen <url>                    Local listen prefix (default: http://127.0.0.1:8787/)
              --allow-remote                    Explicitly allow binding --listen to a non-loopback interface (requires --auth-token)
              --auth-token <token>              Bearer/header token required on gateway requests (or set LOCKTIER_GATEWAY_TOKEN env var)
              --mode <block|audit>              Enforcement mode (default: block)
              --redact                          Automatically mask/redact leaked secrets in outbound prompts instead of blocking
              --relay <url>                     LockTierGuard relay URL (default: https://guard.opendkg.org)
              --license <key>                   Enterprise offline ECDSA license key (or set LOCKTIER_LICENSE_KEY env var)
              --pii-dlp                         [Enterprise] Enable PII/GDPR/HIPAA DLP (Luhn payment cards, IBAN, SSN, emails)
              --dlp-rules <path.json>           [Enterprise] Load custom organization DLP regex rules from JSON policy file
              --siem-webhook <url>              [Enterprise] Stream secret-free JSON security events to Microsoft Sentinel / Splunk / Datadog

            Exit codes:
              0 = Clean / OK
              1 = Usage or runtime error
              2 = Security finding / threat detected (CI/CD gate)
            """);
    }

    private static int UnknownCommand(string raw)
    {
        Console.Error.WriteLine($"Unknown command: '{raw}'. Run 'locktier --help' for usage.");
        return 1;
    }

    private static int RunPolicyCheck(string[] args)
    {
        var jsonOut = args.Any(a => a is "--json" or "-j");
        string tool = "shell";
        string? cmdLine = null;
        string? targetPath = null;
        string? content = null;

        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--tool" && i + 1 < args.Length) tool = args[++i];
            else if (args[i] == "--cmd" && i + 1 < args.Length) cmdLine = args[++i];
            else if (args[i] == "--path" && i + 1 < args.Length) targetPath = args[++i];
            else if (args[i] == "--content" && i + 1 < args.Length) content = args[++i];
        }

        if (string.IsNullOrWhiteSpace(cmdLine) &&
            string.IsNullOrWhiteSpace(targetPath) &&
            string.IsNullOrWhiteSpace(content))
        {
            Console.Error.WriteLine("Usage: locktier policy-check --tool <shell|read|write> [--cmd <cmd>] [--path <path>] [--content <text>] [--json]");
            return 1;
        }

        var result = AgentPolicyEngine.Evaluate(new AgentToolCallRequest(
            ToolName: tool,
            CommandLine: cmdLine,
            TargetPath: targetPath,
            Content: content));

        if (jsonOut)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                decision = result.Decision.ToString().ToLowerInvariant(),
                ruleId = result.RuleId,
                reason = result.Reason,
            }, PrettyJson));
        }
        else
        {
            Console.WriteLine($"[{result.Decision.ToString().ToUpperInvariant()}] {result.RuleId} — {result.Reason}");
        }

        return result.Decision == AgentPolicyDecision.Block ? 2 : 0;
    }

    private static int RunClipboardCheck(string[] args)
    {
        var jsonOut = args.Any(a => a is "--json" or "-j");
        var clearOnBlock = args.Any(a => string.Equals(a, "--clear", StringComparison.OrdinalIgnoreCase));
        string? text = null;
        string? prevText = null;
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--text" && i + 1 < args.Length) text = args[++i];
            else if (args[i] == "--prev" && i + 1 < args.Length) prevText = args[++i];
        }

        var fromOsClipboard = text is null;
        if (text is null)
        {
            text = Console.IsInputRedirected
                ? Console.In.ReadToEnd()
                : ClipboardClickFixGuard.TryReadOsClipboardText();
        }

        var result = ClipboardClickFixGuard.Inspect(text, prevText, prevText is not null ? TimeSpan.FromSeconds(1) : null);
        var cleared = false;
        if (clearOnBlock && fromOsClipboard && result.Verdict == ClipboardVerdict.Block)
        {
            cleared = ClipboardClickFixGuard.TryClearOsClipboard();
        }

        if (jsonOut)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                verdict = result.Verdict.ToString().ToLowerInvariant(),
                category = result.Category,
                rule_id = result.RuleId,
                summary = result.Summary,
                should_auto_clear = result.ShouldAutoClear,
                recommended_clear_seconds = result.RecommendedClearSeconds,
                detected_address_type = result.DetectedAddressType,
                cleared,
            }, PrettyJson));
        }
        else
        {
            Console.WriteLine($"[{result.Verdict.ToString().ToUpperInvariant()}] ({result.RuleId}) {result.Summary}");
            if (result.ShouldAutoClear)
            {
                Console.WriteLine(cleared
                    ? "  Action: OS clipboard cleared."
                    : result.RecommendedClearSeconds > 0
                        ? $"  Advice: Auto-clear clipboard within {result.RecommendedClearSeconds}s."
                        : "  Advice: Clear clipboard immediately (or pass --clear).");
            }
        }

        return result.Verdict == ClipboardVerdict.Block ? 2 : 0;
    }

    private static int RunVaultCommand(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help")
        {
            Console.WriteLine("""
                Usage:
                  locktier vault set <alias> [--value <secret>] [--host <allowed-host>] [--vault-dir <dir>]
                  locktier vault list [--json] [--vault-dir <dir>]
                  locktier vault delete <alias> [--vault-dir <dir>]

                Tip: Omit --value to pipe the secret safely via stdin (keeps secrets out of shell history).
                Use placeholder `lt_vault_<alias>` in your AI agent headers/prompts; `locktier gateway` swaps it at the HTTPS boundary.
                """);
            return 0;
        }

        var sub = args[0].Trim().ToLowerInvariant();
        var rest = args.Skip(1).ToArray();
        var jsonOut = rest.Any(a => a is "--json" or "-j");
        string? vaultDir = null;
        string? secretValue = null;
        string? allowedHost = null;
        string? alias = null;

        for (var i = 0; i < rest.Length; i++)
        {
            if (rest[i] == "--vault-dir" && i + 1 < rest.Length) vaultDir = rest[++i];
            else if (rest[i] == "--value" && i + 1 < rest.Length) secretValue = rest[++i];
            else if (rest[i] == "--host" && i + 1 < rest.Length) allowedHost = rest[++i];
            else if (!rest[i].StartsWith('-') && alias is null) alias = rest[i];
        }

        var vault = new AgentSecretVault(vaultDir);
        try
        {
            switch (sub)
            {
                case "set":
                    if (string.IsNullOrWhiteSpace(alias))
                    {
                        Console.Error.WriteLine("Usage: locktier vault set <alias> [--value <secret>] [--host <allowed-host>]");
                        return 1;
                    }
                    if (string.IsNullOrWhiteSpace(secretValue) && Console.IsInputRedirected)
                    {
                        secretValue = Console.In.ReadToEnd().TrimEnd('\r', '\n');
                    }
                    if (string.IsNullOrWhiteSpace(secretValue))
                    {
                        Console.Error.WriteLine("Provide --value <secret> or pipe the secret via stdin.");
                        return 1;
                    }
                    var meta = vault.SetSecret(alias, secretValue, allowedHost);
                    if (jsonOut)
                    {
                        Console.WriteLine(JsonSerializer.Serialize(meta, PrettyJson));
                    }
                    else
                    {
                        var hostNote = string.IsNullOrWhiteSpace(meta.AllowedHost) ? "any upstream host" : $"host={meta.AllowedHost}";
                        Console.WriteLine($"[VAULT SAVED] alias={meta.Alias} placeholder={meta.Placeholder} preview={meta.MaskedPreview} ({hostNote})");
                    }
                    return 0;

                case "list":
                    var items = vault.ListSecrets();
                    if (jsonOut)
                    {
                        Console.WriteLine(JsonSerializer.Serialize(new { count = items.Count, secrets = items }, PrettyJson));
                    }
                    else if (items.Count == 0)
                    {
                        Console.WriteLine("Agent Secret Vault is empty. Add a secret with: locktier vault set <alias>");
                    }
                    else
                    {
                        Console.WriteLine($"Agent Secret Vault ({items.Count} secret(s)):");
                        foreach (var item in items)
                        {
                            var hostNote = string.IsNullOrWhiteSpace(item.AllowedHost) ? "*" : item.AllowedHost;
                            Console.WriteLine($"  - {item.Placeholder,-26} {item.MaskedPreview,-10} host={hostNote}");
                        }
                    }
                    return 0;

                case "delete" or "rm" or "remove":
                    if (string.IsNullOrWhiteSpace(alias))
                    {
                        Console.Error.WriteLine("Usage: locktier vault delete <alias>");
                        return 1;
                    }
                    var deleted = vault.DeleteSecret(alias);
                    Console.WriteLine(deleted ? $"[VAULT DELETED] {alias}" : $"[VAULT NOT FOUND] {alias}");
                    return deleted ? 0 : 1;

                default:
                    Console.Error.WriteLine($"Unknown vault subcommand: '{sub}'. Use set, list, or delete.");
                    return 1;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[VAULT ERROR] {ex.Message}");
            return 1;
        }
    }

    private static int RunHardenAudit(string[] args)
    {
        var jsonOut = args.Any(a => a is "--json" or "-j");
        string? applyId = null;
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--apply" && i + 1 < args.Length)
            {
                applyId = args[++i];
            }
        }

        if (!string.IsNullOrWhiteSpace(applyId))
        {
            var rem = OsHardeningAuditor.ApplySafeRemediation(applyId);
            if (jsonOut)
            {
                Console.WriteLine(JsonSerializer.Serialize(rem, PrettyJson));
            }
            else
            {
                Console.WriteLine($"[{(rem.Applied ? "APPLIED" : "FAILED")}] {rem.CheckId}: {rem.Message}");
                if (!string.IsNullOrWhiteSpace(rem.RollbackCommand))
                {
                    Console.WriteLine($"  Rollback: {rem.RollbackCommand}");
                }
            }
            return rem.Applied ? 0 : 1;
        }

        var summary = OsHardeningAuditor.RunAuditWithScore();
        if (jsonOut)
        {
            Console.WriteLine(JsonSerializer.Serialize(summary, PrettyJson));
        }
        else
        {
            Console.WriteLine($"LockTier OS Security Posture Audit (Score: {summary.ScorePercent}% · {summary.PassedCount}/{summary.TotalCount} passed):");
            foreach (var item in summary.Checks)
            {
                Console.WriteLine($"  [{item.Status,-4}] {item.Title} ({item.Id}): {item.Detail}");
                if (!string.Equals(item.Status, "PASS", StringComparison.OrdinalIgnoreCase))
                {
                    Console.WriteLine($"         Fix: {item.Remediation}");
                }
            }
        }

        return summary.WarningCount > 0 ? 2 : 0;
    }

    private static int RunScanSecrets(string[] args)
    {
        var jsonMode = args.Contains("--json", StringComparer.OrdinalIgnoreCase);
        var folder = args.FirstOrDefault(a => !a.StartsWith('-'));
        if (string.IsNullOrWhiteSpace(folder))
        {
            folder = Directory.GetCurrentDirectory();
        }

        if (!Directory.Exists(folder) && !File.Exists(folder))
        {
            Console.Error.WriteLine($"Path not found: {folder}");
            return 1;
        }

        var findings = LocalDataProtectionGuard.ScanDirectoryForSecrets(folder);
        var skippedLarge = LocalDataProtectionGuard.LastSkippedLargeFiles;
        if (jsonMode)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                folder = Path.GetFullPath(folder),
                findings_count = findings.Count,
                skipped_large_files = skippedLarge,
                findings,
            }, PrettyJson));
            return findings.Count > 0 ? 2 : 0;
        }

        if (findings.Count == 0)
        {
            var skipNote = skippedLarge > 0 ? $" (warning: {skippedLarge} file(s) > 20 MiB skipped)" : string.Empty;
            Console.WriteLine($"[CLEAN] No exposed API keys, private keys, or credential tokens found in '{folder}'{skipNote}.");
            return 0;
        }

        Console.WriteLine($"[FOUND {findings.Count}] Exposed secret(s) detected in '{folder}':");
        if (skippedLarge > 0)
        {
            Console.WriteLine($"  [WARN] {skippedLarge} file(s) > 20 MiB exceeded scan limit and were skipped.");
        }
        foreach (var f in findings)
        {
            Console.WriteLine($"  - [{f.Severity.ToUpperInvariant()}] {f.SecretType} ({f.MaskedPreview}) in {f.Location}");
        }

        return 2;
    }

    private static async Task<int> RunBreachCheckAsync(string[] args)
    {
        var secret = GetOptionValue(args, "--secret");
        if (string.IsNullOrEmpty(secret))
        {
            if (!Console.IsInputRedirected)
            {
                Console.Error.Write("Enter password/token (input will not be saved): ");
            }
            secret = await Console.In.ReadLineAsync() ?? string.Empty;
        }

        using var http = CreateHttpClient();
        var result = await LocalDataProtectionGuard.CheckPasswordExposureAsync(http, secret.Trim());
        var prefix = result.IsExposed ? "[EXPOSED]" : (result.Checked ? "[OK]" : "[ERROR]");
        Console.WriteLine($"{prefix} {result.Message}");
        return result.IsExposed ? 2 : (result.Checked ? 0 : 1);
    }

    private static async Task<int> RunCheckIndicatorAsync(string[] args)
    {
        var relay = GetOptionValue(args, "--relay") ?? LockTierGuardModeStore.DefaultRelayBaseUrl;
        var indicator = args.FirstOrDefault(a => !a.StartsWith('-'));
        if (string.IsNullOrWhiteSpace(indicator))
        {
            Console.Error.WriteLine("Usage: locktier check <domain|ip|sha256|dep:...>");
            return 1;
        }

        var trimmed = indicator.Trim();
        if (string.IsNullOrWhiteSpace(trimmed) ||
            trimmed.Length > 512 ||
            trimmed.Any(char.IsWhiteSpace) ||
            trimmed == "." ||
            trimmed.Any(c => c is '!' or '?' or '<' or '>' or '"' or '\'' or ';' or '|' or '`'))
        {
            Console.Error.WriteLine($"[ERROR] Invalid indicator format: '{trimmed}'. Expected a domain, IP, 64-char SHA-256, package name, or canonical prefix (ioc:/dep:/skill:/ext:).");
            return 1;
        }

        string canonical;
        if (trimmed.Contains(':', StringComparison.Ordinal))
        {
            canonical = trimmed;
        }
        else if (trimmed.Length == 64 && trimmed.All(Uri.IsHexDigit))
        {
            // Check 64-char hex SHA-256 BEFORE IPAddress.TryParse (so all-zero/hex strings are never misclassified as IP)
            canonical = $"ioc:hash:{trimmed.ToLowerInvariant()}";
        }
        else if (System.Net.IPAddress.TryParse(trimmed, out _))
        {
            canonical = $"ioc:ip:{trimmed}";
        }
        else if (trimmed.Contains('.', StringComparison.Ordinal) && !trimmed.StartsWith('.') && !trimmed.EndsWith('.'))
        {
            canonical = $"ioc:domain:{trimmed.ToLowerInvariant()}";
        }
        else if (System.Text.RegularExpressions.Regex.IsMatch(trimmed, @"^@?[A-Za-z0-9][A-Za-z0-9._/@-]{0,127}$"))
        {
            canonical = $"dep:npm:{trimmed.ToLowerInvariant()}";
        }
        else
        {
            Console.Error.WriteLine($"[ERROR] Invalid indicator format: '{trimmed}'.");
            return 1;
        }

        // Normalize ioc:sha256:<hex> to LockTierGuard canonical ioc:hash:<hex>
        if (canonical.StartsWith("ioc:sha256:", StringComparison.OrdinalIgnoreCase))
        {
            canonical = "ioc:hash:" + canonical["ioc:sha256:".Length..].ToLowerInvariant();
        }

        // Built-in deterministic EICAR starter-feed test signature check (works 100% offline)
        if (canonical.Equals($"ioc:hash:{DownloadsThreatWatcher.EicarTestSha256}", StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine($"[BLOCK] {canonical} matched built-in EICAR anti-malware test signature (security:malware, tier=starter-feed)");
            return 2;
        }

        var heuristic = LocalThreatHeuristics.EvaluateIndicator(trimmed);
        if (heuristic is not null)
        {
            Console.WriteLine($"[FLAGGED] Local Heuristic: {heuristic.Reason} ({heuristic.PolicyCategory})");
            return 2;
        }

        if (LockTierGuardModeStore.IsStrictOfflineActive())
        {
            Console.WriteLine($"[OFFLINE] Strict Offline Mode is active — LockTierGuard relay lookup for {canonical} was not sent.");
            return 1;
        }

        using var http = CreateHttpClient();
        try
        {
            var url = $"{relay.TrimEnd('/')}/v1/check?indicator={Uri.EscapeDataString(canonical)}";
            using var resp = await http.GetAsync(url);
            if (!resp.IsSuccessStatusCode)
            {
                Console.Error.WriteLine($"LockTierGuard relay returned HTTP {(int)resp.StatusCode}.");
                return 1;
            }

            var body = await resp.Content.ReadAsStringAsync();
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("verdict", out var v) || v.ValueKind != JsonValueKind.String)
            {
                Console.Error.WriteLine("[ERROR] Invalid LockTierGuard relay response (missing 'verdict' field).");
                return 1;
            }
            var verdict = v.GetString() ?? "unknown";
            if (!string.Equals(verdict, "unknown", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(verdict, "clean", StringComparison.OrdinalIgnoreCase))
            {
                var cat = root.TryGetProperty("policy_category", out var c) ? c.GetString() : "unknown";
                var tier = root.TryGetProperty("tier", out var t) ? t.GetString() : "relay";
                Console.WriteLine($"[{verdict.ToUpperInvariant()}] {canonical} matched LockTierGuard ({cat}, tier={tier})");
                return 2;
            }

            Console.WriteLine($"[CLEAN] {canonical} — no active LockTierGuard or local heuristic match.");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"LockTierGuard check failed: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> RunScanMcpAsync(string[] args)
    {
        var jsonMode = args.Contains("--json", StringComparer.OrdinalIgnoreCase);
        var approvePins = args.Contains("--approve-pins", StringComparer.OrdinalIgnoreCase);
        var relay = GetOptionValue(args, "--relay") ?? LockTierGuardModeStore.DefaultRelayBaseUrl;

        // K26: Honor optional positional <dir|file> argument so `locktier scan-mcp <workspace>` actually scans
        // that workspace's .mcp.json / .cursor/mcp.json / .vscode/mcp.json instead of silently returning CLEAN.
        string? targetPath = null;
        for (var i = 0; i < args.Length; i++)
        {
            var a = args[i];
            if (string.Equals(a, "--relay", StringComparison.OrdinalIgnoreCase))
            {
                i++; // skip option value
                continue;
            }

            if (!a.StartsWith('-'))
            {
                targetPath = a;
                break;
            }
        }

        List<string>? explicitPaths = null;
        if (!string.IsNullOrWhiteSpace(targetPath))
        {
            if (File.Exists(targetPath))
            {
                explicitPaths = [Path.GetFullPath(targetPath)];
            }
            else if (Directory.Exists(targetPath))
            {
                var fullDir = Path.GetFullPath(targetPath);
                explicitPaths = new List<string>();
                foreach (var rel in new[]
                {
                    ".mcp.json",
                    "mcp.json",
                    "claude_desktop_config.json",
                    Path.Combine(".cursor", "mcp.json"),
                    Path.Combine(".vscode", "mcp.json"),
                })
                {
                    var candidate = Path.Combine(fullDir, rel);
                    if (File.Exists(candidate))
                    {
                        explicitPaths.Add(candidate);
                    }
                }
            }
            else
            {
                Console.Error.WriteLine($"[ERROR] Path not found: {targetPath}");
                return 1;
            }
        }

        var strictOffline = LockTierGuardModeStore.IsStrictOfflineActive();
        using var http = CreateHttpClient();
        var shields = strictOffline
            ? new RuntimeShieldsCatalog()
            : await LoadSignedShieldsAsync(http, relay);
        var guard = new LocalMcpAgentGuard();
        var findings = guard.ScanConfigs(explicitPaths: explicitPaths, extraContentEvaluator: (content, configPath) =>
        {
            var fileName = Path.GetFileName(configPath);
            var m = shields.EvaluateMcpContent(content, fileName);
            if (m is not null)
            {
                return new McpGuardFinding(m.Indicator, m.PolicyCategory, m.Confidence >= 0.95 ? "critical" : "high", m.Reason, configPath);
            }

            var dlp = LocalDataProtectionGuard.ScanText(content, fileName);
            if (dlp.Count > 0)
            {
                return new McpGuardFinding(
                    $"dlp:mcp-secret:{dlp[0].SecretType.ToLowerInvariant().Replace(' ', '-')}",
                    "security:spyware",
                    dlp[0].Severity,
                    $"Data Protection (DLP): {dlp[0].Summary}",
                    configPath);
            }

            return null;
        }, approvePins: approvePins);

        if (jsonMode)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                active_shields = shields.ActiveCount,
                findings_count = findings.Count,
                findings,
            }, PrettyJson));
            return findings.Count > 0 ? 2 : 0;
        }

        if (findings.Count == 0)
        {
            Console.WriteLine($"[CLEAN] Local MCP configs clean (verified with {shields.ActiveCount} signed Runtime Shields + DLP).");
            return 0;
        }

        Console.WriteLine($"[FOUND {findings.Count}] Local MCP / AI config issue(s):");
        foreach (var f in findings)
        {
            Console.WriteLine($"  - [{f.Severity.ToUpperInvariant()}] {f.Indicator} :: {f.Summary} ({f.ConfigPath})");
        }

        return 2;
    }

    private static async Task<int> RunScanExtensionsAsync(string[] args)
    {
        var jsonMode = args.Contains("--json", StringComparer.OrdinalIgnoreCase);
        var relay = GetOptionValue(args, "--relay") ?? LockTierGuardModeStore.DefaultRelayBaseUrl;

        var strictOffline = LockTierGuardModeStore.IsStrictOfflineActive();
        using var http = CreateHttpClient();
        var shields = strictOffline
            ? new RuntimeShieldsCatalog()
            : await LoadSignedShieldsAsync(http, relay);
        LockTierGuardBloomFilter? bloom = strictOffline
            ? null
            : await LoadVerifiedBloomAsync(http, relay);
        var guard = new LocalExtensionGuard();
        // Match strictly against cryptographically signed Runtime Shields (0% Bloom false-positive rate)
        var findings = guard.ScanInstalledExtensions(
            shields.GetMaliciousBrowserExtensionIds(),
            shields.GetMaliciousIdeExtensionMarkers(),
            isFlaggedByBloom: null);

        if (jsonMode)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                active_shields = shields.ActiveCount,
                bloom_indicators = bloom?.Count ?? 0UL,
                scanned_profiles = guard.LastScannedProfilesCount,
                scanned_extensions = guard.LastScannedExtensionsCount,
                findings_count = findings.Count,
                findings,
            }, PrettyJson));
            return findings.Count > 0 ? 2 : 0;
        }

        if (findings.Count == 0)
        {
            Console.WriteLine($"[CLEAN] Scanned {guard.LastScannedExtensionsCount} extension(s) across {guard.LastScannedProfilesCount} browser/IDE profile(s) — 0 threats ({shields.ActiveCount} signed shields).");
            return 0;
        }

        Console.WriteLine($"[FOUND {findings.Count}] Malicious browser/IDE extension(s) detected:");
        foreach (var f in findings)
        {
            Console.WriteLine($"  - [{f.Severity.ToUpperInvariant()}] {f.Indicator} :: {f.Summary} ({f.ExtensionPath})");
        }

        return 2;
    }

    private static int RunLicenseInfo(string[] args)
    {
        string? explicitKey = null;
        var hasExplicitFlag = false;
        for (var i = 0; i < args.Length; i++)
        {
            if (string.Equals(args[i], "--license", StringComparison.OrdinalIgnoreCase))
            {
                hasExplicitFlag = true;
                if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                {
                    Console.Error.WriteLine("[ERROR] --license requires a non-empty license key value.");
                    return 1;
                }
                explicitKey = args[++i];
            }
            else
            {
                Console.Error.WriteLine($"[ERROR] Unknown option for license-info: '{args[i]}'. Usage: locktier license-info [--license <key>]");
                return 1;
            }
        }

        var envKey = Environment.GetEnvironmentVariable("LOCKTIER_LICENSE_KEY");
        var machinePath = LockTierLicenseVerifier.DefaultMachineLicensePath();
        var userPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "LockTier",
            "license.key");
        var keySuppliedFromAnySource =
            hasExplicitFlag ||
            !string.IsNullOrWhiteSpace(envKey) ||
            File.Exists(machinePath) ||
            File.Exists(userPath);

        var info = LockTierLicenseVerifier.LoadFromMachineOrEnvironment(explicitKey);
        Console.WriteLine(info.IsValid ? $"[VALID] {info.StatusMessage}" : $"[COMMUNITY] {info.StatusMessage}");
        if (info.IsValid)
        {
            if (!string.IsNullOrWhiteSpace(info.LicenseId))
            {
                Console.WriteLine($"  License ID: {info.LicenseId}");
            }
            Console.WriteLine($"  Features:   {string.Join(", ", info.Features)}");
            var managedPolicy = EnterpriseManagedPolicy.Load(info);
            Console.WriteLine($"  MDM Policy: policy_loaded={managedPolicy.IsEnforced.ToString().ToLowerInvariant()} — {managedPolicy.StatusMessage}");
        }

        // K123: Consistent exit codes across all sources: no key -> Community exit 0;
        // any supplied key (CLI, env, or machine/user file) that fails verification -> exit 1.
        if (!info.IsValid && keySuppliedFromAnySource)
        {
            return 1;
        }

        return 0;
    }

    private static async Task<int> RunGatewayAsync(string[] args)
    {
        var upstreamRaw = GetOptionValue(args, "--upstream");
        if (string.IsNullOrWhiteSpace(upstreamRaw) || !Uri.TryCreate(upstreamRaw, UriKind.Absolute, out var upstreamUri))
        {
            Console.Error.WriteLine("Usage: locktier gateway --upstream https://<your-ai-endpoint> [--listen http://127.0.0.1:8787/] [--mode block|audit] [--redact]");
            return 1;
        }

        var listen = GetOptionValue(args, "--listen") ?? "http://127.0.0.1:8787/";
        if (!Uri.TryCreate(listen, UriKind.Absolute, out var listenUri) ||
            (listenUri.Scheme != Uri.UriSchemeHttp && listenUri.Scheme != Uri.UriSchemeHttps) ||
            !listen.EndsWith('/'))
        {
            Console.Error.WriteLine($"[ERROR] Invalid --listen prefix '{listen}'. Expected an absolute http:// or https:// URL ending with '/' (e.g. http://127.0.0.1:8787/).");
            return 1;
        }

        var allowRemote = args.Contains("--allow-remote", StringComparer.OrdinalIgnoreCase);
        var authToken = GetOptionValue(args, "--auth-token") ?? Environment.GetEnvironmentVariable("LOCKTIER_GATEWAY_TOKEN");
        var isLoopbackListen = listenUri.IsLoopback ||
                               string.Equals(listenUri.Host, "127.0.0.1", StringComparison.Ordinal) ||
                               string.Equals(listenUri.Host, "localhost", StringComparison.OrdinalIgnoreCase);
        if (!isLoopbackListen)
        {
            if (!allowRemote)
            {
                Console.Error.WriteLine($"[ERROR] Refusing to bind gateway to non-loopback address '{listen}' without --allow-remote (H9).");
                return 1;
            }

            if (string.IsNullOrWhiteSpace(authToken))
            {
                Console.Error.WriteLine("[ERROR] Non-loopback gateway bind (--allow-remote) requires --auth-token <token> or LOCKTIER_GATEWAY_TOKEN.");
                return 1;
            }

            Console.Error.WriteLine($"[LockTier Gateway] [WARN] Remote bind enabled on {listen} with mandatory bearer token authentication.");
        }

        var mode = (GetOptionValue(args, "--mode") ?? "block").Trim().ToLowerInvariant();
        if (mode is not ("block" or "audit"))
        {
            Console.Error.WriteLine($"[ERROR] Invalid --mode '{mode}'. Allowed values: block, audit.");
            return 1;
        }
        var redact = args.Contains("--redact", StringComparer.OrdinalIgnoreCase);
        var relay = GetOptionValue(args, "--relay") ?? LockTierGuardModeStore.DefaultRelayBaseUrl;

        var rawLicense = GetOptionValue(args, "--license");
        var license = LockTierLicenseVerifier.LoadFromMachineOrEnvironment(rawLicense);
        Console.Error.WriteLine($"[LockTier License] {license.StatusMessage}");

        var managedPolicyPath = EnterpriseManagedPolicy.DefaultPolicyPath();
        var managedPolicy = EnterpriseManagedPolicy.Load(license);
        Console.Error.WriteLine($"[LockTier Enterprise] policy_loaded={managedPolicy.IsEnforced.ToString().ToLowerInvariant()} ({managedPolicy.StatusMessage})");
        if (!managedPolicy.IsEnforced && File.Exists(managedPolicyPath))
        {
            // K122: Fail-closed when a machine-wide managed-policy.json is deployed on disk but could not be enforced.
            Console.Error.WriteLine($"[ERROR] Managed policy file '{managedPolicyPath}' is present on disk but could not be enforced: {managedPolicy.StatusMessage}");
            return 1;
        }
        if (managedPolicy.IsEnforced)
        {
            if (managedPolicy.RequireGatewayAuth && string.IsNullOrWhiteSpace(authToken))
            {
                Console.Error.WriteLine("[ERROR] Enterprise managed policy requires --auth-token (or LOCKTIER_GATEWAY_TOKEN) on AI Gateway.");
                return 1;
            }
        }

        var adminConfig = EnterpriseAdminConfigStore.Load();
        if (managedPolicy.IsEnforced && !string.IsNullOrWhiteSpace(managedPolicy.AllowedRelayHost))
        {
            relay = $"https://{managedPolicy.AllowedRelayHost}";
            Console.Error.WriteLine($"[LockTier Enterprise] MDM pinned private Guard relay host -> {managedPolicy.AllowedRelayHost}");
        }

        var hasPiiFlag = args.Contains("--pii-dlp", StringComparer.OrdinalIgnoreCase);
        var wantOutboundPiiDlp = hasPiiFlag
            || (managedPolicy.IsEnforced && managedPolicy.ForceOutboundPiiDlp)
            || (license.HasFeature("pii-dlp") && adminConfig.EnforceOutboundDlp);
        var wantInboundPiiDlp = hasPiiFlag
            || (managedPolicy.IsEnforced && managedPolicy.ForceInboundPiiDlp)
            || (license.HasFeature("pii-dlp") && adminConfig.EnforceInboundDlp);
        var enableSemanticShield = adminConfig.EnforceSemanticShield;
        if ((wantOutboundPiiDlp || wantInboundPiiDlp) && !license.HasFeature("pii-dlp"))
        {
            Console.Error.WriteLine("[LockTier Enterprise] --pii-dlp requires a valid Pro/Team/Enterprise license key (LOCKTIER_LICENSE_KEY or license.key). Running in Community mode.");
        }

        var customRulesPath = GetOptionValue(args, "--dlp-rules");
        var customRulesList = new List<CustomDlpRule>();
        if (!string.IsNullOrWhiteSpace(customRulesPath))
        {
            if (license.HasFeature("custom-rules"))
            {
                var loaded = EnterpriseDlpEngine.LoadCustomRulesFromFile(customRulesPath, out var rulesError);
                if (!string.IsNullOrWhiteSpace(rulesError))
                {
                    // K126: Fail-closed on missing, malformed, invalid-regex, or >64 custom DLP rules.
                    Console.Error.WriteLine($"[ERROR] Failed to load --dlp-rules '{customRulesPath}': {rulesError}");
                    return 1;
                }
                customRulesList.AddRange(loaded);
                Console.Error.WriteLine($"[LockTier Enterprise] Loaded {loaded.Count} custom DLP rule(s) from '{customRulesPath}'.");
            }
            else
            {
                Console.Error.WriteLine("[LockTier Enterprise] --dlp-rules requires a valid Team/Enterprise license key (LOCKTIER_LICENSE_KEY or license.key). Ignoring custom rules.");
            }
        }
        else if (license.HasFeature("custom-rules"))
        {
            var defaultRulesPath = EnterpriseDlpPacks.DefaultDlpRulesPath();
            if (File.Exists(defaultRulesPath))
            {
                var loaded = EnterpriseDlpEngine.LoadCustomRulesFromFile(defaultRulesPath, out var rulesError);
                if (string.IsNullOrWhiteSpace(rulesError) && loaded.Count > 0)
                {
                    customRulesList.AddRange(loaded);
                    Console.Error.WriteLine($"[LockTier Enterprise] Auto-loaded {loaded.Count} custom DLP rule(s) from '{defaultRulesPath}'.");
                }
            }
        }

        if (license.HasFeature("custom-rules") && managedPolicy.IsEnforced && managedPolicy.ActiveDlpPacks.Count > 0)
        {
            var packJson = EnterpriseDlpPacks.BuildRulesJson(managedPolicy.ActiveDlpPacks);
            var mdmRules = EnterpriseDlpEngine.ParseCustomRulesJson(packJson, out var mdmRulesErr);
            if (string.IsNullOrWhiteSpace(mdmRulesErr) && mdmRules.Count > 0)
            {
                var existingNames = new HashSet<string>(customRulesList.Select(r => r.Name), StringComparer.OrdinalIgnoreCase);
                var added = 0;
                foreach (var r in mdmRules)
                {
                    if (customRulesList.Count < EnterpriseDlpEngine.MaxCustomRules && existingNames.Add(r.Name))
                    {
                        customRulesList.Add(r);
                        added++;
                    }
                }
                if (added > 0)
                {
                    Console.Error.WriteLine($"[LockTier Enterprise] Enforced {added} MDM ActiveDlpPacks rule(s) ({string.Join(", ", managedPolicy.ActiveDlpPacks)}).");
                }
            }
        }
        IReadOnlyList<CustomDlpRule> customRules = customRulesList;

        Uri? siemUri = null;
        var siemRaw = GetOptionValue(args, "--siem-webhook");
        if (!string.IsNullOrWhiteSpace(siemRaw))
        {
            if (license.HasSiemExportEntitlement && Uri.TryCreate(siemRaw, UriKind.Absolute, out var parsedSiem))
            {
                if (!EnterpriseAdminConfigStore.IsSafeSiemWebhookUri(parsedSiem))
                {
                    Console.Error.WriteLine("[ERROR] --siem-webhook must use HTTPS (or loopback for local collectors) and cannot target cloud metadata/link-local addresses. SIEM export disabled.");
                }
                else
                {
                    siemUri = parsedSiem;
                    Console.Error.WriteLine($"[LockTier Enterprise] SIEM webhook export active -> {siemUri.Host}");
                }
            }
            else if (!license.HasSiemExportEntitlement)
            {
                Console.Error.WriteLine("[LockTier Enterprise] --siem-webhook requires a valid Team/Enterprise license key (LOCKTIER_LICENSE_KEY or license.key). SIEM export disabled.");
            }
        }
        else
        {
            siemUri = EnterpriseAdminConfigStore.TryResolveSiemWebhookUri(license);
            if (siemUri is not null)
            {
                Console.Error.WriteLine($"[LockTier Enterprise] Auto-loaded SIEM webhook from enterprise-admin.json -> {siemUri.Host}");
            }
        }

        var strictOffline = LockTierGuardModeStore.IsStrictOfflineActive() || (managedPolicy.IsEnforced && managedPolicy.ForceStrictOffline);
        RuntimeShieldsCatalog shields;
        LockTierGuardBloomFilter? bloom = null;
        if (strictOffline)
        {
            shields = new RuntimeShieldsCatalog();
            Console.Error.WriteLine($"[LockTier Gateway] Strict Offline Mode active — zero outbound relay sync ({shields.ActiveCount} embedded ECDSA-signed shields + local DLP active).");
        }
        else
        {
            using var syncHttp = CreateHttpClient();
            Console.Error.WriteLine("[LockTier Gateway] Syncing signed Runtime Shields & LockTierGuard Bloom filter…");
            shields = await LoadSignedShieldsAsync(syncHttp, relay);
            bloom = await LoadVerifiedBloomAsync(syncHttp, relay);
            if (bloom is null || shields.ActiveCount == 0)
            {
                Console.Error.WriteLine(
                    $"[LockTier Gateway] [WARN] Offline/degraded sync: bloom={(bloom is null ? "offline" : "loaded")}, shields={shields.ActiveCount} ({shields.StatusSummary}). Local DLP remains active.");
            }
        }

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        var noVault = args.Any(a => string.Equals(a, "--no-vault", StringComparison.OrdinalIgnoreCase));
        var allowUnauthVault = args.Any(a => string.Equals(a, "--allow-unauthenticated-vault", StringComparison.OrdinalIgnoreCase));
        var secretVault = noVault ? null : new AgentSecretVault();
        if (secretVault is not null)
        {
            var vaultCount = secretVault.ListSecrets().Count;
            if (vaultCount > 0)
            {
                if (string.IsNullOrWhiteSpace(authToken) && !allowUnauthVault)
                {
                    authToken = "ltgw_" + Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));
                    Console.Error.WriteLine($"[LockTier Vault] Auto-generated mandatory Gateway auth token for Vault rehydration (send via X-LockTier-Gateway-Token or Authorization: Bearer; override with --auth-token or --allow-unauthenticated-vault): {authToken}");
                }
                Console.Error.WriteLine($"[LockTier Vault] Layer 11 Zero-Knowledge Proxy active ({vaultCount} encrypted placeholder(s) ready).");
            }
        }

        var noPaymentGuard = args.Any(a => string.Equals(a, "--no-payment-guard", StringComparison.OrdinalIgnoreCase));
        var paymentPolicyPath = GetOptionValue(args, "--payment-policy");
        AgentPaymentGuardEngine? paymentGuard = null;
        if (!noPaymentGuard)
        {
            paymentGuard = AgentPaymentGuardEngine.CreateFromStore(paymentPolicyPath, bloom: bloom);
            Console.Error.WriteLine($"[LockTier Payment Guard] Non-custodial x402/L402 guard: {paymentGuard.Policy.FormatSummary()}");
        }
        else
        {
            paymentGuard = new AgentPaymentGuardEngine(new AgentPaymentGuardPolicy { Enabled = false });
        }

        using var gateway = new LockTierGatewayEngine(
            upstreamUri,
            mode,
            redact,
            shields,
            bloom,
            license: license,
            enablePiiDlp: wantOutboundPiiDlp,
            customDlpRules: customRules,
            siemWebhookUri: siemUri,
            gatewayAuthToken: authToken,
            secretVault: secretVault,
            paymentGuard: paymentGuard,
            enableInboundPiiDlp: wantInboundPiiDlp,
            enableSemanticShield: enableSemanticShield);
        await gateway.RunHttpListenerAsync(listen, Console.Error, cts.Token);
        return 0;
    }

    private static async Task<RuntimeShieldsCatalog> LoadSignedShieldsAsync(HttpClient http, string relayBaseUrl)
    {
        var catalog = new RuntimeShieldsCatalog();
        await catalog.RefreshAsync(http, relayBaseUrl);
        return catalog;
    }

    private static async Task<LockTierGuardBloomFilter?> LoadVerifiedBloomAsync(HttpClient http, string relayBaseUrl)
    {
        try
        {
            var baseUrl = relayBaseUrl.TrimEnd('/');
            // The signed TUF manifest is mandatory: the unsigned index.json hash is never a
            // trust root for executable Bloom filter data (same rule as LockTierGuardRelayClient).
            using var trustResp = await http.GetAsync($"{baseUrl}/v1/trust/manifest.json");
            if (!trustResp.IsSuccessStatusCode)
            {
                return null;
            }

            var trustRaw = await trustResp.Content.ReadAsStringAsync();
            var trustVerifier = new LockTierGuardTrustVerifier();
            var trustRes = trustVerifier.VerifyManifestJson(trustRaw);
            if (!trustRes.IsValid || string.IsNullOrWhiteSpace(trustRes.BloomSha256))
            {
                return null;
            }

            using var binResp = await http.GetAsync($"{baseUrl}/v1/index/bloom.bin");
            if (!binResp.IsSuccessStatusCode) return null;
            var bytes = await binResp.Content.ReadAsByteArrayAsync();
            if (!LockTierGuardTrustVerifier.VerifyTargetSha256(bytes, trustRes.BloomSha256))
            {
                return null;
            }

            return LockTierGuardBloomFilter.FromBytes(bytes);
        }
        catch
        {
            return null;
        }
    }

    private static int RunScanOrg(string[] args)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var json = args.Any(a => string.Equals(a, "--json", StringComparison.OrdinalIgnoreCase));
        var format = GetOptionValue(args, "--format");
        var markdown = string.Equals(format, "md", StringComparison.OrdinalIgnoreCase)
            || string.Equals(format, "markdown", StringComparison.OrdinalIgnoreCase);
        var localAudit = args.Any(a => string.Equals(a, "--local-audit", StringComparison.OrdinalIgnoreCase));
        var verifyRegistries = args.Any(a => string.Equals(a, "--verify-registries", StringComparison.OrdinalIgnoreCase));
        var target = args.FirstOrDefault(a => !a.StartsWith('-'));
        if (string.IsNullOrWhiteSpace(target) || !Directory.Exists(target))
        {
            Console.Error.WriteLine("Usage: locktier scan-org <directory> [--json | --format md] [--local-audit] [--verify-registries]");
            return 1;
        }

        var root = Path.GetFullPath(target);
        var shadowConfigs = new List<string>();
        var agentAuditFindings = new List<AiConfigAuditFinding>();
        var skipDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { ".git", "node_modules", "bin", "obj", ".vs", ".venv", "venv", "dist", "build" };

        var strictOffline = LockTierGuardModeStore.IsStrictOfflineActive();
        var verifyRegistriesOnline = verifyRegistries && !strictOffline;
        using var registryHttp = verifyRegistriesOnline ? new HttpClient { Timeout = TimeSpan.FromSeconds(5) } : null;

        var queue = new Queue<string>();
        queue.Enqueue(root);
        var scannedFiles = 0;

        while (queue.Count > 0 && scannedFiles < 50_000)
        {
            var dir = queue.Dequeue();
            try
            {
                foreach (var sub in Directory.EnumerateDirectories(dir))
                {
                    var name = Path.GetFileName(sub);
                    if (skipDirs.Contains(name)) continue;
                    if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0) continue;
                    queue.Enqueue(sub);
                }

                foreach (var file in Directory.EnumerateFiles(dir))
                {
                    try
                    {
                        if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)
                        {
                            continue;
                        }
                    }
                    catch
                    {
                        continue;
                    }

                    scannedFiles++;
                    var fn = Path.GetFileName(file).ToLowerInvariant();
                    var norm = file.Replace('\\', '/').ToLowerInvariant();
                    if (fn is "mcp.json" or ".mcp.json" or "claude_desktop_config.json" or "cline_mcp_settings.json"
                        or "agents.yaml" or "agents.yml" or "crew.yaml" or "autogen.json"
                        or "opencode.json" or "opencode.jsonc"
                        || norm.Contains("/.cursor/mcp.json")
                        || norm.Contains("/.claude/settings.json")
                        || norm.Contains("/.codex/config.toml")
                        || norm.Contains("/.windsurf/mcp_config.json")
                        || norm.Contains("/.vscode/mcp.json"))
                    {
                        shadowConfigs.Add(file);
                    }

                    if (AiAgentConfigAuditScanner.IsAgentConfigFile(norm) ||
                        AiAgentConfigAuditScanner.IsAgentInstructionOrSkillFile(norm) ||
                        AiAgentConfigAuditScanner.IsDevContainerConfig(norm) ||
                        AiAgentConfigAuditScanner.IsGitHubWorkflowFile(norm))
                    {
                        agentAuditFindings.AddRange(AiAgentConfigAuditScanner.ScanFile(
                            file,
                            bloom: null,
                            verifyRegistries: verifyRegistriesOnline,
                            registryHttp: registryHttp));
                    }
                }
            }
            catch
            {
                // Skip unreadable directories safely.
            }
        }

        // LT-AI-005: Inspect root .git/config and detect nested bare Git repositories
        agentAuditFindings.AddRange(AiAgentConfigAuditScanner.ScanRepositoryGitConfigs(root));

        if (localAudit)
        {
            agentAuditFindings.AddRange(AiAgentConfigAuditScanner.ScanWorkstationHygiene());
        }

        var mcpGuard = new LocalMcpAgentGuard();
        var mcpFindings = shadowConfigs.Count > 0
            ? mcpGuard.ScanConfigs(explicitPaths: shadowConfigs)
            : Array.Empty<McpGuardFinding>();

        var secretFindings = LocalDataProtectionGuard.ScanDirectoryForSecrets(root);
        sw.Stop();

        var totalIssues = mcpFindings.Count + secretFindings.Count + agentAuditFindings.Count;
        var offlineNote = verifyRegistriesOnline
            ? $"Scanned in {sw.Elapsed.TotalSeconds:0.0}s · Opt-in npm/PyPI HEAD verification enabled"
            : verifyRegistries
                ? $"Scanned in {sw.Elapsed.TotalSeconds:0.0}s · Strict Offline Mode active — npm/PyPI registry verification skipped"
                : $"Scanned locally in {sw.Elapsed.TotalSeconds:0.0}s · 0 bytes uploaded";

        if (json)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                scanner = "locktier-scan-org",
                root,
                scannedFiles,
                elapsedSeconds = Math.Round(sw.Elapsed.TotalSeconds, 2),
                bytesUploaded = verifyRegistriesOnline ? (int?)null : 0,
                shadowAiConfigCount = shadowConfigs.Count,
                shadowAiConfigs = shadowConfigs,
                mcpFindingCount = mcpFindings.Count,
                mcpFindings,
                agentConfigFindingCount = agentAuditFindings.Count,
                agentConfigFindings = agentAuditFindings,
                secretFindingCount = secretFindings.Count,
                secretFindings,
            }, PrettyJson));
        }
        else if (markdown)
        {
            Console.WriteLine($"# LockTier AI & MCP Risk Check Report");
            Console.WriteLine();
            Console.WriteLine($"- **Target:** `{root}`");
            Console.WriteLine($"- **Files walked:** {scannedFiles}");
            Console.WriteLine($"- **AI / MCP configs:** {shadowConfigs.Count}");
            Console.WriteLine($"- **Total issues:** **{totalIssues}** ({agentAuditFindings.Count} AI hook/Unicode/rotsquatting, {mcpFindings.Count} MCP, {secretFindings.Count} exposed secrets)");
            Console.WriteLine();
            if (totalIssues > 0)
            {
                Console.WriteLine("| Rule | Severity | Target | Summary |");
                Console.WriteLine("|---|---|---|---|");
                foreach (var f in agentAuditFindings.Take(50))
                {
                    Console.WriteLine($"| `{f.RuleId}` | **{f.Severity.ToUpperInvariant()}** | `{f.FilePath}` | ({f.Harness}) {f.Summary} |");
                }
                foreach (var f in mcpFindings.Take(50))
                {
                    Console.WriteLine($"| `MCP` | **{f.Severity.ToUpperInvariant()}** | `{f.ConfigPath}` | {f.Indicator} — {f.Summary} |");
                }
                foreach (var f in secretFindings.Take(50))
                {
                    Console.WriteLine($"| `SECRET` | **{f.Severity.ToUpperInvariant()}** | `{f.Location}` | {f.SecretType} ({f.MaskedPreview}) |");
                }
                Console.WriteLine();
            }
            Console.WriteLine($"_{offlineNote}_");
        }
        else
        {
            Console.WriteLine($"LockTier Shadow AI & MCP Org Scan: {root}");
            Console.WriteLine($"  Files walked:             {scannedFiles}");
            Console.WriteLine($"  AI / MCP configs:         {shadowConfigs.Count}");
            Console.WriteLine($"  MCP security issues:      {mcpFindings.Count}");
            Console.WriteLine($"  AI hook/Unicode/pkg/host: {agentAuditFindings.Count}");
            Console.WriteLine($"  Exposed secrets:          {secretFindings.Count}");
            foreach (var cfg in shadowConfigs.Take(20))
            {
                Console.WriteLine($"  [AI CONFIG] {cfg}");
            }
            foreach (var f in mcpFindings.Take(20))
            {
                Console.WriteLine($"  [MCP {f.Severity.ToUpperInvariant()}] {f.Indicator} — {f.Summary} ({f.ConfigPath})");
            }
            foreach (var f in agentAuditFindings.Take(20))
            {
                Console.WriteLine($"  [{f.RuleId} {f.Severity.ToUpperInvariant()}] ({f.Harness}) {f.Summary} ({f.FilePath})");
            }
            foreach (var f in secretFindings.Take(20))
            {
                Console.WriteLine($"  [SECRET {f.Severity.ToUpperInvariant()}] {f.SecretType} ({f.MaskedPreview}) in {f.Location}");
            }
            Console.WriteLine($"  {offlineNote}");
        }

        return totalIssues > 0 ? 2 : 0;
    }

    private static async Task<int> RunMcpWrapAsync(string[] args)
    {
        // Wrapper flags must be parsed strictly from the wrapper section before the "--"
        // delimiter. Arguments after "--" belong to the wrapped MCP server command and must
        // never be able to change guard flags (e.g. child "--neural-mode off", "--no-neural-guard",
        // "--no-payment-guard", "--allow-git-host", "--state-dir" or "--verify-receipts").
        var sepIdx = Array.IndexOf(args, "--");
        var wrapperArgs = sepIdx >= 0 ? args[..sepIdx] : args;

        var stateDir = GetOptionValue(wrapperArgs, "--state-dir");
        var verifyReceipts = wrapperArgs.Any(a => string.Equals(a, "--verify-receipts", StringComparison.OrdinalIgnoreCase));
        var extraGitHosts = new List<string>();
        for (var i = 0; i < wrapperArgs.Length - 1; i++)
        {
            if (string.Equals(wrapperArgs[i], "--allow-git-host", StringComparison.OrdinalIgnoreCase))
            {
                extraGitHosts.Add(wrapperArgs[i + 1]);
            }
        }

        var noPaymentGuard = wrapperArgs.Any(a => string.Equals(a, "--no-payment-guard", StringComparison.OrdinalIgnoreCase));
        var paymentPolicyPath = GetOptionValue(wrapperArgs, "--payment-policy");
        var noNeuralGuard = wrapperArgs.Any(a => string.Equals(a, "--no-neural-guard", StringComparison.OrdinalIgnoreCase));
        var neuralMode = noNeuralGuard ? "off" : (GetOptionValue(wrapperArgs, "--neural-mode") ?? "block");
        if (!string.Equals(neuralMode, "block", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(neuralMode, "audit", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(neuralMode, "off", StringComparison.OrdinalIgnoreCase))
        {
            Console.Error.WriteLine($"Invalid --neural-mode '{neuralMode}'. Expected: block, audit, or off.");
            return 1;
        }

        var paymentGuard = noPaymentGuard
            ? new AgentPaymentGuardEngine(new AgentPaymentGuardPolicy { Enabled = false })
            : AgentPaymentGuardEngine.CreateFromStore(paymentPolicyPath, stateDirectory: stateDir);

        var guard = new McpStdioWrapperGuard(stateDir, extraGitHosts, paymentGuard, neuralMode: neuralMode);
        if (verifyReceipts)
        {
            var pubPem = guard.ExportPublicKeyPem();
            if (McpStdioWrapperGuard.VerifyReceiptChain(guard.ReceiptsPath, pubPem, out var count, out var err))
            {
                Console.WriteLine($"[OK] Verified {count} ECDSA-signed hash-chained MCP action receipt(s) in {guard.ReceiptsPath}.");
                return 0;
            }

            Console.Error.WriteLine($"[FAIL] MCP receipt chain verification failed: {err}");
            return 2;
        }

        if (sepIdx < 0 || sepIdx >= args.Length - 1)
        {
            Console.Error.WriteLine("Usage: locktier mcp-wrap --server <name> [--approve-schema-change] [--allow-git-host <host>] [--neural-mode block|audit|off] [--state-dir <dir>] -- <command> [args...]");
            Console.Error.WriteLine("   or: locktier mcp-wrap --verify-receipts [--state-dir <dir>]");
            return 1;
        }

        var childCmd = args[sepIdx + 1];
        var childArgs = args[(sepIdx + 2)..];
        var serverId = GetOptionValue(wrapperArgs, "--server") ?? Path.GetFileNameWithoutExtension(childCmd);
        var approveSchemaChange = wrapperArgs.Any(a => string.Equals(a, "--approve-schema-change", StringComparison.OrdinalIgnoreCase));

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        return await guard.RunStdioProxyAsync(serverId, childCmd, childArgs, approveSchemaChange, Console.Error, cts.Token);
    }

    private static async Task<int> RunNeuralCommandAsync(string[] args)
    {
        if (!NeuralCliArguments.TryParse(args, out var invocation, out var usageError))
        {
            if (invocation.Json)
            {
                Console.WriteLine(JsonSerializer.Serialize(new { ok = false, error = usageError }, PrettyJson));
            }
            else
            {
                Console.Error.WriteLine(usageError);
            }

            return 1;
        }

        var jsonMode = invocation.Json;
        var sub = invocation.Subcommand;
        var bundleOverride = invocation.BundleOverride;

        var store = new NeuralGuardSettingsStore();
        using var client = new NeuralGuardClient(store);
        var settings = store.Load();
        var modelDir = string.IsNullOrWhiteSpace(bundleOverride)
            ? client.ResolveModelDirectory(settings)
            : Path.GetFullPath(bundleOverride);
        var sidecarPath = client.ResolveSidecarBinary(settings);

        switch (sub)
        {
            case "verify":
            {
                var verified = NeuralModelVerifier.VerifyBundle(modelDir);
                if (jsonMode)
                {
                    Console.WriteLine(JsonSerializer.Serialize(new
                    {
                        modelDir,
                        isValid = verified.IsValid,
                        modelVersion = verified.ModelVersion,
                        totalBytes = verified.TotalBytes,
                        summary = verified.Summary,
                    }, PrettyJson));
                }
                else
                {
                    Console.WriteLine(verified.IsValid
                        ? $"[OK] LockTier Neural bundle verified (ECDSA P-256 + SHA-256): v{verified.ModelVersion} ({verified.TotalBytes / 1_048_576.0:F2} MB) at {modelDir}"
                        : $"[FAIL] LockTier Neural bundle verification failed at {modelDir}: {verified.Summary}");
                }

                return verified.IsValid ? 0 : 2;
            }

            case "sync":
            {
                var (ok, message, syncedDir) = await client.DownloadSignedBundleAsync(
                    destinationDirectory: string.IsNullOrWhiteSpace(bundleOverride) ? null : modelDir);
                if (jsonMode)
                {
                    Console.WriteLine(JsonSerializer.Serialize(new { ok, message, bundleDirectory = syncedDir }, PrettyJson));
                }
                else
                {
                    Console.WriteLine(ok ? $"[OK] {message}" : $"[FAIL] {message}");
                }

                return ok ? 0 : 1;
            }

            case "enable":
            {
                if (!store.Save(settings with { Enabled = true }))
                {
                    return ReportNeuralSaveFailure(jsonMode, settings.Enabled);
                }

                if (jsonMode)
                {
                    Console.WriteLine(JsonSerializer.Serialize(new { enabled = true, autoSyncModel = settings.AutoSyncModel }, PrettyJson));
                }
                else
                {
                    Console.WriteLine("[OK] LockTier Neural AI enabled (persisted across restarts and updates).");
                }

                return 0;
            }

            case "disable":
            {
                if (NeuralGuardSettingsStore.IsMdmForceOnActive())
                {
                    const string lockedMsg = "Cannot disable LockTier Neural AI: Enterprise MDM policy (ForceNeuralGuardOn) locks it ON.";
                    if (jsonMode)
                    {
                        Console.WriteLine(JsonSerializer.Serialize(new { enabled = true, mdmLocked = true, error = lockedMsg }, PrettyJson));
                    }
                    else
                    {
                        Console.Error.WriteLine("[LOCKED] " + lockedMsg);
                    }

                    return 2;
                }

                if (!store.Save(settings with { Enabled = false }))
                {
                    return ReportNeuralSaveFailure(jsonMode, settings.Enabled);
                }

                if (jsonMode)
                {
                    Console.WriteLine(JsonSerializer.Serialize(new { enabled = false }, PrettyJson));
                }
                else
                {
                    Console.WriteLine("[OK] LockTier Neural AI disabled.");
                }

                return 0;
            }

            case "status":
            default:
            {
                var verified = NeuralModelVerifier.VerifyBundle(modelDir);
                var mdmLocked = NeuralGuardSettingsStore.IsMdmForceOnActive();
                if (jsonMode)
                {
                    Console.WriteLine(JsonSerializer.Serialize(new
                    {
                        enabled = settings.Enabled,
                        autoSyncModel = settings.AutoSyncModel,
                        communitySharingEnabled = settings.CommunitySharingEnabled,
                        mdmLocked,
                        sidecarFound = !string.IsNullOrWhiteSpace(sidecarPath),
                        sidecarPath = sidecarPath ?? string.Empty,
                        modelDir,
                        bundleValid = verified.IsValid,
                        modelVersion = verified.ModelVersion,
                        summary = verified.Summary,
                    }, PrettyJson));
                }
                else
                {
                    Console.WriteLine($"LockTier Neural AI: {(settings.Enabled ? "ON" : "OFF")}{(mdmLocked ? " (MDM LOCKED)" : "")}");
                    Console.WriteLine($"  Auto-sync signed models: {(settings.AutoSyncModel ? "ON" : "OFF")}");
                    Console.WriteLine($"  Anonymous sharing:       {(settings.CommunitySharingEnabled ? "ON (opt-in)" : "OFF (default)")}");
                    Console.WriteLine($"  Sidecar binary:          {(string.IsNullOrWhiteSpace(sidecarPath) ? "not found" : sidecarPath)}");
                    Console.WriteLine($"  Model bundle:            {(verified.IsValid ? $"v{verified.ModelVersion} verified (ECDSA P-256)" : verified.Summary)}");
                }

                return 0;
            }
        }
    }

    private static int ReportNeuralSaveFailure(bool jsonMode, bool effectiveEnabled)
    {
        const string message = "Could not persist LockTier Neural AI settings (settings path is a symlink, reparse point, or not writable).";
        if (jsonMode)
        {
            Console.WriteLine(JsonSerializer.Serialize(new { enabled = effectiveEnabled, error = message }, PrettyJson));
        }
        else
        {
            Console.Error.WriteLine("[FAIL] " + message);
        }

        return 1;
    }

    private static int RunTotalScanCommand(string[] args)
    {
        var jsonMode = args.Any(a => string.Equals(a, "--json", StringComparison.OrdinalIgnoreCase));

        var profile = InstallProfileStore.Load();
        var license = LockTierLicenseVerifier.LoadFromMachineOrEnvironment();
        var osAudit = OsHardeningAuditor.RunAuditWithScore();
        var shields = new RuntimeShieldsCatalog();
        var extGuard = new LocalExtensionGuard();
        var extFindings = extGuard.ScanInstalledExtensions(
            shields.GetMaliciousBrowserExtensionIds(),
            shields.GetMaliciousIdeExtensionMarkers(),
            isFlaggedByBloom: null);
        var mcpGuard = new LocalMcpAgentGuard();
        var mcpFindings = mcpGuard.ScanConfigs();

        var neuralStore = new NeuralGuardSettingsStore();
        using var neuralClient = new NeuralGuardClient(neuralStore);
        var neuralSettings = neuralStore.Load();
        var neuralModelDir = neuralClient.ResolveModelDirectory(neuralSettings);
        var neuralBundle = NeuralModelVerifier.VerifyBundle(neuralModelDir);

        var criticalFindings = new List<object>();
        var reviewFindings = new List<object>();
        var hardeningWarnings = new List<object>();

        foreach (var f in extFindings)
        {
            var entry = new { module = "Extensions", indicator = f.Indicator, severity = f.Severity, summary = CliOutputSanitizer.RedactUrls(f.Summary), path = f.ExtensionPath };
            if (string.Equals(f.Severity, "critical", StringComparison.OrdinalIgnoreCase))
            {
                criticalFindings.Add(entry);
            }
            else
            {
                reviewFindings.Add(entry);
            }
        }

        foreach (var f in mcpFindings)
        {
            var entry = new { module = "MCP Guard", indicator = f.Indicator, severity = f.Severity, summary = CliOutputSanitizer.RedactUrls(f.Summary), path = f.ConfigPath };
            if (string.Equals(f.Severity, "critical", StringComparison.OrdinalIgnoreCase))
            {
                criticalFindings.Add(entry);
            }
            else
            {
                reviewFindings.Add(entry);
            }
        }

        foreach (var check in osAudit.Checks.Where(c => !string.Equals(c.Status, "PASS", StringComparison.OrdinalIgnoreCase)))
        {
            hardeningWarnings.Add(new { id = check.Id, title = check.Title, status = check.Status, detail = check.Detail, canApplyFix = check.CanAutoRemediate });
        }

        if (jsonMode)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                profile = profile.Profile,
                edition = license.IsValid ? $"Enterprise ({license.Tier})" : "Community (GPL-3.0)",
                osHardeningScore = osAudit.ScorePercent,
                neural = new
                {
                    enabled = neuralSettings.Enabled,
                    autoSyncModel = neuralSettings.AutoSyncModel,
                    bundleValid = neuralBundle.IsValid,
                    modelVersion = neuralBundle.ModelVersion,
                },
                counts = new
                {
                    critical = criticalFindings.Count,
                    hardeningWarnings = hardeningWarnings.Count,
                    reviewAdvisories = reviewFindings.Count,
                },
                threats = criticalFindings,
                hardening = hardeningWarnings,
                review = reviewFindings,
            }, PrettyJson));
        }
        else
        {
            Console.WriteLine($"LockTier Total Scan · Profile: {profile.DisplayName} · Edition: {(license.IsValid ? $"Enterprise ({license.Organization})" : "Community")}");
            Console.WriteLine($"  Threats (CRITICAL):     {criticalFindings.Count}");
            Console.WriteLine($"  OS Hardening Warnings:  {hardeningWarnings.Count} (Posture score: {osAudit.ScorePercent}%)");
            Console.WriteLine($"  Review Advisories:      {reviewFindings.Count}");
            Console.WriteLine($"  LockTier Neural AI:     {(neuralSettings.Enabled ? "ON" : "OFF")} · Bundle: {(neuralBundle.IsValid ? $"v{neuralBundle.ModelVersion} verified" : "not downloaded / unverified")}");
            if (criticalFindings.Count == 0 && hardeningWarnings.Count == 0)
            {
                Console.WriteLine("[ALL CLEAR] No critical threats or OS hardening warnings detected.");
            }
        }

        return (criticalFindings.Count > 0 || hardeningWarnings.Count > 0) ? 2 : 0;
    }

    private static HttpClient CreateHttpClient()
    {
        var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        var version = typeof(Program).Assembly.GetName().Version?.ToString(3) ?? "2.2.0";
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"LockTier-CLI/{version}");
        // Privacy guarantee: never send client-presence headers unless the user explicitly opted into Community Sharing.
        if (!LockTier.Contracts.StrictOfflineGate.IsActive() && ThreatSharingConsent.IsCommunitySharingEnabled(isEnterpriseLicensed: false))
        {
            http.DefaultRequestHeaders.TryAddWithoutValidation("X-Client-App", "locktier-cli");
        }
        return http;
    }

    private static string? GetOptionValue(string[] args, string flag)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
            {
                return args[i + 1];
            }
        }
        return null;
    }
}

/// <summary>Validated arguments for <c>locktier neural</c>, independent of option ordering.</summary>
public sealed record NeuralCliInvocation(string Subcommand, bool Json, string? BundleOverride);

/// <summary>Strict parser for <c>locktier neural [status|verify|sync|enable|disable] [--bundle &lt;dir&gt;] [--json]</c>.</summary>
public static class NeuralCliArguments
{
    private const string Usage = "Usage: locktier neural <status|verify|sync|enable|disable> [--bundle <dir>] [--json]";

    private static readonly HashSet<string> Subcommands = new(StringComparer.Ordinal)
    {
        "status",
        "verify",
        "sync",
        "enable",
        "disable",
    };

    public static bool TryParse(string[] args, out NeuralCliInvocation invocation, out string? error)
    {
        ArgumentNullException.ThrowIfNull(args);
        var json = args.Any(a => string.Equals(a, "--json", StringComparison.OrdinalIgnoreCase));
        string? bundle = null;
        string? subcommand = null;

        static NeuralCliInvocation Result(string? subcommand, bool json, string? bundle) =>
            new(subcommand ?? "status", json, bundle);

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (string.Equals(arg, "--json", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            else if (string.Equals(arg, "--bundle", StringComparison.OrdinalIgnoreCase))
            {
                var value = i + 1 < args.Length ? args[i + 1] : null;
                if (string.IsNullOrWhiteSpace(value) || value.StartsWith('-'))
                {
                    invocation = Result(subcommand, json, bundle);
                    error = $"--bundle requires a directory path. {Usage}";
                    return false;
                }

                bundle = value;
                i++;
            }
            else if (arg.StartsWith("--bundle=", StringComparison.OrdinalIgnoreCase))
            {
                bundle = arg["--bundle=".Length..];
                if (string.IsNullOrWhiteSpace(bundle))
                {
                    invocation = Result(subcommand, json, bundle);
                    error = $"--bundle requires a directory path. {Usage}";
                    return false;
                }
            }
            else if (arg.StartsWith('-'))
            {
                invocation = Result(subcommand, json, bundle);
                error = $"Unknown neural option: {arg}. {Usage}";
                return false;
            }
            else if (subcommand is null)
            {
                var candidate = arg.Trim().ToLowerInvariant();
                if (!Subcommands.Contains(candidate))
                {
                    invocation = Result(null, json, bundle);
                    error = $"Unknown neural subcommand: {arg}. {Usage}";
                    return false;
                }

                subcommand = candidate;
            }
            else
            {
                invocation = Result(subcommand, json, bundle);
                error = $"Unexpected neural argument: {arg}. {Usage}";
                return false;
            }
        }

        invocation = Result(subcommand, json, bundle);
        error = null;
        return true;
    }
}

/// <summary>Redacts URL credentials, paths, queries, and fragments before findings are printed by the CLI.</summary>
public static class CliOutputSanitizer
{
    private static readonly Regex InlineUrlPattern = new(
        "\\bhttps?://[^\\s\"'<>()]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static string RedactUrls(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text ?? string.Empty;
        }

        return InlineUrlPattern.Replace(text, static match =>
        {
            var raw = match.Value;
            var trimmed = raw.TrimEnd('.', ',', ';', ':');
            var suffix = raw[trimmed.Length..];
            if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host))
            {
                return "<redacted-url>" + suffix;
            }

            var builder = new StringBuilder();
            builder.Append(uri.Scheme).Append("://").Append(uri.Host);
            if (!uri.IsDefaultPort)
            {
                builder.Append(':').Append(uri.Port.ToString(CultureInfo.InvariantCulture));
            }

            if (!string.IsNullOrEmpty(uri.AbsolutePath) && uri.AbsolutePath != "/")
            {
                builder.Append("/...");
            }

            if (!string.IsNullOrEmpty(uri.Query))
            {
                builder.Append("?...");
            }

            if (!string.IsNullOrEmpty(uri.Fragment))
            {
                builder.Append("#...");
            }

            return builder.ToString() + suffix;
        });
    }
}
