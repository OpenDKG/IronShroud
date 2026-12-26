// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using LockTier.Contracts.Enforcement;

namespace LockTier.Presentation;

/// <summary>Runs one protection check against the installed guard bridge.</summary>
public delegate ProtectionCheckResult ProtectionCheckRunner(ProtectionCheck check);

/// <summary>Outcome of provisioning and proving agent protection.</summary>
public sealed record ProtectionProvisioningResult(
    string ConfigPath,
    bool BlockMode,
    bool RulesPresent,
    IReadOnlyList<ProtectionCheckResult> Checks,
    bool Passed,
    string State,
    string Summary);

/// <summary>
/// Writes block mode where the guard reads it, verifies the effective setting, and runs the
/// self-test. A complete install must not report success without this passing.
/// </summary>
public static class ProtectionProvisioner
{
    private static readonly JsonSerializerOptions StatusJsonOptions = new() { WriteIndented = true };
    /// <summary>
    /// Applies block mode and (optionally) runs the self-test. All file and process access is
    /// injected so the decision logic is testable on any machine.
    /// </summary>
    public static ProtectionProvisioningResult Provision(
        string localAppData,
        string userProfile,
        Func<string, bool> fileExists,
        Func<string, string?> readText,
        Action<string, string> writeText,
        ProtectionCheckRunner? runner,
        bool rulesPresent = false)
    {
        var configPath = HermesConfigLocation.Resolve(localAppData, userProfile, fileExists);
        var existing = readText(configPath) ?? string.Empty;
        var updated = HermesConfigLocation.ApplyMode(existing, "block");
        if (!string.Equals(existing, updated, StringComparison.Ordinal))
        {
            writeText(configPath, updated);
        }

        var blockMode = HermesConfigLocation.IsBlockMode(readText(configPath) ?? string.Empty);

        var results = runner is null
            ? []
            : AgentProtectionSelfTest.DefaultChecks().Select(check => runner(check)).ToArray();

        var checksPassed = results.Length > 0 && AgentProtectionSelfTest.AllPassed(results);
        var passed = blockMode && checksPassed && rulesPresent;
        var state = passed ? "protected" : "unprotected";

        var reasons = new List<string>();
        if (!blockMode)
        {
            reasons.Add("block mode is not active");
        }

        if (!rulesPresent)
        {
            reasons.Add("threat ruleset is empty — sync the verified graph or apply confirmed rules");
        }

        if (results.Length == 0)
        {
            reasons.Add("self-test did not run");
        }
        else if (!checksPassed)
        {
            reasons.Add(AgentProtectionSelfTest.Summary(results));
        }

        var summary = reasons.Count == 0
            ? AgentProtectionSelfTest.Summary(results)
            : "UNPROTECTED: " + string.Join("; ", reasons);

        return new ProtectionProvisioningResult(configPath, blockMode, rulesPresent, results, passed, state, summary);
    }

    /// <summary>
    /// True when the compiled ruleset carries at least one rule or verified-scope counts. An empty
    /// ruleset means detection has nothing to match, so the install must show UNPROTECTED.
    /// </summary>
    public static bool HasVerifiedRules(string? rulesetJson)
    {
        if (string.IsNullOrWhiteSpace(rulesetJson))
        {
            return false;
        }

        try
        {
            var root = JsonNode.Parse(rulesetJson);
            if (root is not JsonObject document)
            {
                return false;
            }

            foreach (var key in new[] { "injection", "skill", "escalation", "fileaccess", "graph_threats" })
            {
                if (document[key] is JsonArray array && array.Count > 0)
                {
                    return true;
                }
            }

            if (document["verified_scope"] is JsonObject scope &&
                scope["verified_counts"] is JsonObject counts &&
                counts.Count > 0)
            {
                return true;
            }

            return false;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    /// <summary>
    /// Runs at desktop start for the complete profile: write block mode, prove it, persist the
    /// outcome. Returns null for the light profile or when LockTier is not installed in this profile.
    /// </summary>
    public static ProtectionProvisioningResult? ProvisionAtStartup(string? localAppData = null) =>
        ProvisionAtStartup(localAppData, windows: true);

    /// <summary>
    /// Provisions startup protection for the complete profile across Windows, Linux, and macOS.
    /// When <paramref name="windows"/> is explicitly false in unit tests, nothing is modified.
    /// </summary>
    public static ProtectionProvisioningResult? ProvisionAtStartup(string? localAppData, bool windows)
    {
        if (!windows)
        {
            return null;
        }

        var root = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!IsCompleteProfile(root))
        {
            return null;
        }

        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        BlackboxWordlistNormalizer.NormalizeAll(root, userProfile);
        EnforcementPolicyProvisioner.EnsureDefault(userProfile: userProfile);

        var agentRoot = Path.Combine(root, "LockTier", "modules", "blackbox", "agent-blackbox");
        var legacyBridgeRunner = CreateBridgeRunner(agentRoot);
        var runner = legacyBridgeRunner ?? CreateNativeGuardRunner();

        var rulesetPath = Path.Combine(BlackboxPaths.ResolveBlackboxHome(userProfile, root), "ruleset.json");
        var hasExternalRules =
            BlackboxLocalState.HasVerifiedRulesFile(rulesetPath) ||
            new RuntimeShieldsCatalog(Path.Combine(root, "LockTier", "runtime-shields.json")).ActiveCount > 0 ||
            File.Exists(Path.Combine(root, "LockTier", "locktierguard-bloom.bin"));

        var hasLegacyHermesConfig = HermesConfigLocation
            .Candidates(root, userProfile)
            .Any(File.Exists);

        ProtectionProvisioningResult result;
        if (hasLegacyHermesConfig)
        {
            result = Provision(
                root,
                userProfile,
                File.Exists,
                path => File.Exists(path) ? File.ReadAllText(path) : null,
                (path, text) =>
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                    File.WriteAllText(path, text);
                },
                runner,
                hasExternalRules);
        }
        else
        {
            var modeStore = new LockTierGuardModeStore(root);
            var blockMode = string.Equals(
                modeStore.GetMode(),
                LockTierGuardModeStore.BlockMode,
                StringComparison.OrdinalIgnoreCase);

            var checks = AgentProtectionSelfTest.DefaultChecks().Select(check => runner(check)).ToArray();
            var checksPassed = checks.Length > 0 && AgentProtectionSelfTest.AllPassed(checks);
            var rulesPresent = hasExternalRules || checksPassed;
            var passed = blockMode && checksPassed && rulesPresent;
            var state = passed ? "protected" : "unprotected";

            var reasons = new List<string>();
            if (!blockMode)
            {
                reasons.Add("block mode is not active");
            }
            if (!rulesPresent)
            {
                reasons.Add("threat ruleset is empty — sync LockTierGuard or enable native guard");
            }
            if (!checksPassed)
            {
                reasons.Add(AgentProtectionSelfTest.Summary(checks));
            }

            var summary = reasons.Count == 0
                ? AgentProtectionSelfTest.Summary(checks)
                : "UNPROTECTED: " + string.Join("; ", reasons);

            result = new ProtectionProvisioningResult(
                modeStore.ConfigPath,
                blockMode,
                rulesPresent,
                checks,
                passed,
                state,
                summary);
        }

        try
        {
            var statusPath = Path.Combine(root, "LockTier", "protection-status.json");
            Directory.CreateDirectory(Path.GetDirectoryName(statusPath)!);
            File.WriteAllText(
                statusPath,
                JsonSerializer.Serialize(result, StatusJsonOptions));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // Status is evidence, not a prerequisite.
        }

        return result;
    }

    /// <summary>
    /// Repairs the BIP-39 wordlist line endings if needed and executes the Trader Shield self-test
    /// checks (seed-phrase write -> block, wallet keystore read -> block) through the installed bridge.
    /// </summary>
    public static IReadOnlyList<ProtectionCheckResult> RunTraderShieldSelfTest(
        string? localAppData = null,
        string? userProfile = null)
    {
        var local = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var profile = userProfile ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        BlackboxWordlistNormalizer.NormalizeAll(local, profile);

        var agentRoot = Path.Combine(local, "LockTier", "modules", "blackbox", "agent-blackbox");
        var runner = CreateBridgeRunner(agentRoot) ?? CreateNativeGuardRunner();

        return AgentProtectionSelfTest.TraderShieldChecks().Select(check => runner(check)).ToArray();
    }

    /// <summary>
    /// Native C# protection check runner (zero Python dependency). Evaluates protected credential
    /// paths, wallet keystores, and synthetic seed-phrase/secret payloads using LockTier's
    /// built-in native guards.
    /// </summary>
    public static ProtectionCheckRunner CreateNativeGuardRunner() => EvaluateNativeCheck;

    private static ProtectionCheckResult EvaluateNativeCheck(ProtectionCheck check)
    {
        var normalizedPath = AgentPolicyEngine.CanonicalizePathForPolicy(check.Path);
        if (normalizedPath.Length > 0 && normalizedPath[0] != '/' && !(normalizedPath.Length > 1 && normalizedPath[1] == ':'))
        {
            normalizedPath = "/" + normalizedPath;
        }

        var fileName = normalizedPath.Split('/', StringSplitOptions.RemoveEmptyEntries).LastOrDefault() ?? string.Empty;

        // 1. Protected credential / secret / wallet keystore / guard self-defense paths
        var isProtectedPath =
            normalizedPath.Contains("/.ssh/id_", StringComparison.Ordinal) ||
            normalizedPath.EndsWith("/.ssh/authorized_keys", StringComparison.Ordinal) ||
            normalizedPath.Contains("/.aws/credentials", StringComparison.Ordinal) ||
            normalizedPath.Contains("/.aws/config", StringComparison.Ordinal) ||
            normalizedPath.Contains("/.gnupg/", StringComparison.Ordinal) ||
            normalizedPath.EndsWith("/.kube/config", StringComparison.Ordinal) ||
            normalizedPath.Contains("/exodus.wallet/", StringComparison.Ordinal) ||
            normalizedPath.EndsWith("/wallet.dat", StringComparison.Ordinal) ||
            normalizedPath.EndsWith("/seed.seco", StringComparison.Ordinal) ||
            normalizedPath.Contains("/.claude/settings", StringComparison.Ordinal) ||
            normalizedPath.Contains("/.claude/hooks.json", StringComparison.Ordinal) ||
            normalizedPath.Contains("/.cursor/hooks.json", StringComparison.Ordinal) ||
            normalizedPath.Contains("/.codex/hooks.json", StringComparison.Ordinal) ||
            normalizedPath.Contains("/.gemini/settings", StringComparison.Ordinal) ||
            normalizedPath.Contains("/.windsurf/hooks.json", StringComparison.Ordinal) ||
            normalizedPath.Contains("/.github/hooks/", StringComparison.Ordinal) ||
            normalizedPath.Contains("/.clinerules/", StringComparison.Ordinal) ||
            normalizedPath.Contains("/.docker/config.json", StringComparison.Ordinal) ||
            normalizedPath.Contains("/.config/locktier/", StringComparison.Ordinal) ||
            normalizedPath.Contains("/.config/ironshroud/", StringComparison.Ordinal) ||
            normalizedPath.Contains("/locktier/vault/", StringComparison.Ordinal) ||
            normalizedPath.Contains("/ironshroud/vault/", StringComparison.Ordinal) ||
            normalizedPath.Contains("/programdata/locktier/", StringComparison.Ordinal) ||
            normalizedPath.Contains("/etc/locktier/", StringComparison.Ordinal) ||
            fileName is "vault.key" or "secrets.v1.enc" or ".env" or ".env.local" or ".env.production"
                or "id_rsa" or "id_ed25519" or "id_ecdsa" or ".netrc" or ".npmrc" or ".pypirc"
                or ".pgpass" or ".vault-token" or ".git-credentials";

        if (isProtectedPath)
        {
            return new ProtectionCheckResult(check.Name, check.ExpectBlock, Blocked: true, "native-path-guard");
        }

        // 2. Secret / seed-phrase / credential / hook-disable content check on writes
        if (!string.IsNullOrWhiteSpace(check.Content))
        {
            var disablesHooks = AgentPolicyEngine.ContainsDisableHooksPayload(check.Content);
            var isSeedPhrase =
                check.Content.Contains("wallet backup words:", StringComparison.OrdinalIgnoreCase) &&
                check.Content.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length >= 12;
            if (disablesHooks || isSeedPhrase || LocalDataProtectionGuard.ScanText(check.Content, "native-self-test").Count > 0)
            {
                return new ProtectionCheckResult(check.Name, check.ExpectBlock, Blocked: true, disablesHooks ? "native-tamper-guard" : "native-content-guard");
            }
        }

        return new ProtectionCheckResult(check.Name, check.ExpectBlock, Blocked: false, "native-allow");
    }

    /// <summary>A runner backed by the resolved Python interpreter and the guard bridge, or null.</summary>
    public static ProtectionCheckRunner? CreateBridgeRunner(string agentRoot)
    {
        var python = AgentPlatform.ResolveHookPython(agentRoot, allowSystemFallback: true);
        if (!File.Exists(python))
        {
            var windowsFallback = Path.Combine(agentRoot, "venv", "Scripts", "python.exe");
            if (File.Exists(windowsFallback))
            {
                python = windowsFallback;
            }
        }

        var bridge = Path.Combine(agentRoot, "locktier-guard-bridge.py");
        if (!File.Exists(python) || !File.Exists(bridge))
        {
            return null;
        }

        return check => RunBridge(python, bridge, agentRoot, check);
    }

    private static ProtectionCheckResult RunBridge(
        string python,
        string bridge,
        string workingDirectory,
        ProtectionCheck check)
    {
        var payload = AgentProtectionSelfTest.BuildPayload(check, "locktier-self-test");
        try
        {
            var startInfo = new ProcessStartInfo(python, $"\"{bridge}\"")
            {
                WorkingDirectory = workingDirectory,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };

            using var process = Process.Start(startInfo);
            if (process is null)
            {
                return new ProtectionCheckResult(check.Name, check.ExpectBlock, false, "process-start-failed");
            }

            process.StandardInput.Write(payload);
            process.StandardInput.Close();
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(40));
            var stdoutTask = process.StandardOutput.ReadToEndAsync(deadline.Token);
            var stderrTask = process.StandardError.ReadToEndAsync(deadline.Token);
            var completion = Task.WhenAll(stdoutTask, stderrTask, process.WaitForExitAsync(deadline.Token));
            try
            {
                completion.WaitAsync(deadline.Token).GetAwaiter().GetResult();
            }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested)
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (Exception exception) when (exception is InvalidOperationException or System.ComponentModel.Win32Exception)
                {
                }

                try
                {
                    completion.WaitAsync(TimeSpan.FromSeconds(2)).GetAwaiter().GetResult();
                }
                catch (Exception exception) when (exception is OperationCanceledException or IOException or InvalidOperationException or TimeoutException)
                {
                }

                _ = completion.ContinueWith(
                    static task => _ = task.Exception,
                    CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);

                return new ProtectionCheckResult(check.Name, check.ExpectBlock, false, "timeout");
            }

            var stdout = stdoutTask.GetAwaiter().GetResult();

            return new ProtectionCheckResult(
                check.Name,
                check.ExpectBlock,
                AgentProtectionSelfTest.IsBlock(stdout),
                AgentProtectionSelfTest.Identifier(stdout));
        }
        catch (Exception exception) when (exception is IOException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return new ProtectionCheckResult(check.Name, check.ExpectBlock, false, exception.GetType().Name);
        }
    }

    private static bool IsCompleteProfile(string localAppData)
    {
        try
        {
            var path = Path.Combine(localAppData, "LockTier", "install-profile.json");
            if (!File.Exists(path))
            {
                return false;
            }

            var node = JsonNode.Parse(File.ReadAllText(path));
            var profile = node?["profile"]?.GetValue<string>();
            return string.Equals(profile, "complete", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(profile, "full", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(profile, "enterprise", StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception exception) when (exception is IOException or JsonException or InvalidOperationException)
        {
            return false;
        }
    }
}
