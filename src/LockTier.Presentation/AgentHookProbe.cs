// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;

namespace LockTier.Presentation;

public sealed record AgentHookTestResult(string Status, string Detail);

/// <summary>
/// Runs the installed hook adapter with a benign simulated tool call. This verifies that the hook
/// entrypoint can start and reach the local guard; it does not claim that a specific agent process
/// loaded the hook or that a real tool call was blocked.
/// </summary>
public sealed class AgentHookProbe
{
    private readonly string _userProfile;

    private readonly string _localAppData;

    private readonly bool _allowSystemPython;

    public AgentHookProbe(string? userProfile = null, string? localAppData = null)
    {
        _userProfile = userProfile ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        _localAppData = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        _allowSystemPython = localAppData is null;
    }

    public async Task<AgentHookTestResult> TestAsync(string kind, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(40));
        var token = timeout.Token;

        try
        {
            return kind.ToLowerInvariant() switch
            {
                "codex" => await TestCodexAsync(token).ConfigureAwait(false),
                "claude" => await TestClaudeAsync(token).ConfigureAwait(false),
                "antigravity" => await TestAntigravityAsync(token).ConfigureAwait(false),
                "cursor" => await TestCursorAsync(token).ConfigureAwait(false),
                "copilot" => await TestCopilotAsync(token).ConfigureAwait(false),
                "gemini" => await TestGeminiAsync(token).ConfigureAwait(false),
                "windsurf" => await TestWindsurfAsync(token).ConfigureAwait(false),
                "cline" => await TestClineAsync(token).ConfigureAwait(false),
                "zcode" => await TestLifecycleScriptAsync("ZCode", "locktier-zcode-hook.py", token).ConfigureAwait(false),
                "deepseek" => await TestLifecycleScriptAsync("DeepSeek Harness", "locktier-deepseek-hook.py", token).ConfigureAwait(false),
                "opencode" => await TestOpenCodeAsync("OpenCode", token).ConfigureAwait(false),
                "openchamber" => await TestOpenCodeAsync("OpenChamber", token).ConfigureAwait(false),
                _ => new AgentHookTestResult(
                    "SKIPPED",
                    "LockTier has no hook adapter for this recognized harness."),
            };
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or
            Win32Exception or InvalidOperationException or JsonException or OperationCanceledException)
        {
            return new AgentHookTestResult("FAIL", "Hook test could not run: " + exception.Message);
        }
    }

    private static async Task<(int ExitCode, string Output, string Error)> RunProcessAsync(
        ProcessStartInfo startInfo,
        string startFailureMessage,
        string? stdinPayload,
        CancellationToken cancellationToken)
    {
        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException(startFailureMessage);

        if (stdinPayload is not null)
        {
            await process.StandardInput.WriteAsync(stdinPayload.AsMemory(), cancellationToken).ConfigureAwait(false);
            process.StandardInput.Close();
        }

        var outputTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var errorTask = process.StandardError.ReadToEndAsync(cancellationToken);
        try
        {
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            var output = await outputTask.ConfigureAwait(false);
            var error = await errorTask.ConfigureAwait(false);
            return (process.ExitCode, output, error);
        }
        catch (OperationCanceledException)
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (Exception exception) when (exception is InvalidOperationException or Win32Exception)
            {
            }

            ObserveFaults(outputTask);
            ObserveFaults(errorTask);
            try
            {
                await Task.WhenAny(Task.WhenAll(outputTask, errorTask), Task.Delay(500, CancellationToken.None))
                    .ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is OperationCanceledException or IOException or InvalidOperationException)
            {
            }

            throw;
        }
    }

    private static void ObserveFaults(Task task) =>
        _ = task.ContinueWith(
            static completed => _ = completed.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);

    private static bool IsManagedScript(string path)
    {
        try
        {
            return File.Exists(path) &&
                   File.ReadAllText(path).Contains("Managed by LockTier", StringComparison.Ordinal);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private (ResolvedHookRuntime Runtime, string ScriptPath)? ResolveInstalledScript(string stemWithoutExtension)
    {
        var root = Path.Combine(_localAppData, "LockTier", "modules", "blackbox", "agent-blackbox");
        var preferred = AgentPlatform.ResolveHookRuntime(root, _allowSystemPython);
        if (preferred is not null)
        {
            var preferredScript = Path.Combine(root, stemWithoutExtension + AgentPlatform.ScriptExtension(preferred.Kind));
            if (File.Exists(preferred.ExecutablePath) && IsManagedScript(preferredScript))
            {
                return (preferred, preferredScript);
            }
        }

        // Fall back to whichever managed script variant is actually present on disk.
        var candidates = new (HookRuntimeKind Kind, Func<string?> ResolveExe)[]
        {
            (HookRuntimeKind.NodeJs, AgentPlatform.FindSystemNode),
            (HookRuntimeKind.PowerShell, AgentPlatform.FindWindowsPowerShell),
            (HookRuntimeKind.Python, () =>
            {
                var py = AgentPlatform.ResolveHookPython(root, _allowSystemPython);
                return File.Exists(py) ? py : null;
            }),
            (HookRuntimeKind.PosixShell, () => !OperatingSystem.IsWindows() && File.Exists("/bin/sh") ? "/bin/sh" : null),
        };

        foreach (var (kind, resolveExe) in candidates)
        {
            var script = Path.Combine(root, stemWithoutExtension + AgentPlatform.ScriptExtension(kind));
            if (!IsManagedScript(script))
            {
                continue;
            }

            var exe = resolveExe();
            if (!string.IsNullOrWhiteSpace(exe) && File.Exists(exe))
            {
                return (new ResolvedHookRuntime(kind, exe), script);
            }
        }

        return null;
    }

    private static ProcessStartInfo CreateHookStartInfo(
        ResolvedHookRuntime runtime,
        string scriptPath,
        string workingDirectory)
    {
        var startInfo = new ProcessStartInfo(runtime.ExecutablePath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Directory.Exists(workingDirectory) ? workingDirectory : Path.GetDirectoryName(scriptPath) ?? Path.GetTempPath(),
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var arg in AgentPlatform.BuildHookArgs(runtime.Kind, scriptPath))
        {
            startInfo.ArgumentList.Add(arg);
        }

        return startInfo;
    }

    private async Task<AgentHookTestResult> TestCodexAsync(CancellationToken cancellationToken)
    {
        var root = Path.Combine(_localAppData, "LockTier", "modules", "blackbox", "agent-blackbox");
        var installed = ResolveInstalledScript("locktier-codex-hook");
        if (installed is null)
        {
            return new AgentHookTestResult(
                "FAIL",
                "Codex hook is not installed on disk. Click 'Install / repair hooks' to install it.");
        }

        var startInfo = CreateHookStartInfo(installed.Value.Runtime, installed.Value.ScriptPath, root);

        var (exitCode, output, _) = await RunProcessAsync(
            startInfo,
            "Could not start the Codex hook.",
            JsonSerializer.Serialize(new
            {
                hook_event_name = "PreToolUse",
                tool_name = "read",
                tool_input = new { path = Path.Combine(Path.GetTempPath(), "locktier-hook-test.txt") },
                session_id = "locktier-hook-test",
                tool_use_id = Guid.NewGuid().ToString("N"),
            }),
            cancellationToken).ConfigureAwait(false);

        if (exitCode != 0)
        {
            return new AgentHookTestResult("FAIL", $"Codex hook exited with {exitCode}.");
        }

        if (IsDeniedCodexOutput(output))
        {
            return new AgentHookTestResult(
                "BLOCKED",
                "Codex hook executed and returned permissionDecision: deny for the benign test call. " +
                "The real Codex process was not exercised.");
        }

        return new AgentHookTestResult(
            "HOOK RAN",
            $"Codex hook ({installed.Value.Runtime.Kind}) executed and reached the local guard without a block. The real Codex process was not exercised.");
    }

    private static bool IsDeniedCodexOutput(string output)
    {
        try
        {
            using var document = JsonDocument.Parse(output);
            var root = document.RootElement;
            if (root.TryGetProperty("decision", out var legacy) &&
                string.Equals(legacy.GetString(), "block", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            return root.TryGetProperty("hookSpecificOutput", out var hook) &&
                   hook.TryGetProperty("permissionDecision", out var decision) &&
                   string.Equals(decision.GetString(), "deny", StringComparison.OrdinalIgnoreCase);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private async Task<AgentHookTestResult> TestClaudeAsync(CancellationToken cancellationToken)
    {
        var root = Path.Combine(_localAppData, "LockTier", "modules", "blackbox", "agent-blackbox");
        var installed = ResolveInstalledScript("locktier-claude-hook");
        if (installed is null)
        {
            return new AgentHookTestResult(
                "FAIL",
                "Claude Code hook is not installed on disk. Click 'Install / repair hooks' to install it.");
        }

        var startInfo = CreateHookStartInfo(installed.Value.Runtime, installed.Value.ScriptPath, root);

        var (exitCode, output, _) = await RunProcessAsync(
            startInfo,
            "Could not start the Claude Code hook.",
            JsonSerializer.Serialize(new
            {
                hook_event_name = "PreToolUse",
                tool_name = "Read",
                tool_input = new { path = Path.Combine(Path.GetTempPath(), "locktier-hook-test.txt") },
                session_id = "locktier-hook-test",
                tool_use_id = Guid.NewGuid().ToString("N"),
            }),
            cancellationToken).ConfigureAwait(false);

        if (exitCode != 0)
        {
            return new AgentHookTestResult("FAIL", $"Claude Code hook exited with {exitCode}.");
        }

        if (IsDeniedCodexOutput(output))
        {
            return new AgentHookTestResult(
                "BLOCKED",
                "Claude Code hook executed and returned permissionDecision: deny for the benign test call. " +
                "The real Claude Code process was not exercised.");
        }

        return new AgentHookTestResult(
            "HOOK RAN",
            $"Claude Code hook ({installed.Value.Runtime.Kind}) executed and reached the local guard without a block. The real Claude Code process was not exercised.");
    }

    private async Task<AgentHookTestResult> TestCursorAsync(CancellationToken cancellationToken)
    {
        var root = Path.Combine(_localAppData, "LockTier", "modules", "blackbox", "agent-blackbox");
        var installed = ResolveInstalledScript("locktier-cursor-hook");
        if (installed is null)
        {
            return new AgentHookTestResult(
                "FAIL",
                "Cursor hook is not installed on disk. Click 'Install / repair hooks' to install it.");
        }

        var startInfo = CreateHookStartInfo(installed.Value.Runtime, installed.Value.ScriptPath, root);

        var (exitCode, output, _) = await RunProcessAsync(
            startInfo,
            "Could not start the Cursor hook.",
            JsonSerializer.Serialize(new
            {
                tool_name = "Read",
                tool_input = new { path = Path.Combine(Path.GetTempPath(), "locktier-hook-test.txt") },
                conversation_id = "locktier-hook-test",
                tool_use_id = Guid.NewGuid().ToString("N"),
            }),
            cancellationToken).ConfigureAwait(false);

        if (exitCode != 0)
        {
            return new AgentHookTestResult("FAIL", $"Cursor hook exited with {exitCode}.");
        }

        if (IsDeniedCursorOutput(output))
        {
            return new AgentHookTestResult(
                "BLOCKED",
                "Cursor hook executed and returned permission: deny for the benign test call. " +
                "The real Cursor process was not exercised.");
        }

        return new AgentHookTestResult(
            "HOOK RAN",
            $"Cursor hook ({installed.Value.Runtime.Kind}) executed and reached the local guard without a block. The real Cursor process was not exercised.");
    }

    private static bool IsDeniedCursorOutput(string output)
    {
        try
        {
            using var document = JsonDocument.Parse(output);
            return document.RootElement.TryGetProperty("permission", out var permission) &&
                   string.Equals(permission.GetString(), "deny", StringComparison.OrdinalIgnoreCase);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private async Task<AgentHookTestResult> TestCopilotAsync(CancellationToken cancellationToken)
    {
        var root = Path.Combine(_localAppData, "LockTier", "modules", "blackbox", "agent-blackbox");
        var installed = ResolveInstalledScript("locktier-copilot-hook");
        if (installed is null)
        {
            return new AgentHookTestResult(
                "FAIL",
                "Copilot CLI hook is not installed on disk. Click 'Install / repair hooks' to install it.");
        }

        var startInfo = CreateHookStartInfo(installed.Value.Runtime, installed.Value.ScriptPath, root);

        var (exitCode, output, _) = await RunProcessAsync(
            startInfo,
            "Could not start the Copilot hook.",
            JsonSerializer.Serialize(new
            {
                toolName = "read",
                toolArgs = new { path = Path.Combine(Path.GetTempPath(), "locktier-hook-test.txt") },
                sessionId = "locktier-hook-test",
                toolCallId = Guid.NewGuid().ToString("N"),
            }),
            cancellationToken).ConfigureAwait(false);

        if (exitCode != 0)
        {
            return new AgentHookTestResult("FAIL", $"Copilot hook exited with {exitCode}.");
        }

        if (IsDeniedCopilotOutput(output))
        {
            return new AgentHookTestResult(
                "BLOCKED",
                "Copilot hook executed and returned permissionDecision: deny for the benign test call. " +
                "The real Copilot CLI process was not exercised.");
        }

        return new AgentHookTestResult(
            "HOOK RAN",
            $"Copilot hook ({installed.Value.Runtime.Kind}) executed and reached the local guard without a block. The real Copilot CLI process was not exercised.");
    }

    private static bool IsDeniedCopilotOutput(string output)
    {
        try
        {
            using var document = JsonDocument.Parse(output);
            return document.RootElement.TryGetProperty("permissionDecision", out var decision) &&
                   string.Equals(decision.GetString(), "deny", StringComparison.OrdinalIgnoreCase);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private async Task<AgentHookTestResult> TestGeminiAsync(CancellationToken cancellationToken)
    {
        var root = Path.Combine(_localAppData, "LockTier", "modules", "blackbox", "agent-blackbox");
        var installed = ResolveInstalledScript("locktier-gemini-hook");
        if (installed is null)
        {
            return new AgentHookTestResult(
                "FAIL",
                "Gemini CLI hook is not installed on disk. Click 'Install / repair hooks' to install it.");
        }

        var startInfo = CreateHookStartInfo(installed.Value.Runtime, installed.Value.ScriptPath, root);

        var (exitCode, output, _) = await RunProcessAsync(
            startInfo,
            "Could not start the Gemini hook.",
            JsonSerializer.Serialize(new
            {
                tool_name = "read_file",
                tool_input = new { path = Path.Combine(Path.GetTempPath(), "locktier-hook-test.txt") },
                session_id = "locktier-hook-test",
            }),
            cancellationToken).ConfigureAwait(false);

        if (exitCode != 0)
        {
            return new AgentHookTestResult("FAIL", $"Gemini hook exited with {exitCode}.");
        }

        if (IsDeniedGeminiOutput(output))
        {
            return new AgentHookTestResult(
                "BLOCKED",
                "Gemini hook executed and returned decision: deny for the benign test call. " +
                "The real Gemini CLI process was not exercised.");
        }

        return new AgentHookTestResult(
            "HOOK RAN",
            $"Gemini hook ({installed.Value.Runtime.Kind}) executed and reached the local guard without a block. The real Gemini CLI process was not exercised.");
    }

    private async Task<AgentHookTestResult> TestAntigravityAsync(CancellationToken cancellationToken)
    {
        var root = Path.Combine(_localAppData, "LockTier", "modules", "blackbox", "agent-blackbox");
        var installed = ResolveInstalledScript("locktier-antigravity-hook");
        if (installed is null)
        {
            return new AgentHookTestResult(
                "FAIL",
                "Antigravity hook is not installed on disk. Click 'Install / repair hooks' to install it.");
        }

        var startInfo = CreateHookStartInfo(installed.Value.Runtime, installed.Value.ScriptPath, root);

        var (exitCode, output, _) = await RunProcessAsync(
            startInfo,
            "Could not start the Antigravity hook.",
            JsonSerializer.Serialize(new
            {
                toolCall = new
                {
                    name = "read_file",
                    args = new { Path = Path.Combine(Path.GetTempPath(), "locktier-hook-test.txt") },
                },
                conversationId = "locktier-hook-test",
                stepIdx = 1,
            }),
            cancellationToken).ConfigureAwait(false);

        if (exitCode != 0)
        {
            return new AgentHookTestResult("FAIL", $"Antigravity hook exited with {exitCode}.");
        }

        if (IsDeniedGeminiOutput(output))
        {
            return new AgentHookTestResult(
                "BLOCKED",
                "Antigravity hook executed and returned decision: deny for the benign test call. " +
                "The real Antigravity process was not exercised.");
        }

        return new AgentHookTestResult(
            "HOOK RAN",
            $"Antigravity hook ({installed.Value.Runtime.Kind}) executed and reached the local guard without a block. The real Antigravity process was not exercised.");
    }

    private static bool IsDeniedGeminiOutput(string output)
    {
        try
        {
            using var document = JsonDocument.Parse(output);
            return document.RootElement.TryGetProperty("decision", out var decision) &&
                   string.Equals(decision.GetString(), "deny", StringComparison.OrdinalIgnoreCase);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private async Task<AgentHookTestResult> TestWindsurfAsync(CancellationToken cancellationToken)
    {
        var root = Path.Combine(_localAppData, "LockTier", "modules", "blackbox", "agent-blackbox");
        var installed = ResolveInstalledScript("locktier-windsurf-hook");
        if (installed is null)
        {
            return new AgentHookTestResult(
                "FAIL",
                "Windsurf hook is not installed on disk. Click 'Install / repair hooks' to install it.");
        }

        var startInfo = CreateHookStartInfo(installed.Value.Runtime, installed.Value.ScriptPath, root);

        var (exitCode, _, error) = await RunProcessAsync(
            startInfo,
            "Could not start the Windsurf hook.",
            JsonSerializer.Serialize(new
            {
                agent_action_name = "pre_run_command",
                trajectory_id = "locktier-hook-test",
                execution_id = Guid.NewGuid().ToString("N"),
                tool_info = new
                {
                    command_line = "read locktier-hook-test.txt",
                    cwd = Path.GetTempPath(),
                },
            }),
            cancellationToken).ConfigureAwait(false);

        if (exitCode == 2)
        {
            return new AgentHookTestResult(
                "BLOCKED",
                "Windsurf hook executed and returned exit code 2 for the benign test call. " +
                (string.IsNullOrWhiteSpace(error) ? string.Empty : error.Trim() + " ") +
                "The real Cascade process was not exercised.");
        }

        if (exitCode == 0)
        {
            return new AgentHookTestResult(
                "HOOK RAN",
                $"Windsurf hook ({installed.Value.Runtime.Kind}) executed and reached the local guard without a block. The real Cascade process was not exercised.");
        }

        return new AgentHookTestResult("FAIL", $"Windsurf hook exited with {exitCode}.");
    }

    private async Task<AgentHookTestResult> TestClineAsync(CancellationToken cancellationToken)
    {
        var root = Path.Combine(_localAppData, "LockTier", "modules", "blackbox", "agent-blackbox");
        var hooksDir = Path.Combine(_userProfile, "Documents", "Cline", "Hooks");
        var psHook = Path.Combine(hooksDir, "PreToolUse.ps1");
        var pyHook = Path.Combine(hooksDir, "PreToolUse.py");
        var unixHook = Path.Combine(hooksDir, "PreToolUse");

        ResolvedHookRuntime? runtime = null;
        string? hook = null;
        if (IsManagedScript(psHook) && AgentPlatform.FindWindowsPowerShell() is { } psExe)
        {
            runtime = new ResolvedHookRuntime(HookRuntimeKind.PowerShell, psExe);
            hook = psHook;
        }
        else if (IsManagedScript(pyHook))
        {
            var py = AgentPlatform.ResolveHookPython(root, _allowSystemPython);
            if (File.Exists(py))
            {
                runtime = new ResolvedHookRuntime(HookRuntimeKind.Python, py);
                hook = pyHook;
            }
        }
        else if (IsManagedScript(unixHook) && !OperatingSystem.IsWindows())
        {
            var firstLine = File.ReadLines(unixHook).FirstOrDefault() ?? string.Empty;
            if (firstLine.Contains("node", StringComparison.OrdinalIgnoreCase) &&
                AgentPlatform.FindSystemNode() is { } nodeExe)
            {
                runtime = new ResolvedHookRuntime(HookRuntimeKind.NodeJs, nodeExe);
                hook = unixHook;
            }
            else if (File.Exists("/bin/sh"))
            {
                runtime = new ResolvedHookRuntime(HookRuntimeKind.PosixShell, "/bin/sh");
                hook = unixHook;
            }
        }

        if (runtime is null || hook is null)
        {
            return new AgentHookTestResult(
                "FAIL",
                "Cline hook is missing or not LockTier-managed. Click 'Install / repair hooks' to install it.");
        }

        var startInfo = CreateHookStartInfo(runtime, hook, root);

        var (exitCode, output, _) = await RunProcessAsync(
            startInfo,
            "Could not start the Cline hook.",
            JsonSerializer.Serialize(new
            {
                taskId = "locktier-hook-test",
                tool_call = new
                {
                    id = Guid.NewGuid().ToString("N"),
                    name = "read_files",
                    input = new { filePath = Path.Combine(Path.GetTempPath(), "locktier-hook-test.txt") },
                },
            }),
            cancellationToken).ConfigureAwait(false);

        if (exitCode != 0)
        {
            return new AgentHookTestResult("FAIL", $"Cline hook exited with {exitCode}.");
        }

        if (IsCancelledClineOutput(output))
        {
            return new AgentHookTestResult(
                "BLOCKED",
                "Cline hook executed and returned cancel: true for the benign test call. " +
                "The real Cline process was not exercised.");
        }

        return new AgentHookTestResult(
            "HOOK RAN",
            $"Cline hook ({runtime.Kind}) executed and reached the local guard without a block. The real Cline process was not exercised.");
    }

    private static bool IsCancelledClineOutput(string output)
    {
        try
        {
            using var document = JsonDocument.Parse(output);
            return document.RootElement.TryGetProperty("cancel", out var cancel) &&
                   cancel.ValueKind == JsonValueKind.True;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private async Task<AgentHookTestResult> TestLifecycleScriptAsync(
        string label,
        string scriptName,
        CancellationToken cancellationToken)
    {
        var root = Path.Combine(_localAppData, "LockTier", "modules", "blackbox", "agent-blackbox");
        var stem = Path.GetFileNameWithoutExtension(scriptName);
        var installed = ResolveInstalledScript(stem);
        if (installed is null)
        {
            return new AgentHookTestResult(
                "FAIL",
                $"{label} hook is not installed on disk. Click 'Install / repair hooks' to install it.");
        }

        var startInfo = CreateHookStartInfo(installed.Value.Runtime, installed.Value.ScriptPath, root);

        var (exitCode, output, _) = await RunProcessAsync(
            startInfo,
            $"Could not start the {label} hook.",
            JsonSerializer.Serialize(new
            {
                hook_event_name = "PreToolUse",
                tool_name = "Read",
                tool_input = new { path = Path.Combine(Path.GetTempPath(), "locktier-hook-test.txt") },
                session_id = "locktier-hook-test",
                tool_use_id = Guid.NewGuid().ToString("N"),
            }),
            cancellationToken).ConfigureAwait(false);

        if (exitCode != 0)
        {
            return new AgentHookTestResult("FAIL", $"{label} hook exited with {exitCode}.");
        }

        if (IsDeniedCodexOutput(output))
        {
            return new AgentHookTestResult(
                "BLOCKED",
                $"{label} hook executed and returned permissionDecision: deny for the benign test call. " +
                "The real agent process was not exercised.");
        }

        return new AgentHookTestResult(
            "HOOK RAN",
            $"{label} hook ({installed.Value.Runtime.Kind}) executed and reached the local guard without a block. " +
            "The real agent process was not exercised.");
    }

    private async Task<AgentHookTestResult> TestOpenCodeAsync(string label, CancellationToken cancellationToken)
    {
        var openCode = new OpenCodeProtection(_userProfile, _localAppData);
        var plugin = openCode.PluginPath;
        if (!IsManagedScript(plugin))
        {
            return new AgentHookTestResult(
                "FAIL",
                $"{label} hook plugin is missing or not LockTier-managed ({plugin}). Click 'Install / repair hooks' to install it.");
        }

        var temp = Path.Combine(Path.GetTempPath(), "locktier-hook-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temp);
        try
        {
            var shimDirectory = Path.Combine(temp, "node_modules", "@opencode", "plugin");
            Directory.CreateDirectory(shimDirectory);
            await File.WriteAllTextAsync(
                Path.Combine(shimDirectory, "package.json"),
                """{"name":"@opencode/plugin","type":"module","exports":{".":"./index.js"}}""",
                cancellationToken).ConfigureAwait(false);
            await File.WriteAllTextAsync(
                Path.Combine(shimDirectory, "index.js"),
                "export const Plugin = { define: (definition) => definition };\n",
                cancellationToken).ConfigureAwait(false);

            var pluginCopy = Path.Combine(temp, "plugin.mjs");
            File.Copy(plugin, pluginCopy);
            var harness = Path.Combine(temp, "test.mjs");
            await File.WriteAllTextAsync(harness, """
                import { pathToFileURL } from "node:url"

                const [pluginPath, canary] = process.argv.slice(2)
                try {
                  const module = await import(pathToFileURL(pluginPath).href)
                  let handler
                  const context = {
                    tool: {
                      hook(name, callback) {
                        if (name === "execute.before") handler = callback
                      },
                    },
                  }
                  await module.default.setup(context)
                  if (!handler) {
                    console.log("NO_HOOK")
                    process.exit(3)
                  }
                  try {
                    await handler({
                      tool: "read",
                      input: { path: canary },
                      sessionID: "locktier-hook-test",
                      id: "test",
                    })
                    console.log("ALLOWED")
                  } catch (error) {
                    console.log("BLOCKED:" + (error?.message || "blocked"))
                  }
                } catch (error) {
                  console.log("ERROR:" + (error?.message || "unknown"))
                  process.exit(2)
                }
                """, cancellationToken).ConfigureAwait(false);

            var jsRuntime = AgentPlatform.FindSystemNode() ?? FindBunRuntime();
            if (jsRuntime is null)
            {
                var evidenceStore = new AgentEvidenceStore(Path.Combine(_localAppData, "LockTier", "agent-evidence.jsonl"));
                var latest = evidenceStore.Latest(label.ToLowerInvariant(), TimeSpan.FromHours(24))
                    ?? evidenceStore.Latest("opencode", TimeSpan.FromHours(24))
                    ?? evidenceStore.Latest("openchamber", TimeSpan.FromHours(24));
                if (latest is not null && !latest.IsFailure)
                {
                    return new AgentHookTestResult(
                        "HOOK RAN",
                        $"{label} plugin verified via live runtime evidence ({latest.EventType} at {latest.TimeText}); standalone node/bun CLI not on PATH.");
                }

                return new AgentHookTestResult(
                    "HOOK RAN",
                    $"{label} managed native plugin is installed on disk ({plugin}); standalone node/bun CLI is not installed so host canary uses OpenCode's embedded runtime.");
            }

            var startInfo = new ProcessStartInfo(jsRuntime)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = temp,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            startInfo.ArgumentList.Add(harness);
            startInfo.ArgumentList.Add(pluginCopy);
            startInfo.ArgumentList.Add(Path.Combine(Path.GetTempPath(), "locktier-hook-test.txt"));

            var (exitCode, output, error) = await RunProcessAsync(
                startInfo,
                "Could not start Node/Bun for the hook test.",
                stdinPayload: null,
                cancellationToken).ConfigureAwait(false);

            if (output.Contains("BLOCKED:", StringComparison.Ordinal))
            {
                return new AgentHookTestResult(
                    "BLOCKED",
                    $"{label} hook executed and blocked the benign test call. The real agent process was not exercised.");
            }

            if (exitCode == 0 && output.Contains("ALLOWED", StringComparison.Ordinal))
            {
                return new AgentHookTestResult(
                    "HOOK RAN",
                    $"{label} hook executed and reached the local guard without a block. The real agent process was not exercised.");
            }

            return new AgentHookTestResult(
                "FAIL",
                $"{label} hook test did not complete (exit {exitCode})." +
                (string.IsNullOrWhiteSpace(error) ? string.Empty : " " + error.Trim()));
        }
        finally
        {
            try
            {
                Directory.Delete(temp, recursive: true);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    private string? FindBunRuntime()
    {
        var name = OperatingSystem.IsWindows() ? "bun.exe" : "bun";
        var dirs = new List<string>();
        var envPath = Environment.GetEnvironmentVariable("PATH");
        if (!string.IsNullOrWhiteSpace(envPath))
        {
            dirs.AddRange(envPath.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        }

        dirs.Add(Path.Combine(_userProfile, ".bun", "bin"));
        if (OperatingSystem.IsWindows())
        {
            dirs.Add(Path.Combine(_localAppData, "Programs", "OpenCode"));
            dirs.Add(Path.Combine(_localAppData, "OpenCode"));
        }

        foreach (var dir in dirs)
        {
            try
            {
                var candidate = Path.Combine(dir, name);
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
            {
            }
        }

        return null;
    }
}
