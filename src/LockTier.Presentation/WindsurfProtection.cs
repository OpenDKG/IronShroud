// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using LockTier.Contracts.Blackbox;

namespace LockTier.Presentation;

/// <summary>
/// Installs user-level Windsurf Cascade pre-hooks in ~/.codeium/windsurf/hooks.json. Only the three
/// blocking pre-hook events are registered; unrelated hooks and settings are preserved.
/// </summary>
public sealed class WindsurfProtection
{
    private const string ScriptStem = "locktier-windsurf-hook";

    private const string Marker = "locktier-windsurf-hook.py";

    private static readonly string[] Events =
    [
        "pre_run_command",
        "pre_write_code",
        "pre_mcp_tool_use",
    ];

    private readonly string _userProfile;

    private readonly string _localAppData;

    private readonly bool _allowSystemPython;

    public WindsurfProtection(string? userProfile = null, string? localAppData = null)
    {
        _userProfile = userProfile ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        _localAppData = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        _allowSystemPython = localAppData is null;
    }

    public string ConfigDirectory => Path.Combine(_userProfile, ".codeium", "windsurf");

    public string HooksPath => Path.Combine(ConfigDirectory, "hooks.json");

    private string BlackboxAgentRoot => Path.Combine(
        _localAppData,
        "LockTier",
        "modules",
        "blackbox",
        "agent-blackbox");

    private ResolvedHookRuntime? HookRuntime => AgentPlatform.ResolveHookRuntime(BlackboxAgentRoot, _allowSystemPython);

    private HookRuntimeKind ActiveRuntimeKind => HookRuntime?.Kind ?? HookRuntimeKind.Python;

    public string HookScriptPath => Path.Combine(BlackboxAgentRoot, ScriptStem + AgentPlatform.ScriptExtension(ActiveRuntimeKind));

    public IReadOnlyList<string> AllAllowedHookPaths =>
        [HooksPath, .. AgentPlatform.ManagedScriptVariants(BlackboxAgentRoot, ScriptStem)];

    // Windows Cascade hooks run through PowerShell ("powershell" key); macOS/Linux hooks run
    // through the POSIX shell ("command" key).
    private static string CommandKey => OperatingSystem.IsWindows() ? "powershell" : "command";

    private string ManagedCommand => HookRuntime is { } rt
        ? (OperatingSystem.IsWindows()
            ? AgentPlatform.BuildPowerShellCommandLine(rt, HookScriptPath)
            : AgentPlatform.BuildPosixCommandLine(rt, HookScriptPath))
        : (OperatingSystem.IsWindows()
            ? $"& \"{AgentPlatform.ResolveHookPython(BlackboxAgentRoot, _allowSystemPython)}\" \"{HookScriptPath}\""
            : $"\"{AgentPlatform.ResolveHookPython(BlackboxAgentRoot, _allowSystemPython)}\" \"{HookScriptPath}\"");

    public bool IsWindsurfDetected => Directory.Exists(ConfigDirectory) || File.Exists(HooksPath) || AgentBinaryLocator.IsWindsurfAvailable();

    public bool IsInstalled => HookRuntime is { } rt && File.Exists(rt.ExecutablePath) && File.Exists(HookScriptPath) && HasHookEntry();

    public bool EnsureInstalled()
    {
        var runtime = HookRuntime;
        if (!IsWindsurfDetected || runtime is null || !File.Exists(runtime.ExecutablePath))
        {
            return false;
        }

        try
        {
            if (StorageSafety.IsReparsePointInPath(ConfigDirectory) ||
                StorageSafety.IsReparsePointInPath(HooksPath) ||
                StorageSafety.IsReparsePointInPath(HookScriptPath))
            {
                return false;
            }

            AgentPlatform.DeleteInactiveScriptVariants(BlackboxAgentRoot, ScriptStem, HookScriptPath);
            var script = AgentNativeHookScript.Build(runtime.Kind, "windsurf", BuildHookScript);
            Directory.CreateDirectory(BlackboxAgentRoot);
            if (!File.Exists(HookScriptPath) || File.ReadAllText(HookScriptPath) != script)
            {
                File.WriteAllText(
                    HookScriptPath,
                    script,
                    new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }

            return MergeHookEntries();
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    public void Remove()
    {
        try
        {
            if (StorageSafety.IsReparsePointInPath(HookScriptPath) ||
                StorageSafety.IsReparsePointInPath(HooksPath))
            {
                return;
            }

            foreach (var variant in AgentPlatform.ManagedScriptVariants(BlackboxAgentRoot, ScriptStem))
            {
                if (File.Exists(variant) && !StorageSafety.IsReparsePointInPath(variant))
                {
                    File.Delete(variant);
                }
            }

            if (!File.Exists(HooksPath))
            {
                return;
            }

            var root = JsonNode.Parse(File.ReadAllText(HooksPath)) as JsonObject;
            if (root?["hooks"] is not JsonObject hooks)
            {
                return;
            }

            var removed = false;
            foreach (var eventName in Events)
            {
                if (hooks[eventName] is not JsonArray handlers)
                {
                    continue;
                }

                for (var index = handlers.Count - 1; index >= 0; index--)
                {
                    if (handlers[index] is JsonObject handler && IsOwnedHandler(handler))
                    {
                        handlers.RemoveAt(index);
                        removed = true;
                    }
                }

                if (handlers.Count == 0)
                {
                    hooks.Remove(eventName);
                }
            }

            if (!removed)
            {
                return;
            }

            if (hooks.Count == 0)
            {
                root.Remove("hooks");
            }

            StorageSafety.BackupFile(HooksPath);
            File.WriteAllText(
                HooksPath,
                root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }),
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException)
        {
        }
    }

    private bool HasHookEntry()
    {
        try
        {
            if (!File.Exists(HooksPath))
            {
                return false;
            }

            var root = JsonNode.Parse(File.ReadAllText(HooksPath)) as JsonObject;
            if (root?["hooks"] is not JsonObject hooks)
            {
                return false;
            }

            var hasCurrent = false;
            foreach (var eventName in Events)
            {
                if (hooks[eventName] is JsonArray handlers)
                {
                    if (handlers.OfType<JsonObject>().Any(IsLegacyHandler))
                    {
                        return false;
                    }

                    if (handlers.OfType<JsonObject>().Any(IsCurrentHandler))
                    {
                        hasCurrent = true;
                    }
                }
            }

            return hasCurrent;
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    private bool IsCurrentHandler(JsonObject handler) =>
        handler[CommandKey] is JsonValue value &&
        value.TryGetValue<string>(out var command) &&
        string.Equals(command, ManagedCommand, StringComparison.OrdinalIgnoreCase);

    private static bool IsLegacyHandler(JsonObject handler) =>
        handler[CommandKey] is JsonValue value &&
        value.TryGetValue<string>(out var command) &&
        LegacyHookIdentity.IsLegacyCommand(command);

    private bool IsOwnedHandler(JsonObject handler) =>
        IsCurrentHandler(handler) ||
        IsLegacyHandler(handler) ||
        (handler[CommandKey] is JsonValue value &&
         value.TryGetValue<string>(out var command) &&
         AgentPlatform.ContainsManagedHookStem(command, ScriptStem));

    private bool MergeHookEntries()
    {
        var root = File.Exists(HooksPath)
            ? JsonNode.Parse(File.ReadAllText(HooksPath)) as JsonObject
            : new JsonObject();
        if (root is null)
        {
            return false;
        }

        if (root["hooks"] is not JsonObject hooks)
        {
            if (root["hooks"] is not null)
            {
                return false;
            }

            hooks = new JsonObject();
            root["hooks"] = hooks;
        }

        foreach (var eventName in Events)
        {
            if (hooks[eventName] is not JsonArray handlers)
            {
                if (hooks[eventName] is not null)
                {
                    return false;
                }

                handlers = new JsonArray();
                hooks[eventName] = handlers;
            }

            for (var i = handlers.Count - 1; i >= 0; i--)
            {
                if (handlers[i] is JsonObject existingHandler && IsOwnedHandler(existingHandler) && !IsCurrentHandler(existingHandler))
                {
                    handlers.RemoveAt(i);
                }
            }

            if (handlers.OfType<JsonObject>().Any(IsCurrentHandler))
            {
                continue;
            }

            handlers.Add(new JsonObject
            {
                [CommandKey] = ManagedCommand,
                ["show_output"] = false,
            });
        }

        StorageSafety.BackupFile(HooksPath);
        Directory.CreateDirectory(ConfigDirectory);
        File.WriteAllText(
            HooksPath,
            root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }),
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        return true;
    }

    private static string BuildHookScript() => AgentPlatform.AdaptHookScript("""
        # Managed by LockTier. Calls the local Blackbox guard for Windsurf Cascade pre-hooks.
        import datetime
        import contextlib
        import json
        import os
        import sys
        import time
        from pathlib import Path

        ROOT = Path(__file__).resolve().parent
        sys.path.insert(0, str(ROOT))
        EVIDENCE = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "LockTier" / "agent-evidence.jsonl"


        # <<LOCKTIER_COMMAND_GUARD>>


        def record(event_type, tool, decision, guard_status, duration_ms, error_code=""):
            try:
                EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
                if EVIDENCE.exists() and EVIDENCE.stat().st_size > 1_000_000:
                    lines = EVIDENCE.read_text(encoding="utf-8").splitlines()[-500:]
                    EVIDENCE.write_text("\n".join(lines) + "\n", encoding="utf-8")
                entry = {
                    "timestampUtc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "framework": "windsurf",
                    "eventType": event_type,
                    "tool": tool,
                    "decision": decision,
                    "guardStatus": guard_status,
                    "durationMs": duration_ms,
                    "errorCode": error_code,
                }
                with EVIDENCE.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(entry) + "\n")
            except Exception:
                pass


        def main() -> None:
            started = time.monotonic()
            tool = ""
            try:
                payload = json.load(sys.stdin)
                action = str(payload.get("agent_action_name", ""))
                info = payload.get("tool_info") or {}
                if action == "pre_run_command":
                    tool = "run_command"
                    args = {"command": info.get("command_line", ""), "cwd": info.get("cwd", "")}
                elif action == "pre_write_code":
                    tool = "write_code"
                    args = {"file_path": info.get("file_path", ""), "edits": info.get("edits", [])}
                elif action == "pre_mcp_tool_use":
                    tool = str(info.get("tool_name") or info.get("name") or "mcp_tool")
                    args = info.get("tool_input") or info.get("args") or info
                else:
                    tool = action or "unknown"
                    args = info

                safety = _check_command_safety(args, _load_protected_paths())
                if safety is not None:
                    if _is_audit_mode():
                        record("GUARD_ALLOWED", tool, "audit", "audited", int((time.monotonic() - started) * 1000), error_code=safety[0])
                        return
                    record(
                        "GUARD_BLOCKED",
                        tool,
                        "block",
                        "blocked",
                        int((time.monotonic() - started) * 1000),
                        error_code=safety[0])
                    print(safety[1], file=sys.stderr)
                    sys.exit(2)

                decision = None
                try:
                    with contextlib.redirect_stdout(sys.stderr):
                        from plugins.blackbox.guard.hooks import on_pre_tool_call

                        decision = on_pre_tool_call(
                            tool_name=tool,
                            args=args,
                            session_id=str(payload.get("trajectory_id") or payload.get("session_id") or ""),
                            tool_call_id=str(payload.get("execution_id") or ""),
                        )
                except ImportError:
                    if not _is_native_guard_active():
                        raise
                    decision = {"action": "allow"}
                blocked = bool(decision and decision.get("action") == "block") and not _is_audit_mode()
                record(
                    "GUARD_BLOCKED" if blocked else "GUARD_ALLOWED",
                    tool,
                    "block" if blocked else "allowed",
                    "blocked" if blocked else "allowed",
                    int((time.monotonic() - started) * 1000))
                if blocked:
                    print(decision.get("message") or "Blocked by LockTier/Blackbox", file=sys.stderr)
                    sys.exit(2)
            except Exception as exc:
                duration_ms = int((time.monotonic() - started) * 1000)
                if _is_fail_closed():
                    record("GUARD_FAILED", tool, "block", "failed_closed", duration_ms, type(exc).__name__)
                    print("Blocked by LockTier (Fail-closed strict mode): Blackbox guard is unavailable or failed to verify this tool call.", file=sys.stderr)
                    sys.exit(2)
                # Fail open: a Blackbox or hook fault must not break Windsurf.
                record("GUARD_FAILED", tool, "", "error", duration_ms, type(exc).__name__)


        if __name__ == "__main__":
            main()
        """.Replace("# <<LOCKTIER_COMMAND_GUARD>>", AgentCommandGuard.PythonHelpers, StringComparison.Ordinal));
}
