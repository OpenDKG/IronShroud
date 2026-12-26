// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using LockTier.Contracts.Blackbox;

namespace LockTier.Presentation;

/// <summary>
/// Installs a Cursor user-level <c>preToolUse</c> hook in <c>~/.cursor/hooks.json</c>. Existing
/// hooks and unrelated keys are preserved; project-level Cursor hooks are never touched.
/// </summary>
public sealed class CursorProtection
{
    private const string ScriptStem = "locktier-cursor-hook";

    private const string Marker = "locktier-cursor-hook.py";

    private readonly string _userProfile;

    private readonly string _localAppData;

    private readonly bool _allowSystemPython;

    public CursorProtection(string? userProfile = null, string? localAppData = null)
    {
        _userProfile = userProfile ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        _localAppData = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        _allowSystemPython = localAppData is null;
    }

    public string ConfigDirectory => Path.Combine(_userProfile, ".cursor");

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

    private string ManagedCommand => HookRuntime is { } rt
        ? AgentPlatform.BuildPosixCommandLine(rt, HookScriptPath)
        : $"\"{AgentPlatform.ResolveHookPython(BlackboxAgentRoot, _allowSystemPython)}\" \"{HookScriptPath}\"";

    public bool IsCursorDetected => Directory.Exists(ConfigDirectory) || File.Exists(HooksPath) || AgentBinaryLocator.IsCursorAvailable();

    public bool IsInstalled => HookRuntime is { } rt && File.Exists(rt.ExecutablePath) && File.Exists(HookScriptPath) && HasHookEntry();

    public bool EnsureInstalled()
    {
        var runtime = HookRuntime;
        if (!IsCursorDetected || runtime is null || !File.Exists(runtime.ExecutablePath))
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
            var script = AgentNativeHookScript.Build(runtime.Kind, "cursor", BuildHookScript);
            Directory.CreateDirectory(BlackboxAgentRoot);
            if (!File.Exists(HookScriptPath) || File.ReadAllText(HookScriptPath) != script)
            {
                File.WriteAllText(
                    HookScriptPath,
                    script,
                    new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }

            return MergeHookEntry();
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
            if (root?["hooks"] is not JsonObject hooks ||
                hooks["preToolUse"] is not JsonArray handlers)
            {
                return;
            }

            var removed = false;
            for (var index = handlers.Count - 1; index >= 0; index--)
            {
                if (handlers[index] is JsonObject handler && IsOwnedHandler(handler))
                {
                    handlers.RemoveAt(index);
                    removed = true;
                }
            }

            if (!removed)
            {
                return;
            }

            if (handlers.Count == 0)
            {
                hooks.Remove("preToolUse");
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
            return root?["hooks"] is JsonObject hooks &&
                   hooks["preToolUse"] is JsonArray handlers &&
                   handlers.OfType<JsonObject>().Any(IsCurrentHandler) &&
                   !handlers.OfType<JsonObject>().Any(IsLegacyHandler);
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    private bool IsCurrentHandler(JsonObject handler) =>
        handler["command"] is JsonValue value &&
        value.TryGetValue<string>(out var command) &&
        string.Equals(command, ManagedCommand, StringComparison.OrdinalIgnoreCase);

    private static bool IsLegacyHandler(JsonObject handler) =>
        handler["command"] is JsonValue value &&
        value.TryGetValue<string>(out var command) &&
        LegacyHookIdentity.IsLegacyCommand(command);

    private bool IsOwnedHandler(JsonObject handler) =>
        IsCurrentHandler(handler) ||
        IsLegacyHandler(handler) ||
        (handler["command"] is JsonValue value &&
         value.TryGetValue<string>(out var command) &&
         AgentPlatform.ContainsManagedHookStem(command, ScriptStem));

    private bool MergeHookEntry()
    {
        JsonObject root;
        if (File.Exists(HooksPath))
        {
            if (JsonNode.Parse(File.ReadAllText(HooksPath)) is not JsonObject existing)
            {
                return false;
            }

            root = existing;
        }
        else
        {
            root = new JsonObject();
        }

        if (root["version"] is JsonNode version &&
            (version is not JsonValue value ||
             !value.TryGetValue<int>(out var versionNumber) ||
             versionNumber != 1))
        {
            return false;
        }

        if (root["hooks"] is not null && root["hooks"] is not JsonObject)
        {
            return false;
        }

        if (root["hooks"] is not JsonObject hooks)
        {
            hooks = new JsonObject();
            root["hooks"] = hooks;
        }

        if (hooks["preToolUse"] is not null && hooks["preToolUse"] is not JsonArray)
        {
            return false;
        }

        if (hooks["preToolUse"] is not JsonArray handlers)
        {
            handlers = new JsonArray();
            hooks["preToolUse"] = handlers;
        }

        if (HasHookEntry())
        {
            return true;
        }

        for (var i = handlers.Count - 1; i >= 0; i--)
        {
            if (handlers[i] is JsonObject existingHandler && IsOwnedHandler(existingHandler))
            {
                handlers.RemoveAt(i);
            }
        }

        root["version"] = 1;
        handlers.Add(new JsonObject
        {
            ["command"] = ManagedCommand,
            ["matcher"] = "*",
            ["timeout"] = 10,
        });

        StorageSafety.BackupFile(HooksPath);
        Directory.CreateDirectory(ConfigDirectory);
        File.WriteAllText(
            HooksPath,
            root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }),
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        return true;
    }

    private static string BuildHookScript() => AgentPlatform.AdaptHookScript("""
        # Managed by LockTier. Calls the local Blackbox guard for Cursor preToolUse hooks.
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
                    "framework": "cursor",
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
                tool = str(payload.get("tool_name", ""))
                parsed_args = payload.get("tool_input") or {}
                safety = _check_command_safety(parsed_args, _load_protected_paths())
                if safety is not None:
                    if _is_audit_mode():
                        record("GUARD_ALLOWED", tool, "audit", "audited", int((time.monotonic() - started) * 1000), error_code=safety[0])
                        print(json.dumps({"permission": "allow"}))
                        return
                    record(
                        "GUARD_BLOCKED",
                        tool,
                        "block",
                        "blocked",
                        int((time.monotonic() - started) * 1000),
                        error_code=safety[0])
                    print(json.dumps({
                        "permission": "deny",
                        "user_message": safety[1],
                        "agent_message": safety[1],
                    }))
                    return
                decision = None
                try:
                    with contextlib.redirect_stdout(sys.stderr):
                        from plugins.blackbox.guard.hooks import on_pre_tool_call

                        decision = on_pre_tool_call(
                            tool_name=tool,
                            args=parsed_args,
                            session_id=str(payload.get("conversation_id", "")),
                            tool_call_id=str(payload.get("tool_use_id", "")),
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
                    message = decision.get("message") or "Blocked by LockTier/Blackbox"
                    print(json.dumps({
                        "permission": "deny",
                        "user_message": message,
                        "agent_message": message,
                    }))
                else:
                    print(json.dumps({"permission": "allow"}))
            except Exception as exc:
                duration_ms = int((time.monotonic() - started) * 1000)
                if _is_fail_closed():
                    record("GUARD_FAILED", tool, "block", "failed_closed", duration_ms, type(exc).__name__)
                    msg = "Blocked by LockTier (Fail-closed strict mode): Blackbox guard is unavailable or failed to verify this tool call."
                    print(json.dumps({
                        "permission": "deny",
                        "user_message": msg,
                        "agent_message": msg,
                    }))
                else:
                    # Fail open: a Blackbox or hook fault must not break Cursor.
                    record("GUARD_FAILED", tool, "", "error", duration_ms, type(exc).__name__)
                    print(json.dumps({"permission": "allow"}))


        if __name__ == "__main__":
            main()
        """.Replace("# <<LOCKTIER_COMMAND_GUARD>>", AgentCommandGuard.PythonHelpers, StringComparison.Ordinal));
}
