// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using LockTier.Contracts.Blackbox;

namespace LockTier.Presentation;

/// <summary>
/// Installs a Gemini CLI <c>BeforeTool</c> hook in the user's ~/.gemini/settings.json. Antigravity
/// history and MCP files are never touched; detection requires the Gemini settings file rather
/// than the shared ~/.gemini directory alone.
/// </summary>
public sealed class GeminiProtection
{
    private const string ScriptStem = "locktier-gemini-hook";

    private const string Marker = "locktier-gemini-hook.py";

    private readonly string _userProfile;

    private readonly string _localAppData;

    private readonly bool _allowSystemPython;

    public GeminiProtection(string? userProfile = null, string? localAppData = null)
    {
        _userProfile = userProfile ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        _localAppData = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        _allowSystemPython = localAppData is null;
    }

    public string ConfigDirectory => Path.Combine(_userProfile, ".gemini");

    public string SettingsPath => Path.Combine(ConfigDirectory, "settings.json");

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
        [SettingsPath, .. AgentPlatform.ManagedScriptVariants(BlackboxAgentRoot, ScriptStem)];

    private string ManagedCommand => HookRuntime is { } rt
        ? AgentPlatform.BuildPosixCommandLine(rt, HookScriptPath)
        : $"\"{AgentPlatform.ResolveHookPython(BlackboxAgentRoot, _allowSystemPython)}\" \"{HookScriptPath}\"";

    public bool IsGeminiDetected => File.Exists(SettingsPath) || AgentBinaryLocator.IsGeminiAvailable();

    public bool IsInstalled => HookRuntime is { } rt && File.Exists(rt.ExecutablePath) && File.Exists(HookScriptPath) && HasHookEntry();

    public bool EnsureInstalled()
    {
        var runtime = HookRuntime;
        if (!IsGeminiDetected || runtime is null || !File.Exists(runtime.ExecutablePath))
        {
            return false;
        }

        try
        {
            if (StorageSafety.IsReparsePointInPath(ConfigDirectory) ||
                StorageSafety.IsReparsePointInPath(SettingsPath) ||
                StorageSafety.IsReparsePointInPath(HookScriptPath))
            {
                return false;
            }

            AgentPlatform.DeleteInactiveScriptVariants(BlackboxAgentRoot, ScriptStem, HookScriptPath);
            var script = AgentNativeHookScript.Build(runtime.Kind, "gemini", BuildHookScript);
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
                StorageSafety.IsReparsePointInPath(SettingsPath))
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

            if (!File.Exists(SettingsPath))
            {
                return;
            }

            var root = JsonNode.Parse(File.ReadAllText(SettingsPath)) as JsonObject;
            if (root?["hooks"] is not JsonObject hooks ||
                hooks["BeforeTool"] is not JsonArray groups)
            {
                return;
            }

            var removed = false;
            for (var index = groups.Count - 1; index >= 0; index--)
            {
                if (groups[index] is not JsonObject group ||
                    group["hooks"] is not JsonArray handlers)
                {
                    continue;
                }

                for (var handlerIndex = handlers.Count - 1; handlerIndex >= 0; handlerIndex--)
                {
                    if (handlers[handlerIndex] is JsonObject handler &&
                        (IsOwnedHandler(handler) ||
                         handler["command"]?.ToString().Contains(Marker, StringComparison.Ordinal) == true))
                    {
                        handlers.RemoveAt(handlerIndex);
                        removed = true;
                    }
                }

                if (handlers.Count == 0)
                {
                    groups.RemoveAt(index);
                }
            }

            if (!removed)
            {
                return;
            }

            if (groups.Count == 0)
            {
                hooks.Remove("BeforeTool");
            }

            if (hooks.Count == 0)
            {
                root.Remove("hooks");
            }

            StorageSafety.BackupFile(SettingsPath);
            File.WriteAllText(
                SettingsPath,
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
            if (!File.Exists(SettingsPath))
            {
                return false;
            }

            var root = JsonNode.Parse(File.ReadAllText(SettingsPath)) as JsonObject;
            if (root?["hooks"] is not JsonObject hooks || hooks["BeforeTool"] is not JsonArray groups)
            {
                return false;
            }

            var hasCurrent = false;
            foreach (var group in groups.OfType<JsonObject>())
            {
                if (group["hooks"] is not JsonArray handlers) continue;
                if (handlers.OfType<JsonObject>().Any(IsLegacyHandler)) return false;
                if (handlers.OfType<JsonObject>().Any(IsCurrentHandler)) hasCurrent = true;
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
        var root = File.Exists(SettingsPath)
            ? JsonNode.Parse(File.ReadAllText(SettingsPath)) as JsonObject
            : new JsonObject();
        if (root is null)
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

        if (hooks["BeforeTool"] is not null && hooks["BeforeTool"] is not JsonArray)
        {
            return false;
        }

        if (hooks["BeforeTool"] is not JsonArray groups)
        {
            groups = new JsonArray();
            hooks["BeforeTool"] = groups;
        }

        if (HasHookEntry())
        {
            return true;
        }

        for (var gi = groups.Count - 1; gi >= 0; gi--)
        {
            if (groups[gi] is not JsonObject group || group["hooks"] is not JsonArray handlers)
            {
                continue;
            }

            for (var hi = handlers.Count - 1; hi >= 0; hi--)
            {
                if (handlers[hi] is JsonObject existingHandler && IsOwnedHandler(existingHandler))
                {
                    handlers.RemoveAt(hi);
                }
            }

            if (handlers.Count == 0)
            {
                groups.RemoveAt(gi);
            }
        }

        groups.Add(new JsonObject
        {
            ["matcher"] = "*",
            ["hooks"] = new JsonArray
            {
                new JsonObject
                {
                    ["name"] = "locktier-guard",
                    ["type"] = "command",
                    ["command"] = ManagedCommand,
                    ["timeout"] = 10000,
                },
            },
        });

        StorageSafety.BackupFile(SettingsPath);
        Directory.CreateDirectory(ConfigDirectory);
        File.WriteAllText(
            SettingsPath,
            root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }),
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        return true;
    }

    private static string BuildHookScript() => AgentPlatform.AdaptHookScript("""
        # Managed by LockTier. Calls the local Blackbox guard for Gemini CLI BeforeTool hooks.
        import contextlib
        import datetime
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
                    "framework": "gemini",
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
                raw_args = payload.get("tool_input")
                parsed_args = dict(raw_args) if isinstance(raw_args, dict) else {}
                # Gemini's read_file passes absolute_path; the vendor guard reads path.
                if not parsed_args.get("path") and isinstance(parsed_args.get("absolute_path"), str):
                    parsed_args["path"] = parsed_args["absolute_path"]
                safety = _check_command_safety(parsed_args, _load_protected_paths())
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
                    print(json.dumps({
                        "decision": "deny",
                        "reason": safety[1],
                    }))
                    return
                decision = None
                try:
                    with contextlib.redirect_stdout(sys.stderr):
                        from plugins.blackbox.guard.hooks import on_pre_tool_call

                        decision = on_pre_tool_call(
                            tool_name=tool,
                            args=parsed_args,
                            session_id=str(payload.get("session_id", "")),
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
                    print(json.dumps({
                        "decision": "deny",
                        "reason": decision.get("message") or "Blocked by LockTier/Blackbox",
                    }))
            except Exception as exc:
                duration_ms = int((time.monotonic() - started) * 1000)
                if _is_fail_closed():
                    record("GUARD_FAILED", tool, "block", "failed_closed", duration_ms, type(exc).__name__)
                    print(json.dumps({
                        "decision": "deny",
                        "reason": "Blocked by LockTier (Fail-closed strict mode): Blackbox guard is unavailable or failed to verify this tool call.",
                    }))
                else:
                    # Fail open: a Blackbox or hook fault must not break Gemini CLI.
                    record("GUARD_FAILED", tool, "", "error", duration_ms, type(exc).__name__)


        if __name__ == "__main__":
            main()
        """.Replace("# <<LOCKTIER_COMMAND_GUARD>>", AgentCommandGuard.PythonHelpers, StringComparison.Ordinal));
}
