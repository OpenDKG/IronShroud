// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using LockTier.Contracts.Blackbox;

namespace LockTier.Presentation;

/// <summary>
/// Installs a LockTier-owned Copilot CLI user hook file at
/// <c>~/.copilot/hooks/locktier.json</c>. Copilot combines all user hook files; this adapter never
/// rewrites another hook file.
/// </summary>
public sealed class CopilotProtection
{
    private const string ScriptStem = "locktier-copilot-hook";

    private const string Marker = "locktier-copilot-hook.py";
    private const string HookFileName = "locktier.json";

    private readonly string _userProfile;

    private readonly string _localAppData;

    private readonly bool _allowSystemPython;

    public CopilotProtection(string? userProfile = null, string? localAppData = null)
    {
        _userProfile = userProfile ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        _localAppData = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        _allowSystemPython = localAppData is null;
    }

    public string ConfigDirectory => Path.Combine(_userProfile, ".copilot");

    public string HooksDirectory => Path.Combine(ConfigDirectory, "hooks");

    public string HooksPath => Path.Combine(HooksDirectory, HookFileName);

    public string PreRenameHooksPath =>
        Path.Combine(HooksDirectory, LockTier.Contracts.LegacyIdentity.CopilotHookFileName);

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
        [HooksPath, PreRenameHooksPath, .. AgentPlatform.ManagedScriptVariants(BlackboxAgentRoot, ScriptStem)];

    public bool IsCopilotDetected => Directory.Exists(ConfigDirectory) || AgentBinaryLocator.IsCopilotAvailable();

    public bool IsInstalled
    {
        get
        {
            try
            {
                var rt = HookRuntime;
                return rt is not null &&
                       File.Exists(rt.ExecutablePath) &&
                       File.Exists(HookScriptPath) &&
                       File.Exists(HooksPath) &&
                       File.ReadAllText(HooksPath).Contains(Path.GetFileName(HookScriptPath), StringComparison.OrdinalIgnoreCase);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }
    }

    public bool EnsureInstalled()
    {
        var runtime = HookRuntime;
        if (!IsCopilotDetected || runtime is null || !File.Exists(runtime.ExecutablePath))
        {
            return false;
        }

        try
        {
            if (StorageSafety.IsReparsePointInPath(ConfigDirectory) ||
                StorageSafety.IsReparsePointInPath(HooksDirectory) ||
                StorageSafety.IsReparsePointInPath(HooksPath) ||
                StorageSafety.IsReparsePointInPath(HookScriptPath))
            {
                return false;
            }

            if (File.Exists(HooksPath) &&
                !File.ReadAllText(HooksPath).Contains("Managed by LockTier", StringComparison.Ordinal))
            {
                return false;
            }

            AgentPlatform.DeleteInactiveScriptVariants(BlackboxAgentRoot, ScriptStem, HookScriptPath);
            var script = AgentNativeHookScript.Build(runtime.Kind, "copilot", BuildHookScript);
            Directory.CreateDirectory(BlackboxAgentRoot);
            if (!File.Exists(HookScriptPath) || File.ReadAllText(HookScriptPath) != script)
            {
                File.WriteAllText(
                    HookScriptPath,
                    script,
                    new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }

            var hookArgs = AgentPlatform.BuildHookArgs(runtime.Kind, HookScriptPath);
            var hook = new JsonObject
            {
                ["description"] = "Managed by LockTier. Local GitHub Copilot CLI guard hook.",
                ["version"] = 1,
                ["hooks"] = new JsonObject
                {
                    ["preToolUse"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["type"] = "command",
                            ["exec"] = runtime.ExecutablePath,
                            ["args"] = new JsonArray(hookArgs.Select(a => (JsonNode?)JsonValue.Create(a)).ToArray()),
                            ["timeoutSec"] = 10,
                        },
                    },
                },
            };
            var content = hook.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
            RemovePreRenameHook();
            if (!File.Exists(HooksPath) || File.ReadAllText(HooksPath) != content)
            {
                StorageSafety.BackupFile(HooksPath);
                Directory.CreateDirectory(HooksDirectory);
                File.WriteAllText(
                    HooksPath,
                    content,
                    new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }

            return true;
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

            if (File.Exists(HooksPath) &&
                File.ReadAllText(HooksPath).Contains("Managed by LockTier", StringComparison.Ordinal))
            {
                StorageSafety.BackupFile(HooksPath);
                File.Delete(HooksPath);
            }

            RemovePreRenameHook();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    private void RemovePreRenameHook()
    {
        try
        {
            var dir = Path.GetDirectoryName(PreRenameHooksPath);
            var legacyFiles = new List<string> { PreRenameHooksPath };
            if (!string.IsNullOrWhiteSpace(dir))
            {
                legacyFiles.Add(Path.Combine(dir, "axiom.json"));
                legacyFiles.Add(Path.Combine(dir, "ironshroud.json"));
            }

            foreach (var path in legacyFiles.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (File.Exists(path) &&
                    LegacyHookIdentity.IsLegacyManagedText(File.ReadAllText(path)))
                {
                    StorageSafety.BackupFile(path);
                    File.Delete(path);
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static string BuildHookScript() => AgentPlatform.AdaptHookScript("""
        # Managed by LockTier. Calls the local Blackbox guard for Copilot CLI preToolUse hooks.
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
                    "framework": "copilot",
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
                tool = str(payload.get("toolName") or payload.get("tool_name") or "")
                parsed_args = payload.get("toolArgs") or payload.get("tool_input") or {}
                safety = _check_command_safety(parsed_args, _load_protected_paths())
                if safety is not None:
                    if _is_audit_mode():
                        record("GUARD_ALLOWED", tool, "audit", "audited", int((time.monotonic() - started) * 1000), error_code=safety[0])
                        print(json.dumps({"permissionDecision": "allow"}))
                        return
                    record(
                        "GUARD_BLOCKED",
                        tool,
                        "block",
                        "blocked",
                        int((time.monotonic() - started) * 1000),
                        error_code=safety[0])
                    print(json.dumps({
                        "permissionDecision": "deny",
                        "permissionDecisionReason": safety[1],
                    }))
                    return
                decision = None
                try:
                    with contextlib.redirect_stdout(sys.stderr):
                        from plugins.blackbox.guard.hooks import on_pre_tool_call

                        decision = on_pre_tool_call(
                            tool_name=tool,
                            args=parsed_args,
                            session_id=str(payload.get("sessionId") or payload.get("session_id") or ""),
                            tool_call_id=str(payload.get("toolCallId") or payload.get("tool_use_id") or ""),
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
                        "permissionDecision": "deny",
                        "permissionDecisionReason": decision.get("message") or "Blocked by LockTier/Blackbox",
                    }))
                else:
                    print(json.dumps({"permissionDecision": "allow"}))
            except Exception as exc:
                duration_ms = int((time.monotonic() - started) * 1000)
                if _is_fail_closed():
                    record("GUARD_FAILED", tool, "block", "failed_closed", duration_ms, type(exc).__name__)
                    print(json.dumps({
                        "permissionDecision": "deny",
                        "permissionDecisionReason": "Blocked by LockTier (Fail-closed strict mode): Blackbox guard is unavailable or failed to verify this tool call.",
                    }))
                else:
                    # Fail open by emitting an explicit allow; runtime failures never crash the CLI.
                    record("GUARD_FAILED", tool, "", "error", duration_ms, type(exc).__name__)
                    print(json.dumps({"permissionDecision": "allow"}))


        if __name__ == "__main__":
            main()
        """.Replace("# <<LOCKTIER_COMMAND_GUARD>>", AgentCommandGuard.PythonHelpers, StringComparison.Ordinal));
}
