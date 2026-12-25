// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.IO;
using System.Text;
using LockTier.Contracts.Blackbox;

namespace LockTier.Presentation;

/// <summary>
/// Installs a user-level Cline PreToolUse hook at
/// <c>~/Documents/Cline/Hooks/PreToolUse.py</c>. Cline executes the hook file directly; LockTier
/// never overwrites a user-authored hook and never writes project-level .cline hooks.
/// </summary>
public sealed class ClineProtection
{
    private const string Marker = "Managed by LockTier";

    // Remember paths rejected by OS access controls (e.g. Windows Defender Controlled Folder
    // Access on Documents\Cline\Hooks) so repeated status refreshes do not spam OS alerts.
    private static readonly ConcurrentDictionary<string, byte> AccessDeniedPaths = new(StringComparer.OrdinalIgnoreCase);

    internal static Func<bool>? ControlledFolderAccessOverrideForTests { get; set; }

    private readonly string _userProfile;

    private readonly string _localAppData;

    private readonly bool _allowSystemPython;

    public ClineProtection(string? userProfile = null, string? localAppData = null)
    {
        _userProfile = userProfile ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        _localAppData = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        _allowSystemPython = localAppData is null;
    }

    public string HooksDirectory => Path.Combine(_userProfile, "Documents", "Cline", "Hooks");

    public string HookPath => Path.Combine(HooksDirectory, "PreToolUse.py");

    private string BlackboxAgentRoot => Path.Combine(
        _localAppData,
        "LockTier",
        "modules",
        "blackbox",
        "agent-blackbox");

    private string PythonPath => AgentPlatform.ResolveHookPython(BlackboxAgentRoot, _allowSystemPython);

    public bool IsClineDetected => Directory.Exists(Path.Combine(_userProfile, "Documents", "Cline")) || AgentBinaryLocator.IsClineAvailable();

    public bool IsInstalled
    {
        get
        {
            try
            {
                return File.Exists(HookPath) &&
                       File.ReadAllText(HookPath).Contains(Marker, StringComparison.Ordinal);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }
    }

    public bool EnsureInstalled()
    {
        if (!IsClineDetected || !File.Exists(PythonPath) || AccessDeniedPaths.ContainsKey(HookPath))
        {
            return false;
        }

        try
        {
            if (StorageSafety.IsReparsePointInPath(HooksDirectory) ||
                StorageSafety.IsReparsePointInPath(HookPath))
            {
                return false;
            }

            if (File.Exists(HookPath) && !IsManaged(File.ReadAllText(HookPath)))
            {
                return false;
            }

            var script = BuildHookScript();
            if (!File.Exists(HookPath) || File.ReadAllText(HookPath) != script)
            {
                // On Windows with Defender Controlled Folder Access enabled, writing to
                // %USERPROFILE%\Documents\Cline\Hooks from an un-allowlisted process is blocked
                // by the kernel and triggers an "Unauthorized changes blocked" OS notification.
                // Skip silently instead of tripping CFA on Setup or Desktop launch.
                if (IsBlockedByWindowsControlledFolderAccess(HookPath))
                {
                    AccessDeniedPaths.TryAdd(HookPath, 0);
                    return false;
                }

                StorageSafety.BackupFile(HookPath);
                Directory.CreateDirectory(HooksDirectory);
                File.WriteAllText(
                    HookPath,
                    script,
                    new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }

            return true;
        }
        catch (UnauthorizedAccessException)
        {
            AccessDeniedPaths.TryAdd(HookPath, 0);
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    internal static bool IsBlockedByWindowsControlledFolderAccess(string targetPath)
    {
        if (string.IsNullOrWhiteSpace(targetPath))
        {
            return false;
        }

        if (ControlledFolderAccessOverrideForTests is not null)
        {
            return ControlledFolderAccessOverrideForTests();
        }

        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            var myDocs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            if (string.IsNullOrWhiteSpace(myDocs))
            {
                return false;
            }

            var fullTarget = Path.GetFullPath(targetPath);
            var fullDocs = Path.GetFullPath(myDocs).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                           + Path.DirectorySeparatorChar;
            if (!fullTarget.StartsWith(fullDocs, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access",
                writable: false);
            var raw = key?.GetValue("EnableControlledFolderAccess");
            return raw is int mode && mode == 1;
        }
        catch
        {
            return false;
        }
    }

    public void Remove()
    {
        try
        {
            if (!File.Exists(HookPath) ||
                StorageSafety.IsReparsePointInPath(HookPath) ||
                !IsManaged(File.ReadAllText(HookPath)))
            {
                return;
            }

            StorageSafety.BackupFile(HookPath);
            File.Delete(HookPath);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static bool IsManaged(string text) =>
        text.Contains(Marker, StringComparison.Ordinal) ||
        LegacyHookIdentity.IsLegacyManagedText(text);

    private string BuildHookScript() => AgentPlatform.AdaptHookScript(($$"""
        # Managed by LockTier. Calls the local Blackbox guard for Cline PreToolUse.
        import datetime
        import contextlib
        import json
        import os
        import sys
        import time
        from pathlib import Path

        ROOT = Path(r"{{BlackboxAgentRoot}}")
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
                    "framework": "cline",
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
                call = payload.get("tool_call") or {}
                tool = str(call.get("name", ""))
                parsed_args = call.get("input") or {}
                safety = _check_command_safety(parsed_args, _load_protected_paths())
                if safety is not None:
                    if _is_audit_mode():
                        record("GUARD_ALLOWED", tool, "audit", "audited", int((time.monotonic() - started) * 1000), error_code=safety[0])
                        print(json.dumps({"cancel": False}))
                        return
                    record(
                        "GUARD_BLOCKED",
                        tool,
                        "block",
                        "blocked",
                        int((time.monotonic() - started) * 1000),
                        error_code=safety[0])
                    print(json.dumps({
                        "cancel": True,
                        "errorMessage": safety[1],
                    }))
                    return
                decision = None
                try:
                    with contextlib.redirect_stdout(sys.stderr):
                        from plugins.blackbox.guard.hooks import on_pre_tool_call

                        decision = on_pre_tool_call(
                            tool_name=tool,
                            args=parsed_args,
                            session_id=str(payload.get("taskId", "")),
                            tool_call_id=str(call.get("id", "")),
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
                        "cancel": True,
                        "errorMessage": decision.get("message") or "Blocked by LockTier/Blackbox",
                    }))
                else:
                    print(json.dumps({}))
            except Exception as exc:
                duration_ms = int((time.monotonic() - started) * 1000)
                if _is_fail_closed():
                    record("GUARD_FAILED", tool, "block", "failed_closed", duration_ms, type(exc).__name__)
                    print(json.dumps({
                        "cancel": True,
                        "errorMessage": "Blocked by LockTier (Fail-closed strict mode): Blackbox guard is unavailable or failed to verify this tool call.",
                    }))
                else:
                    # Fail open: a Blackbox or hook fault must not break Cline.
                    record("GUARD_FAILED", tool, "", "error", duration_ms, type(exc).__name__)
                    print(json.dumps({}))


        if __name__ == "__main__":
            main()
        """).Replace("# <<LOCKTIER_COMMAND_GUARD>>", AgentCommandGuard.PythonHelpers, StringComparison.Ordinal));
}
