// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using LockTier.Contracts.Blackbox;

namespace LockTier.Presentation;

/// <summary>
/// Installs the LockTier/Blackbox guard plugin for OpenCode. OpenChamber uses the same
/// <c>~/.config/opencode</c> plugin directory, so one plugin covers both. The plugin calls the
/// Blackbox Python guard for every tool call; bridge failures fail open, matching Hermes.
/// </summary>
public sealed class OpenCodeProtection
{
    private readonly string _userProfile;

    private readonly string _localAppData;

    private readonly bool _allowSystemPython;

    private readonly string _roamingAppData;

    public OpenCodeProtection(
        string? userProfile = null,
        string? localAppData = null,
        string? roamingAppData = null)
    {
        _userProfile = userProfile ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        _localAppData = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        _allowSystemPython = localAppData is null;
        _roamingAppData = roamingAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
    }

    public string ConfigDirectory => Path.Combine(_userProfile, ".config", "opencode");

    /// <summary>OpenCode V2 directory plugin; this is the entrypoint V2 loads.</summary>
    public string PluginDirectory => Path.Combine(ConfigDirectory, "plugins", "locktier-blackbox");

    /// <summary>OpenCode V2 entrypoint. V2 requires a directory package with index.ts.</summary>
    public string PluginPath => Path.Combine(PluginDirectory, "index.ts");

    /// <summary>OpenCode V1 flat-file fallback. Its setup is a no-op under V2.</summary>
    public string V1PluginPath => Path.Combine(ConfigDirectory, "plugins", "locktier-blackbox.ts");

    /// <summary>Older V1 singular plugin file, removed only when LockTier-owned.</summary>
    public string LegacyPluginPath => Path.Combine(ConfigDirectory, "plugin", "locktier-blackbox.ts");

    public string PreRenamePluginDirectory =>
        Path.Combine(ConfigDirectory, "plugins", LockTier.Contracts.LegacyIdentity.OpenCodePluginName);

    public string PreRenameV1PluginPath =>
        Path.Combine(ConfigDirectory, "plugins", LockTier.Contracts.LegacyIdentity.OpenCodeV1PluginFileName);

    public string PreRenameSingularPluginPath =>
        Path.Combine(ConfigDirectory, "plugin", LockTier.Contracts.LegacyIdentity.OpenCodeV1PluginFileName);

    public string PreRenameBridgePath =>
        Path.Combine(BlackboxAgentRoot, LockTier.Contracts.LegacyIdentity.GuardBridgeFileName);

    public string OpenChamberPath => Path.Combine(
        _localAppData,
        "Programs",
        "@openchamberelectron",
        "OpenChamber.exe");

    private string BlackboxAgentRoot => Path.Combine(
        _localAppData,
        "LockTier",
        "modules",
        "blackbox",
        "agent-blackbox");

    private string PythonPath => AgentPlatform.ResolveHookPython(BlackboxAgentRoot, _allowSystemPython);

    public string BridgePath => Path.Combine(BlackboxAgentRoot, "locktier-guard-bridge.py");

    public string EvidencePath => Path.Combine(_localAppData, "LockTier", "agent-evidence.jsonl");

    public bool IsOpenCodeDetected => Directory.Exists(ConfigDirectory) || AgentBinaryLocator.IsOpenCodeAvailable();

    public bool IsOpenChamberDetected =>
        File.Exists(OpenChamberPath) ||
        Directory.Exists(Path.Combine(_roamingAppData, "openchamber")) ||
        AgentBinaryLocator.IsOpenChamberAvailable();

    public bool IsInstalled
    {
        get
        {
            try
            {
                if (!File.Exists(PluginPath) || !File.Exists(BridgePath))
                {
                    return false;
                }

                var source = File.ReadAllText(PluginPath);
                return source.Contains("Managed by LockTier", StringComparison.Ordinal) &&
                       source.Contains("Plugin.define", StringComparison.Ordinal) &&
                       source.Contains("ctx.tool.hook", StringComparison.Ordinal) &&
                       !source.Contains("globalThis.__locktierBlackboxHooksInstalled", StringComparison.Ordinal);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }
    }

    /// <summary>Writes the bridge, V2 directory plugin and V1 fallback when OpenCode and the Blackbox venv are present.</summary>
    public bool EnsureInstalled()
    {
        if (!IsOpenCodeDetected || !File.Exists(PythonPath))
        {
            return false;
        }

        try
        {
            if (StorageSafety.IsReparsePointInPath(ConfigDirectory) ||
                StorageSafety.IsReparsePointInPath(PluginDirectory) ||
                StorageSafety.IsReparsePointInPath(PluginPath) ||
                StorageSafety.IsReparsePointInPath(V1PluginPath) ||
                StorageSafety.IsReparsePointInPath(LegacyPluginPath) ||
                StorageSafety.IsReparsePointInPath(BridgePath))
            {
                // Never write through a junction/symlink in a user-managed agent configuration.
                return false;
            }

            RemovePreRenameManagedFiles();
            Directory.CreateDirectory(PluginDirectory);

            if (File.Exists(PluginPath) && !IsManaged(PluginPath))
            {
                // Never overwrite a user-authored V2 plugin at the LockTier path.
                return false;
            }

            if (File.Exists(LegacyPluginPath) && IsManaged(LegacyPluginPath))
            {
                StorageSafety.BackupFile(LegacyPluginPath);
                File.Delete(LegacyPluginPath);
            }

            var bridge = BuildBridge();
            Directory.CreateDirectory(BlackboxAgentRoot);
            if (!File.Exists(BridgePath) || File.ReadAllText(BridgePath) != bridge)
            {
                File.WriteAllText(BridgePath, bridge, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }

            WriteManagedFile(PluginPath, BuildV2Plugin());

            try
            {
                if (!File.Exists(V1PluginPath) || IsManaged(V1PluginPath))
                {
                    WriteManagedFile(V1PluginPath, BuildV1Plugin());
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                // The V2 directory plugin is already installed; a blocked V1 fallback is not fatal.
            }

            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static bool IsManaged(string path) =>
        File.ReadAllText(path).Contains("Managed by LockTier", StringComparison.Ordinal);

    private static void WriteManagedFile(string path, string content)
    {
        if (File.Exists(path) && File.ReadAllText(path) == content)
        {
            return;
        }

        StorageSafety.BackupFile(path);
        File.WriteAllText(path, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }

    private void RemovePreRenameManagedFiles()
    {
        try
        {
            var pluginBase = Path.GetDirectoryName(PreRenamePluginDirectory);
            var v1Base = Path.GetDirectoryName(PreRenameV1PluginPath);
            var singularBase = Path.GetDirectoryName(PreRenameSingularPluginPath);
            var bridgeBase = Path.GetDirectoryName(PreRenameBridgePath);

            foreach (var prefix in new[] { "netpetra", "axiom", "ironshroud" })
            {
                if (!string.IsNullOrWhiteSpace(pluginBase))
                {
                    var legacyDir = Path.Combine(pluginBase, $"{prefix}-blackbox");
                    if (Directory.Exists(legacyDir) &&
                        Directory.EnumerateFiles(legacyDir, "*", SearchOption.AllDirectories)
                            .Any(file => LegacyHookIdentity.IsLegacyManagedText(SafeRead(file))))
                    {
                        Directory.Delete(legacyDir, recursive: true);
                    }
                }

                var legacyFiles = new List<string>();
                if (!string.IsNullOrWhiteSpace(v1Base)) legacyFiles.Add(Path.Combine(v1Base, $"{prefix}-blackbox.ts"));
                if (!string.IsNullOrWhiteSpace(singularBase)) legacyFiles.Add(Path.Combine(singularBase, $"{prefix}-blackbox.ts"));
                if (!string.IsNullOrWhiteSpace(bridgeBase)) legacyFiles.Add(Path.Combine(bridgeBase, $"{prefix}-guard-bridge.py"));

                foreach (var path in legacyFiles)
                {
                    if (File.Exists(path) && LegacyHookIdentity.IsLegacyManagedText(SafeRead(path)))
                    {
                        File.Delete(path);
                    }
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static string? SafeRead(string path)
    {
        try
        {
            return File.ReadAllText(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private string BuildV1Plugin()
    {
        var python = JsPath(PythonPath);
        var bridge = JsPath(BridgePath);
        var workingDirectory = JsPath(BlackboxAgentRoot);
        var evidence = JsPath(EvidencePath);

        return $$"""
            // Managed by LockTier. OpenCode V1 fallback; V2 is handled by the directory plugin.
            import { spawn, spawnSync } from "node:child_process"
            import { appendFileSync, readFileSync } from "node:fs"

            const python = "{{python}}"
            const bridge = "{{bridge}}"
            const workingDirectory = "{{workingDirectory}}"
            const evidence = "{{evidence}}"
            const policyPath = evidence.replace(/agent-evidence\.jsonl$/i, "guard-failure-policy.txt")

            function isFailClosed() {
              const envFlag = (process.env.LOCKTIER_GUARD_FAIL_CLOSED || "").trim().toLowerCase()
              if (["1", "true", "yes", "fail-closed", "strict"].includes(envFlag)) return true
              if (["0", "false", "no", "fail-open"].includes(envFlag)) return false
              try {
                const raw = readFileSync(policyPath, "utf8")
                if (raw.length > 128) return true
                const value = raw.trim().toLowerCase()
                if (["fail-open", "fail_open", "false", "0"].includes(value)) return false
                // Fail-closed tokens and any truncated/unrecognized existing policy file fail closed.
                return true
              } catch (error) {
                return !(error && error.code === "ENOENT")
              }
            }

            function record(eventType, tool, decision, guardStatus, durationMs, errorCode, session, call) {
              try {
                appendFileSync(evidence, JSON.stringify({
                  timestampUtc: new Date().toISOString(),
                  framework: "opencode",
                  eventType,
                  tool: tool || "",
                  decision: decision || "",
                  guardStatus: guardStatus || "",
                  durationMs: durationMs || 0,
                  errorCode: errorCode || "",
                  session: session || "",
                  call: call || "",
                }) + "\n")
              } catch {
              }
            }

            {{BuildLifecycleScript()}}

            export default {
              id: "locktier-blackbox-v1",
              // OpenCode 2 also loads flat plugin files and requires a server() member. The
              // directory plugin is the V2 entrypoint, so this legacy file deliberately does
              // nothing there instead of registering the guard twice.
              async server() {
              },
              async setup(context) {
                // V2 loads the directory plugin and passes ctx.app.version. Do not register twice.
                if (context?.app?.version?.startsWith("2.")) return
                if (!globalThis.__locktierHookLoadedRecorded) {
                  globalThis.__locktierHookLoadedRecorded = true
                  record("HOOK_LOADED", "", "", "loaded", 0, "")
                }
                startLifecycle()
                const registration = context.tool.hook("execute.before", async (event) => {
                  const started = Date.now()
                  let decision
                  try {
                    const result = spawnSync(python, [bridge], {
                      input: JSON.stringify({
                        framework: "opencode",
                        tool: event.tool,
                        args: event.input,
                        session: event.sessionID,
                        call: event.id,
                      }),
                      cwd: workingDirectory,
                      encoding: "utf8",
                      timeout: 8000,
                      windowsHide: true,
                    })
                    if (result.status !== 0 || !result.stdout) {
                      if (isFailClosed()) {
                        record("GUARD_FAILED", event.tool, "block", "failed_closed", Date.now() - started, "bridge", event.sessionID, event.id)
                        throw new Error("Blocked by LockTier (Fail-closed strict mode): Blackbox guard is unavailable or failed to verify this tool call.")
                      }
                      record("GUARD_FAILED", event.tool, "", "error", Date.now() - started, "bridge", event.sessionID, event.id)
                      return
                    }
                    decision = JSON.parse(result.stdout)
                  } catch {
                    if (isFailClosed()) {
                      record("GUARD_FAILED", event.tool, "block", "failed_closed", Date.now() - started, "spawn", event.sessionID, event.id)
                      throw new Error("Blocked by LockTier (Fail-closed strict mode): Blackbox guard is unavailable or failed to verify this tool call.")
                    }
                    record("GUARD_FAILED", event.tool, "", "error", Date.now() - started, "spawn", event.sessionID, event.id)
                    return
                  }

                  const blocked = decision && decision.action === "block"
                  record(
                    blocked ? "GUARD_BLOCKED" : "GUARD_ALLOWED",
                    event.tool,
                    blocked ? "block" : "allowed",
                    blocked ? "blocked" : "allowed",
                    Date.now() - started,
                    "",
                    event.sessionID,
                    event.id)
                  if (blocked) {
                    throw new Error(decision.message || "Blocked by LockTier/Blackbox")
                  }
                })
                return () => registration?.dispose?.()
              },
            }
            """;
    }

    private string BuildV2Plugin()
    {
        var python = JsPath(PythonPath);
        var bridge = JsPath(BridgePath);
        var workingDirectory = JsPath(BlackboxAgentRoot);
        var evidence = JsPath(EvidencePath);

        return $$"""
            // Managed by LockTier. OpenCode V2 directory plugin.
            import { Plugin } from "@opencode/plugin"
            import { spawn, spawnSync } from "node:child_process"
            import { appendFileSync, readFileSync } from "node:fs"

            const python = "{{python}}"
            const bridge = "{{bridge}}"
            const workingDirectory = "{{workingDirectory}}"
            const evidence = "{{evidence}}"
            const policyPath = evidence.replace(/agent-evidence\.jsonl$/i, "guard-failure-policy.txt")

            function isFailClosed() {
              const envFlag = (process.env.LOCKTIER_GUARD_FAIL_CLOSED || "").trim().toLowerCase()
              if (["1", "true", "yes", "fail-closed", "strict"].includes(envFlag)) return true
              if (["0", "false", "no", "fail-open"].includes(envFlag)) return false
              try {
                const raw = readFileSync(policyPath, "utf8")
                if (raw.length > 128) return true
                const value = raw.trim().toLowerCase()
                if (["fail-open", "fail_open", "false", "0"].includes(value)) return false
                // Fail-closed tokens and any truncated/unrecognized existing policy file fail closed.
                return true
              } catch (error) {
                return !(error && error.code === "ENOENT")
              }
            }

            function record(eventType, tool, decision, guardStatus, durationMs, errorCode, session, call) {
              try {
                appendFileSync(evidence, JSON.stringify({
                  timestampUtc: new Date().toISOString(),
                  framework: "opencode",
                  eventType,
                  tool: tool || "",
                  decision: decision || "",
                  guardStatus: guardStatus || "",
                  durationMs: durationMs || 0,
                  errorCode: errorCode || "",
                  session: session || "",
                  call: call || "",
                }) + "\n")
              } catch {
              }
            }

            {{BuildLifecycleScript()}}

            export default Plugin.define({
              id: "locktier-blackbox-v2",
              async setup(ctx) {
                // OpenCode 2 calls setup(ctx) once per workspace/directory with an isolated tool hook
                // registry. Guard only the process-wide lifecycle listener and one-time load log, not
                // ctx.tool.hook("execute.before"), otherwise subsequent workspaces run unguarded.
                if (!globalThis.__locktierHookLoadedRecorded) {
                  globalThis.__locktierHookLoadedRecorded = true
                  record("HOOK_LOADED", "", "", "loaded", 0, "")
                }
                startLifecycle()
                const registration = await ctx.tool.hook("execute.before", async (event) => {
                  const started = Date.now()
                  let decision
                  try {
                    const result = spawnSync(python, [bridge], {
                      input: JSON.stringify({
                        framework: "opencode",
                        tool: event.tool,
                        args: event.input,
                        session: event.sessionID,
                        call: event.id,
                      }),
                      cwd: workingDirectory,
                      encoding: "utf8",
                      timeout: 8000,
                      windowsHide: true,
                    })
                    if (result.status !== 0 || !result.stdout) {
                      if (isFailClosed()) {
                        record("GUARD_FAILED", event.tool, "block", "failed_closed", Date.now() - started, "bridge", event.sessionID, event.id)
                        throw new Error("Blocked by LockTier (Fail-closed strict mode): Blackbox guard is unavailable or failed to verify this tool call.")
                      }
                      record("GUARD_FAILED", event.tool, "", "error", Date.now() - started, "bridge", event.sessionID, event.id)
                      return
                    }
                    decision = JSON.parse(result.stdout)
                  } catch {
                    if (isFailClosed()) {
                      record("GUARD_FAILED", event.tool, "block", "failed_closed", Date.now() - started, "spawn", event.sessionID, event.id)
                      throw new Error("Blocked by LockTier (Fail-closed strict mode): Blackbox guard is unavailable or failed to verify this tool call.")
                    }
                    record("GUARD_FAILED", event.tool, "", "error", Date.now() - started, "spawn", event.sessionID, event.id)
                    return
                  }

                  const blocked = decision && decision.action === "block"
                  record(
                    blocked ? "GUARD_BLOCKED" : "GUARD_ALLOWED",
                    event.tool,
                    blocked ? "block" : "allowed",
                    blocked ? "blocked" : "allowed",
                    Date.now() - started,
                    "",
                    event.sessionID,
                    event.id)
                  if (blocked) {
                    throw new Error(decision.message || "Blocked by LockTier/Blackbox")
                  }
                })
                return () => registration?.dispose?.()
              },
            })
            """;
    }

    private static string BuildLifecycleScript() => """
        function runLifecycleBridge(payload) {
          try {
            const child = spawn(python, [bridge], {
              cwd: workingDirectory,
              windowsHide: true,
              stdio: ["pipe", "ignore", "ignore"],
            })
            child.on("error", () => {})
            if (child.stdin) {
              child.stdin.on("error", () => {})
              child.stdin.write(JSON.stringify(payload))
              child.stdin.end()
            }
          } catch {
          }
        }

        function startLifecycle() {
          if (globalThis.__locktierLifecycleStarted) return
          globalThis.__locktierLifecycleStarted = true

          const portIndex = process.argv.indexOf("--port")
          const port = portIndex >= 0
            ? process.argv[portIndex + 1]
            : (process.env.OPENCODE_PORT || process.env.OPENCODE_SERVER_PORT)
          if (!port) return

          const password = process.env.OPENCODE_SERVER_PASSWORD || process.env.OPENCODE_PASSWORD || ""
          const headers = password
            ? { Authorization: "Basic " + Buffer.from("opencode:" + password).toString("base64") }
            : {}
          const seen = new Set()

          const handle = (event) => {
            const type = event?.type || ""
            const data = event?.data || event?.properties || {}
            const session = data.sessionID || data.info?.id || data.session?.id || ""
            if (!session) return

            if (!seen.has(session) &&
                (type === "session.created" ||
                 type === "session.step.started" ||
                 type === "session.tool.called" ||
                 type === "message.updated")) {
              seen.add(session)
              runLifecycleBridge({
                framework: "opencode",
                event: "session_start",
                session,
                workspace: data.info?.directory || "",
              })
            }

            if (type === "session.step.started") {
              // Forward the user text so the guard can scan it for injection. Event shapes vary
              // by harness version; anything missing simply yields an empty string.
              let promptText = ""
              try {
                const parts = data.message?.parts || data.info?.parts || data.parts || []
                if (Array.isArray(parts)) {
                  promptText = parts
                    .filter((part) => part && part.type === "text" && typeof part.text === "string")
                    .map((part) => part.text)
                    .join("\n")
                }
                if (!promptText && typeof data.message?.text === "string") promptText = data.message.text
              } catch {
                promptText = ""
              }
              runLifecycleBridge({
                framework: "opencode",
                event: "pre_api_request",
                session,
                user_message: promptText,
                model: data.model,
                workspace: data.info?.directory || "",
              })
            }

            if (type === "session.deleted") {
              seen.delete(session)
              runLifecycleBridge({
                framework: "opencode",
                event: "session_end",
                session,
              })
            }
          }

          let retryDelay = 2000
          const connect = async () => {
            try {
              const response = await fetch(`http://127.0.0.1:${port}/api/event`, { headers })
              if (response.status === 401 || response.status === 403) {
                // The managed server rotates its password and a plugin worker may not see the
                // current value. Poll slowly instead of hammering the server every two seconds.
                retryDelay = 60000
                setTimeout(connect, retryDelay)
                return
              }
              if (!response.ok || !response.body) throw new Error("event stream unavailable")
              retryDelay = 2000
              const reader = response.body.getReader()
              const decoder = new TextDecoder()
              let buffer = ""
              while (true) {
                const { done, value } = await reader.read()
                if (done) break
                buffer += decoder.decode(value, { stream: true })
                let index
                while ((index = buffer.indexOf("\n\n")) >= 0) {
                  const block = buffer.slice(0, index)
                  buffer = buffer.slice(index + 2)
                  const line = block.split(/\r?\n/).find((item) => item.startsWith("data:"))
                  if (!line) continue
                  try {
                    handle(JSON.parse(line.slice(5).trim()))
                  } catch {
                  }
                }
              }
            } catch {
            }
            setTimeout(connect, 2000)
          }

          connect()
        }
        """;

    private static string BuildBridge() => AgentPlatform.AdaptHookScript("""
        # Managed by LockTier. Calls the local Blackbox guard for OpenCode/OpenChamber tool calls.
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


        def _reexec_committed_interpreter() -> None:
            # The plugin starts this bridge with the vendor venv python. Hermes' package manager
            # commits a different dependency environment and activate_dependencies swaps sys.path
            # to it, so a venv built for another Python minor imports compiled packages for the
            # wrong ABI (pydantic_core, _cffi_backend). Re-exec the committed interpreter once so
            # the guard imports cleanly and no detector is skipped.
            if os.environ.get("LOCKTIER_BRIDGE_REEXEC") == "1":
                return
            local = os.environ.get("LOCALAPPDATA") or str(Path.home())
            candidates = []
            try:
                for install in (Path(local) / "hermes" / "installs").glob("*"):
                    facts = install / "facts.json"
                    if facts.is_file():
                        try:
                            data = json.loads(facts.read_text(encoding="utf-8"))
                            env = (data.get("packages") or {}).get("venv", {}).get("environment")
                            if env:
                                candidates.append(Path(env) / "Scripts" / "python.exe")
                        except Exception:
                            pass
                    envs = install / "environments"
                    if envs.is_dir():
                        for env in sorted(envs.glob("*"), key=lambda p: p.stat().st_mtime, reverse=True):
                            candidates.append(env / "venv" / "Scripts" / "python.exe")
            except Exception:
                return
            current = os.path.normcase(os.path.abspath(sys.executable))
            for candidate in candidates:
                try:
                    if not candidate.is_file():
                        continue
                    target = os.path.normcase(os.path.abspath(str(candidate)))
                    if target == current:
                        continue
                    os.environ["LOCKTIER_BRIDGE_REEXEC"] = "1"
                    os.execv(str(candidate), [str(candidate), os.path.abspath(__file__), *sys.argv[1:]])
                except Exception:
                    continue


        def record(framework, event_type, tool, decision, guard_status, duration_ms,
                   error_code="", session="", call=""):
            try:
                EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
                if EVIDENCE.exists() and EVIDENCE.stat().st_size > 1_000_000:
                    lines = EVIDENCE.read_text(encoding="utf-8").splitlines()[-500:]
                    EVIDENCE.write_text("\n".join(lines) + "\n", encoding="utf-8")
                entry = {
                    "timestampUtc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "framework": framework,
                    "eventType": event_type,
                    "tool": tool,
                    "decision": decision,
                    "guardStatus": guard_status,
                    "durationMs": duration_ms,
                    "errorCode": error_code,
                    "session": session,
                    "call": call,
                }
                with EVIDENCE.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(entry) + "\n")
            except Exception:
                pass


        def _quarantine_session(session: str, identifiers) -> None:
            # A confirmed (or high-severity) prompt-injection finding blocks the session's tools
            # until the window expires; the vendor prompt hook is observer-only.
            try:
                marker = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "LockTier" / "injection-quarantine.json"
                marker.parent.mkdir(parents=True, exist_ok=True)
                marker.write_text(json.dumps({"session": session, "at": time.time(), "ids": list(identifiers)}))
            except Exception:
                pass


        def _is_quarantined(session: str) -> bool:
            try:
                marker = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "LockTier" / "injection-quarantine.json"
                data = json.loads(marker.read_text())
                if str(data.get("session") or "") != session:
                    return False
                return (time.time() - float(data.get("at") or 0)) < 900
            except Exception:
                return False


        def main() -> None:
            _reexec_committed_interpreter()
            payload = {}
            started = time.monotonic()
            framework = "opencode"
            event = ""
            tool = ""
            session = ""
            call = ""
            try:
                payload = json.load(sys.stdin)
                framework = str(payload.get("framework") or "opencode")
                tool = str(payload.get("tool", ""))
                session = str(payload.get("session", ""))
                call = str(payload.get("call", ""))
                event = str(payload.get("event", ""))
                workspace = str(payload.get("workspace", ""))
                _out = sys.stdout

                if event == "session_start":
                    try:
                        with contextlib.redirect_stdout(sys.stderr):
                            from plugins.blackbox.guard import hooks as guard
                            if hasattr(guard, "on_session_start"):
                                guard.on_session_start(session_id=session, framework=framework, workspace=workspace)
                    except ImportError:
                        pass
                    record(framework, "SESSION_STARTED", "", "ok", "ok", 0, session=session)
                    print("{}", file=_out, flush=True)
                    return

                if event == "pre_api_request":
                    user_text = str(payload.get("user_message") or "")
                    request_messages = payload.get("request_messages") or []
                    try:
                        with contextlib.redirect_stdout(sys.stderr):
                            from plugins.blackbox.guard import hooks as guard
                            if hasattr(guard, "on_pre_api_request"):
                                guard.on_pre_api_request(
                                    user_message=user_text,
                                    request_messages=request_messages,
                                    session_id=session,
                                    model=payload.get("model"),
                                    provider=framework,
                                    framework=framework,
                                    workspace=workspace,
                                )
                            if user_text:
                                # The vendor prompt hook is observer-only. LockTier applies its own
                                # policy: a high/critical injection finding quarantines the session,
                                # so the agent cannot act on the injected instruction.
                                try:
                                    from plugins.blackbox.guard import api_request as _api_request
                                    from plugins.blackbox.guard import graph_rules as _graph_rules
                                    from plugins.blackbox.kernel.config import load_blackbox_config
                                    cfg = load_blackbox_config()
                                    rs, _ = _graph_rules.detection_rules(cfg, "", {})
                                    sources = _api_request._untrusted_request_sources(user_text, request_messages)
                                    findings = _api_request._injection_by_source(sources, rs, cfg.discover)
                                    blocking = [
                                        f for f in findings
                                        if str(getattr(f, "category", "")) == "injection"
                                        and str(getattr(f, "severity", "")).lower() in ("high", "critical")
                                    ]
                                    if blocking:
                                        _quarantine_session(session, [getattr(f, "identifier", "") for f in blocking])
                                        record(framework, "GUARD_BLOCKED", "", "block", "blocked", 0, "injection", session)
                                        print(json.dumps({"action": "block", "message": "Prompt injection detected; the session is quarantined."}), file=_out, flush=True)
                                        return
                                except Exception:
                                    pass
                    except ImportError:
                        pass
                    record(framework, "PROMPT_SCANNED", "", "ok", "ok", 0, session=session)
                    print("{}", file=_out, flush=True)
                    return

                if event == "session_end":
                    try:
                        with contextlib.redirect_stdout(sys.stderr):
                            from plugins.blackbox.guard import hooks as guard
                            if hasattr(guard, "on_session_end"):
                                guard.on_session_end(
                                    session_id=session,
                                    completed=True,
                                    interrupted=False,
                                    framework=framework,
                                    workspace=workspace,
                                )
                    except ImportError:
                        pass
                    record(framework, "SESSION_ENDED", "", "ok", "ok", 0, session=session)
                    print("{}", file=_out, flush=True)
                    return

                raw_args = payload.get("args") or {}
                if isinstance(raw_args, dict) and "filePath" in raw_args and "path" not in raw_args:
                    # OpenCode names the file argument filePath; Blackbox's detectors read
                    # "path" (action_parsing._PATH_KEYS is case-sensitive), so a raw
                    # pass-through misses every file-access rule.
                    raw_args = {**raw_args, "path": raw_args["filePath"]}
                protected = _load_protected_paths()
                command_text = _command_text(raw_args)

                def _hit(code, message):
                    if _is_audit_mode():
                        record(framework, "GUARD_ALLOWED", tool, "audit", "audited", 0, code, session, call)
                        print(json.dumps({"action": "allow"}), file=_out, flush=True)
                        return
                    record(framework, "GUARD_BLOCKED", tool, "block", "blocked", 0, code, session, call)
                    print(json.dumps({"action": "block", "message": message}), file=_out, flush=True)

                if _is_quarantined(session):
                    _hit("quarantine", "Session quarantined after a prompt-injection finding.")
                    return
                if _tampers_with_guard(command_text):
                    _hit("tamper", "Blackbox blocked this call: it modifies the local guard.")
                    return
                if _deletes_protected(command_text, protected):
                    _hit("delete", "Blackbox blocked this call: it deletes a protected path.")
                    return
                if _hidden_path_read(command_text, protected):
                    _hit("read", "Blackbox blocked this call: it reads a protected path through a hidden path form.")
                    return
                if _tampers_with_protected(command_text, protected):
                    _hit("permissions", "Blackbox blocked this call: it changes ownership or permissions of a protected path.")
                    return
                store = _sensitive_store(command_text) or _sensitive_store(_arg_path(raw_args))
                if store:
                    _hit("credential-store", f"Blackbox blocked this call: it accesses a credential store ({store}).")
                    return
                injection = _locktier_injection(raw_args)
                if injection:
                    _hit("injection-heuristic", "Blackbox blocked this call: prompt-injection phrasing in the tool arguments.")
                    return
                if _exfiltrates_protected(command_text, protected):
                    _hit("exfiltration", "Blackbox blocked this call: it uploads a file from a protected path.")
                    return
                if _executes_protected(command_text, protected):
                    _hit("execution", "Blackbox blocked this call: it launches a file from a protected path.")
                    return
                escalation = _escalation_risk(command_text)
                if escalation:
                    _hit("escalation", f"Blackbox blocked this call: {escalation}.")
                    return
                safety = _check_command_safety(raw_args, protected)
                if safety is not None:
                    _hit(safety[0], safety[1])
                    return
                decision = None
                try:
                    with contextlib.redirect_stdout(sys.stderr):
                        from plugins.blackbox.guard import hooks as guard
                        decision = guard.on_pre_tool_call(
                            tool_name=tool,
                            args=raw_args,
                            session_id=session,
                            tool_call_id=call,
                        )
                except ImportError:
                    if not _is_native_guard_active():
                        raise
                    decision = {"action": "allow"}
                blocked = bool(decision and decision.get("action") == "block") and not _is_audit_mode()
                record(
                    framework,
                    "GUARD_BLOCKED" if blocked else "GUARD_ALLOWED",
                    tool,
                    "block" if blocked else "allowed",
                    "blocked" if blocked else "allowed",
                    int((time.monotonic() - started) * 1000),
                    session=session,
                    call=call)
                print(json.dumps(decision if blocked else {"action": "allow"}))
            except Exception as exc:
                duration_ms = int((time.monotonic() - started) * 1000)
                if event not in ("session_start", "pre_api_request", "session_end") and _is_fail_closed():
                    record(framework, "GUARD_FAILED", tool, "block", "failed_closed",
                           duration_ms, type(exc).__name__,
                           session=session, call=call)
                    print(json.dumps({
                        "action": "block",
                        "message": "Blocked by LockTier (Fail-closed strict mode): Blackbox guard is unavailable or failed to verify this tool call.",
                    }))
                else:
                    # Fail open: a Blackbox or bridge fault must not break the host agent.
                    record(framework, "GUARD_FAILED", tool, "", "error",
                           duration_ms, type(exc).__name__,
                           session=session, call=call)
                    print("{}")


        if __name__ == "__main__":
            main()
        """.Replace("# <<LOCKTIER_COMMAND_GUARD>>", AgentCommandGuard.PythonHelpers, StringComparison.Ordinal));

    private static string JsPath(string path) =>
        path.Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("\"", "\\\"", StringComparison.Ordinal);
}
