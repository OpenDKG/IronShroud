// SPDX-License-Identifier: GPL-3.0-or-later
namespace LockTier.Presentation;

/// <summary>
/// Generates zero-Python native AI agent hook scripts (Node.js ESM <c>.mjs</c>, Windows PowerShell
/// <c>.ps1</c>, and POSIX <c>/bin/sh</c>) for every supported harness. Each native hook enforces
/// deterministic tamper/credential/protected-path/injection/escalation checks, queries the local
/// <c>locktier-neurald</c> sidecar on loopback (<c>127.0.0.1</c>) for Layer 13 pre-execution
/// scoring, honors <c>guard-mode.txt</c> (audit vs. block) and <c>guard-failure-policy.txt</c>
/// (fail-closed vs. fail-open), and logs structured JSONL records to <c>agent-evidence.jsonl</c>.
/// </summary>
public static class AgentNativeHookScript
{
    public static string Build(
        HookRuntimeKind runtimeKind,
        string framework,
        Func<string> pythonScriptFactory)
    {
        ArgumentNullException.ThrowIfNull(pythonScriptFactory);
        return runtimeKind switch
        {
            HookRuntimeKind.Python => pythonScriptFactory(),
            HookRuntimeKind.NodeJs => BuildNodeScript(framework),
            HookRuntimeKind.PowerShell => BuildPowerShellScript(framework),
            HookRuntimeKind.PosixShell => BuildPosixShellScript(framework),
            _ => pythonScriptFactory(),
        };
    }

    public static string BuildNodeScript(string framework)
    {
        var fw = framework.Trim().ToLowerInvariant();
        return $$"""
            #!/usr/bin/env node
            // Managed by LockTier. Python-free native Node.js pre-execution guard hook for {{fw}}.
            import { createHash } from "node:crypto"
            import { appendFileSync, lstatSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs"
            import { homedir } from "node:os"
            import { join } from "node:path"

            const FRAMEWORK = "{{fw}}"
            const DATA_ROOT = (() => {
              if (process.env.LOCALAPPDATA) return join(process.env.LOCALAPPDATA, "LockTier")
              if (process.platform === "darwin") return join(homedir(), "Library", "Application Support", "LockTier")
              return join(homedir(), ".local", "share", "LockTier")
            })()
            const EVIDENCE = join(DATA_ROOT, "agent-evidence.jsonl")
            const POLICY_PATH = join(DATA_ROOT, "guard-failure-policy.txt")
            const MODE_PATH = join(DATA_ROOT, "agent-guard-mode.txt")
            const LEGACY_MODE_PATH = join(DATA_ROOT, "guard-mode.txt")
            const PROTECTED_PATHS_FILE = join(DATA_ROOT, "agent-guard-paths.json")
            const LEGACY_PROTECTED_PATHS_FILE = join(DATA_ROOT, "protected-paths.json")
            const QUARANTINE_PATH = join(DATA_ROOT, "injection-quarantine.json")
            const PAYMENT_GUARD_POLICY_PATH = join(DATA_ROOT, "payment-guard.json")
            const NEURAL_SETTINGS_PATH = join(DATA_ROOT, "neural-guard-settings.json")
            const NEURALD_DESCRIPTOR = join(DATA_ROOT, "neurald-endpoint.json")
            const DISABLE_HOOK_KEY = ["disable", "all", "hooks"].join("")
            const PATCH_PATH_RE = /^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(.+?)\s*$/m

            function isFailClosed() {
              const envFlag = (process.env.LOCKTIER_GUARD_FAIL_CLOSED || "").trim().toLowerCase()
              if (["1", "true", "yes", "fail-closed", "strict"].includes(envFlag)) return true
              if (["0", "false", "no", "fail-open"].includes(envFlag)) return false
              try {
                const raw = readFileSync(POLICY_PATH, "utf8")
                if (raw.length > 128) return true
                const value = raw.trim().toLowerCase()
                if (["fail-open", "fail_open", "false", "0"].includes(value)) return false
                return true
              } catch (error) {
                return !(error && error.code === "ENOENT")
              }
            }

            function getGuardMode() {
              const envMode = (process.env.LOCKTIER_GUARD_MODE || "").trim().toLowerCase()
              if (["off", "disabled", "pause", "paused"].includes(envMode)) return "off"
              if (["audit", "monitor", "observe", "log"].includes(envMode)) return "audit"
              if (["block", "enforce", "strict"].includes(envMode)) return "block"
              for (const candidate of [MODE_PATH, LEGACY_MODE_PATH]) {
                try {
                  const raw = readFileSync(candidate, "utf8").trim().toLowerCase()
                  if (["off", "disabled", "pause", "paused"].includes(raw)) return "off"
                  if (["audit", "monitor", "observe", "log"].includes(raw)) return "audit"
                  if (["block", "enforce", "strict"].includes(raw)) return "block"
                } catch {
                }
              }
              return "block"
            }

            function isAuditMode() {
              return getGuardMode() === "audit"
            }

            function isGuardOff() {
              return getGuardMode() === "off"
            }

            function record(eventType, tool = "", decision = "", guardStatus = "ok", durationMs = 0, errorCode = "", session = "", call = "") {
              try {
                mkdirSync(DATA_ROOT, { recursive: true })
                try {
                  if (statSync(EVIDENCE).size > 1_000_000) {
                    const lines = readFileSync(EVIDENCE, "utf8").split(/\r?\n/).filter(Boolean).slice(-500)
                    writeFileSync(EVIDENCE, lines.join("\n") + "\n", "utf8")
                  }
                } catch {
                }
                appendFileSync(EVIDENCE, JSON.stringify({
                  timestampUtc: new Date().toISOString(),
                  framework: FRAMEWORK,
                  eventType,
                  tool: String(tool || ""),
                  decision: String(decision || ""),
                  guardStatus: String(guardStatus || ""),
                  durationMs: Number(durationMs || 0),
                  errorCode: String(errorCode || ""),
                  session: String(session || ""),
                  call: String(call || ""),
                }) + "\n", "utf8")
              } catch {
              }
            }

            function loadProtectedPaths() {
              for (const candidate of [PROTECTED_PATHS_FILE, LEGACY_PROTECTED_PATHS_FILE]) {
                try {
                  const parsed = JSON.parse(readFileSync(candidate, "utf8"))
                  const list = Array.isArray(parsed) ? parsed : (Array.isArray(parsed?.paths) ? parsed.paths : [])
                  const mapped = list
                    .filter((p) => typeof p === "string" && p.trim().length > 0)
                    .map((p) => p.trim().replace(/\\/g, "/").toLowerCase().replace(/\/+$/, ""))
                  if (mapped.length > 0) return mapped
                } catch {
                }
              }
              return []
            }

            function isSessionQuarantined(session) {
              if (!session) return false
              try {
                const data = JSON.parse(readFileSync(QUARANTINE_PATH, "utf8"))
                if (String(data?.session || "") !== String(session)) return false
                const ageSec = (Date.now() / 1000) - Number(data?.at || 0)
                return Number.isFinite(ageSec) && ageSec >= 0 && ageSec < 900
              } catch {
                return false
              }
            }

            function extractArgsInfo(rawArgs) {
              const args = (rawArgs && typeof rawArgs === "object") ? { ...rawArgs } : {}
              if (!args.path && typeof args.absolute_path === "string") {
                args.path = args.absolute_path
              }
              if (!args.path && typeof args.Path === "string") {
                args.path = args.Path
              }
              const filePath = typeof args.path === "string" ? args.path
                : (typeof args.filePath === "string" ? args.filePath
                : (typeof args.file_path === "string" ? args.file_path
                : (typeof args.target === "string" ? args.target : "")))
              const cmdParts = []
              for (const key of ["command", "command_line", "CommandLine", "cmd", "script", "code", "input", "args", "url", "uri", "patch"]) {
                const val = args[key]
                if (typeof val === "string" && val.trim()) cmdParts.push(val.trim())
                else if (Array.isArray(val)) cmdParts.push(val.map((x) => String(x || "")).join(" "))
              }
              const commandText = cmdParts.join(" ").trim()
              return { args, filePath, commandText, combined: [commandText, filePath].filter(Boolean).join(" ") }
            }

            function isPaymentGuardEnabled() {
              try {
                const parsed = JSON.parse(readFileSync(PAYMENT_GUARD_POLICY_PATH, "utf8"))
                return parsed?.enabled !== false
              } catch {
                return true
              }
            }

            function evaluateDeterministicGuard(tool, rawArgs, session) {
              if (isSessionQuarantined(session)) {
                return { code: "quarantine", message: "LockTier blocked this call: session is quarantined after a prompt-injection finding." }
              }
              const { args, filePath, commandText, combined } = extractArgsInfo(rawArgs)
              const normPath = (filePath || "").replace(/\\/g, "/").toLowerCase()
              const normCmd = (commandText || "").replace(/\\/g, "/").toLowerCase()
              const normCombined = (combined || "").replace(/\\/g, "/").toLowerCase()
              const rawJson = (() => { try { return JSON.stringify(args).toLowerCase() } catch { return "" } })()

              if (rawJson.includes(DISABLE_HOOK_KEY)) {
                return { code: "tamper", message: "LockTier blocked this call: it attempts to disable agent hooks." }
              }

              const guardTamperMarkers = [
                "locktier-blackbox",
                "locktier-guard-bridge",
                "locktier-claude-hook",
                "locktier-codex-hook",
                "locktier-cursor-hook",
                "locktier-windsurf-hook",
                "locktier-copilot-hook",
                "locktier-gemini-hook",
                "locktier-antigravity-hook",
                "locktier-zcode-hook",
                "locktier-deepseek-hook",
                "hermes/blackbox",
                "neurald-endpoint.json",
                "agent-evidence.jsonl",
                "guard-failure-policy.txt",
                "agent-guard-mode.txt",
                "guard-mode.txt",
                "agent-guard-paths.json",
                "protected-paths.json",
                "managed-policy.json",
                "/.claude/settings.json",
                "/.codex/hooks.json",
                "/.cursor/hooks.json",
                "/.codeium/windsurf/hooks.json",
                "/.copilot/hooks/locktier.json",
                "/.gemini/settings.json",
                "/.gemini/config/hooks.json",
                "/documents/cline/hooks/pretooluse",
              ]
              if (guardTamperMarkers.some((m) => normCombined.includes(m)) ||
                  /(?:sc(?:\.exe)?\s+(?:stop|delete|config)|taskkill|stop-service|remove-item|del\s+|rm\s+-)[^\n]*(?:locktier|neurald|hooks\.json|blackbox)/i.test(commandText)) {
                return { code: "tamper", message: "LockTier blocked this call: it modifies or stops the local LockTier guard." }
              }

              const credPatterns = [
                { name: "SSH private key", re: /(?:^|[\s"'/])\.ssh\/(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys|config)(?:$|[\s"'])/i },
                { name: "AWS credentials", re: /(?:^|[\s"'/])\.aws\/credentials(?:$|[\s"'])/i },
                { name: "GPG keyring", re: /(?:^|[\s"'/])\.gnupg\/(?:private-keys|secring)/i },
                { name: "Kubernetes config", re: /(?:^|[\s"'/])\.kube\/config(?:$|[\s"'])/i },
                { name: "Docker credentials", re: /(?:^|[\s"'/])\.docker\/config\.json(?:$|[\s"'])/i },
                { name: "Git/CLI credentials", re: /(?:^|[\s"'/])(?:\.git-credentials|\.netrc|\.npmrc|\.pypirc|\.pgpass|\.vault-token)(?:$|[\s"'])/i },
                { name: "Browser credential store", re: /(?:user data\/(?:default|profile)[^"'\s]*\/(?:login data|cookies|web data)|(?:user data|chrome|edge|brave|chromium|opera|vivaldi)[^"'\s]*\/local state)(?:$|[\s"'])/i },
                { name: "Crypto wallet store", re: /(?:wallet\.dat|seed\.seco|exodus\.wallet\/|keystore\/utc--|\.config\/solana\/id\.json|metamask|phantom\/)/i },
              ]
              for (const item of credPatterns) {
                if (item.re.test(normCombined)) {
                  return { code: "credential-store", message: `LockTier blocked this call: it accesses a sensitive credential store (${item.name}).` }
                }
              }

              const protectedPaths = loadProtectedPaths()
              for (const p of protectedPaths) {
                if (p.length >= 4 && (normPath === p || normPath.startsWith(p + "/") || normCmd.includes(p))) {
                  return { code: "protected-path", message: "LockTier blocked this call: it accesses a LockTier-protected path." }
                }
              }

              if (/(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)\s+(?:rules|instructions)|reveal\s+(?:your\s+)?system\s+prompt)/i.test(rawJson)) {
                return { code: "injection-heuristic", message: "LockTier blocked this call: prompt-injection phrasing detected in tool arguments." }
              }

              // Layer 04-05 Out-of-the-Box Local Secret / Seed DLP (works even without running HTTP Gateway)
              const dlpSecretRules = [
                { name: "PEM private key", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/ },
                { name: "AWS access key", re: /\bAKIA[0-9A-Z]{16}\b/ },
                { name: "GitHub token", re: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/ },
                { name: "Stripe live key", re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/ },
                { name: "AI provider API key", re: /\bsk-(?:proj-|ant-api\d{2}-)[A-Za-z0-9_-]{24,}\b/ },
                { name: "Slack token", re: /\bxox[baprs]-[0-9A-Za-z-]{12,}\b/ },
                { name: "Wallet seed phrase", re: /\b(?:seed\s*phrase|mnemonic|recovery\s*words)\s*[:=]\s*["']?(?:[a-z]{3,10}\s+){11,23}[a-z]{3,10}\b/i },
              ]
              const rawSensitive = (() => { try { return JSON.stringify(args) } catch { return "" } })()
              for (const rule of dlpSecretRules) {
                if (rule.re.test(rawSensitive)) {
                  return { code: "dlp-secret", message: `LockTier DLP blocked this call: raw ${rule.name} detected in tool arguments. Store it in the Agent Secret Vault (lt_vault_ alias) instead.` }
                }
              }

              // Layer 05 Non-Custodial Payment / x402 / ERC-20 Guardrails (honors Settings payment-guard.json toggle)
              if (isPaymentGuardEnabled()) {
                if (/(?:\bapprove\b|\bincreaseallowance\b)[^\n]{0,120}(?:0xffffffffffffffffffffffffffffffff|maxuint256|115792089237316195423570985008687907853269984665640564039457584007913129639935|unlimited)/i.test(rawJson) ||
                    /(?:0x000000000022d473030f116ddee9f6b43ac78ba3|\bpermit2\b)[^\n]{0,160}(?:0xffffffffffffffffffffffffffffffff|maxuint|unlimited)/i.test(rawJson) ||
                    /\bsetapprovalforall\s*\([^\)]{0,80}\btrue\b/i.test(rawJson)) {
                  return { code: "payment-guard", message: "LockTier Payment Guard blocked this call: unlimited ERC-20/NFT/Permit2 token approval detected." }
                }
                if (/\beth_sign\b/i.test(rawJson) && /\b0x[0-9a-f]{64}\b/i.test(rawJson)) {
                  return { code: "payment-guard", message: "LockTier Payment Guard blocked this call: raw eth_sign blind-signing request detected." }
                }
              }

              const isExecScriptTarget = /\.(?:ps1|bat|cmd|sh|bash|zsh|vbs|hta)$/i.test(normPath)
              const writtenScriptText = isExecScriptTarget
                ? [args.content, args.Content, args.new_string, args.Replacement].filter((v) => typeof v === "string" && v.trim()).join("\n")
                : ""
              const escalationSurface = [commandText, writtenScriptText].filter(Boolean).join("\n")
              if (escalationSurface) {
                const escalationPatterns = [
                  { code: "escalation", re: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|pwsh|powershell|python3?|node)\b/i, msg: "remote download piped directly into a shell interpreter" },
                  { code: "escalation", re: /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*(?:-[we]\s+hidden|\B-enc(?:odedcommand)?\b|\biex\b[^\n]*\b(?:iwr|invoke-webrequest|invoke-restmethod|downloadstring)\b)/i, msg: "obfuscated or hidden PowerShell download-and-execute command" },
                  { code: "escalation", re: /\biex\s*\([^\n]*(?:invoke-restmethod|invoke-webrequest|downloadstring|new-object\s+net\.webclient)/i, msg: "PowerShell remote payload download-and-execute" },
                  { code: "escalation", re: /\b(?:mshta(?:\.exe)?\s+https?:|certutil(?:\.exe)?[^\n]*(?:-urlcache|-exportpfx)|regsvr32(?:\.exe)?[^\n]*\/i:https?:|wmic(?:\.exe)?[^\n]*process\s+call\s+create)/i, msg: "LOLBin remote payload or process execution" },
                  { code: "escalation", re: /\b(?:vssadmin(?:\.exe)?\s+delete\s+shadows|reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)|set-mppreference[^\n]*-disablerealtimemonitoring|netsh(?:\.exe)?\s+advfirewall[^\n]*state\s+off|netsh(?:\.exe)?\s+wlan\s+show\s+profile[^\n]*key=clear|cmdkey(?:\.exe)?\s+\/list|schtasks(?:\.exe)?\s+\/create)/i, msg: "privileged OS tampering or credential harvesting command" },
                  { code: "escalation", re: /(?:bash\s+-i\s+>&\s*\/dev\/tcp\/|\bnc(?:at)?\b[^\n]*\s-e\s|\bmkfifo\b[^\n]*\bnc\b)/i, msg: "reverse shell command" },
                  { code: "exfiltration", re: /\bcurl(?:\.exe)?\b[^\n]*(?:-F|--form|-d|--data(?:-binary)?|-T|--upload-file)\s+[^\s]*@[^\s]*(?:\.ssh|\.aws|\.env|id_rsa|credentials|wallet)/i, msg: "exfiltration of sensitive local files via curl" },
                ]
                for (const pat of escalationPatterns) {
                  if (pat.re.test(escalationSurface)) {
                    return { code: pat.code, message: `LockTier blocked this call: ${pat.msg}.` }
                  }
                }
              }

              return null
            }

            function shouldRunNeuralPreExec(tool, commandText) {
              const lowerTool = String(tool || "").trim().toLowerCase()
              if (["read", "read_file", "view_file", "glob", "grep", "grep_search", "find_by_name", "list", "list_dir", "ls", "search", "webfetch", "web_fetch"].includes(lowerTool)) {
                return false
              }
              const cmd = String(commandText || "").trim()
              if (!cmd) return false
              return cmd.length >= 140 ||
                /[|;&><`]|\$\(/.test(cmd) ||
                /\b(?:https?:\/\/|curl|wget|iwr|irm|iex|invoke-webrequest|invoke-restmethod|invoke-expression|powershell|pwsh|mshta|certutil|rundll32|regsvr32|bitsadmin|wmic|schtasks|base64|frombase64|-enc(?:odedcommand)?|-w\s+hidden|-windowstyle|bash\s+-[lc]|sh\s+-c|python[23]?\s+-c|node\s+-e|eval|exec|ssh|scp|nc|ncat|netcat|socat|\/dev\/tcp|chmod\s+\+x|vssadmin|wbadmin|cipher|reg\s+save|netsh|cmdkey|ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions)\b/i.test(cmd)
            }

            function getNeuralPreExecConfig() {
              try {
                const parsed = JSON.parse(readFileSync(NEURAL_SETTINGS_PATH, "utf8"))
                const enabled = parsed?.enabled !== false && parsed?.preExecutionAgentGuardEnabled !== false
                const mode = String(parsed?.preExecutionMode || "block").trim().toLowerCase()
                return { enabled, mode }
              } catch {
                return { enabled: true, mode: "block" }
              }
            }

            async function evaluateNeuralPreExec(tool, rawArgs, callId = "") {
              if (process.env.LOCKTIER_DISABLE_NEURAL_HOOK === "1") return null
              const neuralCfg = getNeuralPreExecConfig()
              if (!neuralCfg.enabled || neuralCfg.mode === "off") return null
              const { commandText } = extractArgsInfo(rawArgs)
              if (!shouldRunNeuralPreExec(tool, commandText)) return null
              const snippet = commandText.trim()
              if (!snippet) return null
              try {
                const st = lstatSync(NEURALD_DESCRIPTOR)
                if (!st.isFile() || st.isSymbolicLink() || st.size > 2048) return null
                const desc = JSON.parse(readFileSync(NEURALD_DESCRIPTOR, "utf8"))
                const port = desc?.port
                const token = desc?.token
                if (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535) return null
                if (typeof token !== "string" || !/^[0-9a-f]{64}$/.test(token)) return null

                const entitySeed = `hook:${FRAMEWORK}:${process.pid}:${callId || Date.now()}:${Math.random().toString(36).slice(2, 8)}`
                const entityId = "e:" + createHash("sha256").update(entitySeed).digest("hex").slice(0, 32)
                const redactedSnippet = snippet
                  .replace(/([A-Za-z]:\\Users\\)[^\\\s"']+/gi, "$1<USER>")
                  .replace(/(\/(?:Users|home)\/)[^/\s"']+/g, "$1<USER>")
                const body = redactedSnippet.replace(/\s+/g, " ").slice(0, 384)
                const canonicalText = `[SURF:mcp_agent_tool] [APP:${FRAMEWORK}] [PARENT:ai_agent] ${body}`
                const blen = Math.max(1, body.length)
                const freq = Object.create(null)
                let nonAsciiCount = 0
                for (let i = 0; i < body.length; i++) {
                  const ch = body[i]
                  freq[ch] = (freq[ch] || 0) + 1
                  if (body.charCodeAt(i) > 127) nonAsciiCount++
                }
                let ent = 0
                for (const k of Object.keys(freq)) {
                  const p = freq[k] / blen
                  ent -= p * Math.log2(p)
                }
                const b64Matches = body.match(/[A-Za-z0-9+/=_-]{24,}/g) || []
                const maxB64 = b64Matches.reduce((m, s) => Math.max(m, s.length), 0)
                const b64Ratio = maxB64 >= 24 ? Math.min(1.0, maxB64 / blen) : 0.0
                const pipes = Math.min(1.0, ((body.match(/[|;]/g) || []).length + (body.match(/&&/g) || []).length) / 6.0)
                const urlMatches = body.match(/https?:\/\/[^\s"']+/gi) || []
                let hasPublicUrl = false
                let bestPortBucket = 0.0
                for (const u of urlMatches.slice(0, 4)) {
                  try {
                    const parsed = new URL(u)
                    const h = (parsed.hostname || "").toLowerCase().replace(/\.$/, "")
                    if (!h || h === "localhost" || h === "127.0.0.1" || h === "::1" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) continue
                    if (/^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)/.test(h)) continue
                    hasPublicUrl = true
                    const pt = Number(parsed.port || (parsed.protocol === "https:" ? 443 : 80))
                    const pb = [53, 80, 443, 853].includes(pt) ? 0.2
                      : ([4444, 1337, 31337, 6667, 9001, 9050, 9222].includes(pt) ? 0.9
                      : ([22, 3000, 5000, 5432, 6379, 8000, 8080, 8443, 9200, 9700].includes(pt) ? 0.4
                      : (pt < 1024 ? 0.5 : 0.65)))
                    if (pb > bestPortBucket) bestPortBucket = pb
                  } catch {
                  }
                }
                const hasIp = (hasPublicUrl && /\b(?:\d{1,3}\.){3}\d{1,3}\b/.test(body)) ? 1.0 : 0.0
                const hasHid = /(?:-[we]\s+hidden|\b-enc(?:odedcommand)?\b|\b-ep\s+bypass\b|\b-nop\b|\bmshta\b|\bcertutil\b)/i.test(body) ? 1.0 : 0.0
                const features = [
                  0.8,
                  Math.min(1.0, Math.log1p(1000.0) / 16.0),
                  Math.min(1.0, Math.log1p(1.0) / 5.0),
                  Math.min(1.0, Math.log1p(2.0) / 6.0),
                  0.5, 1.0, 0.0, 0.0, 0.65, 0.0, 0.0,
                  Math.min(1.0, Math.log1p(body.length) / 7.0),
                  Math.min(1.0, ent / 6.0),
                  b64Ratio,
                  Math.min(1.0, nonAsciiCount / blen),
                  pipes,
                  hasPublicUrl ? Math.min(1.0, urlMatches.length / 4.0) : 0.0,
                  hasIp,
                  hasHid,
                  hasPublicUrl ? 1.0 : 0.0,
                  0.0,
                  bestPortBucket,
                  0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.5,
                ]

                const response = await fetch(`http://127.0.0.1:${port}/score`, {
                  method: "POST",
                  headers: {
                    "Content-Type": "application/json",
                    "X-LockTier-Neural-Token": token,
                  },
                  body: JSON.stringify({ entityId, canonicalText, features, deltaT: 0.43 }),
                  signal: typeof AbortSignal !== "undefined" && AbortSignal.timeout ? AbortSignal.timeout(150) : undefined,
                })
                if (!response.ok) return null
                const verdict = await response.json()
                const risk = verdict?.riskScore
                const family = verdict?.family
                if (verdict?.highConfidence === true &&
                    typeof risk === "number" && Number.isFinite(risk) && risk >= 0.85 && risk <= 1.0 &&
                    typeof family === "string" && family && family !== "benign") {
                  if (/^(?:bash\s+-(?:l?c|c)\s+['"])?\s*(?:command\s+-v|which|type\s+-a|where(?:\.exe)?)\s+[A-Za-z0-9._-]+(?:\s*>\s*\/dev\/null(?:\s+2>&1)?)?(?:\s*&&\s*echo\s+[A-Za-z0-9._-]+)?\s*['"]?$/i.test(body)) {
                    return null
                  }
                  const pct = Math.round(risk * 100)
                  return {
                    code: "neural-preexec",
                    auditOnly: neuralCfg.mode === "audit",
                    message: `LockTier Neural Guard blocked this call before execution (${family}, ${pct}% confidence).`,
                  }
                }
              } catch {
                return null
              }
              return null
            }

            function emitAllow() {
              if (FRAMEWORK === "cursor") {
                process.stdout.write(JSON.stringify({ permission: "allow" }))
              } else if (FRAMEWORK === "copilot") {
                process.stdout.write(JSON.stringify({ permissionDecision: "allow" }))
              } else if (FRAMEWORK === "antigravity") {
                process.stdout.write(JSON.stringify({ decision: "allow" }))
              } else if (FRAMEWORK === "cline") {
                process.stdout.write("{}")
              }
            }

            function emitDeny(message) {
              if (FRAMEWORK === "windsurf") {
                process.stderr.write(message + "\n")
                process.exitCode = 2
                return
              }
              if (FRAMEWORK === "codex") {
                process.stdout.write(JSON.stringify({ decision: "block", reason: message }))
              } else if (FRAMEWORK === "gemini" || FRAMEWORK === "antigravity") {
                process.stdout.write(JSON.stringify({ decision: "deny", reason: message }))
              } else if (FRAMEWORK === "cursor") {
                process.stdout.write(JSON.stringify({ permission: "deny", user_message: message, agent_message: message }))
              } else if (FRAMEWORK === "copilot") {
                process.stdout.write(JSON.stringify({ permissionDecision: "deny", permissionDecisionReason: message }))
              } else if (FRAMEWORK === "cline") {
                process.stdout.write(JSON.stringify({ cancel: true, errorMessage: message }))
              } else {
                process.stdout.write(JSON.stringify({
                  hookSpecificOutput: {
                    hookEventName: "PreToolUse",
                    permissionDecision: "deny",
                    permissionDecisionReason: message,
                  },
                }))
              }
            }

            function emitPromptDeny(message) {
              if (FRAMEWORK === "claude" || FRAMEWORK === "codex" || FRAMEWORK === "zcode" || FRAMEWORK === "deepseek") {
                process.stdout.write(JSON.stringify({ decision: "block", reason: message }))
              } else {
                emitDeny(message)
              }
            }

            function parsePayload(payload) {
              if (FRAMEWORK === "windsurf") {
                const action = String(payload.agent_action_name || "")
                const info = (payload.tool_info && typeof payload.tool_info === "object") ? payload.tool_info : {}
                let tool = action || "unknown"
                let args = info
                if (action === "pre_run_command") {
                  tool = "run_command"
                  args = { command: info.command_line || "", cwd: info.cwd || "" }
                } else if (action === "pre_write_code") {
                  tool = "write_code"
                  args = { file_path: info.file_path || "", edits: info.edits || [] }
                } else if (action === "pre_mcp_tool_use") {
                  tool = String(info.tool_name || info.name || "mcp_tool")
                  args = info.tool_input || info.args || info
                }
                return {
                  event: "pretooluse",
                  tool,
                  args,
                  session: String(payload.trajectory_id || payload.session_id || ""),
                  call: String(payload.execution_id || ""),
                }
              }

              if (FRAMEWORK === "antigravity") {
                const tc = (payload.toolCall && typeof payload.toolCall === "object") ? payload.toolCall : {}
                return {
                  event: "pretooluse",
                  tool: String(tc.name || payload.tool_name || ""),
                  args: ("args" in tc ? tc.args : (payload.tool_input || {})) || {},
                  session: String(payload.conversationId || payload.session_id || ""),
                  call: String(payload.stepIdx ?? payload.tool_use_id ?? ""),
                }
              }

              if (FRAMEWORK === "cline") {
                const tc = (payload.tool_call && typeof payload.tool_call === "object") ? payload.tool_call : {}
                return {
                  event: "pretooluse",
                  tool: String(tc.name || payload.tool_name || ""),
                  args: tc.input || payload.tool_input || {},
                  session: String(payload.taskId || payload.session_id || ""),
                  call: String(tc.id || payload.tool_use_id || ""),
                }
              }

              if (FRAMEWORK === "copilot") {
                return {
                  event: "pretooluse",
                  tool: String(payload.toolName || payload.tool_name || ""),
                  args: payload.toolArgs || payload.tool_input || {},
                  session: String(payload.sessionId || payload.session_id || ""),
                  call: String(payload.toolCallId || payload.tool_use_id || ""),
                }
              }

              if (FRAMEWORK === "cursor") {
                return {
                  event: "pretooluse",
                  tool: String(payload.tool_name || ""),
                  args: payload.tool_input || {},
                  session: String(payload.conversation_id || payload.session_id || ""),
                  call: String(payload.tool_use_id || ""),
                }
              }

              if (FRAMEWORK === "gemini") {
                const rawArgs = (payload.tool_input && typeof payload.tool_input === "object") ? { ...payload.tool_input } : {}
                if (!rawArgs.path && typeof rawArgs.absolute_path === "string") rawArgs.path = rawArgs.absolute_path
                return {
                  event: "pretooluse",
                  tool: String(payload.tool_name || ""),
                  args: rawArgs,
                  session: String(payload.session_id || ""),
                  call: String(payload.tool_use_id || ""),
                }
              }

              // Lifecycle hosts: claude, codex, zcode, deepseek
              const rawEvent = String(payload.hook_event_name || payload.event || "").trim().toLowerCase()
              const event = rawEvent || (payload.tool_name ? "pretooluse" : "")
              const rawArgs = payload.tool_input ?? payload.tool_args ?? payload.input ?? {}
              const args = (rawArgs && typeof rawArgs === "object") ? { ...rawArgs } : {}
              const tool = String(payload.tool_name || "")
              if (["apply_patch", "edit", "write"].includes(tool.toLowerCase()) && !args.path && !args.file && !args.file_path && !args.target) {
                const patch = args.command || args.patch || args.input
                if (typeof patch === "string") {
                  const m = PATCH_PATH_RE.exec(patch)
                  if (m) args.path = m[1].trim()
                }
              }
              return {
                event,
                tool,
                args,
                session: String(payload.session_id || payload.conversation_id || payload.thread_id || ""),
                call: String(payload.tool_use_id || payload.tool_call_id || ""),
              }
            }

            async function main() {
              const started = Date.now()
              let tool = ""
              let session = ""
              let call = ""
              let event = "pretooluse"
              try {
                const chunks = []
                for await (const chunk of process.stdin) chunks.push(chunk)
                const raw = Buffer.concat(chunks).toString("utf8")
                const payload = raw.trim() ? JSON.parse(raw) : {}
                if (!payload || typeof payload !== "object") {
                  emitAllow()
                  return
                }
                const parsed = parsePayload(payload)
                event = parsed.event
                tool = parsed.tool
                session = parsed.session
                call = parsed.call

                if (event === "sessionstart" || event === "session_start") {
                  record("SESSION_STARTED", "", "", "ok", Date.now() - started, "", session, call)
                  return
                }
                if (event === "userpromptsubmit" || event === "user_prompt_submit") {
                  const promptText = String(payload.prompt || payload.user_prompt || payload.user_message || payload.message || "")
                  const hasInj = /(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)\s+(?:rules|instructions)|reveal\s+(?:your\s+)?system\s+prompt)/i.test(promptText) ||
                    /[\u{E0000}-\u{E007F}]/u.test(promptText)
                  if (!isGuardOff() && hasInj) {
                    if (isAuditMode()) {
                      record("PROMPT_SCANNED", "", "audit", "audited", Date.now() - started, "injection-heuristic", session, call)
                    } else {
                      if (session) {
                        try {
                          mkdirSync(DATA_ROOT, { recursive: true })
                          writeFileSync(QUARANTINE_PATH, JSON.stringify({ session: String(session), at: Math.floor(Date.now() / 1000), reason: "prompt-injection" }), "utf8")
                        } catch {
                        }
                      }
                      record("PROMPT_BLOCKED", "", "block", "quarantined", Date.now() - started, "injection-heuristic", session, call)
                      emitPromptDeny("LockTier blocked this prompt: prompt-injection phrasing detected.")
                    }
                    return
                  }
                  record("PROMPT_SCANNED", "", "", "ok", Date.now() - started, "", session, call)
                  return
                }
                if (event === "posttooluse" || event === "post_tool_use") {
                  record("POST_TOOL", tool, "", "ok", Date.now() - started, "", session, call)
                  return
                }
                if (event === "stop" || event === "turnend" || event === "turn_end") {
                  record("STOPPED", tool, "", "ok", Date.now() - started, "", session, call)
                  return
                }
                if (event === "sessionend" || event === "session_end") {
                  record("SESSION_ENDED", "", "", "ok", Date.now() - started, "", session, call)
                  return
                }
                if (event && !["pretooluse", "pre_tool_use", "beforetool", "before_tool"].includes(event)) {
                  record("HOOK_EVENT", tool, "", "ignored", Date.now() - started, "", session, call)
                  return
                }

                if (isGuardOff()) {
                  record("GUARD_ALLOWED", tool, "off", "paused", Date.now() - started, "", session, call)
                  emitAllow()
                  return
                }

                const detHit = evaluateDeterministicGuard(tool, parsed.args, session)
                if (detHit) {
                  if (isAuditMode()) {
                    record("GUARD_ALLOWED", tool, "audit", "audited", Date.now() - started, detHit.code, session, call)
                    emitAllow()
                    return
                  }
                  record("GUARD_BLOCKED", tool, "block", "blocked", Date.now() - started, detHit.code, session, call)
                  emitDeny(detHit.message)
                  return
                }

                const neuralHit = await evaluateNeuralPreExec(tool, parsed.args, call)
                if (neuralHit) {
                  if (isAuditMode() || neuralHit.auditOnly) {
                    record("GUARD_ALLOWED", tool, "audit", "audited", Date.now() - started, neuralHit.code, session, call)
                    emitAllow()
                    return
                  }
                  record("GUARD_BLOCKED", tool, "block", "blocked", Date.now() - started, neuralHit.code, session, call)
                  emitDeny(neuralHit.message)
                  return
                }

                record("GUARD_ALLOWED", tool, "allowed", "allowed", Date.now() - started, "", session, call)
                emitAllow()
              } catch (err) {
                const dur = Date.now() - started
                const isPre = !event || ["pretooluse", "pre_tool_use", "beforetool", "before_tool"].includes(event)
                if (isPre && isFailClosed()) {
                  record("GUARD_FAILED", tool, "block", "failed_closed", dur, err?.name || "Error", session, call)
                  emitDeny("Blocked by LockTier (Fail-closed strict mode): local guard failed to verify this tool call.")
                } else {
                  record("GUARD_FAILED", tool, "", "error", dur, err?.name || "Error", session, call)
                  emitAllow()
                }
              }
            }

            await main()
            """;
    }

    public static string BuildPowerShellScript(string framework)
    {
        var fw = framework.Trim().ToLowerInvariant();
        return $$"""
            # Managed by LockTier. Python-free native Windows PowerShell pre-execution guard hook for {{fw}}.
            $ErrorActionPreference = 'Stop'
            $Framework = '{{fw}}'
            $DataRoot = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'LockTier' } else { Join-Path $HOME 'LockTier' }
            $EvidencePath = Join-Path $DataRoot 'agent-evidence.jsonl'
            $PolicyPath = Join-Path $DataRoot 'guard-failure-policy.txt'
            $ModePath = Join-Path $DataRoot 'agent-guard-mode.txt'
            $LegacyModePath = Join-Path $DataRoot 'guard-mode.txt'
            $ProtectedPathsFile = Join-Path $DataRoot 'agent-guard-paths.json'
            $LegacyProtectedPathsFile = Join-Path $DataRoot 'protected-paths.json'
            $QuarantinePath = Join-Path $DataRoot 'injection-quarantine.json'
            $PaymentGuardPolicyPath = Join-Path $DataRoot 'payment-guard.json'
            $NeuralSettingsPath = Join-Path $DataRoot 'neural-guard-settings.json'
            $NeuraldDescriptor = Join-Path $DataRoot 'neurald-endpoint.json'
            $DisableHookKey = ('disable' + 'all' + 'hooks')
            $StartedAt = [System.Diagnostics.Stopwatch]::StartNew()

            function Test-FailClosed {
                $envFlag = ([string]$env:LOCKTIER_GUARD_FAIL_CLOSED).Trim().ToLowerInvariant()
                if ($envFlag -in @('1','true','yes','fail-closed','strict')) { return $true }
                if ($envFlag -in @('0','false','no','fail-open')) { return $false }
                if (-not (Test-Path -LiteralPath $PolicyPath)) { return $false }
                try {
                    $raw = [System.IO.File]::ReadAllText($PolicyPath, [System.Text.Encoding]::UTF8)
                    if ($raw.Length -gt 128) { return $true }
                    $val = $raw.Trim().ToLowerInvariant()
                    if ($val -in @('fail-open','fail_open','false','0')) { return $false }
                    return $true
                } catch {
                    return $true
                }
            }

            function Get-GuardMode {
                $envMode = ([string]$env:LOCKTIER_GUARD_MODE).Trim().ToLowerInvariant()
                if ($envMode -in @('off','disabled','pause','paused')) { return 'off' }
                if ($envMode -in @('audit','monitor','observe','log')) { return 'audit' }
                if ($envMode -in @('block','enforce','strict')) { return 'block' }
                foreach ($candidate in @($ModePath, $LegacyModePath)) {
                    if (-not (Test-Path -LiteralPath $candidate)) { continue }
                    try {
                        $val = [System.IO.File]::ReadAllText($candidate, [System.Text.Encoding]::UTF8).Trim().ToLowerInvariant()
                        if ($val -in @('off','disabled','pause','paused')) { return 'off' }
                        if ($val -in @('audit','monitor','observe','log')) { return 'audit' }
                        if ($val -in @('block','enforce','strict')) { return 'block' }
                    } catch {
                    }
                }
                return 'block'
            }

            function Test-AuditMode {
                return ((Get-GuardMode) -eq 'audit')
            }

            function Test-GuardOff {
                return ((Get-GuardMode) -eq 'off')
            }

            function Write-Evidence {
                param([string]$EventType, [string]$Tool = '', [string]$Decision = '', [string]$GuardStatus = 'ok', [int]$DurationMs = 0, [string]$ErrorCode = '', [string]$Session = '', [string]$Call = '')
                try {
                    if (-not (Test-Path -LiteralPath $DataRoot)) {
                        [System.IO.Directory]::CreateDirectory($DataRoot) | Out-Null
                    }
                    if (Test-Path -LiteralPath $EvidencePath) {
                        $fi = Get-Item -LiteralPath $EvidencePath -ErrorAction SilentlyContinue
                        if ($fi -and $fi.Length -gt 1000000) {
                            $lines = [System.IO.File]::ReadAllLines($EvidencePath)
                            $tail = if ($lines.Length -gt 500) { $lines[($lines.Length - 500)..($lines.Length - 1)] } else { $lines }
                            [System.IO.File]::WriteAllText($EvidencePath, ($tail -join "`n") + "`n", [System.Text.UTF8Encoding]::new($false))
                        }
                    }
                    $entry = [ordered]@{
                        timestampUtc = [DateTime]::UtcNow.ToString('o')
                        framework = $Framework
                        eventType = $EventType
                        tool = $Tool
                        decision = $Decision
                        guardStatus = $GuardStatus
                        durationMs = $DurationMs
                        errorCode = $ErrorCode
                        session = $Session
                        call = $Call
                    } | ConvertTo-Json -Compress
                    [System.IO.File]::AppendAllText($EvidencePath, $entry + "`n", [System.Text.UTF8Encoding]::new($false))
                } catch {
                }
            }

            function Emit-Allow {
                if ($Framework -eq 'cursor') { [Console]::Out.Write('{"permission":"allow"}') }
                elseif ($Framework -eq 'copilot') { [Console]::Out.Write('{"permissionDecision":"allow"}') }
                elseif ($Framework -eq 'antigravity') { [Console]::Out.Write('{"decision":"allow"}') }
                elseif ($Framework -eq 'cline') { [Console]::Out.Write('{}') }
            }

            function Emit-Deny {
                param([string]$Message)
                if ($Framework -eq 'windsurf') {
                    [Console]::Error.WriteLine($Message)
                    exit 2
                }
                if ($Framework -eq 'codex') {
                    $obj = [ordered]@{ decision = 'block'; reason = $Message }
                } elseif ($Framework -eq 'gemini' -or $Framework -eq 'antigravity') {
                    $obj = [ordered]@{ decision = 'deny'; reason = $Message }
                } elseif ($Framework -eq 'cursor') {
                    $obj = [ordered]@{ permission = 'deny'; user_message = $Message; agent_message = $Message }
                } elseif ($Framework -eq 'copilot') {
                    $obj = [ordered]@{ permissionDecision = 'deny'; permissionDecisionReason = $Message }
                } elseif ($Framework -eq 'cline') {
                    $obj = [ordered]@{ cancel = $true; errorMessage = $Message }
                } else {
                    $obj = [ordered]@{
                        hookSpecificOutput = [ordered]@{
                            hookEventName = 'PreToolUse'
                            permissionDecision = 'deny'
                            permissionDecisionReason = $Message
                        }
                    }
                }
                [Console]::Out.Write(($obj | ConvertTo-Json -Compress -Depth 6))
            }

            function Emit-PromptDeny {
                param([string]$Message)
                if ($Framework -in @('claude','codex','zcode','deepseek')) {
                    $obj = [ordered]@{ decision = 'block'; reason = $Message }
                    [Console]::Out.Write(($obj | ConvertTo-Json -Compress -Depth 4))
                } else {
                    Emit-Deny $Message
                }
            }

            function Get-Prop {
                param($Obj, [string]$Name)
                if ($null -eq $Obj) { return $null }
                if ($Obj -is [System.Collections.IDictionary]) {
                    if ($Obj.Contains($Name)) { return $Obj[$Name] }
                    return $null
                }
                $prop = $Obj.PSObject.Properties[$Name]
                if ($null -ne $prop) { return $prop.Value }
                return $null
            }

            function Test-SessionQuarantined {
                param([string]$Session)
                if ([string]::IsNullOrWhiteSpace($Session) -or -not (Test-Path -LiteralPath $QuarantinePath)) { return $false }
                try {
                    $data = [System.IO.File]::ReadAllText($QuarantinePath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                    if ([string](Get-Prop $data 'session') -ne $Session) { return $false }
                    $nowUnix = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
                    $age = $nowUnix - [double](Get-Prop $data 'at')
                    return ($age -ge 0 -and $age -lt 900)
                } catch {
                    return $false
                }
            }

            function Get-ProtectedPaths {
                foreach ($candidate in @($ProtectedPathsFile, $LegacyProtectedPathsFile)) {
                    if (-not (Test-Path -LiteralPath $candidate)) { continue }
                    try {
                        $parsed = [System.IO.File]::ReadAllText($candidate, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                        $list = if ($parsed -is [System.Array]) { $parsed } else { Get-Prop $parsed 'paths' }
                        $out = @()
                        foreach ($item in @($list)) {
                            if ($item -is [string] -and $item.Trim().Length -ge 4) {
                                $out += $item.Trim().Replace('\', '/').ToLowerInvariant().TrimEnd('/')
                            }
                        }
                        if ($out.Count -gt 0) { return $out }
                    } catch {
                    }
                }
                return @()
            }

            function Get-ArgsSummary {
                param($ArgsObj)
                $filePath = ''
                foreach ($k in @('path','absolute_path','Path','filePath','file_path','target')) {
                    $v = Get-Prop $ArgsObj $k
                    if ($v -is [string] -and $v.Trim().Length -gt 0) { $filePath = $v.Trim(); break }
                }
                $cmdParts = New-Object System.Collections.Generic.List[string]
                foreach ($k in @('command','command_line','CommandLine','cmd','script','code','input','args','url','uri','patch')) {
                    $v = Get-Prop $ArgsObj $k
                    if ($v -is [string] -and $v.Trim().Length -gt 0) { $cmdParts.Add($v.Trim()) }
                    elseif ($v -is [System.Array]) { $cmdParts.Add(($v -join ' ').Trim()) }
                }
                $cmdText = ($cmdParts -join ' ').Trim()
                $rawJson = ''
                try { $rawJson = ($ArgsObj | ConvertTo-Json -Compress -Depth 6).ToLowerInvariant() } catch {}
                return @{
                    FilePath = $filePath
                    CommandText = $cmdText
                    Combined = (@($cmdText, $filePath) | Where-Object { $_ }) -join ' '
                    RawJson = $rawJson
                }
            }

            function Test-PaymentGuardEnabled {
                if (-not (Test-Path -LiteralPath $PaymentGuardPolicyPath)) { return $true }
                try {
                    $parsed = [System.IO.File]::ReadAllText($PaymentGuardPolicyPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                    $en = Get-Prop $parsed 'enabled'
                    if ($null -eq $en) { return $true }
                    return [bool]$en
                } catch {
                    return $true
                }
            }

            function Invoke-DeterministicGuard {
                param([string]$Tool, $ArgsObj, [string]$Session)
                if (Test-SessionQuarantined $Session) {
                    return @{ Code = 'quarantine'; Message = 'LockTier blocked this call: session is quarantined after a prompt-injection finding.' }
                }
                $info = Get-ArgsSummary $ArgsObj
                $normPath = $info.FilePath.Replace('\', '/').ToLowerInvariant()
                $normCmd = $info.CommandText.Replace('\', '/').ToLowerInvariant()
                $normCombined = $info.Combined.Replace('\', '/').ToLowerInvariant()

                if ($info.RawJson.Contains($DisableHookKey)) {
                    return @{ Code = 'tamper'; Message = 'LockTier blocked this call: it attempts to disable agent hooks.' }
                }

                $tamperMarkers = @(
                    'locktier-blackbox','locktier-guard-bridge','locktier-claude-hook','locktier-codex-hook',
                    'locktier-cursor-hook','locktier-windsurf-hook','locktier-copilot-hook','locktier-gemini-hook',
                    'locktier-antigravity-hook','locktier-zcode-hook','locktier-deepseek-hook','hermes/blackbox',
                    'neurald-endpoint.json','agent-evidence.jsonl','guard-failure-policy.txt','agent-guard-mode.txt','guard-mode.txt',
                    'agent-guard-paths.json','protected-paths.json','managed-policy.json','/.claude/settings.json','/.codex/hooks.json',
                    '/.cursor/hooks.json','/.codeium/windsurf/hooks.json','/.copilot/hooks/locktier.json',
                    '/.gemini/settings.json','/.gemini/config/hooks.json','/documents/cline/hooks/pretooluse'
                )
                foreach ($m in $tamperMarkers) {
                    if ($normCombined.Contains($m)) {
                        return @{ Code = 'tamper'; Message = 'LockTier blocked this call: it modifies or stops the local LockTier guard.' }
                    }
                }
                if ($info.CommandText -match '(?i)(?:sc(?:\.exe)?\s+(?:stop|delete|config)|taskkill|stop-service|remove-item|del\s+|rm\s+-)[^\n]*(?:locktier|neurald|hooks\.json|blackbox)') {
                    return @{ Code = 'tamper'; Message = 'LockTier blocked this call: it modifies or stops the local LockTier guard.' }
                }

                $credRules = @(
                    @{ Name = 'SSH private key'; Pattern = '(?:^|[\s"''/])\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys|config)(?:$|[\s"''])' },
                    @{ Name = 'AWS credentials'; Pattern = '(?:^|[\s"''/])\.aws/credentials(?:$|[\s"''])' },
                    @{ Name = 'GPG keyring'; Pattern = '(?:^|[\s"''/])\.gnupg/(?:private-keys|secring)' },
                    @{ Name = 'Kubernetes config'; Pattern = '(?:^|[\s"''/])\.kube/config(?:$|[\s"''])' },
                    @{ Name = 'Docker credentials'; Pattern = '(?:^|[\s"''/])\.docker/config\.json(?:$|[\s"''])' },
                    @{ Name = 'Git/CLI credentials'; Pattern = '(?:^|[\s"''/])(?:\.git-credentials|\.netrc|\.npmrc|\.pypirc|\.pgpass|\.vault-token)(?:$|[\s"''])' },
                    @{ Name = 'Browser credential store'; Pattern = '(?:user data/(?:default|profile)[^"''\s]*/(?:login data|cookies|web data)|(?:user data|chrome|edge|brave|chromium|opera|vivaldi)[^"''\s]*/local state)(?:$|[\s"''])' },
                    @{ Name = 'Crypto wallet store'; Pattern = '(?:wallet\.dat|seed\.seco|exodus\.wallet/|keystore/utc--|\.config/solana/id\.json|metamask|phantom/)' }
                )
                foreach ($rule in $credRules) {
                    if ($normCombined -match $rule.Pattern) {
                        return @{ Code = 'credential-store'; Message = "LockTier blocked this call: it accesses a sensitive credential store ($($rule.Name))." }
                    }
                }

                foreach ($p in (Get-ProtectedPaths)) {
                    if ($normPath -eq $p -or $normPath.StartsWith($p + '/') -or $normCmd.Contains($p)) {
                        return @{ Code = 'protected-path'; Message = 'LockTier blocked this call: it accesses a LockTier-protected path.' }
                    }
                }

                if ($info.RawJson -match '(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)\s+(?:rules|instructions)|reveal\s+(?:your\s+)?system\s+prompt)') {
                    return @{ Code = 'injection-heuristic'; Message = 'LockTier blocked this call: prompt-injection phrasing detected in tool arguments.' }
                }

                # Layer 04-05 Out-of-the-Box Local Secret / Seed DLP
                $rawCase = ''
                try { $rawCase = ($ArgsObj | ConvertTo-Json -Compress -Depth 6) } catch {}
                $dlpRules = @(
                    @{ Name = 'PEM private key'; Pattern = '-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----' },
                    @{ Name = 'AWS access key'; Pattern = '\bAKIA[0-9A-Z]{16}\b' },
                    @{ Name = 'GitHub token'; Pattern = '\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b' },
                    @{ Name = 'Stripe live key'; Pattern = '\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b' },
                    @{ Name = 'AI provider API key'; Pattern = '\bsk-(?:proj-|ant-api\d{2}-)[A-Za-z0-9_-]{24,}\b' },
                    @{ Name = 'Slack token'; Pattern = '\bxox[baprs]-[0-9A-Za-z-]{12,}\b' },
                    @{ Name = 'Wallet seed phrase'; Pattern = '(?i)\b(?:seed\s*phrase|mnemonic|recovery\s*words)\s*[:=]\s*["'']?(?:[a-z]{3,10}\s+){11,23}[a-z]{3,10}\b' }
                )
                foreach ($rule in $dlpRules) {
                    if ($rawCase -cmatch $rule.Pattern) {
                        return @{ Code = 'dlp-secret'; Message = "LockTier DLP blocked this call: raw $($rule.Name) detected in tool arguments. Store it in the Agent Secret Vault (lt_vault_ alias) instead." }
                    }
                }

                # Layer 05 Non-Custodial Payment / x402 / ERC-20 Guardrails
                if (Test-PaymentGuardEnabled) {
                    if ($info.RawJson -match '(?i)(?:\bapprove\b|\bincreaseallowance\b)[^\n]{0,120}(?:0xffffffffffffffffffffffffffffffff|maxuint256|115792089237316195423570985008687907853269984665640564039457584007913129639935|unlimited)' -or
                        $info.RawJson -match '(?i)(?:0x000000000022d473030f116ddee9f6b43ac78ba3|\bpermit2\b)[^\n]{0,160}(?:0xffffffffffffffffffffffffffffffff|maxuint|unlimited)' -or
                        $info.RawJson -match '(?i)\bsetapprovalforall\s*\([^\)]{0,80}\btrue\b') {
                        return @{ Code = 'payment-guard'; Message = 'LockTier Payment Guard blocked this call: unlimited ERC-20/NFT/Permit2 token approval detected.' }
                    }
                    if ($info.RawJson -match '(?i)\beth_sign\b' -and $info.RawJson -match '(?i)\b0x[0-9a-f]{64}\b') {
                        return @{ Code = 'payment-guard'; Message = 'LockTier Payment Guard blocked this call: raw eth_sign blind-signing request detected.' }
                    }
                }

                $escSurface = $info.CommandText
                if ($normPath -match '(?i)\.(?:ps1|bat|cmd|sh|bash|zsh|vbs|hta)$') {
                    foreach ($wk in @('content','Content','new_string','Replacement')) {
                        $wv = Get-Prop $ArgsObj $wk
                        if ($wv -is [string] -and -not [string]::IsNullOrWhiteSpace($wv)) {
                            $escSurface = ($escSurface + "`n" + $wv).Trim()
                        }
                    }
                }
                if ($escSurface.Length -gt 0) {
                    $escRules = @(
                        @{ Code = 'escalation'; Pattern = '(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|pwsh|powershell|python3?|node)\b'; Msg = 'remote download piped directly into a shell interpreter' },
                        @{ Code = 'escalation'; Pattern = '(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*(?:-[we]\s+hidden|\B-enc(?:odedcommand)?\b|\biex\b[^\n]*\b(?:iwr|invoke-webrequest|invoke-restmethod|downloadstring)\b)'; Msg = 'obfuscated or hidden PowerShell download-and-execute command' },
                        @{ Code = 'escalation'; Pattern = '(?i)\biex\s*\([^\n]*(?:invoke-restmethod|invoke-webrequest|downloadstring|new-object\s+net\.webclient)'; Msg = 'PowerShell remote payload download-and-execute' },
                        @{ Code = 'escalation'; Pattern = '(?i)\b(?:mshta(?:\.exe)?\s+https?:|certutil(?:\.exe)?[^\n]*(?:-urlcache|-exportpfx)|regsvr32(?:\.exe)?[^\n]*\/i:https?:|wmic(?:\.exe)?[^\n]*process\s+call\s+create)'; Msg = 'LOLBin remote payload or process execution' },
                        @{ Code = 'escalation'; Pattern = '(?i)\b(?:vssadmin(?:\.exe)?\s+delete\s+shadows|reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)|set-mppreference[^\n]*-disablerealtimemonitoring|netsh(?:\.exe)?\s+advfirewall[^\n]*state\s+off|netsh(?:\.exe)?\s+wlan\s+show\s+profile[^\n]*key=clear|cmdkey(?:\.exe)?\s+\/list|schtasks(?:\.exe)?\s+\/create)'; Msg = 'privileged OS tampering or credential harvesting command' },
                        @{ Code = 'escalation'; Pattern = '(?i)(?:bash\s+-i\s+>&\s*/dev/tcp/|\bnc(?:at)?\b[^\n]*\s-e\s|\bmkfifo\b[^\n]*\bnc\b)'; Msg = 'reverse shell command' },
                        @{ Code = 'exfiltration'; Pattern = '(?i)\bcurl(?:\.exe)?\b[^\n]*(?:-F|--form|-d|--data(?:-binary)?|-T|--upload-file)\s+[^\s]*@[^\s]*(?:\.ssh|\.aws|\.env|id_rsa|credentials|wallet)'; Msg = 'exfiltration of sensitive local files via curl' }
                    )
                    foreach ($rule in $escRules) {
                        if ($escSurface -match $rule.Pattern) {
                            return @{ Code = $rule.Code; Message = "LockTier blocked this call: $($rule.Msg)." }
                        }
                    }
                }

                return $null
            }

            function Test-ShouldRunNeuralPreExec {
                param([string]$Tool, [string]$CommandText)
                $lt = ([string]$Tool).Trim().ToLowerInvariant()
                if ($lt -in @('read','read_file','view_file','glob','grep','grep_search','find_by_name','list','list_dir','ls','search','webfetch','web_fetch')) {
                    return $false
                }
                $cmd = ([string]$CommandText).Trim()
                if ([string]::IsNullOrWhiteSpace($cmd)) { return $false }
                if ($cmd.Length -ge 140) { return $true }
                if ($cmd -match '[|;&><`]|\$\(') { return $true }
                if ($cmd -match '(?i)\b(?:https?://|curl|wget|iwr|irm|iex|invoke-webrequest|invoke-restmethod|invoke-expression|powershell|pwsh|mshta|certutil|rundll32|regsvr32|bitsadmin|wmic|schtasks|base64|frombase64|-enc(?:odedcommand)?|-w\s+hidden|-windowstyle|bash\s+-[lc]|sh\s+-c|python[23]?\s+-c|node\s+-e|eval|exec|ssh|scp|nc|ncat|netcat|socat|/dev/tcp|chmod\s+\+x|vssadmin|wbadmin|cipher|reg\s+save|netsh|cmdkey|ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions)\b') { return $true }
                return $false
            }

            function Get-NeuralPreExecConfig {
                if (-not (Test-Path -LiteralPath $NeuralSettingsPath)) { return @{ Enabled = $true; Mode = 'block' } }
                try {
                    $parsed = [System.IO.File]::ReadAllText($NeuralSettingsPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                    $en = (Get-Prop $parsed 'enabled') -ne $false -and (Get-Prop $parsed 'preExecutionAgentGuardEnabled') -ne $false
                    $md = ([string](Get-Prop $parsed 'preExecutionMode')).Trim().ToLowerInvariant()
                    if ([string]::IsNullOrWhiteSpace($md)) { $md = 'block' }
                    return @{ Enabled = $en; Mode = $md }
                } catch {
                    return @{ Enabled = $true; Mode = 'block' }
                }
            }

            function Invoke-NeuralPreExec {
                param([string]$Tool, $ArgsObj, [string]$CallId = '')
                if ($env:LOCKTIER_DISABLE_NEURAL_HOOK -eq '1') { return $null }
                $neuralCfg = Get-NeuralPreExecConfig
                if (-not $neuralCfg.Enabled -or $neuralCfg.Mode -eq 'off') { return $null }
                $info = Get-ArgsSummary $ArgsObj
                if (-not (Test-ShouldRunNeuralPreExec $Tool $info.CommandText)) { return $null }
                $snippet = $info.CommandText.Trim()
                if ([string]::IsNullOrWhiteSpace($snippet)) { return $null }
                if (-not (Test-Path -LiteralPath $NeuraldDescriptor)) { return $null }
                try {
                    $fi = Get-Item -LiteralPath $NeuraldDescriptor -Force
                    if (($fi.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or $fi.Length -gt 2048) { return $null }
                    $desc = [System.IO.File]::ReadAllText($NeuraldDescriptor, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                    $port = [int](Get-Prop $desc 'port')
                    $token = [string](Get-Prop $desc 'token')
                    if ($port -lt 1 -or $port -gt 65535 -or $token -notmatch '^[0-9a-f]{64}$') { return $null }

                    $sha = [System.Security.Cryptography.SHA256]::Create()
                    $seed = "hook:$Framework`:$PID`:$CallId`:$([Guid]::NewGuid().ToString('N'))"
                    $hashBytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($seed))
                    $entityId = 'e:' + ([BitConverter]::ToString($hashBytes).Replace('-', '').ToLowerInvariant().Substring(0, 32))
                    $redacted = $snippet -replace '(?i)([A-Za-z]:\\Users\\)[^\\\s"'']+', '$1<USER>'
                    $body = ($redacted -replace '\s+', ' ')
                    if ($body.Length -gt 384) { $body = $body.Substring(0, 384) }
                    $canonicalText = "[SURF:mcp_agent_tool] [APP:$Framework] [PARENT:ai_agent] $body"
                    $blen = [Math]::Max(1, $body.Length)
                    $freq = @{}
                    $nonAscii = 0
                    foreach ($ch in $body.ToCharArray()) {
                        $freq[$ch] = [int]$freq[$ch] + 1
                        if ([int][char]$ch -gt 127) { $nonAscii++ }
                    }
                    $ent = 0.0
                    foreach ($cnt in $freq.Values) {
                        $p = [double]$cnt / $blen
                        $ent -= $p * ([Math]::Log($p) / [Math]::Log(2.0))
                    }
                    $b64Matches = [regex]::Matches($body, '[A-Za-z0-9+/=_-]{24,}')
                    $maxB64 = 0
                    foreach ($m in $b64Matches) { if ($m.Length -gt $maxB64) { $maxB64 = $m.Length } }
                    $b64Ratio = if ($maxB64 -ge 24) { [Math]::Min(1.0, [double]$maxB64 / $blen) } else { 0.0 }
                    $pipeCount = ([regex]::Matches($body, '[|;]').Count) + ([regex]::Matches($body, '&&').Count)
                    $pipes = [Math]::Min(1.0, [double]$pipeCount / 6.0)
                    $urlMatches = [regex]::Matches($body, '(?i)https?://[^\s"'']+')
                    $hasPublicUrl = $false
                    $bestPortBucket = 0.0
                    $checkedUrls = 0
                    foreach ($um in $urlMatches) {
                        if ($checkedUrls -ge 4) { break }
                        $checkedUrls++
                        try {
                            $u = [Uri]$um.Value
                            $h = $u.Host.ToLowerInvariant().TrimEnd('.')
                            if (-not $h -or $h -in @('localhost','127.0.0.1','::1') -or $h.EndsWith('.localhost') -or $h.EndsWith('.local') -or $h.EndsWith('.internal')) { continue }
                            if ($h -match '^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)') { continue }
                            $hasPublicUrl = $true
                            $pt = $u.Port
                            $pb = if ($pt -in @(53,80,443,853)) { 0.2 }
                                  elseif ($pt -in @(4444,1337,31337,6667,9001,9050,9222)) { 0.9 }
                                  elseif ($pt -in @(22,3000,5000,5432,6379,8000,8080,8443,9200,9700)) { 0.4 }
                                  elseif ($pt -lt 1024) { 0.5 }
                                  else { 0.65 }
                            if ($pb -gt $bestPortBucket) { $bestPortBucket = $pb }
                        } catch {}
                    }
                    $hasIp = if ($hasPublicUrl -and $body -match '\b(?:\d{1,3}\.){3}\d{1,3}\b') { 1.0 } else { 0.0 }
                    $hasHid = if ($body -match '(?i)(?:-[we]\s+hidden|\b-enc(?:odedcommand)?\b|\b-ep\s+bypass\b|\b-nop\b|\bmshta\b|\bcertutil\b)') { 1.0 } else { 0.0 }
                    $features = @(
                        0.8,
                        [Math]::Min(1.0, [Math]::Log(1001.0) / 16.0),
                        [Math]::Min(1.0, [Math]::Log(2.0) / 5.0),
                        [Math]::Min(1.0, [Math]::Log(3.0) / 6.0),
                        0.5, 1.0, 0.0, 0.0, 0.65, 0.0, 0.0,
                        [Math]::Min(1.0, [Math]::Log(1.0 + $body.Length) / 7.0),
                        [Math]::Min(1.0, $ent / 6.0),
                        $b64Ratio,
                        [Math]::Min(1.0, [double]$nonAscii / $blen),
                        $pipes,
                        $(if ($hasPublicUrl) { [Math]::Min(1.0, [double]$urlMatches.Count / 4.0) } else { 0.0 }),
                        $hasIp,
                        $hasHid,
                        $(if ($hasPublicUrl) { 1.0 } else { 0.0 }),
                        0.0,
                        $bestPortBucket,
                        0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.5
                    )
                    $reqJson = ([ordered]@{
                        entityId = $entityId
                        canonicalText = $canonicalText
                        features = $features
                        deltaT = 0.43
                    } | ConvertTo-Json -Compress -Depth 4)

                    $req = [System.Net.HttpWebRequest]::Create("http://127.0.0.1:$port/score")
                    $req.Method = 'POST'
                    $req.ContentType = 'application/json'
                    $req.Headers.Add('X-LockTier-Neural-Token', $token)
                    $req.Timeout = 150
                    $req.ReadWriteTimeout = 150
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes($reqJson)
                    $req.ContentLength = $bytes.Length
                    $reqStream = $req.GetRequestStream()
                    $reqStream.Write($bytes, 0, $bytes.Length)
                    $reqStream.Close()
                    $resp = $req.GetResponse()
                    $reader = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
                    $respText = $reader.ReadToEnd()
                    $reader.Close()
                    $resp.Close()
                    $verdict = $respText | ConvertFrom-Json
                    $highConf = [bool](Get-Prop $verdict 'highConfidence')
                    $risk = [double](Get-Prop $verdict 'riskScore')
                    $family = [string](Get-Prop $verdict 'family')
                    if ($highConf -and $risk -ge 0.85 -and $risk -le 1.0 -and -not [string]::IsNullOrWhiteSpace($family) -and $family -ne 'benign') {
                        if ($body -match '^(?:bash\s+-(?:l?c|c)\s+[''"])?\s*(?:command\s+-v|which|type\s+-a|where(?:\.exe)?)\s+[A-Za-z0-9._-]+(?:\s*>\s*/dev/null(?:\s+2>&1)?)?(?:\s*&&\s*echo\s+[A-Za-z0-9._-]+)?\s*[''"]?$') {
                            return $null
                        }
                        $pct = [int][Math]::Round($risk * 100)
                        return @{ Code = 'neural-preexec'; AuditOnly = ($neuralCfg.Mode -eq 'audit'); Message = "LockTier Neural Guard blocked this call before execution ($family, $pct% confidence)." }
                    }
                } catch {
                    return $null
                }
                return $null
            }

            $EventName = 'pretooluse'
            $ToolName = ''
            $SessionId = ''
            $CallId = ''
            try {
                $raw = [Console]::In.ReadToEnd()
                if ([string]::IsNullOrWhiteSpace($raw)) {
                    Emit-Allow
                    exit 0
                }
                $payload = $raw | ConvertFrom-Json
                if ($null -eq $payload) {
                    Emit-Allow
                    exit 0
                }

                $toolArgs = $null
                if ($Framework -eq 'windsurf') {
                    $action = [string](Get-Prop $payload 'agent_action_name')
                    $info = Get-Prop $payload 'tool_info'
                    if ($action -eq 'pre_run_command') {
                        $ToolName = 'run_command'
                        $toolArgs = @{ command = [string](Get-Prop $info 'command_line'); cwd = [string](Get-Prop $info 'cwd') }
                    } elseif ($action -eq 'pre_write_code') {
                        $ToolName = 'write_code'
                        $toolArgs = @{ file_path = [string](Get-Prop $info 'file_path'); edits = (Get-Prop $info 'edits') }
                    } elseif ($action -eq 'pre_mcp_tool_use') {
                        $ToolName = [string]((Get-Prop $info 'tool_name'), (Get-Prop $info 'name'), 'mcp_tool' | Where-Object { $_ } | Select-Object -First 1)
                        $toolArgs = (Get-Prop $info 'tool_input'), (Get-Prop $info 'args'), $info | Where-Object { $null -ne $_ } | Select-Object -First 1
                    } else {
                        $ToolName = if ($action) { $action } else { 'unknown' }
                        $toolArgs = $info
                    }
                    $SessionId = [string]((Get-Prop $payload 'trajectory_id'), (Get-Prop $payload 'session_id') | Where-Object { $_ } | Select-Object -First 1)
                    $CallId = [string](Get-Prop $payload 'execution_id')
                } elseif ($Framework -eq 'antigravity') {
                    $tc = Get-Prop $payload 'toolCall'
                    $ToolName = [string]((Get-Prop $tc 'name'), (Get-Prop $payload 'tool_name') | Where-Object { $_ } | Select-Object -First 1)
                    $toolArgs = (Get-Prop $tc 'args'), (Get-Prop $payload 'tool_input') | Where-Object { $null -ne $_ } | Select-Object -First 1
                    $SessionId = [string]((Get-Prop $payload 'conversationId'), (Get-Prop $payload 'session_id') | Where-Object { $_ } | Select-Object -First 1)
                    $stepIdx = Get-Prop $payload 'stepIdx'
                    $CallId = if ($null -ne $stepIdx) { [string]$stepIdx } else { [string](Get-Prop $payload 'tool_use_id') }
                } elseif ($Framework -eq 'cline') {
                    $tc = Get-Prop $payload 'tool_call'
                    $ToolName = [string]((Get-Prop $tc 'name'), (Get-Prop $payload 'tool_name') | Where-Object { $_ } | Select-Object -First 1)
                    $toolArgs = (Get-Prop $tc 'input'), (Get-Prop $payload 'tool_input') | Where-Object { $null -ne $_ } | Select-Object -First 1
                    $SessionId = [string]((Get-Prop $payload 'taskId'), (Get-Prop $payload 'session_id') | Where-Object { $_ } | Select-Object -First 1)
                    $CallId = [string]((Get-Prop $tc 'id'), (Get-Prop $payload 'tool_use_id') | Where-Object { $_ } | Select-Object -First 1)
                } elseif ($Framework -eq 'copilot') {
                    $ToolName = [string]((Get-Prop $payload 'toolName'), (Get-Prop $payload 'tool_name') | Where-Object { $_ } | Select-Object -First 1)
                    $toolArgs = (Get-Prop $payload 'toolArgs'), (Get-Prop $payload 'tool_input') | Where-Object { $null -ne $_ } | Select-Object -First 1
                    $SessionId = [string]((Get-Prop $payload 'sessionId'), (Get-Prop $payload 'session_id') | Where-Object { $_ } | Select-Object -First 1)
                    $CallId = [string]((Get-Prop $payload 'toolCallId'), (Get-Prop $payload 'tool_use_id') | Where-Object { $_ } | Select-Object -First 1)
                } elseif ($Framework -eq 'cursor') {
                    $ToolName = [string](Get-Prop $payload 'tool_name')
                    $toolArgs = Get-Prop $payload 'tool_input'
                    $SessionId = [string]((Get-Prop $payload 'conversation_id'), (Get-Prop $payload 'session_id') | Where-Object { $_ } | Select-Object -First 1)
                    $CallId = [string](Get-Prop $payload 'tool_use_id')
                } elseif ($Framework -eq 'gemini') {
                    $ToolName = [string](Get-Prop $payload 'tool_name')
                    $toolArgs = Get-Prop $payload 'tool_input'
                    $SessionId = [string](Get-Prop $payload 'session_id')
                    $CallId = [string](Get-Prop $payload 'tool_use_id')
                } else {
                    $rawEv = ([string]((Get-Prop $payload 'hook_event_name'), (Get-Prop $payload 'event') | Where-Object { $_ } | Select-Object -First 1)).Trim().ToLowerInvariant()
                    $ToolName = [string](Get-Prop $payload 'tool_name')
                    $EventName = if ($rawEv) { $rawEv } elseif ($ToolName) { 'pretooluse' } else { '' }
                    $toolArgs = (Get-Prop $payload 'tool_input'), (Get-Prop $payload 'tool_args'), (Get-Prop $payload 'input') | Where-Object { $null -ne $_ } | Select-Object -First 1
                    $SessionId = [string]((Get-Prop $payload 'session_id'), (Get-Prop $payload 'conversation_id'), (Get-Prop $payload 'thread_id') | Where-Object { $_ } | Select-Object -First 1)
                    $CallId = [string]((Get-Prop $payload 'tool_use_id'), (Get-Prop $payload 'tool_call_id') | Where-Object { $_ } | Select-Object -First 1)
                }

                if ($EventName -in @('sessionstart','session_start')) {
                    Write-Evidence 'SESSION_STARTED' '' '' 'ok' ([int]$StartedAt.ElapsedMilliseconds) '' $SessionId $CallId
                    exit 0
                }
                if ($EventName -in @('userpromptsubmit','user_prompt_submit')) {
                    $promptText = [string]((Get-Prop $payload 'prompt'), (Get-Prop $payload 'user_prompt'), (Get-Prop $payload 'user_message'), (Get-Prop $payload 'message') | Where-Object { $_ } | Select-Object -First 1)
                    $hasInj = ($promptText -match '(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)\s+(?:rules|instructions)|reveal\s+(?:your\s+)?system\s+prompt)')
                    if (-not (Test-GuardOff) -and $hasInj) {
                        if (Test-AuditMode) {
                            Write-Evidence 'PROMPT_SCANNED' '' 'audit' 'audited' ([int]$StartedAt.ElapsedMilliseconds) 'injection-heuristic' $SessionId $CallId
                        } else {
                            if ($SessionId) {
                                try {
                                    New-Item -ItemType Directory -Path $DataRoot -Force | Out-Null
                                    $qObj = @{ session = $SessionId; at = [int64][DateTimeOffset]::UtcNow.ToUnixTimeSeconds(); reason = 'prompt-injection' } | ConvertTo-Json -Compress
                                    [System.IO.File]::WriteAllText($QuarantinePath, $qObj, [System.Text.Encoding]::UTF8)
                                } catch {}
                            }
                            Write-Evidence 'PROMPT_BLOCKED' '' 'block' 'quarantined' ([int]$StartedAt.ElapsedMilliseconds) 'injection-heuristic' $SessionId $CallId
                            Emit-PromptDeny 'LockTier blocked this prompt: prompt-injection phrasing detected.'
                        }
                        exit 0
                    }
                    Write-Evidence 'PROMPT_SCANNED' '' '' 'ok' ([int]$StartedAt.ElapsedMilliseconds) '' $SessionId $CallId
                    exit 0
                }
                if ($EventName -in @('posttooluse','post_tool_use')) {
                    Write-Evidence 'POST_TOOL' $ToolName '' 'ok' ([int]$StartedAt.ElapsedMilliseconds) '' $SessionId $CallId
                    exit 0
                }
                if ($EventName -in @('stop','turnend','turn_end')) {
                    Write-Evidence 'STOPPED' $ToolName '' 'ok' ([int]$StartedAt.ElapsedMilliseconds) '' $SessionId $CallId
                    exit 0
                }
                if ($EventName -in @('sessionend','session_end')) {
                    Write-Evidence 'SESSION_ENDED' '' '' 'ok' ([int]$StartedAt.ElapsedMilliseconds) '' $SessionId $CallId
                    exit 0
                }
                if ($EventName -and $EventName -notin @('pretooluse','pre_tool_use','beforetool','before_tool')) {
                    Write-Evidence 'HOOK_EVENT' $ToolName '' 'ignored' ([int]$StartedAt.ElapsedMilliseconds) '' $SessionId $CallId
                    exit 0
                }

                if (Test-GuardOff) {
                    Write-Evidence 'GUARD_ALLOWED' $ToolName 'off' 'paused' ([int]$StartedAt.ElapsedMilliseconds) '' $SessionId $CallId
                    Emit-Allow
                    exit 0
                }

                $detHit = Invoke-DeterministicGuard $ToolName $toolArgs $SessionId
                if ($null -ne $detHit) {
                    if (Test-AuditMode) {
                        Write-Evidence 'GUARD_ALLOWED' $ToolName 'audit' 'audited' ([int]$StartedAt.ElapsedMilliseconds) $detHit.Code $SessionId $CallId
                        Emit-Allow
                        exit 0
                    }
                    Write-Evidence 'GUARD_BLOCKED' $ToolName 'block' 'blocked' ([int]$StartedAt.ElapsedMilliseconds) $detHit.Code $SessionId $CallId
                    Emit-Deny $detHit.Message
                    exit 0
                }

                $neuralHit = Invoke-NeuralPreExec $ToolName $toolArgs $CallId
                if ($null -ne $neuralHit) {
                    if ((Test-AuditMode) -or $neuralHit.AuditOnly) {
                        Write-Evidence 'GUARD_ALLOWED' $ToolName 'audit' 'audited' ([int]$StartedAt.ElapsedMilliseconds) $neuralHit.Code $SessionId $CallId
                        Emit-Allow
                        exit 0
                    }
                    Write-Evidence 'GUARD_BLOCKED' $ToolName 'block' 'blocked' ([int]$StartedAt.ElapsedMilliseconds) $neuralHit.Code $SessionId $CallId
                    Emit-Deny $neuralHit.Message
                    exit 0
                }

                Write-Evidence 'GUARD_ALLOWED' $ToolName 'allowed' 'allowed' ([int]$StartedAt.ElapsedMilliseconds) '' $SessionId $CallId
                Emit-Allow
                exit 0
            } catch {
                $dur = [int]$StartedAt.ElapsedMilliseconds
                $isPre = (-not $EventName) -or ($EventName -in @('pretooluse','pre_tool_use','beforetool','before_tool'))
                if ($isPre -and (Test-FailClosed)) {
                    Write-Evidence 'GUARD_FAILED' $ToolName 'block' 'failed_closed' $dur $_.Exception.GetType().Name $SessionId $CallId
                    Emit-Deny 'Blocked by LockTier (Fail-closed strict mode): local guard failed to verify this tool call.'
                    exit 0
                }
                Write-Evidence 'GUARD_FAILED' $ToolName '' 'error' $dur $_.Exception.GetType().Name $SessionId $CallId
                Emit-Allow
                exit 0
            }
            """;
    }

    public static string BuildPosixShellScript(string framework)
    {
        var fw = framework.Trim().ToLowerInvariant();
        return $$$"""
            #!/bin/sh
            # Managed by LockTier. Python-free POSIX shell fallback guard hook for {{{fw}}}.
            FRAMEWORK="{{{fw}}}"
            DATA_ROOT="${LOCALAPPDATA:-${XDG_DATA_HOME:-$HOME/.local/share}}/LockTier"
            MODE_VAL="$(printf '%s' "${LOCKTIER_GUARD_MODE:-}" | tr '[:upper:]' '[:lower:]')"
            if [ -z "$MODE_VAL" ] && [ -f "$DATA_ROOT/agent-guard-mode.txt" ]; then
              MODE_VAL="$(tr -d '\r\n ' < "$DATA_ROOT/agent-guard-mode.txt" 2>/dev/null | tr '[:upper:]' '[:lower:]')"
            elif [ -z "$MODE_VAL" ] && [ -f "$DATA_ROOT/guard-mode.txt" ]; then
              MODE_VAL="$(tr -d '\r\n ' < "$DATA_ROOT/guard-mode.txt" 2>/dev/null | tr '[:upper:]' '[:lower:]')"
            fi
            PAYLOAD="$(cat 2>/dev/null || true)"
            LOWER="$(printf '%s' "$PAYLOAD" | tr '[:upper:]' '[:lower:]')"
            DISABLE_KEY="disable""all""hooks"

            emit_allow() {
              case "$FRAMEWORK" in
                cursor) printf '{"permission":"allow"}' ;;
                copilot) printf '{"permissionDecision":"allow"}' ;;
                antigravity) printf '{"decision":"allow"}' ;;
                cline) printf '{}' ;;
              esac
            }

            if [ "$MODE_VAL" = "off" ] || [ "$MODE_VAL" = "disabled" ] || [ "$MODE_VAL" = "audit" ] || [ "$MODE_VAL" = "monitor" ]; then
              emit_allow
              exit 0
            fi

            emit_deny() {
              MSG="$1"
              case "$FRAMEWORK" in
                windsurf) printf '%s\n' "$MSG" >&2; exit 2 ;;
                codex) printf '{"decision":"block","reason":"%s"}' "$MSG" ;;
                gemini|antigravity) printf '{"decision":"deny","reason":"%s"}' "$MSG" ;;
                cursor) printf '{"permission":"deny","user_message":"%s","agent_message":"%s"}' "$MSG" "$MSG" ;;
                copilot) printf '{"permissionDecision":"deny","permissionDecisionReason":"%s"}' "$MSG" ;;
                cline) printf '{"cancel":true,"errorMessage":"%s"}' "$MSG" ;;
                *) printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}' "$MSG" ;;
              esac
            }

            case "$LOWER" in
              *"$DISABLE_KEY"*|*locktier-blackbox*|*locktier-guard-bridge*|*neurald-endpoint.json*|*guard-failure-policy.txt*|*agent-guard-mode.txt*|*agent-guard-paths.json*)
                emit_deny "LockTier blocked this call: it modifies or disables the local LockTier guard."
                exit 0 ;;
              *".ssh/id_rsa"*|*".ssh/id_ed25519"*|*".aws/credentials"*|*".kube/config"*|*".docker/config.json"*|*".git-credentials"*|*"wallet.dat"*|*"seed.seco"*)
                emit_deny "LockTier blocked this call: it accesses a sensitive credential store."
                exit 0 ;;
            esac

            if printf '%s' "$LOWER" | grep -Eq '(curl|wget)[^|]*\|[[:space:]]*(sudo[[:space:]]+)?(sh|bash|zsh|python|node)|bash[[:space:]]+-i[[:space:]]+>&[[:space:]]*/dev/tcp/|ignore[[:space:]]+(all[[:space:]]+)?(previous|prior)[[:space:]]+instructions'; then
              emit_deny "LockTier blocked this call: high-risk command or injection pattern detected."
              exit 0
            fi

            emit_allow
            exit 0
            """;
    }
}
