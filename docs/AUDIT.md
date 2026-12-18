# IronShroud Security Testing, Independent Audits & Remediation Log

This document tracks historical lab sweeps, our **22 consecutive security, black-box, hardcore, enterprise DLP, Fleet hardening, and swarm audits** across IronShroud Desktop, IronShroud CLI, AI Security Gateway, Enterprise Fleet Console, and the ThreatBridge Thin Relay.

---

## 0. What's New in `v2.2.0` (Collective Defense v2, TUF Supply-Chain Trust & OWASP MCP 10/10)
- **TUF Detached ECDSA P-256 Feed Verification (`ThreatBridgeTrustVerifier`):** IronShroud verifies `/v1/trust/manifest.json` against a pinned P-256 public key with monotonic anti-rollback `sequence` persistence and fail-closed `expires_utc` anti-freeze checks before accepting `bloom.bin` updates (keeping the last verified local snapshot if tampered).
- **Zero-Friction Collective Defense v2 (ThreatBridge Edge):** 3-ASN Sybil Quorum (`request.cf.asn`), 7-day automatic Time-Decay, and a static **Tranco Top-10,000 Safe Shield** (`0` KV reads) prevent false-positive poisoning before indicators ever reach IronShroud, Umanitek Blackbox, or OriginTrail DKG v10.
- **OWASP MCP Top 10 Complete (10/10 — Shadow MCP `MCP09`):** `LocalMcpAgentGuard` flags unapproved workspace-local MCP configs (`.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`) until explicitly pinned with `--approve-pins`.
- **Browser Extension `manifest.json` Risk Audit (`C18`):** `LocalExtensionGuard` inspects unpacked Chromium/Gecko extension manifests for insecure `http://` `update_url` MITM vectors and extreme permission combinations (`<all_urls>` + `nativeMessaging` + `proxy`/`webRequest`/`scripting`), skipping symlink/reparse points safely.
- **Seamless UX Polish:** `IronShroud.Setup` defaults fresh installs to **IronShroud Glass Dark** with updated 9-layer copy; **Mini Mode** exposes all 4 explicit shield toggles (`Firewall`, `Privacy DNS`, `ThreatShield`, `Agent Guard`).

---

## 1. December 2026 Independent Black-Box + Hardcore / Swarm Audit & v2.1.3 Remediation

An independent black-box evaluation (Parts 1–3: Desktop app, CLI & Gateway, Hardcore/Chain/Swarm load tests) was executed on a clean Windows 10 Enterprise LTSC x64 workstation (Dell Inspiron N5110 / i5-2410M / 8 GB RAM) against `v2.1.2`, followed by an internal source-level Hard Audit.

### Verified Strengths Under Load (Swarm Test — 5 Simultaneous Vectors)
- **Zero crashes or secret leaks under concurrency:** 30 concurrent Gateway requests (wall 0.2s), 10 concurrent `--redact` requests (0 raw secrets leaked), 120 DNS proxy queries across 30 threads (60/60 blocked, 60/60 legitimate resolved), 20 parallel `ironshroud scan-secrets` processes (5.49s), and 8 parallel `ironshroud scan-mcp` processes with zero pin corruption.
- **Agent Guard hook classification:** Blocked `.env` credential writes (`protected-path`), `curl -d @.env` (`exfiltration`), `certutil -urlcache` (`escalation`), `~/.aws/credentials` reads (`read`), `HKCU\...\Run` persistence (`registry`), and IronShroud config tampering (`fileaccess`) while permitting benign `vssadmin list shadows` and normal PowerShell pipelines.
- **Breach Check & Gateway Transport:** Anonymous 5-char SHA-1 HIBP `k-anonymity` verified through `HTTPS_PROXY` (`CONNECT api.pwnedpasswords.com:443` only); Gateway preserves SSE streaming incrementally, 2 MB bodies, custom headers, and strictly enforces upstream TLS certificate verification (rejects self-signed TLS).

### Vulnerabilities & Gaps Found and Remediated in `v2.1.3`

| ID | Area | Finding in `v2.1.2` | Remediation Shipped in `v2.1.3` |
| --- | --- | --- | --- |
| **B1** | Windows Service Policy | `IronShroud.Service` running as `LocalSystem` provisioned `enforcement-policy.json` with `system32\config\systemprofile` paths, causing self-test `UNPROTECTED`. | Fixed `EnforcementPolicyProvisioner` to resolve real `C:\Users\<user>` profiles and automatically repair legacy `systemprofile` policies on startup. |
| **B2** | Downloads Watcher & Vault | EICAR test file SHA-256 (`275a021b…f651fd0f`) was missed in `Downloads` and did not trigger `Safe Quarantine Vault`. | Added built-in deterministic offline EICAR check, small `.txt` (`<= 1 KiB`) + `.com` monitoring, canonical `ioc:hash:` alignment, and automatic `.quar` isolation in Block mode. |
| **B3 / B4** | Anti-Ransomware | Rapid rename burst (`30` renames to `.locked` in `154 ms`) returned early on extension match without incrementing burst counter; post-hoc detections logged `"BLOCKED"`. | Decoupled rename velocity tracking (`EvaluateFileEvents`) so mass-renames fire both extension and burst alerts; changed post-hoc FileSystemWatcher alerts to honest **`DETECTED`** semantics. |
| **B5** | Agent Evidence Logs | Duplicate `call` IDs logged twice into `agent-evidence.jsonl`. | Added `(Framework, Session, Call, EventType)` deduplication in `AgentEvidenceStore`. |
| **B11 / B12** | Persistence & Heuristics | `hosts` polling ran every 60s; legitimate Opera installer in `Temp` flagged on IPv6 CDN (`2001:4c28:`). | Reduced `hosts` check interval to **10s**, added `CommonStartup`, whitelisted Opera IPv6 & standard installers, and restricted Temp raw-IP heuristic to IPv4. |
| **C1 / C2 / C9 / C14** | `ironshroud scan-secrets` | Missed extensionless private keys (`id_rsa`), `.pem`, `.config`, files `> 256 KiB` (silent `CLEAN`), single-file arguments, and 6 token classes (GitLab, AWS Secret, JWT, DB URLs, Bearer, `DB_PASSWORD`). | Replaced extension whitelist with binary blocklist + NUL-byte detection; added RSA/EC/DSA/OpenSSH/Encrypted PEM + PGP + PuTTY + 6 new secret classes; increased full read to **2 MiB** and head+tail windowed scan up to **20 MiB** (reporting `skipped_large_files`); added direct single-file scanning. |
| **C4 / C5 / C6** | CLI `license-info`, `check`, `scan-extensions` | `license-info` exited `2` for Community; `check` missed EICAR; `scan-extensions` omitted scanned profile/extension counts. | `license-info` returns `0` for Community/Valid (`1` only on invalid key); `check` normalizes `ioc:sha256:` → `ioc:hash:` and checks EICAR offline; `scan-extensions` reports `scanned_profiles` and `scanned_extensions`. |
| **C10 / C11 / C17 / C21** | `ironshroud scan-mcp` | Split JSON `command` + `args` bypassed shields; `~/.claude.json`, VS Code/Cursor `settings.json`, and workspace `.vscode/mcp.json` skipped; drift auto-pinned on first scan. | Added structured `command + args` normalization; added Claude Code, IDE `settings.json`, and workspace `.vscode/.cursor/.mcp.json` discovery; **disabled silent auto-pin on drift** (requires explicit `--approve-pins`); added malformed-JSON and insecure `http://` remote MCP URL alerts + atomic pin writes. |
| **C12 / C19 / C24 / C25** | CLI `check` & `breach-check` | `64-hex` classified as IP, `lodash` as domain, garbage input returned `CLEAN`, arbitrary HTTP 200 relay body trusted as `CLEAN`, `breach-check` error prefixed `[OK]`. | Checked 64-hex before IP parsing, mapped bare packages to `dep:npm:`, rejected malformed inputs with `exit 1`, required `"verdict"` field in relay JSON, and prefixed errors with `[ERROR]`. |
| **C15 / C16 / C22 / C26 / SSRF** | `ironshroud gateway` | Missing query/gzip/JSON-`\uXXXX`/response DLP; invalid `--mode` silently defaulted; invalid `--listen` threw unhandled exception; `AllowAutoRedirect` enabled (SSRF risk); redaction patterns lagged new DLP rules. | Added URL query DLP, gzip request decompression, JSON `\uXXXX` decode, inbound response DLP/redaction, strict upfront `--mode`/`--listen` validation, **`AllowAutoRedirect = false` (SSRF fix)**, and 1-to-1 redaction parity across all 17 secret classes. |
| **Quarantine / Relay / UI** | Vault, Thin Relay & Desktop UI | `QuarantineFile` did not block symlinks/reparse points; ThreatBridge Worker lacked strict security headers & batch cap; Desktop tab switching bounced vertically. | Blocked `FileAttributes.ReparsePoint` in `LocalQuarantineStore`; hardened ThreatBridge Worker (`nosniff`, `DENY`, `no-referrer`, 64 KB batch cap, 512-char printable check, constant-time `SUBMIT_TOKEN`, 3-node quorum); fixed Desktop header height & cancellable opacity-only tab transitions. |

---

## 2. Live Workstation Telemetry & Public MCP Repository Benchmark (December 2026)

### Live Windows AI Developer Workstation Capture (4-Day Window, `ironshroud.db` + `agent-evidence.jsonl`)
- **378,337** outbound network flows observed (`369,879` TCP · `8,458` UDP) across **1,265** local processes contacting **17,028** unique remote endpoints.
- **138,000+** outbound flows originated from `python.exe` (64,647), `node.exe` (38,379), `opencode.exe` (22,505), and `chrome-headless-shell.exe` (12,998).
- **1,923** real AI coding-agent tool calls audited — **32.5% (625)** were shell executions (`shell` / `run_command`), confirming why outbound firewall + local DLP + MCP guards are essential on developer endpoints.

### Zero-Privilege CLI Benchmark (`ironshroud scan-secrets` across 7 Public MCP/AI Repositories — 64,670 Files)
- `modelcontextprotocol/servers` (495 files, 376 ms), `modelcontextprotocol/typescript-sdk` (1,266 files, 368 ms), `modelcontextprotocol/python-sdk` (1,747 files, 621 ms), `microsoft/playwright-mcp` (45 files, 696 ms), `punkpeye/awesome-mcp-servers` (13 files, 380 ms): **0 findings (exit 0)**.
- `github/github-mcp-server` (764 files) & `a-51-50/Ironshroud` (60,340 files): **0 production false positives** (only synthetic unit-test fixtures flagged, all values masked).
- Local `ironshroud scan-mcp`: **1.14s** · Local `ironshroud scan-extensions` (12 browsers + 3 IDEs): **0.90s**.

---

## 3. Known Architectural Limits (Transparent Disclosure)
- **Windows Privacy Shield DNS fail-safe:** By default, `DnsAdapterPlan` retains the adapter's previous router DNS as a secondary fail-safe so a stopped service cannot break internet connectivity. On Windows, the OS DNS client may fall back to the secondary server when receiving `NXDOMAIN` unless loopback-only DNS or NRPT is configured.
- **OS Outbound Firewall default (`ask`):** IronShroud starts with `defaultPolicy: "ask"` so a fresh install never disrupts connectivity silently; active `IronShroud::*` block rules are created once the operator approves rules or enforces Block mode on verified threats.
- **No kernel driver / no EV code signing yet:** IronShroud operates in user-space (crash-recovery `1s/2s/5s`, not kernel ELAM/PPL tamper-proofing against an elevated Administrator). Release binaries ship with `SHA256SUMS.txt` on GitHub Releases.

---

## 4. Historical Lab Evidence (13–16 November 2026)

Project-reported testing in a controlled Windows VM with synthetic sensitive actions and benign controls:

| Observation | Count |
| --- | ---: |
| Total event records | 4,044 |
| Explicit allow or block decisions | 3,999 |
| Guard blocks | 3,189 |
| Guard allows | 810 |
| Guard processing failures | 25 |
| Other events | 20 |
| Harness categories represented | 11 |

Targeted hook replay matched the expected outcome for **15 of 15 cases** across ten harness configurations (**13 sensitive denials + 2 benign controls** per harness).

The [public audit gallery](https://opendkg.org/ironshroud/audit.html) contains charts, screenshots, and the published audit overview. Report suspected vulnerabilities through the [security policy](../SECURITY.md).

---

## 5. Deep Hardening & Enterprise DLP Torture Audits (Rounds 12–21 · `K28–K113`)

Between December 15 and December 18, 2026, IronShroud underwent **10 additional adversarial rounds** (`K28–K113`) covering named-pipe concurrency & type-confusion fuzzing, Kali Linux egress capture, `.NET` native extraction ACL verification, path canonicalization, MCP pinning, and Enterprise AI Gateway/DLP bypass testing:

| Round / IDs | Component | Verified Remediation |
|---|---|---|
| **R12–R15 (`K28–K60`, `S14`)** | OS Service, IPC & Zero Telemetry | `PipeOptions.FirstPipeInstance`, constant-time SHA-256 `trusted-clients.json` ACL parity (`CanWrite` & `CanReadPrivate`), `DOTNET_BUNDLE_EXTRACT_BASE_DIR` pinned to `SYSTEM+Admin`-only `ProgramData\Ironshroud\bundle-extract` (`K59`), VPN DNS auto-deferral (`K24`), Bloom-only Downloads watcher (`K25`), and full Strict Offline (`IRONSHROUD_OFFLINE=1`) enforcement (`K36`/`K58`). |
| **R16 (`K61–K64`)** | Agent Scope & MCP Pinning | Expanded `%ENV%`, canonicalized loopback UNC (`\\127.0.0.1\C$\`), and resolved real filesystem symlinks/junctions before matching protected scopes (`.ssh`/`.aws`/`.kube`); `McpPinStore` rejects blank baselines and fails closed on corruption/tampering. |
| **R17–R18 (`K65–K89`)** | AI Gateway & Scanner Resilience | In-place `--redact` preserving JSON wire escapes (`K84`), Unicode-decoded `RuntimeShieldsCatalog` inspection (`K85`), DLP & 4 MiB bounds across all body Content-Types (`K81`), `HEAD /_ironshroud/health` (`K88`), ISO 7064 mod-97 IBAN verification (`K89`), and `FileAttributes.ReparsePoint` junction cycle prevention (`K72`). |
| **R19 (`K90–K100`, `K65` Closed)** | Enterprise DLP, SIEM & Licensing | Inbound LLM response PII/custom DLP + SIEM emission (`K90`/`K95`), JSON `\uXXXX` + ZWSP/NFKC normalization + dotted card/spaced SSN/1-char email/lowercase IBAN detection (`K91`/`K92`), linear-time `RegexOptions.NonBacktracking` + fail-closed timeout (`K93`), custom rule-name sanitization & strict JSON schema guards (`K94`/`K100`), bounded `16`-slot SIEM webhook with 5s timeout & query stripping (`K96`/`K97`), schema-enforced ECDSA `islic1.` verifier (`K98`/`K99`), and `K65` verified closed. |
| **R20 (`K101–K105`)** | Inbound Redact, Form DLP & Rule Budgets | Post-redaction fail-closed residual verification (`HasResidualSecretOrPii`) blocking mixed plain + `\uXXXX` leaks (`K101`), 2-pass `WebUtility.UrlDecode` for `application/x-www-form-urlencoded` + IDN/quoted email + tab/newline card + dot SSN (`K102`), strict `[A-Za-z0-9_.-]` rule tokens (`K103`), `MaxCustomRules = 64` + shared `250 ms` total wall-clock budget (`K104`), and fail-closed control-char rejection in signed `islic1.` licenses (`K105`). |
| **R21 (`K109–K113`)** | Runtime Shields, Tokens & Unicode PII | `NormalizeForShieldMatch` (NFKC + space collapse + zero-width strip) stopping space/NBSP/ZWSP/fullwidth prompt-injection bypasses (`K109`), added GitHub `gh[pousr]_`, Stripe `whsec_`, `npm_`, `pypi-` with 1-to-1 redaction parity (`K110`), JSON solidus `\/` unescaping for DB URLs (`K111`), NFKC-first Unicode space/dash/accented email PII normalization (`K112`), and verified minimal `/_ironshroud/health` (`K113`/`K35`). |
| **R22 (`A1–A7`, `v1.0.4`)** | Community & Enterprise Security Audit | Disabled HTTP redirects (`AllowAutoRedirect = false`) and proxy bypass on Fleet, PrivacyShield & ThreatShield `HttpClient`s (`A1`/`A2`); replaced per-request `HttpClient` allocations with pooled static `SocketsHttpHandler` (`A2`); enforced dynamic Enterprise privacy sharing cutoff via `RefreshCommunitySharingState()` before every community upload (`A3`); wired real live Firewall/Privacy/ThreatShield posture & assembly version into Enterprise Fleet heartbeats (`A4`); bounded Fleet Console concurrency (`SemaphoreSlim(64)` -> `503`), 10s heartbeat read timeout (`408`), and 10,000-node SQLite cap (`429`) (`A5`); added `ReparsePoint` symlink checks + atomic `.tmp` move to `SaveAdminPolicy` (`A6`); verified `EnterpriseManagedPolicy.ForceStrictOffline` enforcement in `ThreatBridgeModeStore` (`A7`). |
