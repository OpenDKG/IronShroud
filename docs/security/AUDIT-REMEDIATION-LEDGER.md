# Security Assessment & Remediation Ledger (Rounds 1–18)

> **Status:** Complete & Verified on Hardened Release Branch (`hardening-next` / Private)  
> **Assessment Window:** December 2026 (18 Independent Red-Team, Fuzzing, Enterprise Gateway, Static & Dynamic VM Rounds)  
> **Scope:** Windows Desktop & LocalSystem Service (`IronShroud.Service.exe`), macOS & Linux Daemons (`ironshroudd`), Named Pipe / Unix Socket IPC, AI Security Gateway & DLP Engine, Privacy & DNS/DoH Shield, CLI Scanners (`scan-mcp`, `scan-secrets`, `scan-extensions`), Installer & Upgrade Pipeline, and ThreatBridge Thin Relay.  
> **Privacy & Disclosure Hygiene:** This ledger documents verified security findings, architectural mitigations, and commit-level fixes without publishing raw exploit scripts or internal test-lab artifacts.

---

## 1. Executive Summary

Across **18 consecutive security assessment rounds** (combining multi-agent static source audits, isolated Windows/Linux virtual machine red-team testing, Kali Linux network/MITM capture, Enterprise Gateway/DLP torture tests, protocol smuggling, pipe fuzzing, and privilege-escalation testing), every high- and critical-severity vulnerability discovered across the desktop client, privileged OS service, AI Security Gateway, installer, and cloud relay has been **remediated, regression-tested, and verified at 0 compiler warnings / 0 errors**.

### Headline Security & Privacy Guarantees

| Pillar | Verified Guarantee |
|---|---|
| **Privilege Isolation (Windows, macOS, Linux)** | Privileged IPC (`IronShroud.Service.v1` / Unix domain socket) enforces exclusive `FirstPipeInstance` binding, OS-level SID/UID ACLs, constant-time **SHA-256 binary pinning** (`trusted-clients.json` under SYSTEM/root-only storage), and identical authorization for both write and private-read commands. |
| **Zero Local Privilege Escalation** | `.NET` single-file native extraction (`DOTNET_BUNDLE_EXTRACT_BASE_DIR`) is pinned to `C:\ProgramData\IronShroud\bundle-extract` (`SYSTEM + Administrators` ACL only), eliminating `C:\Windows\Temp` DLL pre-planting. All atomic writes use random `.tmp-<GUID>` filenames; install diagnostics never touch `%TEMP%`. |
| **AI Security Gateway & DLP** | Full request & response header/body DLP, `gzip`/`deflate`/`br` decompression, multi-pass Base64/Hex/URL/HTML/Unicode decoding, 512-char sliding-window SSE inspection, HTTP request smuggling (`CL+TE`) rejection (`400`), WebSocket rejection (`501`), header-count cap (`431`), loopback `Host`/cross-origin `Origin` drive-by protection (`403`), query-string log redaction, and minimal `/_ironshroud/health`. |
| **Zero Telemetry & Strict Offline Mode** | Zero persistent machine/node IDs (`X-IronShroud-Node`, `X-Blackbox-Active`, `X-DKG-Active` removed; legacy `anon-node-id.txt` auto-purged on startup). Community threat sharing is **strictly opt-in** in both Desktop and Service. `IRONSHROUD_OFFLINE=1` / Strict Offline Mode enforces **zero outbound packets** across ThreatBridge, OpenDKG Relay, GitHub Releases update checks, and Tier-A Graph snapshots. |
| **VPN-Safe DNS & Privacy Shield** | Active VPN adapters (ProtonVPN, WireGuard, OpenVPN, Mullvad, NordVPN, Tailscale, etc.) are automatically detected so IronShroud never hijacks VPN DNS. Partial `privacy.configure` updates merge with existing hardened settings instead of resetting lists, and port bounds (`1–65535`) are strictly validated. |
| **ThreatBridge Cloud Relay** | Public `index.json` sanitized of internal build paths, `POST /v1/observations/withdraw` live, UTF-8 BOM resilience on KV feeds, legacy `x-ironshroud-node` removed from CORS, and full HTTP security headers (`HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`) enforced on Observatory root HTML. |

---

## 2. Assessment Methodology (Rounds 1–18)

| Rounds | Focus Area | Test Techniques |
|---|---|---|
| **Rounds 1–4** | Core Desktop, CLI, False-Positive & VM Baseline | Live Windows VM install, CLI scanner validation (`scan-mcp`, `scan-secrets`, `scan-extensions`), firewall rule verification, UI/UX stress testing. |
| **Round 5 (`H1–H27`)** | Deep Core Hardening | Named pipe caller impersonation, Gateway DLP bypass (encoding/compression/SSE/headers), HTTP smuggling, Privacy Shield kill-switch, ThreatShare injection, Setup payload tampering. |
| **Rounds 6–8 (`F1–F10`, `G1–G4`, `K1–K6`)** | Service Availability, Relay & Cross-Profile Audit | Pipe concurrency / Slowloris (`32` slots, `5s` idle timeout), async 700k DNS rule load (`<1s` ready), relay observation withdrawal, WebSocket upgrade handling, cross-profile uninstall cleanup. |
| **Rounds 9–11 (`K7–K27`)** | Remaining Attack Surfaces, Consent & Bloom Privacy | Independent VM retest of `v2.2.2`, Bloom-only Downloads watcher verification (`296/296` clean files = `0` queries), VPN DNS skip verification, service opt-in push gating, CLI workspace `scan-mcp` path handling. |
| **Rounds 12–14 (`K28–K55`)** | Multi-Agent Static Audit, Pipe Fuzzing & Egress Capture | 7 parallel static code-audit tracks, Kali `tcpdump` egress inspection, pipe squatting during service restart, read-only peer privacy leak, malformed DNS packet torture, Gateway drive-by CSRF/DNS-rebinding, log redaction. |
| **Round 15 (`K56–K60`, `S14`)** | Privilege Escalation & Extraction Hardening | `.NET` single-file native DLL extraction path audit (`C:\Windows\Temp\.net`), `%TEMP%` symlink hygiene, Tier-A offline gating, pipe type-confusion & port range validation. |
| **Round 16 (`K61–K64`)** | Agent Enforcement, Path Canonicalization & MCP Pinning | `enforcement.evaluate` path evasion matrix (`%USERPROFILE%`, UNC loopback shares, junctions/symlinks), live firewall lockdown verification (`K63`), and `McpPinStore` empty-baseline / corruption fail-closed audit. |
| **Rounds 17–18 (`K65–K89`, `E1–E15`)** | Overnight Resilience, Enterprise License & Gateway DLP Torture | Live VM MITM CA rejection (`K75`), 1-byte tampered `runtime-shields.json` signature verification (`K76`), SCM auto-restart (`K77`), forged ECDSA license rejection (`E11`), 60-conn Slowloris & 8 MiB gzip bomb (`E14–E15`), Unicode-escape `--redact` JSON injection (`K84`), Unicode-escaped Runtime Shield bypass (`K85`), non-text Content-Type bypass (`K81`), `HEAD /_ironshroud/health` (`K88`), spaced IBAN mod-97 & malformed `--dlp-rules` (`K89`), and NTFS junction scanner loops (`K72`). |

---

## 3. Master Remediation Matrix

### 3.1 IPC, Privilege Boundaries & OS Service Hardening

| Finding ID | Severity | Summary | Resolution & Architecture Fix | Commit | Status |
|---|---|---|---|---|---|
| **K59** | **Critical** | `.NET` single-file native DLL extraction (`e_sqlite3.dll`) used `C:\Windows\Temp\.net\` where standard users can pre-create files. | `ServiceInstaller` creates `C:\ProgramData\IronShroud\bundle-extract` (`SYSTEM+Administrators` ACL, no inheritance) and pins `DOTNET_BUNDLE_EXTRACT_BASE_DIR` in the service's registry `Environment`. | `23e43188` | **Remediated** |
| **H1** | **Critical** | Windows named pipe write authorization trusted unverified executables in `C:\Users\Public` / default profiles without hash verification. | `WindowsPipeCaller` blocks `Public`/`Default`/`Default User`/`All Users` and enforces constant-time **SHA-256 verification** against SYSTEM-only `C:\ProgramData\IronShroud\trusted-clients.json`. | `7ae6c17b` | **Remediated** |
| **H1-Unix** | **High** | Cross-platform parity required on macOS and Linux daemons (`ironshroudd`). | Implemented `SO_PEERCRED` + `/proc/<pid>/exe` (Linux) and `LOCAL_PEERPID` + `proc_pidpath` (macOS) with `0600` `trusted-clients.json` SHA-256 pinning and `AllowedUid` preservation. | `48ab8ac2` | **Remediated** |
| **K51** | **High** | Medium-integrity process could squat `IronShroud.Service.v1` named pipe during service restart window. | `PipeServer` creates the initial listener with `PipeOptions.FirstPipeInstance` and emits a `[SECURITY]` warning on bind contention. | `b7b61c30` | **Remediated** |
| **K50** | **High** | Any same-user process could invoke private-read pipe commands (`snapshot`, `blockedHistory`, `threatshare.status`). | `WindowsPipeCaller` ties `CanReadPrivate` to the same elevated-admin or SHA-256 trusted-binary verification as `CanWrite` (matching macOS/Linux parity). | `b7b61c30` | **Remediated** |
| **K28 / H11** | **High** | Empty `{}` or partial `privacy.configure` payloads silently reset hardened Privacy Shield settings and cleared custom lists. | `IpcRequestDispatcher` rejects payloads missing `enabled` and merges partial payloads against currently persisted `PrivacyShieldSettings` so omitted fields are never wiped. | `7ae6c17b`, `b7b61c30` | **Remediated** |
| **K29** | **High** | `protection.lockdown` accepted `null` payload (defaulting `Enabled=false` = silent unlock); `threatshare.status` triggered outbound push flushes. | `protection.lockdown` requires an explicit object with `enabled`; `ThreatShareController.GetStatusAsync` materializes local items with `allowNetworkPush: false`. | `b7b61c30` | **Remediated** |
| **K47 / K41** | **High** | Predictable `.tmp` staging filenames in `EnforcementPolicyProvisioner` and `ThreatShareStore`. | Switched all atomic staging writes to random `.tmp-<GUID>` filenames. | `b7b61c30` | **Remediated** |
| **S14** | **High** | Elevated install failure log wrote to fixed filename in shared `%TEMP%`. | Relocated `ironshroud-service-install-error.log` to protected `%ProgramData%\IronShroud\logs\`. | `23e43188` | **Remediated** |
| **G2 / F10** | **Medium** | Pipe Slowloris starvation & slow startup while loading 700k DNS blocklist rules. | Raised pipe concurrency to `32` with `5s` idle timeout; moved 700k rule load to async background startup so IPC responds in `<1s`. | `23cfc734` | **Remediated** |
| **K60** | **Medium** | Out-of-range `port` values (`0`, `-1`, `99999`) in `privacy.configure` were silently clamped (`1` / `65535`). | Added strict `1 <= port <= 65535` validation returning `invalid_request`. | `23e43188` | **Remediated** |
| **K61** | **High** | Enforcement path matcher did not expand `%ENV%` tokens, Windows loopback UNC shares (`\\127.0.0.1\C$\...`), or resolve filesystem symlinks/junctions before matching protected scopes (`.ssh`, `.aws`, `.kube`). | `EnforcementScopeMatcher` now expands environment variables, canonicalizes loopback administrative shares (`\\127.0.0.1\C$\` / `\\localhost\C$\` -> `C:/`), and resolves real filesystem symlinks/junctions (`ResolveLinkTarget`). Untrusted callers are already blocked from IPC by `H1`/`K50`. | `hardening-next` (R16) | **Remediated** |
| **K30 / K40 / K64** | **High** | `McpPinStore` accepted blank baselines (empty `ExecutableSha256` and 0 tools) and silently reset to an empty store on JSON corruption or save failure. | `McpPinStore` now rejects blank baselines and fails closed (`RequiresApproval = true`, all tools blocked) on corrupted/unreadable pin files or persistence failures. *(External `IronShroud.McpGuard.exe` stdio proxy binary is tracked separately from the core .NET service repo.)* | `hardening-next` (R16) | **Remediated (Service)** |

### 3.2 AI Security Gateway & DLP Engine

| Finding ID | Severity | Summary | Resolution & Architecture Fix | Commit | Status |
|---|---|---|---|---|---|
| **H3 / H9 / H22 / H25** | **High** | DLP bypass via HTTP headers, `gzip`/`deflate`/`br` compression, nested Base64/Hex/URL/Unicode encoding, SSE chunk splits, `CL+TE` smuggling, `TRACE`/`CONNECT`, and unauthenticated remote bind. | Added request/response header DLP (preserving upstream LLM auth), multi-codec decompression, 2-pass decoding, 512-char SSE sliding window, `400` on `CL+TE`, `405` on `TRACE`/`CONNECT`/`TRACK`, mandatory `--auth-token` with `--allow-remote`, and Windows `HttpListener.TimeoutManager` + `10s` body read timeout. | `7ae6c17b`, `23cfc734` | **Remediated** |
| **K5** | **Medium** | WebSocket `Upgrade` requests were proxied as plain HTTP instead of rejected. | Explicitly returns `501 Not Implemented` (`ironshroud_gateway_websocket_unsupported`). | `23cfc734` | **Remediated** |
| **K53** | **Medium** | Loopback gateway lacked `Host` / `Origin` drive-by validation and header-count cap. | Enforces loopback-only `Host` when unauthenticated (`403`), blocks cross-origin `Origin` headers (`403`), and caps requests at `100` headers (`431`). | `b7b61c30` | **Remediated** |
| **K54 / K35** | **High** | Gateway stderr/SIEM logs included raw query strings (`?api_key=...`); unauthenticated `/_ironshroud/health` exposed upstream URL and license org. | Added `SanitizePathForLog` to strip query strings from all log/SIEM entries; minimized `/_ironshroud/health` to `{ status, service, mode, stats }`. | `b7b61c30` | **Remediated** |
| **K84** | **High** | Gateway `--redact` mode decoded JSON `\u0022` escapes into literal `"` quotes, enabling JSON structure/role injection when redacting a secret in the same payload. | `InspectOutboundPayload` now scans the decoded projection (`decodedForScan`) while redacting the original wire payload (`processed`) in-place, never unescaping `\u0022`. | `hardening-next` (R18) | **Remediated** |
| **K85** | **High** | `RuntimeShieldsCatalog.EvaluateMcpContent` scanned raw `processed` instead of `decodedForScan`, allowing `\u003c\|im_start\|>system` prompt injection bypasses. | Wired `decodedForScan` into `RuntimeShieldsCatalog.EvaluateMcpContent` in both `InspectOutboundPayload` and `InspectInboundResponse`. | `hardening-next` (R18) | **Remediated** |
| **K81** | **High** | Non-text `Content-Type` (`multipart/form-data`, `application/octet-stream`, `application/x-yaml`) bypassed outbound DLP, Runtime Shields, and the 4 MiB body cap. | Removed the `isTextLike` skip so **all** requests with an entity body pass through the 4 MiB cap, DLP, and Runtime Shields; added `yaml` and `multipart/form-data` to text-like types. | `hardening-next` (R18) | **Remediated** |
| **K88** | **Medium** | `HEAD /_ironshroud/health` attempted to write a JSON body on `HttpListenerResponse`, throwing an exception and stalling the socket. | Added `suppressBody` support in `WriteJsonResponseAsync` and suppressed response bodies for `HEAD` requests. | `hardening-next` (R18) | **Remediated** |
| **K89** | **Medium** | `EnterpriseDlpEngine` missed spaced/formatted IBANs (`DE89 3704 ...`), lacked ISO 7064 mod-97 validation, and crashed on malformed `--dlp-rules` JSON. | Updated `IbanRegex` for compact & spaced IBANs, added `PassesIbanMod97Check` (ISO 7064 mod-97-10), and made `ParseCustomRulesJson` degrade gracefully on `JsonException`. | `hardening-next` (R18) | **Remediated** |
| **K72** | **Medium** | `LocalDataProtectionGuard.ScanDirectoryForSecrets` followed NTFS directory junctions/symlinks in loops (32× duplicate findings). | Replaced flat `AllDirectories` enumeration with an iterative directory walker that skips `FileAttributes.ReparsePoint` subdirectories. | `hardening-next` (R17) | **Remediated** |

### 3.3 Privacy, Zero-Telemetry & Strict Offline Mode

| Finding ID | Severity | Summary | Resolution & Architecture Fix | Commit | Status |
|---|---|---|---|---|---|
| **K15 / V1** | **High** | Persistent `X-IronShroud-Node` and tool fingerprint headers (`X-Blackbox-Active`, `X-DKG-Active`) sent on relay syncs; legacy `anon-node-id.txt` left on disk. | Removed all node/tool fingerprint headers across the entire codebase; added `TryPurgeLegacyNodeIdFile()` on startup to delete legacy `anon-node-id.txt`. | `74ca9c01`, `f79a5244` | **Remediated** |
| **K14 / K22** | **High** | Service `ThreatBridgePushClient` was opt-out instead of opt-in and ignored `IRONSHROUD_OFFLINE=1`. | Switched `ThreatBridgePushClient` to strict opt-in (`false` by default unless `THREATBRIDGE_REALTIME_PUSH=1`) and unconditionally disabled under `IRONSHROUD_OFFLINE=1`. | `a2c29120`, `7e81f8b4` | **Remediated** |
| **K24 / V1** | **High** | Privacy Shield DNS auto-pointing could override active VPN DNS resolvers (e.g. ProtonVPN/WireGuard). | Added `PrivacyDnsFailSafe.TryDetectActiveVpnAdapter` so active VPN tunnels preserve their own DNS configuration. | `74ca9c01` | **Remediated** |
| **K25 / V1** | **High** | Downloads watcher queried `/v1/check` when Bloom filter was not loaded; local guards pushed local-only events. | Enforced strict Bloom-only gating (`0` queries for clean files) and removed all automatic `POST /v1/submit` calls from ransomware, MCP, command, and hosts/startup guards. | `74ca9c01` | **Remediated** |
| **K36 / K58** | **High** | Strict Offline Mode did not cover GitHub update checks, Service `ThreatBridgeRelayClient`, `OpenDkgRelayClient`, `AiAnalyst`, manual lookups, or Tier-A Graph snapshots. | Wired `ThreatBridgeModeStore.IsStrictOfflineActive()` / `IRONSHROUD_OFFLINE=1` across **every** outbound client (`UpdateCheckService`, `ThreatBridgeRelayClient`, `OpenDkgRelayClient`, `VerifiedGraphPeerRelay`, `AiAnalystPageViewModel`, `ThreatShieldPageViewModel`, `PrivacyShieldPageViewModel`) and gated `AiAnalyst` sharing on `ThreatSharingConsent.HasConsent()`. | `f79a5244`, `b7b61c30`, `23e43188` | **Remediated** |

### 3.4 Installer, CLI & False-Positive Engineering

| Finding ID | Severity | Summary | Resolution & Architecture Fix | Commit | Status |
|---|---|---|---|---|---|
| **H18 / H19 / H20 / H26 / H5 / H27** | **High** | Relay URL host pinning, invalid `threatshare.enqueue` rejection, `Deferred` retry tracking, preserving `privacy-shield.json` & `AllowedSid` on reinstall, embedded `payload-sha256.json` + PE verification in Setup. | Implemented full installer payload verification, reinstall config/SID preservation, relay host pinning (`*.opendkg.workers.dev` / `opendkg.org`), and strict enqueue validation. | `7ae6c17b` | **Remediated** |
| **K4 / K26** | **Medium** | Leftover service binary on cross-profile uninstall; `ironshroud scan-mcp <dir>` ignored explicit workspace path. | Fixed cross-profile uninstall cleanup in `SetupInstaller` and added explicit workspace file/directory targeting to `ironshroud scan-mcp`. | `23cfc734`, `7e81f8b4` | **Remediated** |
| **FP-Shield** | **Medium** | Official Chrome/Edge store extensions (Malwarebytes, Adobe Acrobat), VS `BackgroundDownload.exe`, Apple/Microsoft/Linux daemons, Akamai/Fastly CDNs, Docker/WSL `hosts`, and `.git`/`node_modules`/Office temp renames caused noisy alerts. | Resolved human extension names, skipped official Web Store high-privilege manifest FPs (`AUDITED`/`DETECTED`), and added cross-platform OS/CDN/dev allowlists across heuristics, persistence, and anti-ransomware watchers. | `c0fd6efa`, `23cfc734`, `b62db77f` | **Remediated** |

### 3.5 ThreatBridge Thin Relay (Cloudflare Workers)

| Finding ID | Severity | Summary | Resolution & Architecture Fix | Commit / Deploy | Status |
|---|---|---|---|---|---|
| **G1** | **High** | No withdrawal endpoint to retract submitted community observations. | Implemented `POST /v1/observations/withdraw` and verified immediate KV purge. | `7cda86d` | **Remediated** |
| **K25-Relay** | **Medium** | `index.json` exposed internal Windows build path (`F:\AI-Storage\...`). | Sanitized `index.json` to relative `"path": "bloom.bin"`. | `ec561df4` (CF) | **Remediated** |
| **K42** | **Medium** | Legacy `x-ironshroud-node` remained in CORS allowlist; Observatory root HTML lacked security headers; UTF-8 BOM broke KV JSON parsing. | Removed `x-ironshroud-node` from CORS, added `HSTS`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer` to root HTML, and added BOM stripping. | `53ec575`, `40976d8` (`3b70e943` CF) | **Remediated** |

### 3.6 Documented By-Design / Out-of-Scope Observations

| Finding ID | Classification | Explanation |
|---|---|---|
| **K43 / K44 / K45** | **Admin-Only** | Modifying `HKLM\SYSTEM\CurrentControlSet\Services\IronShroud\Environment` or Machine environment variables requires Local Administrator privileges, which already hold full OS control. |
| **K49** | **Protected Local State** | Local `ironshroud.db` and `privacy-shield-blocked.jsonl` are restricted to `SYSTEM + Administrators` (no inheritance); session tokens and keys are `OWNER RIGHTS` only. |
| **K56** | **Plain UDP Protocol Property** | Unencrypted UDP DNS (RFC 1035) has no cryptographic origin authentication against an active on-path MITM; IronShroud defaults to encrypted **DNS-over-HTTPS (DoH)** (`EncryptDnsViaDoh = true`) specifically to prevent on-path injection. |
| **K55** | **Release Signing Roadmap** | Binary hashes are verified via `SHA256SUMS.txt` and embedded `payload-sha256.json`; commercial EV Authenticode / Apple Notarization signing is planned for the next public release. |

---

## 4. Automated Verification Summary

All remediations are backed by automated regression suites and built with `TreatWarningsAsErrors=true`:

- `IronShroud.Presentation.Tests`: **519+ passed** (including `IronshroudGatewayEngineTests`, `UpdateCheckServiceTests`, `VerifiedGraphPeerRelayTests`)
- `IronShroud.Infrastructure.Windows.Tests`: **177 / 177 passed** (including `WindowsPipeCallerPeerTests`, `PipeServer` & firewall tests)
- `IronShroud.Service.Tests`: **164 / 164 passed** (including `ThreatBridgeRelayClientTests`, `ThreatBridgePushClientTests`, `ThreatShareTests`, `PrivacyShield` & `Enforcement` tests)
- `IronShroud.Contracts.Tests` (`EnforcementPolicyProvisionerTests` & `OpenDkgRelayClient`): **8 / 8 passed**
- **Release Builds (`net10.0-windows` & `net10.0` Unix `ironshroudd`):** **0 Warnings, 0 Errors**.
