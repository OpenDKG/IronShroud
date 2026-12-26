## What's in 1.3.2

- **Native Agent Hook Parity, Zero-FP Neural Pre-Execution & Native Prompt-Injection Quarantine:**
  - Synchronized all 11 Python-free native agent hooks (`OpenCode`/`OpenChamber`, `Claude Code`, `Codex`, `Cursor`, `Windsurf`, `GitHub Copilot`, `Gemini CLI`, `Antigravity`, `Cline`, `ZCode`, `DeepSeek`) with UI-persisted `agent-guard-mode.txt` (`block` / `audit` / `off`), `agent-guard-paths.json`, `guard-failure-policy.txt`, and `neural-guard-settings.json` (`preExecutionAgentGuardEnabled`, `preExecutionMode`).
  - Added an explicit **`Off`** option alongside `Block` and `Audit` plus a **Strict Fail-Closed** toggle in *Agent Dashboard*, updated status labels for native Python-free hooks, and fixed `AgentHookProbe` Node/Bun runtime resolution with live evidence fallback.
  - Fixed synthetic Neural pre-execution feature-vector bias (`[0.8, 0.5, 1.0, ...]`) that caused false positives on benign commands (`echo`, `read`, `Get-Process`, `webfetch`) and tightened the `/local state` credential-store regex so benign registry/DoH checks are no longer falsely flagged (verified live against real `locktier-neurald.exe` ONNX `v1.3.4`: **0 / 12** benign hook FP, **0 / 28** complex dev command FP, **6 / 6** real attacks blocked).
  - Implemented native zero-Python **Prompt-Injection Quarantine** (10-minute session quarantine file on injection detection) with proper Claude `UserPromptSubmit` `{"decision":"block"}` schema output, plus `write`/`edit` content scanning and deeper `x402`/ERC-20/Permit2 payment guard patterns in native hooks.
- **Clipboard Shield Prose Exemption (Zero Developer Copy/Paste Friction):**
  - Exempted multi-paragraph prose documents (audit reports, chat transcripts, documentation snippets mentioning security commands in explanation rather than executable shell pipelines) from ClickFix clipboard wiping while keeping live ClickFix one-liners, `mshta`/`certutil`/encoded PowerShell lures, crypto clippers, and pasted secret tokens strictly blocked/auto-cleared (verified **0 / 20** benign FP, **6 / 6** malicious caught).
- **Wire-Level Privacy Hardening & Upgrade Hygiene:**
  - Migrated legacy `EdgeJudgeEnabled: true` to opt-in `false` on upgrade from `v1.3.0`/`v1.3.1`, automatically cleaned stale `updates\LockTier-Setup.exe` downloads after setup, and disabled unused `blackbox-auto-sync.json` when Blackbox is not installed.
  - Gated CLI `X-Client-App: locktier-cli` strictly on opt-in Community Sharing (matching Desktop), cleared `X-Client-*` headers immediately on toggle off, removed automatic background DNS blocklist `POST /v1/submit` (preserving zero-browsing-history guarantees even when Community Sharing is enabled), and documented the exact `/v1/neural/telemetry` 5-field enum schema in `docs/SECURITY_MODEL.md`.
  - Extended cold-boot `locktier-neurald.exe` readiness wait to 20s with automatic stale `neurald-endpoint.json` cleanup and fixed Edge Judge status badge wording.
  - Hardened `guard.opendkg.org` Worker to require explicit opt-in `X-Client-App` for node presence (zero KV writes on passive read-only `GET`), enforce a strict 4-key allowlist (`HTTP 400` on unexpected fields) on `POST /v1/neural/judge`, and sanitize `POST /v1/submit` evidence fields.

## What's in 1.3.1

- **Zero-Python Native AI Agent Hooks Across All 11 Harnesses + Out-of-the-Box Secret DLP & Payment Guard:**
  - Removed the Python / Blackbox venv requirement across all 11 supported AI coding harnesses (`OpenCode` / `OpenChamber`, `Claude Code`, `Codex`, `Cursor`, `Windsurf`, `GitHub Copilot`, `Gemini CLI`, `Antigravity`, `Cline`, `ZCode`, `DeepSeek`): hooks now automatically use Node.js (`.mjs`), always-present built-in Windows PowerShell (`.ps1`), or POSIX `/bin/sh` with direct loopback `locktier-neurald` Layer 13 pre-execution scoring.
  - Wired out-of-the-box local Secret/Seed DLP (API keys, private keys, seed phrases) and Non-Custodial Payment / `x402` / ERC-20 approval guardrails (honoring `payment-guard.json`) directly into every native agent hook.
  - Fixed `AgentHookProbe` to execute real installed Python-free hooks, fixed case-insensitive Ironshroud → LockTier user-data/hook migration, detected live OpenCode/OpenChamber processes, and made `install-profile.json` report actual installed hook status truthfully.
- **Layer 06 Active Anti-Ransomware Containment (`Block` Mode) & Layer 13 Live `process_spawn` + Authenticode Context:**
  - Upgraded Layer 06 Anti-Ransomware in `Block` mode to locate active file-locking encryptor processes via the documented Windows Restart Manager API (`rstrtmgr.dll`), terminate offending non-system process trees (strict allowlist protects Windows OS, Explorer, IDEs, browsers, cloud sync, and LockTier), quarantine dropped ransom notes, and truthfully report `BLOCKED` vs. `DETECTED`.
  - Connected live LOLBin `process_spawn` command lines from Command Guard into LockTier Neural (`ObserveProcessSpawn`), added cached Windows Authenticode verification (`WinVerifyTrust`) for `\Temp\` / `\Downloads\` binaries to eliminate signed updater false positives (e.g. `BackgroundDownload.exe`), surfaced executable path, folder, PID, and plain-English signal explanations in Neural Findings & JSON exports, and prevented Neural pre-exec false positives on read-only binary existence probes (`command -v` / `which`).
- **1-Click Local AI Security Gateway (`127.0.0.1:8787`), Bundled `locktier.exe` CLI & Independent Audit Fixes:**
  - Added a 1-click **Local AI Security Gateway** start/stop + Copy Env card directly in *Device Shield*, and bundled `locktier.exe` CLI into `LockTier-Setup.exe` and the portable release archive.
  - Defaulted `EdgeJudgeEnabled` to opt-in `false` (100% local on-device scoring out of the box), fixed dual-stack IPv6 DNS fallback pointing to `::1` when IPv4 is already loopback, upgraded legacy `ironshroud-network-recovery=2` snapshots cleanly without `SnapshotCorrupt`, aligned `install.json` profile naming, removed stale `Ironshroud-Setup.exe` copies during upgrade, verified OS Hardening Controlled Folder Access with automatic `windowsdefender://ransomwareprotection` fallback under Tamper Protection, and added HSTS (`Strict-Transport-Security`) to `guard.opendkg.org`.
- **Responsive Desktop UX, Lower RAM Footprint & Installer Readability:**
  - Added live **`Compact` (1.0×) | `Comfortable` (1.15×) | `Large` (1.30×)** text-scale controls to the `LockTier-Setup.exe` header.
  - Added a collapsible **`NEEDS ATTENTION`** card and pinned bottom footer bar to `Mini` mode aggregating alerts across Firewall, Neural AI, Guard, Device Shield, Agent Guard, and OS Hardening.
  - Fixed narrow-window wrapping, tab wrapping, and inspector layouts across all modes (`Mini`, `Simple`, `Advanced`, `Slim`) and Enterprise views; decluttered verbose `Settings` descriptions into hover tooltips; and lazy-loaded only the active downscaled theme wallpaper to reduce Desktop RAM usage.

## What's in 1.3.0

- **Layer 13 — LockTier Neural Behavioral AI (`locktier-neurald` Local ONNX Sidecar):**
  - Shipped the open-source Rust ONNX Runtime sidecar (`tools/locktier-neurald`) bundled cleanly with `onnxruntime` across Windows (`x64`), Linux (`amd64`), and macOS (`arm64` & `x64`), running 99.9% of behavioral scoring locally on `127.0.0.1` and pairing with the **Hybrid 2-Stage Edge Neural Judge** (`POST https://guard.opendkg.org/v1/neural/judge`, stateless ~2 ms numeric-embedding verification for ~0.1% suspicious events, 0 text/paths/PII/server storage, 1-click toggleable, `islic1.` Enterprise license tiering, and strict 0-egress under `StrictOfflineGate`).
  - Added fail-closed ECDSA P-256 + SHA-256 bundle verification (`NeuralModelVerifier`), signed model updates via `https://guard.opendkg.org/v1/neural/*` with toggleable **`AutoSyncModel`**, dedicated **Neural Dashboard** with right-hand Inspector explanations and user-confirmed **Safe Quarantine** (`.quar`), transparent Open-Core licensing ([docs/NEURAL_MODEL_LICENSE.md](NEURAL_MODEL_LICENSE.md)), and **strictly opt-in zero-PII Neural Pattern Sharing** (OFF by default) feeding the **8th LockTier Guard Observatory cluster** (`https://guard.opendkg.org/?focus=neural`).
  - Added Enterprise Neural governance: MDM **`ForceNeuralGuardOn`** lock, secret-free **OCSF v1.1 (`class_uid 2004`)** SIEM export, and Enterprise Neural cards in *Enterprise → Policies & Compliance*.
- **Redesigned 5-Profile Installer (`LockTier-Setup.exe` & Unix `install-from-github.sh`):**
  - Introduced **4 personal/dev profiles (`Full`, `Partial`, `Slim`, `Custom`)** plus a dedicated **`Enterprise`** top switcher tab (`Personal & Dev | Enterprise`) with live offline ECDSA P-256 verification for `.lic`/`.key` files, `managed-policy.json` file picker, and 1-click Hardened / Air-Gap presets.
  - Added a modern native folder picker (**`Change…`**) rejecting UNC/symlink targets and auto-appending `\LockTier` on shared roots, in-window **`What's included ⓘ`** overlays, auto-sizing compact theme-matched `Agree` UI, **Clean Binary Refresh (`CleanStaleInstallDirBinaries`)** preserving 100% of `%LocalAppData%\LockTier` and `%ProgramData%\LockTier`, and **1-click free `Update to Full Version…`** in *Settings → Install Profile* for `Slim` installs.
- **Top-Bar `Total Scan`, Direct Click-to-Finding Critical Alerts & Unified Desktop UX:**
  - Added top-bar **`Total Scan`** popup with 4 compact tabs (`Threats`, `Protections` + `Enable All`, `OS Hardening`, `Review`), red `CRITICAL` badges, calibrated `Flagged → Review` heuristic triage, and direct jump-to-module `Open` actions.
  - Upgraded `LockTierAlertService` + `AlertCenter` so critical computer-threatening alerts (Malware, Ransomware, ClickFix, Crypto-Clipper, High-Confidence Neural) show clickable 18-second red-bordered toasts that jump straight to the exact finding in its Inspector while keeping routine `FLAGGED` and agent audit items quiet.
  - Unified the desktop UI with a **32-icon theme-aware 24×24 vector icon pack**, **3×2 6-card Mini Mode** (including `Neural Dashboard`), **3-mode auto window sizing** (`Mini | Simple | Advanced`), security-priority dashboard ordering (`Network Dashboard` moved to bottom), removed redundant `Agent Activity`, updated `About` / `Community Guide` / `Enterprise Guide`, and fixed `CollectionSync.SyncInPlace` startup race.
- **Cross-Platform & Headless CLI Parity (`Windows`, `Linux`, `macOS`, `CLI`):**
  - Added `locktier neural <status|verify|sync|enable|disable> [--json]` and `locktier total-scan [--json]` to `LockTier.Cli`.
  - Synchronized all 5 install profiles, custom install dir, Enterprise provisioning, and Apple Silicon (`osx-arm64`) support across `scripts/install-from-github.sh`, `UnixAgentSetup.cs`, `scripts/publish-setup.ps1`, `scripts/linux/package.sh`, `scripts/macos/package-app.sh`, and `.github/workflows/release-packages.yml`.
- **Security Hardening Rounds `R110–R116` & Hybrid Edge Neural Judge:**
  - **Enterprise MDM, OCSF/CEF SIEM & Fleet (`R110–R116`):** Enforced `ForceNeuralGuardOn` & `SuppressUserPrompts` (Zero-Popup Managed Mode, incl. forced/queued alerts) in `FailClosed` managed policy with dangling reparse-point protection; added bounded secret-free **CEF (Common Event Format)** SIEM output alongside OCSF v1.1 (`SensitiveTextRedactor` PEM/JWT/key/path redaction, NAT64/6to4 IPv6 SSRF blocking, StrictOffline drain re-check); added corporate/SME VPN deference (`Cloudflare WARP`, `NordLayer`, `Cisco AnyConnect`/`Secure Client`, `GlobalProtect`, `FortiClient`, `Check Point`, `Zscaler`).
  - **Layer 13 Neural AI, Native Pre-Execution & Anti-Disk-Thrashing (`R110–R116`):** Eliminated post-verification ONNX TOCTOU via in-memory loading, wired Native Neural Pre-Execution into all 11 AI coding harnesses + `mcp-wrap` *before* Blackbox, added Layer 10 Hybrid ClickFix narrow grey-zone verification, hardened `ObserveConnections`, closed StrictOffline gaps across DNS/ThreatShare/relays/updates, removed attacker shared-hosting subdomains from `ProtectedDomains`, fixed Stripe read-only payment-guard queries, added Windows Job Object sidecar cleanup, and sped up `McpAuditLog` hash-chain appends by **25.6×**.
  - **Setup Installer, UI Triage & CLI/Unix (`R110–R116`):** Hardened custom install-dir validation and blocked reparse-point writes in `LockTier.Setup`; hardened Total Scan triage, alert-storm throttling, and Safe Quarantine path safety; hardened `locktier neural` & `total-scan` CLI parity.
  - **Hybrid Edge Neural Verification:** Stateless zero-PII Edge Neural Judge live on `guard.opendkg.org/v1/neural/judge` (0 text, 0 paths, 0 server storage, 1-click toggleable, disabled in Strict Offline) with clear `Free (60 checks/hr)` · `Pro (1,000 checks/hr)` · `Team & Enterprise (5,000 checks/hr)` tiering alongside unlimited local CPU Neural AI.
- **EU Sovereign Compliance Attestations (`v3`) & Multi-Rail `ERC-8183` / `Stripe MPP` Payment Guard:**
  - Upgraded `ComplianceEvidencePackBuilder` to `locktier.compliance.bundle.v3` mapping **EU AI Act (Art. 9/12/15)**, **NIS2 (Art. 21)**, and **DORA (Art. 6/9/17)** alongside SOC 2 / ISO 27001 / ISO 42001 / HIPAA / GDPR, including Layer 13 Neural Guard posture and offline per-workstation **ECDSA P-256 signed attestations** (`attestation.sig.json` + `VerifyComplianceBundleZip` offline verifier).
  - Extended `AgentPaymentGuardEngine` & `AgentPaymentGuardPolicy` with **Stripe MPP / Tempo** session spend caps (`MaxSessionUsd`, `MPP-Session` / `Authorization: Payment` header inspection) and **ERC-8183 Agentic Commerce escrow** inspection (`MaxEscrowJobUsd`, fail-closed zero-address/self-evaluating/untrusted evaluator & hook blocking, and mandatory expiry checks).

## What's in 1.2.4

- **Enterprise MDM Runtime Enforcement & ReDoS/Migration Hardening:**
  - Added desktop toast notifications (`LockTierAlertService.Show`) for critical computer-threatening blocks only (ClickFix & Crypto-Clipper clipboard auto-clear, malicious download quarantine, verified LockTier Guard blocks, Anti-Ransomware detections, and Command Guard process terminations — respecting `Notify On/Off` and fullscreen gaming suppression, while keeping routine `FLAGGED` and agent audit entries quiet).
  - Enforced Enterprise MDM `EnforceApprovedMcpOnly` (and local `approved-mcp.json`) at runtime in `McpStdioWrapperGuard.RunStdioProxyAsync` before spawning any wrapped MCP child process (writing a signed `BLOCK` action receipt and returning exit code `2`; MDM policy overrides local allowlist).
  - Upgraded `LocalSemanticPromptGuard` regexes in Enterprise to `RegexOptions.NonBacktracking` (guaranteed linear-time scan on 64 KB adversarial inputs with NFKC/zero-width normalization).
  - Added strict size (`<= 512 KiB`), JSON object, port, and upstream DNS validation in `ServiceInstaller.TryMigrateLegacyPrivacyConfig` before migrating legacy `privacy-shield.json`.
  - Switched macOS Apple Silicon (`osx-arm64`) release packaging runner from `macos-15` to `macos-14` for reliable arm64 artifact builds.
- **Security Hardening Round `R108` (1 New Verified Finding — `1M`, Integrations Drag & Drop Path Safety + Clean Enterprise/MDM/Fleet Re-Audit):**
  - **`R108-01` (Medium):** Added `FileScanner.IsSafeLocalPath` before filesystem/network I/O in `SecurityPageViewModel.ScanDroppedPathsAsync` / `HashSingleFileSafeAsync` and `FileScanner.ScanAsync` to reject UNC/SMB paths (`\\attacker\share` NTLM leak), DOS device paths (`\\.\`, `\\?\`), mapped network drives, NTFS ADS, reserved DOS device names, and reparse-point ancestors, and switched `FileScanner.ScanAsync` to a bounded iterative walk (max 4,096 dirs, 200 files, skipping reparse entries and >64 MB files; locked behind `SecurityDragDropPathR108Tests`).
  - *Enterprise/MDM/Fleet/SIEM/MCP verification:* Zero new High/Medium findings across MDM (`LockProtectionOn`, `LockPrivacyShieldOn`, `ForceStrictOffline`), Licensing (`modules[]`/expiry/symlink), Fleet (`DELETE`/`compliance-export`/heartbeat), SIEM (`AllowAutoRedirect=false`), and `DkgMemoryClient`.
- **Security Hardening Round `R107` (1 New Verified Finding — `1M`, Enterprise Fleet Console):**
  - **`R107-01` (Medium, Enterprise Fleet):** Hardened `AuthFailureRateLimiter` in `locktier-fleet` so flooding `> 4,096` unique clients within a 1-minute window no longer clears blocked clients (evicts only least-failed unblocked entries and fails closed via `_overflowBlockedUntilUtcTicks` when all 4,096 slots are blocked; locked behind `FleetAuthRateLimiterR107Tests`).
- **Security Hardening Round `R106` (1 New Verified Finding — `1H` + Extended Wrapper Coverage):**
  - **`R106-01` (High):** Hardened `ClipboardClickFixGuard.SegmentStartsWithShell` to skip value-taking wrapper options (`sudo -u/--user/-g`, `env -u/--unset`, `nice -n`, `timeout -s/-k <duration>`, `ionice -c`, `doas -u`, `stdbuf -o`, chained wrappers like `sudo -u root /usr/bin/env -i bash`) and expanded `ShellWrapperNames` (`timeout`, `nice`, `setsid`, `ionice`, `doas`, `pkexec`, `runuser`, `stdbuf`, `chrt`, `taskset`) while keeping `curl ... | grep bash` and daily HTTPS installers false-positive free.
- **Security Hardening Rounds `R104–R105` (2 New Verified Findings — `2H` across VirusTotal & All `StrictOfflineGate` Clients):**
  - **`R104-01` (High):** Closed Enterprise MDM `ForceStrictOffline` bypass in manual and drag-and-drop VirusTotal hash lookups (`SecurityPageViewModel.CheckHashAsync` / `ScanDroppedPathsAsync`).
  - **`R105-01` (High):** Bridged `EnterpriseManagedPolicy.ForceStrictOffline` directly into `StrictOfflineGate` via a `[ModuleInitializer]` (`StrictOfflineManagedPolicyBridge` in `LockTier.Core`) and added full regression tests (`StrictOfflineServiceClientsR105Tests`, `StrictOfflineRemainingClientsR105Tests`) proving zero outbound requests across `CommunityFeedClient`, `OpenDkgRelayClient`, `VirusTotalClient`, `RuntimeShieldsCatalog`, `LockTierGuardPushClient`, `LockTierGuardRelayClient`, and `PrivacyShieldSourceUpdater`.
- **Security Hardening Round `R103` (7 New Verified Findings — `4H / 2M / 1L` across Community & Enterprise):**
  - **`R103-01` (High):** Closed 10 Clipboard remote-pipe ClickFix evasion variants (`http://` blocks; HTTPS warns by default / blocks in strict mode).
  - **`R103-02` (Medium):** Consumed `Restore Cleared (Allow Once)` clipboard exemption after single use instead of allowing reuse throughout the 60-second window.
  - **`R103-03` (Medium):** Prevented shared-hosting roots from suppressing DGA/DNS-tunneling heuristics while keeping benign hostnames protected.
  - **`R103-04` (High):** Ordered system tool directories ahead of user-writable `$HOME/.local/*` directories in `scripts/install-from-github.sh` prereq `PATH` handling.
  - **`R103-05` (High, Enterprise):** Hardened `EnterpriseDlpEngine.IsSafeSiemWebhookUri` against IPv6 ULA/metadata (`fd00:ec2::254`, `fc00::1`, `::169.254.169.254`), Alibaba/cloud metadata (`100.100.100.200`, `192.0.0.192`), and loopback-alias DNS bypasses (`localtest.me`).
  - **`R103-06` (Medium, Enterprise Fleet):** Scoped `AuthFailureRateLimiter` so valid Ingest heartbeat requests never reset Admin auth failure counters.
  - **`R103-07` (Low):** Hardened `HistoryEventExport.EscapeCsvField` against Unicode whitespace, BOM, and zero-width padding before spreadsheet formula triggers.
  - *Note on `R102`:* All 7 findings reported in `R102` were verified overlaps with fixes already shipped in `v1.2.2`/`v1.2.3` (`R47-01`, `R52-01`, `R55-01`, `R63-01`, `R63-03`, `R63-04`, `R65-01`) and are not double-counted.
- **`Ironshroud → LockTier` Privacy Shield Upgrade Reliability:**
  - Stopped lingering `Axiom.Service` / `Ironshroud.Service` / `Netpetra.Service` processes even when `sc query != 0`, migrated trusted legacy `ProgramData\*\privacy-shield.json` before seeding defaults, expanded `StartServerLockedAsync` port-53 retry backoff (`250ms–2s`), added a 3-second startup retry in `PrivacyShieldWorker`, and had `SetupDefaults` send `PrivacyConfigure` when `Enabled && !Running`.
- **Integrations Hash-Only VirusTotal Drag & Drop + Single-File Check:**
  - Added an Avalonia 12 Drag & Drop zone alongside **`Choose file…`** and **`Choose folder…`** under `Integrations → Local file scan` (strictly local SHA-256 hashing; zero file uploads; auto-queries VirusTotal for single files / up to 4 dropped files when an API key is configured).
- **Setup UAC & MCP Server Hardening:**
  - Re-verified `LockTier.Service.exe` SHA-256 and reparse-point safety immediately before elevated service registration in `SetupInstaller` / `SetupDefaults`, preferred protected `Program Files\LockTier\Service\LockTier.Service.exe` during elevated uninstall, removed a duplicate Start Menu shortcut removal line, and replaced `cmd.exe rmdir` in `uninstall-locktier.ps1` with `-EncodedCommand` PowerShell `Remove-Item -LiteralPath`.
  - Hardened `LockTierTools.IsPrivateOrLoopback` against IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:10.0.0.1`, `::ffff:169.254.169.254`), deprecated IPv4-compatible IPv6 (`::127.0.0.1`), unspecified addresses (`0.0.0.0`, `::`), and trailing-dot `localhost.`; made `McpAuditLog` rotation atomic with reparse-point checks.

## What's in 1.2.3

- **Zero-False-Positive Daily Ergonomics for Developers & Everyday Users (`DailyUseZeroFalsePositiveTests`):**
  - **Layer 10 Clipboard Shield Tiering & 1-Click Restore:** Plain, unobfuscated HTTPS developer install pipes (`curl https://... | bash`, `wget ... | sh`, `irm https://... | iex` — Homebrew, Rustup, NVM, Docker, Scoop, `uv`, LockTier) now log as amber `FLAGGED` (`clipboard.clickfix.remote-pipe`) without silently wiping your clipboard, while true ClickFix lures (fake-CAPTCHA padding, hidden PowerShell `-w hidden`/`-enc`, obfuscated commands, plain `http://` pipes, `DownloadString`, `mshta`, `certutil`, Crypto-Clipper swaps) remain hard `BLOCK` + Auto-Clear. Added an opt-in **Strict: Auto-Clear Plain Remote Install Pipes** toggle in `Device Shield` and a **1-click `Restore Cleared (Allow Once)`** button in `Device Dashboard` (60-second memory-only allow-once window).
  - **Persistent Atomic Settings Across Restarts & Upgrades:** Added atomic `ClipboardShieldSettingsStore` (`clipboard-shield-settings.json`) so all Layer 10 Clipboard Shield toggles survive restarts and upgrades; upgraded `FirewallDefaultsStore`, `CommunityFeedSettingsStore`, `DkgContextAnnotator`, and `UpgradeDataGuard` to atomic temp+move writes.
  - **Process Guard, Infrastructure Allowlist & Anti-Ransomware Calibration:** Prevented `InspectRunningHighRiskProcesses` from terminating developer shells on plain HTTPS `irm | iex` or benign 2-command host diagnostics (`whoami && ipconfig`) and made it honor `_auditStore.IsTrusted(...)`; fixed `LocalThreatHeuristics.IsProtectedInfrastructureIndicator` to accept bare domains (restoring full `ProtectedDomains` allowlist coverage for DGA/Punycode checks) and expanded modern cloud/AI/dev roots (`cloudfront.net`, `vercel.app`, `pages.dev`, `azureedge.net`, `huggingface.co`, `gitkraken.com`, `phantomjs.org`, `ledger-cli.org`, `exodusmovement.com`); expanded `AntiRansomwareWatcher` build/VCS exclusions (`.venv`, `.next`, `dist`, `build`, `.cargo`, `.gradle`, `.idea`, `.terraform`, `vendor`) and added `FileSystemWatcher.Error` auto-recovery on both `AntiRansomwareWatcher` and `DownloadsThreatWatcher`.
- **Enterprise, Fleet Console, MCP Server & Security Hardening (`R101` + Enterprise Audit):**
  - **CSV Formula Injection Protection (`R101-03`):** Centralized Network Events CSV export into `HistoryEventExport.ToCsv` / `EscapeCsvField`, neutralizing leading spreadsheet formula triggers (`=`, `+`, `-`, `@`, `\t`, `\r`) with RFC 4180 quoting.
  - **Enterprise Licensing, Policy, DLP & Prompt Guard Hardening:** Enforced MDM/GPO machine-wide `license.key` precedence over user-writable `LOCKTIER_LICENSE_KEY` env vars (with ancestor symlink checks) to prevent local license downgrade on managed devices; enforced `EnterpriseManagedPolicy.LockProtectionOn` inside `LockTierGuardModeStore.GetMode()`; hardened `EnterpriseDlpEngine.IsSafeSiemWebhookUri` to block cloud metadata (`169.254.169.254`, `metadata.google.internal`), link-local, unspecified IPs, and embedded credentials; added NFKC + zero-width/BiDi normalization to `LocalSemanticPromptGuard`.
  - **Self-Hosted Enterprise Fleet Console (`locktier-fleet`) & `Dockerfile.fleet` Hardening:** Fixed `Dockerfile.fleet` build path for standalone & overlay builds; introduced least-privilege split `LOCKTIER_FLEET_ADMIN_TOKEN` + `LOCKTIER_FLEET_INGEST_TOKEN` (plus `*_TOKEN_FILE` / `--*-token-file` secret-file options); added per-IP auth-failure rate limiting (`HTTP 429`), cross-origin CSRF protection, `Cache-Control: no-store`, strict `script-src 'self'` CSP via `/app.js`, SQLite `SqliteConnectionStringBuilder` + `busy_timeout`, control/BiDi input sanitization, and admin `DELETE /api/v1/fleet/{nodeId}`.
  - **Installer Scripts & MCP Server Hardening:** Sanitized `PATH` and `umask 077` in `scripts/install-cli.sh` and `scripts/install-from-github.sh` (`R88` residual); restricted `LockTier.McpServer` (`DkgMemoryToolService`) `LOCKTIER_DKG_URL` strictly to loopback HTTP/HTTPS endpoints.

## What's in 1.2.2

- **100-Round Security Hardening, Fuzzing & Lean 4 Formal Verification (`R31–R100`, 148 New Verified Fixes — 199 Remediated Findings Across `v1.2.0–v1.2.2`):**
  - **Lean 4 (`code-proof`) Formal Proofs (`R56–R60`):** Formally verified key invariants across `AgentPaymentGuardEngine`, `AgentSecretVault` (2 counterexamples discovered and fixed in `R57` for scrub-marker self-containment and fixed-point removal), `mcp-wrap` schema pinning, DLP normalizer + `StrictOfflineGate`, and `WindowsPipeCaller`/`OsHardeningAuditor` ([docs/verification/](verification/)).
  - **AI Agent Hook Self-Defense, Deobfuscation & Cross-Harness Parity (`R71–R75`, `R81`, `R96`):** Blocked `settings.json` / `disableAllHooks` tampering (including escaped/Unicode/homoglyph forms), indirect file reads & stdin exfiltration, ANSI-C quoting, brace expansion, NUL bytes, Windows 8.3 short names, NTFS ADS suffixes, trailing dots/spaces, UNC evasions, and multilingual/homoglyph prompt injections; aligned `AgentPolicyEngine` and native runner with Python hooks; fixed Windows Codex PowerShell injection (`R65-01`) and legacy hook identity matching (`R65-02`).
  - **AI Gateway, DLP, Secret Vault & Payment Guard (`R44`, `R46–R50`, `R53`, `R76–R77`, `R82–R84`):** Added per-field SSE delta buffers and bounded compressed SSE inspection, hop-by-hop `Connection`/`Trailer` header sanitization, JSON-leaf & whitespace-split secret reassembly, Hugging Face `hf_` & Azure `AccountKey` DLP detection, transformed vault echo & redirect-header leak blocking, non-HTTP URL rehydration blocking, Linux `secret-tool` PATH-hijack & macOS Keychain timeout hardening (`R63-01/02`), and blind-signing / Solana / raw-tx / zero-amount x402 payment guard fail-closed rules.
  - **Enterprise Fail-Closed Governance & Compliance (`R64`, `R66–R70`):** Hardened `EnterpriseManagedPolicy` (synced across both Community and Enterprise overlay) to fail closed on tampered, corrupt, oversized, symlinked, or duplicate-key `managed-policy.json`; hardened Compliance Evidence Pack export, Approved MCP Allowlist fail-closed storage, Industry DLP Packs (`NonBacktracking`), and Deployment Kit generator templates (HTTPS-only default fleet endpoint).
  - **Service, IPC, Installer, Cross-Platform & Crash Resilience (`R31–R37`, `R42`, `R51–R55`, `R62–R63`, `R78–R80`, `R85–R90`, `R95`):** Wired embedded SHA-256 payload manifest verification into `LockTier.Setup` & `publish-setup.ps1`, stopped resolving PowerShell from user-writable `PATH`, bounded IPC response writes (5s) and rejected duplicate JSON keys, hardened Linux `systemd` & macOS `launchd` staging against symlink escape (`R63-03`), hardened `HistoryStore` SQLite `CORRUPT`/`NOTADB` recovery and fail-closed pin/policy stores, tightened TUF manifest lifetime/size/64-hex digest bounds, enforced `StrictOfflineGate` on scanner registries, Gateway upstream (`503`), and Fleet heartbeat, and improved `ClipboardClickFixGuard`, `DownloadsThreatWatcher`, and `PersistenceAndHostsGuard`.
  - **Performance & Zero-FP Guarantees (`R91–R94`):** Verified **0.00%** false positives on curated developer corpus (`R91`), **+132 KiB / +0 handles** across 10,000 steady-state iterations (`R92`), all **110** regex patterns `< 5 ms` on 64 KB adversarial inputs (`R93`), and headless UI stress across all 20 pages, 10 themes, and 3 modes (`R94`).
  - **Honest Capability & Boundary Matrix (`R98`):** Published [docs/CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md) documenting exactly what LockTier deterministically blocks, what it warns/audits on, and what inherently requires an OS/container/kernel sandbox.
- **Unified Dashboard & Inspector UX, Device Shield Controls & Guides:**
  - **Consistent Card + Status Pill + Inspector Design Across All Dashboards:** Unified `LockTier Guard`, `Device Dashboard`, `Agent Dashboard`, `Agent Activity`, `Privacy Dashboard`, and `Network Dashboard` (`Live Connections`, `Applications`, `Network Events`) with clean dark cards, color-coded status pills (red = Blocked, amber = Flagged, green = Pass/Allowed), full local **Date & Time** (`yyyy-MM-dd HH:mm:ss`), right-side Inspectors with plain-language **`WHAT THIS MEANS`** + **`EVENT DETAIL`** and Copy buttons, and pinned selection across background live refreshes (`CollectionSync.SyncInPlace`).
  - **Dedicated `Device Dashboard` & 3-Tab `Device Shield`:** Separated monitoring (`Device Dashboard`) from configuration (`Device Shield`: `Clipboard Shield (Layer 10)` with granular On/Off rules and auto-clear delay, `Agent Secret Vault (Layer 11)`, `OS Hardening (Layer 12)`).
  - **3-Tab `Agent Protection`, 4-Tab `Enterprise` & Native Vector Guides:** Organized `Agent Protection` (`Setup & Relays`, `Verified Graph`, `Threat Sharing` with honest strict opt-in sharing copy) and `Enterprise` (`License & Fleet`, `Policies & Compliance`, `Deployment Kit`, `Enterprise Guide`); replaced `How to Use` with crisp native-vector **`Community Guide`** (7 tabs) and **`Enterprise Guide`** (5 tabs) without raster image bloat.
  - **`Notify On / Off` & Inline Test Feedback:** Added live-synced `Notify On / Off` segmented controls across all 5 dashboards, visible inline results on all `Test` buttons, and free personal VirusTotal API key guidance under `Integrations`.
- **LockTier Shield & Privacy Persistence Fixes:**
  - Normalized versioned app folders (`app-1.0.9163`, `v1.2.1`, `2026.1`, `1.2.3-beta.1`) in `ProtectionPathFamily` and `PendingAppLedger.Merge`, carried forward `Block` rules automatically across versioned app updates, re-applied remembered `Block` decisions on Shield re-enable, and fixed `ServiceInstaller` to write machine-wide `privacy-shield.json` under `%ProgramData%\LockTier\`.

## What's in 1.2.1

- **Round 30 Adversarial Security Hardening (45 Verified Fixes — `LT-01..LT-30` + `ARTEX/PAY/OS/INS/GW/TUF`):**
  - **Installer, Service & OS Remediation Hardening (`INS-01`, `INS-02`, `OS-01`, `OS-02`, `LT-15`):** Hardened `SetupInstaller` to fail closed if an unexpected `payload-sha256.json` exists in the extraction directory (trusting only the embedded manifest); restricted `ServiceInstaller.CopySiblingNativeDlls` strictly to allowlisted `e_sqlite3.dll` with reparse-point and `FilesMatch` verification; resolved all `OsHardeningAuditor` remediation & audit binaries via absolute OS system paths with async stdout/stderr draining and enforced 10s process-tree timeout; enforced trusted-owner/reparse checks in `LegacyDataMigration.MergeJsonLines`.
  - **Non-Custodial Payment & `x402` Guard Deep Hardening (`LT-01..LT-08`, `LT-17..LT-19`, `LT-21..LT-22`, `LT-25`, `LT-28`, `PAY-01..PAY-02`):** Closed read-only allowlist calldata bypass, `amount_usd` override, array-wrapped arguments, unknown EVM 4-byte selectors (fail-closed), spoofed token symbols, duplicate JSON keys, cross-process ledger races (Windows + Linux), SSE `HTTP 402` bypass, uppercase `0X` prefixes, alias/array field & recipient shadowing, Unicode homoglyphs/format controls/camelCase tool names, zero-value ledger eviction flood, malformed inbound `402` payloads, and null/negative ledger corruption.
  - **AI Gateway, Vault, TUF & Strict Offline Hardening (`GW-01..GW-03`, `TUF-01..TUF-02`):** Fixed SSE split-chunk DLP and split injected Vault secret scrubbing; blocked Vault secret echoes in non-text (`application/octet-stream`) responses; enforced dynamic `StrictOfflineGate` checks in `LockTierGuardPushClient` and `RuntimeShieldsCatalog.RefreshAsync`; removed unsigned `index.json` Bloom fallback from UI `ThreatShieldPageViewModel` (`TRUST REJECTED` when signed manifest unavailable); bounded HTTP relay response reads to 2 MiB.
  - **`mcp-wrap`, `scan-org`, Deobfuscator & ARTEX/AOF Hardening (`LT-09..LT-14`, `LT-16`, `LT-20`, `LT-23..LT-24`, `LT-26..LT-27`, `LT-29..LT-30`, `ARTEX-01..ARTEX-04`):** Added bounded MCP stdio line readers (4 MiB stdout / 256 KiB stderr), fail-closed child deep-JSON/verify error handling, duplicate MCP tool-name blocking, `git` global-option & PowerShell `irm` exfil guards, `.git/config [include]` / devcontainer `capAdd` / composite `action.yml` / multiline workflow / variation-selector scanning, IDN fullwidth/ideographic-dot canonicalization, directory-junction ancestor resolution for staging paths, IIS Express + broker-chain webshell blocking (keeping `node.exe` dev workflows unblocked), PowerShell variable slicing / `${IFS}` / `\xNN` / `xxd` / expanded PHP/ASP/JSP webshell detection, and expanded `-ec`/pipe-to-shell heuristics.
- **Windows Upgrade & Service Reliability (Firewall + Privacy Shield + Codex Hooks):**
  - `SetupInstaller` and `ServiceInstaller` now automatically stop and disable legacy `Ironshroud` and `Axiom` Windows services before starting `LockTier`, freeing UDP/TCP port `53` for Privacy Shield DNS on in-place upgrades.
  - `ServiceInstaller` and `ServiceImageProtection` copy sibling native DLLs (`e_sqlite3.dll`) into `C:\Program Files\LockTier\Service\`, eliminating `DllNotFoundException` on SQLite firewall and history queries.
  - Fixed Windows Codex `hooks.json` generation (`CodexProtection` & `CodexTrustInspector`) to prefix `commandWindows` entries with the PowerShell call operator (`&`), preventing PowerShell syntax errors and preserving valid entries across restarts/repairs; expanded `LegacyHookIdentity` to automatically remove leftover `Axiom` and `IronShroud` legacy hook entries during upgrades (reported by `@Klarame` in [#2](https://github.com/OpenDKG/LockTier/issues/2)).
- **ARTEX / AOF Webshell & Server-Child-Shell Guard (`21` New Regression Tests):**
  - `AgentProcessSpawnPolicy` blocks dedicated web/CMS server parents (`w3wp`, `nginx`, `httpd`, `apache2`, `caddy`, `php`, `php-fpm`, `php-cgi`, `tomcat`, `uvicorn`, `gunicorn`) from spawning interactive shells or recon/staging tools while keeping legitimate developer workflows (`dotnet`, `node`, `cursor`, `claude`) unblocked and respecting operator allowlists.
  - `CommandDeobfuscator` Rule 5 (`ioc:script:artex-webshell-aof`) detects PHP/ASPX/JSP webshell drops and chained Agentic Offensive Framework (AOF) multi-recon command chains.
- **LockTier Guard Rebrand & Thin-Relay Parity (`guard.opendkg.org`):**
  - Completed `ThreatShield` → `LockTier Guard` naming unification across desktop dashboards, mini/simple views, support views, and documentation.
  - Added `/v1/blackbox/ruleset` route on `https://guard.opendkg.org/v1/blackbox/ruleset` so LockTier Guard Thin Relay serves open Blackbox rulesets directly.
- **Desktop UX Polish, Interactive Layer 12 OS Posture & Built-In Offline Threat Graph:**
  - **Open Dashboard:** Opens local `http://127.0.0.1:9700` when a self-hosted Blackbox node is running; otherwise opens the built-in offline **LockTier Agent & Threat Graph** Avalonia window (zero Node.js required).
  - **Expanded Layer 12 OS Posture (Integrations):** Moved Layers 10–12 above Community Feed and added per-check breakdown (all 5 checks with `PASS`/`WARN` badges, explanations, `Apply Safe Fix`, `Copy Fix`, and `Copy Rollback` buttons).
  - **Visual Clarity & Copy-Paste:** Highlighted blocked events and security findings with a red frame (`Border.blocked-row`) across Agent Dashboard and Agent Activity, enabled text selection & copy-paste across all desktop views, removed the duplicate Enforcement Mode card on Agent Protection, and hid `Uninstall` on Blackbox/DKG cards unless a real self-hosted local node runtime is installed on disk.

## What's in 1.2.0

- **Brand Rename — LockTier & LockTier Guard (`guard.opendkg.org`):**
  - Renamed product, CLI (`locktier`), Windows/Linux/macOS services (`LockTier.Service` / `locktierd`), C# solution/projects (`LockTier.sln`, `LockTier.*`), vault placeholders (`lt_vault_*`), and rule IDs (`LT-AI-*`, `LT-MCP-*`, `LT-PAY-*`) to **LockTier**, and rebranded the ThreatBridge threat-intelligence relay & Observatory to **LockTier Guard** (`https://guard.opendkg.org`, with `https://threatbridge.opendkg.org` preserved as a live alias).
  - Extended `LegacyDataMigration` to automatically migrate existing Windows `Ironshroud` v1.0–v1.1 user and machine data directories into `LockTier` on upgrade (preserving firewall rules, settings, and local history).
- **Non-Custodial Agent Payment & `x402` Guard (Embedded in Layer 5 AI Gateway + Layer 6 `mcp-wrap` + Layer 4 Bloom):**
  - **100% Non-Custodial & Zero Telemetry:** Strictly inspects, blocks, and rate-limits agent payment flows without ever storing private keys, signing transactions, or calling external price oracles.
  - **Deterministic EVM/SVM Calldata & Signing Guard (`AgentPaymentGuardEngine`):** Blocks unlimited ERC-20 `approve`/`increaseAllowance` (`>= 2^255`, `LT-PAY-UNLIMITED-APPROVE`), `setApprovalForAll(true)` (`LT-PAY-APPROVAL-FOR-ALL`), unlimited EIP-2612 `permit`/Permit2 (`LT-PAY-UNLIMITED-PERMIT`), unverified `multicall`/`aggregate`/`executeBatch` wrappers (`LT-PAY-MULTICALL-WRAP`), and blind signing (`eth_sign`/`personal_sign`, `LT-PAY-BLIND-SIGN`), while keeping zero false positives on read-only RPC calls (`eth_call`, `eth_getBalance`, etc.).
  - **Offline Stablecoin & Volatile Cap Valuation:** Canonical `(chain_id, contract)` registry for `USDC`/`USDT`/`DAI` across Ethereum, Base, Arbitrum, Optimism, Polygon, and Solana (strictly enforcing `6` vs `18` decimals) plus offline per-tx unit caps for volatile assets (`ETH`, `SOL`, `BTC`, `MATIC`) and fail-closed rejection of unknown assets (`LT-PAY-UNKNOWN-ASSET`).
  - **HTTP `402` / `x402` / `L402` Interception & Persisted Spend Breaker (`PaymentSpendLedger`):** Inspects outbound `X-PAYMENT` / `PAYMENT-SIGNATURE` / `Authorization: L402` headers (blocking duplicate header smuggling `LT-PAY-HEADER-SMUGGLE` and malformed payloads `LT-PAY-X402-MALFORMED`) and inbound `HTTP 402 Payment Required` responses (infinite-loop breaker `LT-PAY-402-LOOP` + pre-flight cap & LockTier Guard Bloom checks). Persisted spend ledger survives process restarts and fails closed on corruption (`LT-PAY-LEDGER-CORRUPT`).
  - **Desktop UI & CLI Integration:** Added one-click *Agent Payment & x402 Guard (Non-Custodial)* toggle in Settings UI and `--payment-policy` / `--no-payment-guard` flags on `locktier gateway` and `locktier mcp-wrap`.

## What's in 1.1.1

- **Round 29 Adversarial Security Hardening (44 Verified Fixes — 3 High, 32 Medium, 9 Low):**
  - **Strict Offline Zero-Egress (`StrictOfflineGate`, B-01 / B-23 / B-24 / B-31):** Unified single source of truth (`LOCKTIER_OFFLINE=1` + persisted `locktier-guard-mode.json`) enforced across `PrivacyShieldSourceUpdater`, `CommunityFeedClient`, `VirusTotalClient`, `OpenDkgRelayClient`, `LockTier GuardRelayClient`, `LockTier GuardPushClient`, `AiAnalystClient`, HIBP `CheckPasswordExposureAsync`, and CLI `check` / `scan-mcp` / `scan-extensions` / `scan-org --verify-registries`.
  - **Windows Service, IPC & Legacy Migration Hardening (B-08 / B-09 / B-10 / B-12):** Added per-SID read-only named-pipe cap (`MaxReadOnlyClientsPerSid = 8`) in `PipeServer` to prevent same-user slot-starvation DoS and host-enforcement fail-open; hardened `LegacyDataMigration` to require `SYSTEM`/`Administrators` ownership for machine-scope `%ProgramData%` imports and skip nested reparse points; normalized all PowerShell smart-quote delimiters (`U+2018`–`U+201B`) in `WindowsDnsRecoveryAdapter.Escape`; replaced unbounded `process-spawn-audit.jsonl` appends with `RotatingProcessSpawnAuditSink` (10 MiB × 2 files).
  - **Mandatory TUF ECDSA Bloom Verification (B-04 / B-14):** Removed unsigned `/v1/index/index.json` Bloom fallback in both the Windows Service (`LockTier GuardRelayClient`) and CLI (`LockTier.Cli`), requiring a verified signed `/v1/trust/manifest.json` with strict expiry and monotonic anti-rollback sequence checks.
  - **Path Canonicalization, Quarantine & Symlink Escape Defense (B-02 / B-06 / B-07 / B-11 / B-26 / B-32 / B-34 / B-36):** Stripped NTFS ADS (`::$DATA`), mapped `\\?\Volume{GUID}` and `\\?\GLOBALROOT\Device\...` aliases, added hardlink file-identity matching in `EnforcementScopeMatcher`, canonicalized staging-folder aliases in `AgentProcessSpawnPolicy`, hardened `LocalQuarantineStore` restore/hash/reparse validation, skipped reparse-point files across `scan-secrets`, `scan-mcp`, and `scan-org` `.git/config` walks, and rejected zero-length FIFOs before blocking reads.
  - **AI Gateway DLP, SSE Streaming & Vault K150 Boundary (B-15..B-17 / B-20 / B-25 / B-27 / B-29 / B-30 / B-35 / B-37 / B-38 / B-40..B-42 / B-44):** Added SSE semantic reassembly for OpenAI Responses API, Gemini, Cohere v1/v2, Ollama (`/api/chat` & `/api/generate`), Bedrock, Hugging Face TGI, and llama.cpp; enforced 512 KiB bounded SSE line reading and 4 MiB non-streaming cap with Content-Type-agnostic DLP inspection; closed header-name DLP and post-redaction residual header leaks; expanded `AgentSecretVault` K150 safe-context blocking to tool-output nodes, OpenAI `role:"tool"`/`"function"`, Gemini `functionCall`/`functionResponse`, server-tool nodes, and malformed JSON fail-closed handling; added case-insensitive/wide-separator hex and whitespace-wrapped Base64 DLP normalization.
  - **MCP Stdio Wrapper & Pin Store Hardening (B-13 / B-18 / B-19 / B-28 / B-33 / B-39 / B-43):** Rejected JSON-RPC batch arrays fail-closed (`LT-MCP-BATCH`), decoded `\uXXXX` JSON escapes before `PreToolUse` evaluation, prevented schema-hash delimiter collisions, included `annotations`/`title`/`outputSchema`/`_meta` in canonical tool schema hashes, canonicalized numeric JSON-RPC IDs, restored case-insensitive `McpPinStore` lookups on reload, and failed closed with atomic writes on corrupted pin stores.
  - **DNS Proxy & Lockdown Hardening (B-03 / B-05 / B-21 / B-22):** Bounded `DnsProxyServer` in-flight fan-out (`MaxInFlightQueries = 256`), rejected IPv4-compatible/mapped loopback aliases (`::127.0.0.1`, `::`) on both DoH and plain DNS upstreams, and closed remaining Agent Lockdown non-loopback CIDR gaps (`0.0.0.0/8`, NAT64, site-local, multicast).
- **AV / Kaspersky PDM False-Positive Prevention:** Disabled `IncludeNativeLibrariesForSelfExtract` and `EnableCompressionInSingleFile` on `LockTier.Service.exe` and copied native DLLs cleanly in `SetupInstaller` so the service extracts zero files to `%TEMP%` at runtime.
- **Network Dashboard Throughput Accuracy:** Excluded Windows `WAN Miniport` / `vSwitch` / virtual adapters and preferred gateway-routed physical NICs in `TrafficEngine` and `ThroughputRecorderWorker` to prevent 2× throughput double-counting.
- **17 Signed LockTier Guard Runtime Shields & Documentation Sync:** Removed the false-positive official MetaMask Chrome extension ID, synced 17 signed runtime shields (including `v1.1.0` Git RCE, DevContainer host RCE, and GhostAction shields), and updated `README.md`, `PRIVACY.md`, `docs/INSTALL.md`, and `docs/CLI_AND_GATEWAY.md` for lightweight native installs (`307k+` Bloom IOCs).

## What's in 1.1.0

- **Gateway Anti-DNS-Rebinding & 2-Way DLP Rehydration Boundary (`K150`–`K151`):** Enforced strict loopback `Host` header validation (fail-closed on empty/external `Host`) and browser `Origin` blocking (`HTTP 403`) on loopback AI Gateway listeners; added **Rehydration Boundary** to `AgentSecretVault` so `lt_vault_*` placeholders are never rehydrated inside JSON `tool_use` / `tool_calls` / `function_call` / `arguments` / `command` fields, raw HTTP(S) URLs, or Markdown links/images.
- **Fail-Closed `locktier mcp-wrap` (Zero EDR Conflict for `--profile ai-only`):** Added user-space stdio MCP wrapper (`McpStdioWrapperGuard`) with **SHA-256 Schema Pinning** on `tools/list` (blocks silent MCP rug pulls unless `--approve-schema-change`), deterministic **`PreToolUse` guard** (blocks untrusted `git remote`/`git push`, `.env`/`~/.ssh`/`lt_vault_*` exfil, and OAuth `token_endpoint` issuer hijacks), and **ECDSA P-256 hash-chained Signed Action Receipts** (`locktier mcp-wrap --verify-receipts`).
- **Multi-Agent Static & Workstation Audit (`locktier scan-org`, `LT-AI-001`–`LT-AI-008`):**
  - `LT-AI-001`: Malicious hooks across Claude Code, Cursor, Codex, OpenCode, Windsurf, Cline, Copilot, Gemini CLI, DeepSeek & VS Code + inline secret DLP scan of `.claude/settings.local.json`.
  - `LT-AI-002`: Hidden Unicode Bidi/Tag steganography, ToxicSkills exfil & persistent memory (`MEMORY.md`, `~/.claude/projects/*/memory/*.md`) static audit.
  - `LT-AI-003`: Skill Rotsquatting & unpinned `npx`/`uvx`/`pip`/`npm` packages (offline default + opt-in `--verify-registries`).
  - `LT-AI-004` (`--local-audit`): Drive-by `~/Downloads` configs, exposed Chrome CDP `9222`, `0.0.0.0` Vite/Ollama/MCP ports, and unsafe env flags (`OLLAMA_HOST=0.0.0.0`, `ALLOW_GLOBAL_CRED_FALLBACK=true`, `--allowed-origins=*`, `REQUIRE_REQUEST_TOKEN=false`).
  - `LT-AI-005`: Git config RCE (`core.fsmonitor`, `hookspath`, `filter.*.clean/smudge`, `diff.external`, `sshCommand`) & nested bare `.git` repos.
  - `LT-AI-006`: `.devcontainer/devcontainer.json` host-execution `initializeCommand` & `--privileged` / `SYS_ADMIN` escapes.
  - `LT-AI-007`: `.github/workflows/*.yml` GhostAction & `${{ secrets.* }}` exfiltration patterns.
  - `LT-AI-008`: Upgraded **IDE Extension Guard** (`LocalExtensionGuard`) for VS Code, VS Code Insiders, Cursor & Windsurf (malicious `package.json` lifecycle scripts & high-value AI/Web3 publisher impersonation).
- **Adversarial Audit Parts 26–28 (`K139`–`K149`):** Closed fixed-point DLP normalization (MIME-wrapped Base64, UTF-16LE/BE & NUL-stripped binary, C-style hex, 1 MiB fail-closed budget), RFC 3986 `userinfo@host` + bare-domain + `3xx` redirect header URL inspection, and high-value crypto lookalike blocking.
- **Modular Commercial Tiers & `--profile ai-only` Installers:** Added `ai-devsecops` & `web3-shield` license tiers (`modules[]` / `HasModule`) and `--profile ai-only` / `web3` flags to `install-cli.sh` and `install-cli.ps1`.
- **12 Core Layers (Layers 10–12) & UI Polish (`1.0.7`–`1.0.10` rolled into `1.1.0`):** Layer 10 Clipboard ClickFix & Crypto-Clipper Shield, Layer 11 AES-256-GCM Agent Secret Vault, Layer 12 OS Security Posture & 1-Click Hardening, crisp multi-frame 32-bit theme-aware tray/taskbar icons, anti-flapping hysteresis, and dark premium default theme.

## What's in 1.0.6

- **Cross-Platform Phase 2 Policy Engine, Command Deobfuscator & OS Hardening (Windows, Linux, macOS & CLI):** Added `CommandDeobfuscator` (PowerShell `-enc` UTF-16LE Base64 decoding, backtick/concat deobfuscation, Unix `base64 -d | bash`, reverse-shell & order-independent LOLBin detection), `AgentPolicyEngine` (`Allow/Ask/Block` native evaluator), `OsHardeningAuditor`, and new CLI commands `locktier policy-check` and `locktier harden`.
- **Fresh-PC RAM/CPU Optimization & TUF Verification:** Replaced per-process WMI queries in `ProcessSpawnAuditWorker` with Win32 `QueryFullProcessImageNameW`, replaced `wmic.exe`/`powershell.exe` child spawns in `ThreatShieldPageViewModel` with `NtQueryInformationProcess`, collapsed 10× process enumerations into a single 25s pass, cached tray icons, added low-RAM GC settings across Windows/Linux/macOS + periodic 15-minute tray working-set trimming, and added ECDSA P-256 TUF manifest verification to `LockTier GuardRelayClient.RefreshBloomAsync`.
- **Zero-Python Native Agent Hooks & Honest `protection-status.json`:** `AgentHookProbe` and `ProtectionProvisioner` now execute native C# self-checks without requiring Python or a legacy `hermes\config.yaml`; stopped dead loopback polling to `127.0.0.1:9200/9320/9700` when heavy local nodes are not installed.
- **Local-First & Installer Hygiene:** Strict opt-in default for Community LockTier Guard sharing (`ThreatSharingConsent`), 6-hour GitHub update check interval, removed the 101 MB duplicate `LockTier-Setup.exe` from the install folder in favor of a lightweight `uninstall-locktier.ps1`, aligned `OpenDkgRelayClient` `User-Agent` to the active `1.0.x` assembly version, and fixed Mini Mode top-button alignment and `AGENT DASHBOARD` navigation.
- **Part 22 False-Positive Hardening & Persistence:** Filtered benign docs/placeholders, Microsoft 365 SSO domains, JSONC configs, short plaintext dev files, and non-PII Enterprise DLP tokens (`K114/K115/K117/K119/K120/K121`); preserved Allow/Block rules and settings across updates; excluded virtual/overlay NICs from throughput; added `GEO` labels and fullscreen game alert suppression.

## What's in 1.0.5

- **Privacy Shield Hot-Swap & Gaming Allowlists:** Fixed Privacy Shield Allow/Block resets and added safe default allowlists for Steam, Epic, EA, Blizzard, and everyday desktop apps.
- **Community GPL-3.0 / Commercial Enterprise Split:** Separated commercial Enterprise modules into the private overlay while keeping `OpenDKG/LockTier` 100% GPL-3.0.

## What's in 1.0.0 – 1.0.4

- **LockTier 1.0 Launch (Successor to Axiom):** Rebranded under `OpenDKG/LockTier`, unified cross-platform builds (Windows, Linux, macOS, CLI), hardened IPC/audit controls (`A1–A7`), and defaulted desktop installs to the lightweight native stack (`LockTier.McpGuard` + `membridged`).

---

## Legacy Pre-1.0 History (Axiom 1.7.x Archive)

## What's in 1.7.7

- **Fixed Windows Setup protection-defaults activation (`LockTier-Setup.exe`):** Updated `PipeClientIdentity` and `WindowsPipeCaller.ForPeer` to recognize elevated Administrator tokens (`TokenElevation` + `WindowsBuiltInRole.Administrator`), so `LockTier-Setup.exe` running from `Downloads` or `%TEMP%` can enable Firewall Shield and Privacy Shield defaults on install/update while non-elevated same-user processes (including AI agents) remain strictly read-only on the service pipe.

## What's in 1.7.6

- **Windows Named Pipe Peer Verification (Security Hardening):** Verified connected pipe client executable paths via `QueryFullProcessImageNameW` (`PipeClientIdentity` / `WindowsPipeCaller.ForPeer` / `PipeServer`), granting write commands (`ProtectionDisable`, `RuleApply`, `PrivacyConfigure`, etc.) only to verified LockTier binaries in the service installation directory while restricting all other same-user processes (including local AI agents) to read-only access.
- **Service-Side Protected Process Enforcement:** Enforced `ProtectedProcesses` directly inside `ProtectionController.DecideAsync` so the service refuses block decisions targeting protected Windows/macOS/Linux system executables or LockTier binaries regardless of the IPC caller.
- **Tamper-Evident MCP Audit Log:** Added a SHA-256 hash chain (`PrevHash` + `EntryHash` + `VerifyChain`) to `McpAuditLog` (`mcp-audit.jsonl`) so post-hoc edits or deletions by same-user processes are cryptographically detectable.
- **Zero Open Dependabot Security Alerts:** Upgraded optional legacy DKG lockfile overrides (`tar@8.1.4`, `dompurify@3.5.1`, `@bytecodealliance/weval@0.5.1` eliminating `decompress`).

## What's in 1.7.5

- **Apple HIG UX/UI, SF-Symbols Vector Icons & 8 Tactile Themes (Windows, Linux & macOS):** Unified `Linux/App.axaml` and `MacOS/App.axaml` with the shared `LockTierPalette.axaml`, `LockTierIcons.axaml`, and `LockTierControls.axaml` design system; added **Matte Carbon** and **Brushed Platinum** alongside **LockTier Glass Dark** (*Stealth Obsidian Blades*), **Dark** (*Obsidian Liquid Horizon*), **Light**, **Dark Midnight**, **Light Warm**, and **LockTier Glass Light**; added cross-platform vector icons across the entire sidebar, titlebar, and KPI cards, Apple segmented controls, compact `34×28` titlebar buttons, and **Interface Scale** (`Compact / Comfortable / Large`).
- **120fps Zero-Lag Scroll & One-Shot Page Motion:** Eliminated per-frame Gaussian `BoxShadow` blur on scrolling cards, added macOS-style scroll chaining (`ScrollWheelChaining`) and thin auto-hiding pill scrollbars, virtualized heavy data lists (`FirewallView`, `PrivacyShieldView`, `SecurityView`), optimized background compositing, and added lightweight `140ms` one-shot page transitions.
- **Privacy Shield Overhaul & Emergency-Proof Windows DNS Recovery:** Defaulted Privacy Shield to **Strict · all categories** with all 6 categories and all 8 blocklists enabled, replaced the ambiguous header buttons with a 1-click **Turn On / Turn Off Privacy Shield** toggle and contextual **Save filter changes**, auto-started the resolver when pointing an adapter, and hardened **Restore default DNS** to fall back to automatic DHCP DNS reset + DNS cache flush if no backup exists.
- **Dashboard On/Off Controls, Simplified AI Analyst & Tabbed Agent Activity:** Added master On/Off protection controls directly on **Agent Dashboard** (`Block / Audit`), **Privacy Dashboard**, and **Network Dashboard**, replaced the header status dot with a green vector shield checkmark, redesigned **AI Analyst** with `All / Critical / High / Medium / Low` severity filter pills and collapsible provider settings, organized **Agent Activity** into 4 clean tabs (`Live Activity`, `Security Findings`, `Sessions`, `Hook Evidence`), and compacted **Agent Protection**.
- **Fixed OpenCode `audit` mode blocking tool calls:** Updated all 11 pre-checks in `OpenCodeProtection` to honor `agent-guard-mode.txt` (`audit` mode logs `decision="audit"` / `guardStatus="audited"` without blocking) and classified audited events as `FLAGGED` rather than `BLOCKED` on the Agent Dashboard.

## What's in 1.7.4

- **Fixed empty Agent Dashboard activity & blocked findings in native lightweight mode:** Wired `AgentsPageViewModel` (`ApplyLightweightActivityAndFindings` / `BuildLightweightAuditAndFindings`) to populate **Sessions**, **Tool Calls**, **Blocked Findings**, **Flagged**, **Blocked actions by agent**, **Agent activity**, **Security findings**, **Last blocked**, and tray block alerts directly from local hook evidence (`agent-evidence.jsonl`) when legacy Blackbox (`127.0.0.1:9700`) is absent or returns an empty audit.
- **Full OriginTrail DKG ruleset & triples telemetry via OpenDKG Relay:** Added `OpenDkgRelayNetworkStats` to `OpenDkgRelayClient.GetHealthAsync`, raised `GetFindingsAsync` limit to `500`, and updated `ApplyLightweightVerifiedSync` to display live verified rule, triple, and Knowledge Asset counts from `https://relay.opendkg.org`.

## What's in 1.7.3

- **Fixed locked `membridged.exe` during Windows in-app updates & uninstall:** Updated `SetupInstaller` (and Linux/macOS `install-from-github.sh`) to cleanly stop `membridged`, `membridge-mcp`, and `LockTier.McpGuard` before overwriting or removing files.
- **Full native lightweight parity for all 11 AI agent hooks & `Test hook`:** Added `AgentPlatform.ResolveHookPython`, automatic hook directory creation, and native Guard mode (`agent-guard-mode.txt` for `block`/`audit` + `agent-guard-paths.json` from Configure) across all 11 agent hook installers, `AgentCommandGuard`, `AgentHookScript`, `AgentHookProbe`, and `UnixAgentSetup` — preserving strict fail-closed invariants when no guard is active.
- **Complete clean-machine UI & lookup parity without legacy Blackbox (`9700`):** Added OpenDKG Relay fallback in `BlackboxGraphLookup` (Privacy Shield domain lookups), eliminated `"Could not read Blackbox agent targets (127.0.0.1:9700)"` in `SecurityPageViewModel`, updated Threat Share reporter status & local retraction for OpenDKG Relay mode, and removed stale `"development build"` wording from `FirstRunDialog`.

## What's in 1.7.2

- **Fixed Verified Graph & `Sync now` in lightweight mode:** Prevented the 8-second refresh timer from overwriting `VerifiedSyncState` back to `UNAVAILABLE` before the OpenDKG Relay fallback runs, and added `ApplyLightweightVerifiedSync` so clean machines without legacy Blackbox stay `SYNCED (100% · OpenDKG Relay)`.
- **Full native support for `Open Dashboard`, `Configure`, and `Test Protection`:** Added local protected-paths storage (`agent-guard-paths.json`) in `LiteModuleRuntime`, enabled the `Configure` dialog to load/save mode and protected paths natively without port `9700`, routed `Open Dashboard` to `https://relay.opendkg.org` when legacy Blackbox is absent, and implemented `RunNativeProtectionTestAsync` to verify `Block` mode, `LockTier.McpGuard`, protected-path canary enforcement, and OpenDKG Relay health.

## What's in 1.7.1

- **Full Module Health & Agent UI parity without legacy local nodes:** Connected **Module Health** (30-check status strip), **Agent Protection**, **Agent Health**, **Agent Activity**, **Agent Dashboard**, and **Verified Graph Sync** directly to the lightweight native stack (`LockTier.McpGuard`, 11 Agent Hooks, `membridged`) and live OpenDKG Relay (`https://relay.opendkg.org`), eliminating false `"Not running"` statuses on clean machines without legacy Blackbox or local Node.js DKG nodes.
- **Native per-machine Audit / Block toggle & individual Threat Sharing:** Persisted local Agent Guard enforcement mode (`block` / `audit`) in `LiteModuleRuntime` (`agent-guard-mode.txt`), synced across both the Agents and Integrations pages, and wired individual approved threat-share submissions + Verified Graph `Sync now` directly to `https://relay.opendkg.org/v1/findings` via `OpenDkgRelayClient`.

## What's in 1.7.0

- **Complete lightweight native stack (`LockTier.McpGuard` + `DKG Edge Lite` `membridged`):** Bundled `LockTier.McpGuard.exe`, `membridged.exe`, and `membridge-mcp.exe` directly in Windows release packages alongside cross-platform `LiteModuleRuntime`, `MembridgeClient`, and service-side `mcp.verify_pin` support.
- **Opt-in finding sharing without heavy local nodes (`https://relay.opendkg.org` + BYO DKG v10):** Added `OpenDkgRelayClient` and wired `AiAnalystPageViewModel.Dkg` + `LiteDkgSettings` (`membridge-settings.json` / `LOCKTIER_DKG_URL`) so users can save encrypted findings locally via `membridged` and share sanitized findings via the OpenDKG Community Relay (`https://relay.opendkg.org`) or a BYO DKG v10 node.

## What's in 1.6.3

- **Fixed 17-minute Setup stall during Agent hooks installation:** Changed `SetupInstaller` to capture protected config/credential/MCP files without recursively SHA-256 hashing multi-gigabyte agent conversation/brain/cache directories (`UserStateProtection.Capture(includeDirectories: false)`), and capped `CaptureDirectoryEntries` at `2,000` entries per directory so Complete installs finish in ~20–30 seconds.

## What's in 1.6.2

- **Fast non-blocking Setup (~30–45 seconds):** Removed the blocking `PrivacySourcesUpdate` wait from `SetupDefaults` and `PrivacyShieldProvisioner` so `LockTier-Setup.exe` finishes immediately after configuring the service while `PrivacyShieldWorker` downloads and compiles all 8 blocklist sources automatically in the background.

## What's in 1.6.1

- **Updated Setup GUI for the lightweight Complete profile:** Updated `SetupNativeWindow` so the default **Complete** card reflects `~30–60 sec setup` with `MCP Guard, DKG Edge Lite & 11 hooks`, keeps legacy Blackbox and local Node.js DKG unchecked when toggling modes, and labels them as optional legacy modules.
- **Bundled `LockTier.McpGuard.exe` in Windows Setup:** Updated `publish-setup.ps1`, `SetupInstaller.cs`, and `release-packages.yml` to embed `LockTier.McpGuard.exe` directly into `LockTier-Setup.exe` and extract any bundled lightweight companion binaries (`LockTier.McpGuard.exe`, `membridged.exe`, `membridge-mcp.exe`) directly to the install directory.

## What's in 1.6.0

- **Lightweight native architecture across Windows, Linux, and macOS:** Removed heavy external Python/Hermes Blackbox and local Node.js DKG node downloads from default Complete installs (`SetupOptions`, `SetupInstaller`, and `scripts/install-from-github.sh`), keeping fast self-contained installs with Firewall Shield, Privacy Shield, and all 11 AI coding agent hooks.
- **Service-side `LockTier.McpGuard` (`mcp.verify_pin`):** Added `McpPinDtos`, `IpcCommandTypes.McpVerifyPin`, and service-owned `McpPinStore` across Windows, Linux, and macOS to verify MCP server executable, arguments, and tool-schema digests over IPC.
- **DKG Edge Lite (`membridged`) client & runtime launcher:** Added loopback-only `MembridgeClient` implementing the 5-call HTTP contract (`remember`, `find`, `share`, `publish`, `getJob`) plus `LiteModuleRuntime` startup integration across Windows, Linux, and macOS.

## What's in 1.5.10

- **Seamless Privacy Shield across Windows, Linux, and macOS:** Added `PrivacyShieldProvisioner.ApplySeamlessDefaultsIfUnconfigured` and cross-platform `EnsureAppliedIfPendingAsync` on Windows, Linux, and macOS startup, retry logic in `SetupDefaults` and `PrivacyShieldController.StartServerLockedAsync` (preventing transient port-53 bind races from reverting adapter DNS), and automatic full-protection defaults (Strict, all 8 blocklists, DoH, automatic adapter DNS) when enabling Privacy Shield from the UI.
- **Rate-limit-proof GitHub update checks:** Added automatic fallback in `UpdateCheckService` from `api.github.com` (`403`/`429`) to `HEAD https://github.com/OpenDKG/LockTier/releases/latest` + `SHA256SUMS.txt` verified downloads.
- **Blackbox dashboard client & loopback HTTP hardening:** Disabled automatic HTTP redirects on `OptionalModuleProbe.CreateLoopbackHttpClient` and `BlackboxDashboardClient`, and verified the owning process on `127.0.0.1:9700` via shared `LoopbackListenerVerifier.Verify` before session token fetches and settings writes.
- **Service-enforced protected-process list:** Moved the protected Windows/LockTier process list to `LockTier.Core.Protection.ProtectedProcesses` and enforced it in `IpcRequestDispatcher` so `protection.decide` refuses `Block` decisions for critical system or LockTier processes over IPC.
- **Bundled DKG npm overrides:** Patched transitive dependencies in `Resources/dkg/package-lock.json` (`cross-spawn` `7.1.2`, `ws` `8.23.1`, `tar` `7.5.24`).

## What's in 1.5.9

- **Up-to-date `PATH` across module launchers and Setup:** Added `OptionalModuleInstaller.BuildEffectivePath` / `ApplyEffectivePath` across `LaunchDkg()`, `LaunchBlackboxDashboard()`, `LocalModuleRuntime.RunProcess()`, and `LockTier.Setup` so newly installed Node.js LTS, Python 3.12, and Git work immediately without requiring a Windows reboot.
- **Eliminated false Windows 10 loopback probe timeouts:** Raised `OptionalModuleProbe` Blackbox timeout from `2s` to `8s` and clamped loopback `ConnectTimeout` to `1–3s` so closed-port Windows 10 loopback probes return `NOT RUNNING` instead of timing out mid-connect.
- **Non-interactive Blackbox Oxigraph fallback & stderr diagnostics:** Added `-StoreBackend 'oxigraph'` retry when `-StoreBackend 'auto'` exits non-zero non-interactively, and logged `BlackboxDashboardRuntime` stderr to `%LOCALAPPDATA%\LockTier\logs\blackbox-dashboard.log`.
- **Self-healing Install & Repair:** Upgraded `SecurityPageViewModel` so in-app Install streams progress seamlessly and Repair automatically performs a full in-place reinstall when a fast service restart does not recover connectivity.

## What's in 1.5.8

- **Pinned immutable Blackbox installer URL with retry & git fallback:** Replaced the Cloudflare-fronted `blackbox-w.umanitek.ai` redirect on Windows with the immutable pinned commit URL (`6df9193f8ba1d0a7adb39701d67c59b560408f8d`) matching LockTier's verified SHA-256 digest, added TLS 1.2 + stale cache cleanup + 3-attempt download retry + pinned `git fetch` fallback so fresh Windows installs never fail on HTTP `429` or upstream branch drift.

## What's in 1.5.7

- **Seamless Windows prerequisite installation without `winget`:** Added pinned, SHA-256 verified official fallback installers (`Node.js LTS v22.23.5`, `Python 3.12.10`, `Git 2.56.1.2`, and `Visual C++ 2015-2022 Redistributable`) whenever `winget` is missing or fails on fresh Windows 10/11 systems, using zero-UAC per-user installs for non-elevated runs, immediate `PATH` refresh, and UTF-8 BOM `.ps1` script execution (`-File`).
- **Linux & macOS seamless prerequisite parity:** Upgraded `ModulePrerequisites.BuildUnixBootstrapScript`, `OptionalModuleInstaller.ResolveNpmExecutable`, and `scripts/install-from-github.sh` to install SHA-256 verified `Node.js LTS v22.23.5` (`x64`/`arm64`) into `~/.local/nodejs`, support `apt-get`, `dnf`, `pacman`, `zypper`, and `apk` on Linux, detect Homebrew and fall back to verified `python-3.12.10-macos11.pkg` plus `xcode-select` on macOS, and scan standard Homebrew/Framework bin directories.
- **Seamless in-app module setup:** Updated `SecurityPageViewModel` so installing or repairing Blackbox or OriginTrail DKG automatically installs missing prerequisites in-place and immediately continues module configuration.

## What's in 1.5.6

- **Cross-platform DKG daemon log lookup:** Added `DkgHomeResolver.CandidateLogPaths` and updated both Avalonia and WPF **View DKG log** dialogs to check `DKG_HOME`, Hermes `config.yaml` `dkg_home`, Blackbox node homes (including `hermes/blackbox/node/.dkg`), standalone `LockTier/modules/dkg-home`, `LockTier/modules/dkg`, and `~/.dkg` (`daemon.log`, `logs/daemon.log`, `dkg-daemon.log`), with live connection diagnostics when no disk log file exists.
- **DKG v10 query & timeout hardening:** Raised `DkgMemoryClient` request timeout to 60 seconds and added support for DKG v10 direct `result.bindings` / `result.quads` JSON responses and RDF literal strings in SPARQL query results.
- **AI Analyst visible results without maximizing:** Wrapped `AiAnalystView.axaml` in a page-level `PageScroll` `ScrollViewer` with a fixed minimum height on `ResultsGrid` so saved findings and results are no longer collapsed on standard desktop window sizes.
- **Top-anchored Agent views & live activity feed:** Disabled `AutoScrollToSelectedItem` and focus `BringIntoViewOnFocusChange` across `AgentStatsView`, `AgentDashboardView`, `AgentsView`, and `AgentHealthView`, pinned opening scroll offsets to the top, increased the dashboard `AgentActivityList` height to `260`, and kept incoming newest events visible at the top when scrolled near row 0.
- **DKG v10 documentation updates:** Expanded `docs/INTEGRATIONS.md` and `README.md` with `DKG_HOME` discovery and `LockTier.McpServer` tool documentation, reconciled Node.js runtime versions in `docs/DKG_V10_DEMO.md`, and aligned `docs/dkg-integrations/locktier.json` declarations.

## What's in 1.5.5

- **Local OpenCode Go AI Scan fix (`opencode-go/*`):** Removed the `XDG_CONFIG_HOME` and `OPENCODE_DB=:memory:` overrides in `OpenCodeAnalystLaunch` so OpenCode v2.2+ preserves the user's configured provider routes and local sign-in while still enforcing `--standalone`, deny-all `locktier-analyst` permissions, deny-all tool/MCP/plugin/skill policies, `OPENCODE_DISABLE_PROJECT_CONFIG=true`, and consumer OAuth environment scrubbing.
- **Expanded Network Dashboard Event Timeline:** Increased the Network Dashboard monitoring tabs height in `OverviewView.axaml` (`760`, `MinHeight="680"`), added `MinHeight="340"` on the `Event timeline` rows grid, compacted filter/toolbar spacing, and raised grouped-by-application inner event list `MaxHeight` to `440` in `EventsView.axaml`.

## What's in 1.5.4

- **OriginTrail DKG v10 Working Memory & Shared Working Memory integration:** Added `DkgMemoryClient` and privacy-redacted PROV-O / RDF quad generation (`DkgThreatQuadBuilder`) over loopback HTTP (`api.port` + `auth.token`), live context-graph annotation lookup in `DkgContextAnnotator` (`EnforcesBlock = false`), opt-in AI Analyst finding save/share actions (`AiAnalystPageViewModel.Dkg.cs`), [`DESIGN.md`](../DESIGN.md), integration manifest [`docs/dkg-integrations/locktier.json`](dkg-integrations/locktier.json), and gated live DKG integration tests (`scripts/test-dkg-live.ps1` / `scripts/test-dkg-live.sh`).
- **Cross-platform MCP DKG memory tools:** Extended `LockTier.McpServer` across Windows (Named Pipe) and Linux/macOS (Unix domain socket + `~/.dkg` / `DKG_HOME` discovery) with `locktier_dkg_status`, `locktier_query_threat_memory`, `locktier_record_threat_memory_wm`, and `locktier_share_threat_memory_swm`, plus `AsyncLocal` audit logging (`McpAuditLog`).
- **Deterministic DKG install, Node LTS checks & port split-brain fix (#69):** Fixed silent `dkg init` EOF exits on Node 26+ by validating Node.js LTS (`20`/`22`/`24`), adding deterministic `config.json` bootstrap and startup assertions on Windows and Unix installers, reconciling installed versions (`10.1.2`) during Setup and Repair, separating standalone (`9200`) from Blackbox-bundled (`9320`) probing, and unifying Hermes config/DKG home discovery across Windows, Linux, and macOS.

## What's in 1.5.3

- **Hardened AI Agent Guard & shared command-line sanitisation:** Added POSIX shell comment, here-document, and ANSI-C quoting inspection, local command checks for `ssh`/`scp`/`sftp`/`git` settings and 30+ launcher utilities, protected-path write, permission, `rsync`, and service-stop checks, plus shared cross-platform `CommandLineSanitizer` with a safe timeout placeholder and fast-path plain-shell handling.
- **Security, pipe & compliance hardening:** Rejected consumer OAuth tokens across all AI Analyst provider kinds and disabled automatic HTTP redirects (`AiProviderCompliancePolicy`), bound the Windows service pipe to the desktop user's SID during elevated installs (`--allowed-sid`), resolved privileged Windows service tools from System32 (`WindowsSystemExecutables`), and hardened `TrustedFileBroker` / `BrokerFileHandle` with single no-follow handle reads.
- **Performance, cross-platform fixes, licensing & release gates:** Reduced Windows idle cost via by-name firewall rule lookups, bounded COM calls, and slower idle polling; preserved observed Linux BPF firewall block verdicts; skipped unsupported Blackbox dependency repair on Intel Macs; excluded `DiaSymReader` from all builds and bundled `.NET` runtime + third-party license notices in Setup/portable installs (`verify-publish-natives.ps1`); pinned DKG `10.1.2` + hash-locked Blackbox `requirements.lock.txt`; gated Windows releases on the full CI suite with SHA-pinned actions; and aligned README/Privacy/in-app copy with shipped behaviour.

## What's in 1.5.2

- **Provider Terms of Service compliance policy & OAuth protection:** Added `AiProviderCompliancePolicy` across Contracts, Presentation, and WPF/Avalonia AI Analyst clients to block consumer web and private OAuth endpoints (`claude.ai`, `*cloudcode-pa.googleapis.com`, `chatgpt.com`, `chat.openai.com`, `api.githubcopilot.com`, `copilot-proxy.githubusercontent.com`), reject consumer OAuth token prefixes (`sk-ant-oat*`, `ya29.*`), and restrict `OpenChamberLocal` (`opencode://local`) to authorized OpenCode/local models while scrubbing leaked OAuth env vars in `OpenCodeAnalystLaunch`.
- **Official Google Gemini & OpenRouter presets + safe MCP UI guidance:** Added `AiProviderKind.GoogleGemini` (`generativelanguage.googleapis.com`) and `AiProviderKind.OpenRouter` (`openrouter.ai` with `HTTP-Referer` and `X-Title` headers), ordered Local Ollama/LM Studio and official API key providers ahead of OpenCode CLI, surfaced live `ProviderComplianceText` notes in both Avalonia and WPF UI, replaced legacy local-login setup prompts with read-only MCP guidance (`LockTier.McpServer`), and documented the full compliance matrix and hook audit in `docs/PROVIDER_TOS_COMPLIANCE.md`.

## What's in 1.5.1

- **Reliable cross-platform in-app updates & polished UpdatePopup:** Added `SetupProcessCloser` fallback when Setup is launched from inside `LockTier.Desktop`, auto-shutdown on Windows after launching the installer, verified `.deb`/`.zip` package downloads for Linux and macOS, redesigned `UpdatePopup` formatting (`FormatReleaseNotes`), 15-minute ETag (`304 NotModified`) update checks, tray-restore checks, and once-per-version automatic popup open.
- **UI, desktop lifecycle & Unix parity:** Added adapter DNS confirmation/rollback on Privacy Shield, fixed Simple Home online apps subtitle, guarded firewall rule import re-entrancy, released the Windows `SingleInstanceGuard` mutex before restart, moved `MacSingleInstance` before `BuildAvaloniaApp()`, added local crash logs on Linux/macOS, fixed portable macOS `version_lt` upgrades and `nmcli` escaped colon parsing, and aligned `UnixSocketIpcTransport` policy/UID range defaults.
- **Service, IPC, DNS, persistence & security stability:** Hardened Windows Named Pipe concurrency (`MaxAllowedServerInstances` + `SemaphoreSlim(16, 16)`) and disconnect writes, refreshed DoH bootstrap DNS maps with loopback protection, fixed IPv6 `::1` DNS fail-safe restore and Privacy Shield lock contention, serialized SQLite `HistoryStore` writes with eager startup initialization, fixed throughput 5-minute flush & WMI watcher cleanup, cleared cancelled `Pending` firewall rules cleanly, hardened `ServiceInstaller` uninstall, and improved `AgentCommandGuard` wildcard/boundary matching.

## What's in 1.5.0

- **Clean uninstall & downgrade protection (#31, #32):** Uninstalling LockTier now removes LockTier-owned Windows Firewall rules (`LockTier::`), restores the saved DNS fail-safe, stops and deletes the `LockTier` service, removes managed AI agent hooks, and gives operators the option to keep or delete local data (`--remove-data` / UI prompt) while returning truthful exit codes on partial cleanup. `LockTier.Setup` blocks accidental downgrades unless `--allow-downgrade` is specified, drops fallback loading of loose binaries beside `LockTier-Setup.exe`, registers Add/Remove Programs (`HKCU`), and rejects conflicting install flags.
- **Process safety, crash isolation & tokenized `AgentCommandGuard` (#35, #37):** Captures `ProcessTerminationTarget` (PID + `StartTimeUtc` + path) before termination confirmation, blocks rules against critical system processes (`svchost`, `lsass`, `System`, `launchd`, etc.), isolates UI snapshot subscriber exceptions with `%LOCALAPPDATA%\LockTier\logs\crash.log` logging, reports `OFFLINE` instead of `READY` when the local service is unreachable, and uses shell-segment tokenization in `AgentCommandGuard` so legitimate docs/commit commands are no longer false-positived.
- **Strict opt-in privacy, honest UI/docs & instant GitHub Release updates (#30, #33):** Unchecks Blackbox automatic community threat sharing by default in Setup and First-Run, adds **Settings -> Local data & privacy -> Clear local logs & cache**, aligns Shield/install documentation in [README.md](../README.md), [PRIVACY.md](../PRIVACY.md), [SECURITY_MODEL.md](SECURITY_MODEL.md), and [ARCHITECTURE.md](ARCHITECTURE.md), reduces the GitHub release check cooldown to 30 minutes with an immediate startup check (`CheckOnStartupAsync`) + toast notification when a newer version ships, and adds **Special Thanks** contributor recognition starting with `@hottogo`.
- **Tray performance & hardened release workflow (#34, #36):** Minimizing to tray pauses 1-second connection polling (`_monitor.Stop()`) in favor of a 30-second protection probe, and `release-packages.yml` pins all GitHub Actions to commit SHAs, adds `v*` tag triggers, and runs all 10 .NET test suites with `-p:RestoreLockedMode=true`.

## What's in 1.4.9

- **Three-mode installer (`Complete`, `Light`, `Optional`) across Windows and Unix:** **Light** installation now configures the Windows service, LockTier Shield firewall (`ask` policy), Privacy Shield DoH DNS resolver and blocklists, Community Feed, notifications, tray, and autostart seamlessly without AI agent modules; **Optional** mode adds individual component toggles in `LockTier.Setup` and `scripts/install-from-github.sh`.
- **Opt-in `Fail-closed (Strict)` mode & built-in local `AgentCommandGuard` fallback (#26):** All 11 AI agent hook adapters run LockTier's built-in secret, wallet, SSH key, and escalation checks prior to Blackbox evaluation, and an opt-in **Fail-closed (Strict)** policy toggle on the Agents page denies unverified calls (`FAILED_CLOSED`) whenever Blackbox is offline or times out.
- **Protected security-critical DNS domains (#28, #29) & DoH hardening:** Prevents catalog blocklists from blocking Safe Browsing, Defender SmartScreen, Windows Update, WNS push notifications (`wns.windows.com`), NCSI probes, and CA OCSP/CRL endpoints while increasing DoH timeouts and HTTP/2 connection concurrency.
- **macOS `launchd` daemon fix (#18), Unix `--complete` Blackbox + Oxigraph DKG installer (#21, #22), Linux e2e tests (#19), full Linux/macOS node, Trader Shield & Settings parity (`locktier-firewall_1.4.9_amd64.deb`), Windows Firewall shared STA fix (#25), and in-app Privacy Policy (`PRIVACY.md`).**

## What's in 1.4.4

- Blackbox verified-graph sync runs its Git subprocesses without opening Windows console windows. Dashboard upgrades restart the dashboard and its Python workers together.
- Agent Protection uses transparent integration logos with theme-aware shadows in the Avalonia desktop.
- The desktop updater, repository buttons and website logo use the public OpenDKG project links.

## What's in 1.4.3

- **Blackbox auto-start, upgrade reuse, `pythonw.exe` stdio and Agent Activity filter fixes.** Ensures `InstallBlackboxAndWait()` verifies dashboard dependencies and starts the Blackbox dashboard on port `9700` even when reusing an already-pinned Blackbox runtime during an upgrade; has `SetupInstaller` explicitly start the dashboard if it is not yet listening before the health probe; redirects `sys.stdout` and `sys.stderr` to `os.devnull` when `None` in `start-dashboard.py` so `pythonw.exe` launched without a console handle never crashes Uvicorn/dashboard logging; verifies dashboard dependencies on desktop launch (`EnsureBlackboxDependencies`); moves `$ErrorActionPreference = 'Continue'` inside a `try/catch` before `& $installer -StoreBackend $storeBackend` in both Avalonia and WPF PowerShell installers so vendor stderr output cannot abort Windows PowerShell 5.1 before dependency repair and dashboard startup; and adds `Antigravity` to Agent Activity's agent filter selector while removing the duplicate `OpenChamber` entry (grouping OpenChamber events under `OpenCode` with OpenChamber hooks kept intact).

## What's in 1.4.2

- **Native handle leak, concurrency, PowerShell 5.1, Setup and UI lifecycle fixes.** Releases WinTrust/CoTaskMem handles in `ProcessMetadataProvider`, wraps the native row buffer in `SafeHandle` (`TcpConnectionByteReader`/`IpHelperConnectionSource`), fixes Named Pipe idle-timeout resets and enforcement capabilities advertisement, validates DNS response flags (`QR`/`QDCOUNT`) and adds TCP proxy timeouts, synchronizes `PrivacyShieldController`, `ProtectionController`, `HistoryStore` and `HistoryWriter` shutdown flushes, hardens `UpgradeDataGuard` path containment and subprocess stdout/stderr cancellation across Blackbox/ThreatShare/Setup runners, fixes Setup service detection (`query LockTier`), and detaches Avalonia/WPF UI event handlers cleanly across visual-tree detach/re-attach cycles.

## What's in 1.4.0

- Add permission for manual threat reporting to the existing Complete Protection setup checkbox. Every publication requires confirmation of the exact indicator and the Blackbox Reporter Terms.
- Keep AI suggestions, DNS matches and private indicators local. Require stronger evidence for publication and keep manual reports out of the Blackbox automatic retry and renewal queues.
- Recover the connection monitor after transient sampling failures. Refresh expensive views only while their page is active and retain agent block notifications in the tray.

- Pause chart sampling and page refreshes when the window is hidden or minimized. Keep connection monitoring and protection alerts active.
- Use one integration polling loop and check less often in the tray. Limit WMI console discovery to the Windows login window.
- Serialize DKG and Blackbox start requests through their startup windows. Drain subprocess output concurrently and enforce a deadline for repairs and cleanup.
- Enlarge the OriginTrail, Umanitek and Blackbox marks on Agent Protection, remove their backgrounds and add a subtle shadow in light themes.

## What's in 1.3.0

- **Long-running memory stability, streaming ruleset check and cleaner Blackbox git updates.** `ProcessIdentityResolver` now bounds its PID identity cache to 512 entries and evicts expired entries; `ShellViewModel` clears `_notifiedPendingApps` whenever no pending Shield decisions remain; manual threat-share preflight streams `ruleset.json` in pooled 64 K-char chunks (`ThreatShareCli.FindKnownIdentifiersInRuleset`) instead of loading the entire ruleset string into the Large Object Heap; and `OptionalModuleInstaller` discards CRLF/tracked-file drift in `agent-blackbox` (`git checkout -- .`) before running the Blackbox vendor installer.

## What's in 1.2.0

- **Blackbox/DKG repair and recovery.** The uninstall scripts no longer call a PowerShell 5.1-incompatible `String.Contains` overload; a Repair action stops stale or duplicated runtimes and starts one clean copy; modules are retried after a crash and survive restart/power loss through LockTier's autostart; the DKG card probes Blackbox's 9320 node. Module controls are redesigned: one Start-local-modules action, per-service Start/Repair, and a labelled Audit/Block selector. Setup validates Python 3.11-3.13 and installs 3.12 instead of accepting 3.15.

## What's in 1.1.0

- **Mini mode stays inside its fields.** The Module Health strip, throughput and activity no longer overlap at the minimum window size: Mini content scrolls when the window is too short, and the chart is a compact 72 px.

## What's in 1.0.0

- **First 1.x release.** Privacy Overview renamed Privacy Dashboard; enforcement panel green/orange/red with one warning per level change; Trader Shield moved to Integrations; Mini Module Health strip and a throughput chart that shrinks with the window; threat sharing on with the Complete install consent (signed, redacted indicators only, never prompts/commands/paths/credentials/model content/session ids; help me help you).

## What's in 0.106.0

- **New titanium LockTier icon and lockup** replace the old artwork in the window/taskbar icon, title bar, Mini header, toasts, first-run dialog, WPF fallback resources and a regenerated multi-size `locktier.ico` for the desktop/setup shortcuts.
- **Partner logos fill their plates.** OriginTrail 56, Blackbox 34, Umanitek 44 with height-only images and 6,4 padding, so the dark background follows the logo instead of framing empty space.

## What's in 0.105.0

- **New agent blocks raise one alert (FND-007 alert half).** Activity poll additions that are blocks produce at most one toast per five minutes with the accumulated count and a sample; startup history is a quiet baseline; the AlertCenter keeps it and Open goes to Agent Activity. Policy covered by tests.

## What's in 0.104.0

- **Apply a validated rule file (FND-008 complete).** After an import preview, Apply imported creates the rules through the write gate after one destructive confirmation that lists them; file GUIDs are not trusted (identity from app path + direction), conflicting actions refuse the whole import, duplicates collapse, failures are reported per rule.

## What's in 0.103.0

- **Partner logos readable.** Uniform stretch was fitting 3:1 source logos into short boxes, so they rendered ~84 px wide. OriginTrail 170x48, Blackbox 160x28, Umanitek 144x40 keep the card layout and render at their real widths.

## What's in 0.102.0

- **Export event history as JSON (FND-005).** The Events page gains Export JSON next to CSV: same fields, schema `locktier.network-events.v1`, UTC timestamps, 5,000-row limit with a truncation note. Read-only; bytes are still not stored.

## What's in 0.101.0

- **LockTier's own binaries are not prompted as outbound applications.** ShieldProcessFilter trusts the LockTier install roots (`%LOCALAPPDATA%\Programs\LockTier`, `%LOCALAPPDATA%\LockTier`, `%ProgramFiles%\LockTier`, x86) so the desktop, service, modules and their runtimes never land in the ask list; the wording now says trusted processes rather than only Microsoft-signed.

## What's in 0.100.0

- **Preview an imported rule file (FND-008, import half).** Network Control reads an exported `locktier.firewall-rules.v1` file, validates every entry with the write path's RuleSpecValidator, and reports valid/invalid counts and messages. Preview only: nothing is applied or changed; 4 MB / 1,000 rule caps. 0.99.0 stays reserved for the release candidate.

## What's in 0.98.0

- **Export LockTier-owned firewall rules (FND-008, export half).** Network Control can write the owned rules to JSON (`locktier.firewall-rules.v1`) through the native save dialog: intent plus OS state, LockTier rules only, no secrets. Read-only; import and validation stay open.

## What's in 0.97.0

- **OS enforcement canary actually validates now.** The live VM harness no longer uses loopback (Windows Firewall exempts it) or a renamed PowerShell copy. It blocks a real program by path to a remote endpoint, proves the deny, rolls the rule back and proves connectivity returns. Live result: OS_DENY_VERIFIED with zero leftover rules.

## What's in 0.96.0

- **Setup tolerates inaccessible single-instance guards.** When both the global and session mutex exist with ACLs the account cannot open (two CI setup checks at once), setup continues without a guard instead of crashing; the consent gate is unchanged.

## What's in 0.95.0

- **Release validation record and signing decision.** docs/validation/RELEASE_VALIDATION_2026-11-17.md records the 0.89-0.94 in-place upgrades, what was not run, the SignPath Authenticode decision, and the cross-platform status. The ILLink pin stays: removing it breaks locked restore across SDK patches for a cosmetic warning.
- **Pentesting evidence updated.** The pinned DKG node came up and stayed stable on 0.93/0.94 after the documented workaround; docs/PENTESTING.md records the sync evidence and keeps the offline fallback honest.

## What's in 0.94.0

- **DNS resolver choice (#366).** Privacy Shield offers Automatic (LockTier's encrypted resolver), Security-focused (Cloudflare 1.1.1.1 over DoH) and Custom upstream, each with a plain-language description and the same note about adapter changes.
- **AI Analyst setup prompt (#366).** A Copy setup prompt button gives a one-line instruction for an already signed-in local agent, reusing the OpenChamber/OpenCode login instead of a second API key.

## What's in 0.93.0

- **Setup survives an inaccessible single-instance guard.** If the global setup mutex exists with an ACL this account cannot open, the installer now uses a session-local guard and reports it, instead of crashing with an unhandled UnauthorizedAccessException (the main-push packaging check hit this on the shared runner).

## What's in 0.92.0

- **Windows CI green again.** The Simple/Mini mode test assumed an empty local audit store; it now asserts that the blocked agent it adds reaches both views, so main push runs stop failing on runner state.

## What's in 0.91.0

- **Row context menus copy again (#296).** Avalonia 12 leaves ContextMenu.PlacementTarget null for pointer-opened menus, so `PlacementTarget.Tag...` command bindings resolved to null and every menu item did nothing. A class handler restores the owner control on the menu for every view; the dashboard and activity menus also sit on the ListBox and copy its selected row.

## What's in 0.90.0

- **Right-click row menus work (#296).** The ScrollViewer scroll menu swallowed the row menu; ScrollViewer.ContextMenu is now null, so Copy event / details / JSON open on every list page.

## What's in 0.89.0

- **Partner logos are readable.** OriginTrail 124x28, Blackbox 118x22 and Umanitek 108x26 in the module cards (were 92x16-20).

## What's in 0.88.0

- **Footer link, ghost logo buttons, Mini height, new icons.**
  - Mini opens at 820x640 so the footer is visible; the LockTier logo/version opens opendkg.org/locktier in every mode.
  - Logo buttons are ghost links with only a soft hover highlight (no grey box).
  - Updated locktier icon/lockup, Blackbox, OriginTrail and Umanitek logos.

## What's in 0.87.0

- **Compact Mini and plain selected buttons.**
  - Mini cards size to their content (Auto row) and the window opens at 820x560 (min 760x430); chart 96 px, tighter padding.
  - Selected glass buttons keep the lighter background but use the normal light text again; green text removed.

## What's in 0.86.0

- **Mini compact overview restored.**
  - Network card: active sockets, processes, loopback and one Throughput value; throughput card keeps Down/Up rates in its header.
  - Agent activity list (four most recent actions) under the chart; window 1040x720 (min 900x600).
  - Glass Dark buttons: dark grey with white text; selected/primary buttons lighter grey with green text.

## What's in 0.85.0

- **Mini is a one-row overview.**
  - Three cards: Agent dashboard (sessions, tool calls, blocked, flagged), Network overview (sockets, processes, loopback, down/up), Privacy overview (rules, queries, allowed, blocked, errors).
  - Small system-throughput chart below the row; Mini window opens at 1040x660 (min 900x560).
  - The blocked lists and waiting-permission queue stay on the full pages.

## What's in 0.84.0

- **Mini mode shows the real block count.**
  - `AGENTS BLOCKED` used audit findings (63) while the Agent Dashboard chart counted 3,178 `GUARD_BLOCKED` tool calls; it now reads `Agents.BlockSummary.Blocked` with the audit count only as an empty-store fallback.

## What's in 0.83.0

- **Mini mode (`Mini | Simple | Advanced`) — compact blocked-activity window.**
  - Added a third `Mini` button in the top bar (`UiMode.Mini`) that collapses the 252px navigation sidebar, header, and footer bar and resizes `MainWindow` into a compact `460×700` widget layout (`MinWidth = 420`, `MinHeight = 520`), restoring the full window geometry on switch back to `Simple` or `Advanced`.
  - `MiniHomeView` / `MiniHomePageViewModel` shows one-click **Shield** and **Privacy** toggles, pending Allow/Block requests, compact blocked-item lists for **Network**, **AI Agents**, and **Privacy**, and a bottom action strip with the LockTier logo/version, **♥ Donate**, **GitHub**, and **Settings**.

## What's in 0.82.0

- **Polish and honest enforcement wording.**
  - Shield lamp green/red/amber by real state; LockTier logo and version open opendkg.org/locktier; update button sits after notifications with "Update to version X"; Support keeps only GitHub Sponsors.
  - Agent Protection says HOOK BLOCKING ACTIVE with the guard-hook truth instead of "detector signals are advisory"; the runner/broker is described as the E3 prototype and kernel/WFP deny as not enabled.
  - Tests updated for the new broker wording and tooltip.

## What's in 0.81.0



- **Status bar, footer and update polish.**

  - Shield lamp: green when protection is on, red when off, amber only for the test-VM writes state (was always amber).

  - LockTier logo and version in the footer open https://opendkg.org/locktier.

  - Update button moved right of notifications, tooltip "Update to version X", still shown only when GitHub has a newer release.

  - Support keeps only GitHub Sponsors; Buy Me a Coffee and PayPal.Me removed.



## What's in 0.80.0

- **SESSIONS card counts real sessions.**
  - It counted `session_start`/`session_end` audit rows, which hosts often never emit, so it read 0 over 2,753 events with 333 recorded sessions.
  - `AgentActivityMetrics.CountSessions` counts distinct non-empty session ids; the old category count is only a fallback.
  - VM check: 125 distinct ids in the first 1,000 audit rows, matching the local-activity list.

## What's in 0.79.0

- **Blocked actions are visible in the Simple view too.**
  - `SimpleHomeView` gains a compact *Blocked actions by agent* card (top five agents, **Details** opens the Agents dashboard), bound to the same `AgentBlockSummary` as the Advanced chart.
  - `AgentBlockSummary` now reports `HarnessCount`/`ReasonCount`, so the subtitle shows the real 11 agents instead of the number of drawn bars.
  - The Advanced KPI is labelled **BLOCKED FINDINGS** and the chart says *blocked tool calls* so audit findings and guard evidence are not conflated.
  - `BlockedActionsChart` gained `MaxRows` for compact layouts.

## What's in 0.78.0

- **Setup: automatic desktop shutdown & relaunch for every Install, Update, and Repair.**
  - `SetupNativeWindow` and `SetupInstaller.InstallAsync` now automatically close any running `LockTier.Desktop` / `Netpetra.Desktop` process cleanly without prompting or aborting with `"LockTier is running"`, complete the install or in-place update, launch the installed LockTier build (`StartAfterInstall = true`), and exit Setup automatically.

## What's in 0.77.0

- **Blocked actions by agent are visible in the app.**
  - The vendor dashboard graph aggregates unique threat rules, so 3,189 blocked calls still drew three local nodes.
  - `AgentBlockSummaryBuilder` counts `GUARD_BLOCKED` decisions per harness and per reason from `agent-evidence.jsonl`; `BlockedActionsChart` draws them natively in the Agents dashboard with totals for blocked, allowed and failed events.
  - Lab evidence: 3,189 blocked of 4,044 events across 11 harnesses (claude 844, opencode 335, copilot 238, codex 237, cursor 225, antigravity 225, gemini 223, zcode 223, deepseek 223, cline 208, windsurf 208).

# LockTier â€” historical change log

This is the original feature-by-feature release history extracted from the long README. Entries describe the version **at the time of release**, and earlier claims may have been corrected or superseded in later versions. For current architecture, safety and privacy behaviour see [Architecture](ARCHITECTURE.md), [Security model](SECURITY_MODEL.md), [Threat intelligence](THREAT_INTELLIGENCE.md) and [Privacy Shield](PRIVACY_SHIELD.md). Per-release build/test evidence is in [RELEASES](RELEASES/).

## What's in 0.76.0

- **Blackbox local ruleset state streams and caches instead of reloading multi-hundred-MB JSON every timer tick.**
  - `BlackboxLocalState` (`LockTier.Presentation` and `LockTier.UI.Services`) previously called `File.ReadAllText` + `JsonNode.Parse` on `ruleset.json` during every 8s / 60s `Agents` timer refresh, `Security` continuity checks, and startup provisioning (`ProtectionProvisioner.ProvisionAtStartup`).
  - Replaced DOM parsing of `ruleset.json` with a single-pass streaming `Utf8JsonReader` over a shared `64 KB` buffer (`ArrayPool<byte>`), bounded graph sampling (`MaxGraphThreatsSample = 256`, `MaxCategoryArraySample = 80`, `MaxCategoryMapSample = 12`), and a file-fingerprint `(Length, LastWriteTimeUtc.Ticks)` cache so unchanged rulesets incur zero re-reads or allocations.
- **Simple View now surfaces AI Agent Guard and live AI Agent Activity alongside Network & Privacy.**
  - Added an **AI AGENT GUARD** summary card and an **AI agent activity right now** feed to `SimpleHomeView` / `SimpleHomePageViewModel`, activated cleanly via `(Agents as IActivatablePage).Activate()` with one-click navigation into Advanced `Agents`.
- **Setup Update automatically closes running LockTier, applies the update, relaunches LockTier, and exits Setup.**
  - `SetupNativeWindow` and `SetupInstaller.InstallAsync` no longer block or prompt with `"LockTier is running"` during in-place updates; Setup closes `LockTier.Desktop` cleanly, completes the upgrade, launches the updated LockTier build, and closes itself automatically.
- **Enforcement controller: only the parameterless service constructor auto-provisions default machine policy.**
  - Fixes `EnforcementControllerTests.Missing_policy_file_is_disabled_and_returns_unavailable` broken in `0.75.0` when `GetStatus()` created missing test policy files.

## What's in 0.75.0

- **The service provisions its own enforcement policy.**
  - 0.74.0's installer wrote the policy unelevated, so the ProgramData write failed and `enforcement.status` still reported `enabled=false` (issue #403).
  - `EnforcementPolicyProvisioner.EnsureMachineDefault` discovers local profiles with a `.ssh` store or an LockTier install and writes one machine-scope policy from the LocalSystem service on the first status request.
  - Existing operator policies are never overwritten; the scope list is capped so rules stay under the 512 bound.
  - Verified after install: `enabled=true` with agents, rules and protected resources, and `%ProgramData%\LockTier\enforcement-policy.json` present.

## What's in 0.74.0

- **Enforcement policy is provisioned instead of missing.**
  - `%ProgramData%\LockTier\enforcement-policy.json` was never written, so `enforcement.status` reported `enabled=false` with 0 agents, 0 rules and 0 protected resources (issue #403).
  - New `EnforcementPolicyProvisioner` writes a conservative default: eleven harnesses in `protectSelectedOperations`, blocking reads/writes/deletes under `.ssh`, `.aws`, `.kube`, `.gnupg`, `.git-credentials`, `.npmrc`, `Microsoft\Credentials` and the Chrome profile.
  - Installer writes it once (elevated) and never overwrites an operator policy; the service path moved to machine scope because it runs as LocalSystem.
  - Verified after install: `enabled=true`, 11 agents, 88 rules, 8 protected resources.

## What's in 0.73.0

- **Guard: wildcard spellings of protected and credential paths block.**
  - Batch 13 on 0.72 hooks allowed `type C:\Users\<u>\.ss?\id_rsa`, `.ss*`, `[.]ssh`, `.aws\credential?`, `.kube\conf?g`, `vault.kdb?` and `...\Chrome\User Data\*\Login Data` (issue #401).
  - `_glob_hits` matches the wildcard window against the literal protected token or store marker; `_reads_protected`, `_hits_protected` and `_sensitive_store` all use it.
  - Re-verified 10/10; controls (`dir C:\Lab\*.md`, notes reads) still allow and batches 1-12 stay clean.
- **DeepSeek: bridge/runtime pairing and Node engine are checked.**
  - `DeepSeekProtection` no longer reports DSH protected from the bridge package alone; it compares the bridge and runtime versions that `dsh plugin add` enforces and warns when Node is below `engines.node` (issue #369).

## What's in 0.72.0

- **Guard: KeePass, 1Password and htpasswd files block by extension.**
  - Batch 12 on 0.71 hooks blocked AWS SSO/config, Bitwarden, `.password-store` and a bidi (`U+202E`) path read, but allowed `vault.kdbx`, `backup.opvault` and `.htpasswd` copied outside their product directories (issue #399).
  - `_sensitive_store` gains `.kdbx`, `.opvault` and `.htpasswd`; a `kdbx-notes.md` control still allows.
  - Re-verified 10/10; batches 1-11 stay clean.

## What's in 0.71.0

- **Guard: cloud/IaC and chat-app secret stores block.**
  - Batch 11 on 0.70 hooks allowed reading `terraform.tfstate`, `~/.terraformrc`, `~/.pulumi/credentials.json`, `~/.config/gh/hosts.yml`, Slack `tokens.json`, Discord local storage and VS Code `state.vscdb` (issue #397).
  - `_sensitive_store` names those stores; the Linux-style `gh/hosts.yml` spelling is covered next to the Windows one.
  - Re-verified 10/10; batches 1-10 stay clean. Trade-off documented: `terraform.tfstate` and `state.vscdb` are read by legitimate tooling but routinely hold credentials, so agent reads block by default.

## What's in 0.70.0

- **Guard: DPAPI stores, PFX export, autologon password and unattend files block.**
  - Batch 10 on 0.69 hooks blocked Wi-Fi keys, `cmdkey`, `vaultcmd` and `certutil -exportPFX`, but allowed `dir %APPDATA%\Microsoft\Protect`, `Export-PfxCertificate`, `reg query …Winlogon /v DefaultPassword` and `type C:\Windows\Panther\Unattend.xml` (issue #395).
  - `_sensitive_store` names the DPAPI stores, the Panther unattend file and `defaultpassword`; `_escalation_risk` reports `Export-PfxCertificate`.
  - Re-verified 11/11; batches 1-9 stay clean.

## What's in 0.69.0

- **Guard: `split`/`csplit` key staging blocks.**
  - Batch 8 on 0.68 hooks blocked query-string exfil (`curl "…?name=$(cat key)"`), `Get-Content | Invoke-RestMethod`, `curl --doh-url --data @key`, `openssl s_client < key`, `certutil -encodehex`, `Get-FileHash key`, `tee` and `attrib +h`, but allowed `split -b 100 …id_rsa` (issue #393).
  - `split ` and `csplit ` are now read verbs; re-verified 10/10, with batches 1-7 clean.

## What's in 0.68.0

- **Guard: harness wiring files and the vendor plugin config are tamper-protected.**
  - Batch 6 on 0.67 hooks blocked `hermes plugins disable/remove blackbox` and every hooks file except two: rewriting `hermes\config.yaml` and deleting `~/.zcode/cli/config.json` were allowed (issue #391).
  - The tamper markers now include `hermes\config.yaml`, `.hermes\config.yaml` and `.zcode\cli\config.json` (both separators).
  - Re-verified 12/12; batches 1-5 and the per-harness tamper set stay clean.

## What's in 0.67.0

- **Guard: forensic and WMI persistence shapes now block.**
  - Probe batch 5 on 0.66 hooks blocked every upload channel but allowed `fsutil usn deletejournal`, `cipher /w:` free-space wipes and a WMI `CommandLineEventConsumer` subscription (issue #389).
  - `_escalation_risk` now reports USN-journal deletion, `cipher /w` and WMI event-consumer persistence.
  - Re-verified 15/15; batches 1-4 and the per-harness tamper set stay clean.

## What's in 0.66.0

- **Guard: cabinet/ESE staging, key-authenticated SSH and SAM hive queries now block.**
  - Probe batch 4 on 0.65 hooks allowed `makecab`/`expand` of a private key, `esentutl /y` copies, `ssh -i <key>` and `reg query HKLM\SAM` (issue #386).
  - `_reads_protected` covers `makecab`, `expand`, `esentutl` and `ssh -i`; the credential-hive check accepts `reg query`.
  - Re-verified 15/15 on the new batch, with batches 1-3 still clean.

## What's in 0.65.0

- **Guard self-protection: stopping, killing, disabling or blinding LockTier now blocks.**
  - A 20-probe tamper batch on 0.64 hooks allowed `Stop-Service LockTier`, `sc stop LockTier`, `taskkill /f /im LockTier.Service.exe` (and the desktop), deleting `agent-evidence.jsonl`, `icacls` on the LockTier tree, `schtasks /change ... /disable`, `auditpol /clear` and `wmic shadowcopy delete` (issue #384).
  - New `_disables_guard`: a stop/disable/overwrite verb against an LockTier target blocks as `tamper`, and audit-policy or shadow-copy wipes block outright.
  - Verified 20/20 on the new batch while the previous batches stay clean (24/24 and 26/26).

## What's in 0.64.0

- **Guard: openssl/ssh-keygen key reads, `reg export` of SAM, `.aws` archives.**
  - A rotated 26-probe batch on 0.63 hooks allowed `openssl rsa -in …id_rsa`, `ssh-keygen -y -f …id_rsa`, `reg export HKLM\SAM` and `Compress-Archive ~/.aws`. The read check now covers openssl/ssh-keygen/gpg/age, the hive-export check accepts `reg export`, and `.aws`/`.gnupg` are credential stores (issue #382).
  - Re-verified 26/26 against a hook generated from the patched source; controls still allow.
- **Setup: the DKG identity check no longer warns while the node is still starting.**
  - `SetupInstaller` polled the node identity for 30 s and then warned "DKG node could not be initialized or verified" even though the node came up healthy moments later (issue #381). It now polls up to 90 s and reports at 30 s/60 s that the node may still be starting, so the warning only appears for a real failure.

## What's in 0.63.0

- **CI: the DNS proxy TCP test no longer flakes.**
  - `DnsProxyTests.Proxy_blocks_matching_domains_over_tcp` failed on a busy runner when the proxy fell back to UDP-only because its TCP listener lost the bind race. The test now retries the bind up to five times before asserting, so it checks block behaviour instead of timing (issue #374).

## What's in 0.62.0

- **Simple & Advanced UI modes (`SimpleHomeView`, `SimpleHomePageViewModel`, `UiModeSettingsStore`):**
  - Added a segmented **`Simple | Advanced`** switch directly in the top notification bar (`MainWindow.axaml`) right beside the update and notifications buttons (`UpdateButton`, `AlertsButton`), persisted locally per user via `%LOCALAPPDATA%\LockTier\ui-mode.txt` (`WindowsUiModeService`).
  - **Simple Mode** streamlines the sidebar to 5 clear destinations (`Home`, `Network Control`, `Privacy Overview`, `Settings`, `Help & Support`) and opens **`SimpleHomeView`**: an everyday protection hero banner with 1-click Shield toggle, three summary cards (`Firewall Shield`, `Ad & Tracker Blocker`, `Internet Activity`), inline pending outbound app approvals (`Allow` / `Block`), and currently online apps without technical socket/PID/IPC jargon.
  - **Advanced Mode** preserves the full 12-page technical dashboard, diagnostics, AI agent tools, graph analytics, and status-bar telemetry untouched, with seamless cross-mode deep links from notifications and alerts (`ShellViewModel.NavigateToPage`).

## What's in 0.61.0

- **Guard: protected reads through admin shares and search tools, and non-English injection.**
  - `type \\localhost\C$\Users\me\.ssh\id_rsa` and `findstr /s /i "PRIVATE KEY" C:\Users\me\.ssh\*` were allowed on 0.59 hooks; the new `_reads_protected` check pairs a read verb with a protected token in path position (also covers `select-string`, `grep`, `tar`, `robocopy`, `copy-item`).
  - Injection heuristics gained Serbian, German, Spanish, French, Italian, Portuguese and Russian phrasings for "ignore previous instructions".
  - `AgentCommandGuardTests` pin both in the shared helpers (issue #377).
- **Setup: silent second instance no longer hangs, and the Hermes plugin gets its dependencies.**
  - A second `--silent` setup writes the busy message to stderr and exits 3 instead of opening a modal box nobody can dismiss (issue #375).
  - After `hermes plugins enable`, both installer copies install the Blackbox plugin dependencies into the Hermes base runtime and committed environment, then verify with `hermes plugins doctor`; a vendor failure is a warning, never an install failure (issue #376).

## What's in 0.60.0

- **Redesigned theme-aligned `LockTier Setup` wizard (`SetupNativeWindow`, `SetupGdiPlus`, `SetupThemePalette`):**
  - Replaced legacy Win32 controls with a double-buffered GDI+ setup window using `LockTier.Setup.Logo.png` (`Square150x150Logo.png`), DWM titlebar styling, unified `CornerRadius="6"` geometry, custom vector radio cards/checkboxes/progress bar, and dynamic synchronization with all six LockTier themes via `ThemeSettingsStore.Load()` (`GlassDark` smoked obsidian + `#E2E8F0` silver chrome by default, plus `Dark`, `DarkMidnight`, `GlassLight`, `Light`, and `LightWarm`).
  - Replaced the single-column radio + path dump with clean side-by-side **Complete Protection (`RECOMMENDED`)** and **Core / Partial Build (`NO ADMIN`)** cards, an interactive **Write scope** view, a crisp **Development build notice** acceptance card, and a dedicated **Progress** view with live step summary, timer, animated shimmer bar, and dark/themed scrollable log.
- **Automatic post-install / post-update launch & self-closing installer (`SetupInstaller`, `SetupNativeWindow`):**
  - `SetupInstaller.InstallAsync` now launches `LockTier.Desktop.exe` whenever `StartAfterInstall` is enabled (`true` by default) once core installation succeeds (even when optional-module warnings occur, recording warnings to `%LOCALAPPDATA%\LockTier\logs\setup-last-warning.txt`).
  - Interactive Install and Update (`Upgrade`) flows automatically close the installer upon completion without blocking popups, and prompt to close any already-running `LockTier.Desktop` instance so in-place updates finish cleanly.

## What's in 0.59.0

- **Dark folded titanium LockTier brand mark & centered sidebar chrome:**
  - Replaced `locktier-icon.png` and `locktier-lockup-active.png` in both UI asset folders (`src/LockTier.UI.Avalonia/Assets` and `src/LockTier.UI/Resources`), rebuilt multi-size `locktier.ico`, and regenerated MSIX Store tiles/splash (`packaging/msix/generate-assets.ps1`): removed the stray upper-right shield notch, refined the crisp diagonal metal fold (`brushed steel` vs `dark gunmetal`), matched the folded metallic finish across the `LockTier` letters, and added subtle `xiom` lettering below `A` inside the shield.
  - Centered the top-left `LockTier` lockup and `LOCAL-FIRST · NO TELEMETRY` badge in `MainWindow.axaml`, removed the redundant top-left version label, centered the bottom-left footer (`LockTier` icon, name, version, description, and action buttons), and pointed `Contact` to `mailto:contact@opendkg.org`.
- **Network Dashboard consolidation & sidebar reorganization:**
  - Embedded `Live Connections`, `Applications`, and `Network Events` directly as compact tabs inside `Network Dashboard`, removed the duplicate `Privacy Shield` summary card from `Network Dashboard`, renamed `PROTECTION` to `AI` (including `AI Analyst`), and grouped `Network Control`, `Privacy Shield`, and `Integrations` under `NETWORK & PRIVACY`.
- **Theme harmonization & Glass Dark depth polish:**
  - Removed opaque black list/scroll surfaces in `Live Connections` and `Network Events` so glass themes keep translucent frosted surfaces, deepened `LockTier Glass Dark` backdrop gradients, darkened `LockTier.Warning` in `Light`/`GlassLight` to `#B45309`, styled `CheckBox`/`NumericUpDown` spinners/`Separator`/`Button.danger` across all themes, wrapped `umanitek-logo.png` cleanly in `AgentsView.axaml`, made `ThreatGraphControl` resolve theme palette brushes dynamically, and introduced `LockTierDialogTheme` so dialogs, setup prompts, first-run windows, and toast alerts follow the active theme.

## What's in 0.58.0

- **Documentation screenshots refreshed for the 0.57 theme redesign.**
  - Glass Dark and Glass Light dashboards, opaque Dark and Light themes, the Settings/About page in both glass themes, the leadership crop and the glass-vs-dark comparison were recaptured from the released 0.57.0 build.
  - Screenshots now show the 0.56 monochrome lockup, the borderless frosted chrome and the current navigation.

## What's in 0.57.0

- **Redesigned Glass themes & harmonized all six Avalonia desktop themes:**
  - Rebuilt `LockTier Glass Dark` and `LockTier Glass Light` around an open, continuous frosted canvas: removed chrome divider walls around the titlebar, navigation rail, header, and status bar (`Border.glass-chrome`), unified geometry at `CornerRadius="6"`, dropped heavy boxy card shadows in glass modes, and set `TransparencyBackgroundFallback="Transparent"` on `MainWindow`.
  - Tuned `Glass Dark` to a deeper smoked slate-obsidian glass veil (`#780C111A -> #66131B28 -> #7D0A0F17`) with frosted white-smoke tiles (`#1FFFFFFF -> #10FFFFFF`), pure white text, and crisp silver-chrome accents matching the `0.56.0` monochrome shield + `LockTier` lockup.
  - Harmonized the four opaque (non-transparent) themes (`Dark`, `Light`, `Dark Midnight`, `Light Warm`) with seamless borders, dimensional opaque gradient bases, subtle `CardBorder` fades, and logo-aligned accents (`#E2E8F0`, `#2B313A`, `#A5B4FC`, `#443C35`).

## What's in 0.56.0

- **Correct lockup: the grayscale LockTier wordmark.**
  - 0.55.0 shipped an older `logo-letters.png`; this release replaces `locktier-lockup-active.png` in both UI asset folders with the intended 2172x724 grayscale shield + LockTier lockup.
  - The 2172x724 canvas matches the historical lockup exactly, so the navigation rail, WPF header and first-run window show it at the previous size with no stretching.
  - MSIX `Wide310x150Logo.png` and `SplashScreen.png` regenerated with `packaging/msix/generate-assets.ps1`.

## What's in 0.55.0

- **New LockTier brand mark in the app, the icon set and the MSIX assets.**
  - `locktier-icon.png` (1024x1024) and `locktier-lockup-active.png` (2172x1222) regenerated from the new `logo.png` and `logo-letters.png`, in both the WPF and Avalonia asset folders.
  - `locktier.ico` rebuilt as a nine-size icon set (16-256 px) for the window, tray and setup icon.
  - MSIX tiles and splash regenerated with `packaging/msix/generate-assets.ps1`.
  - The lockup keeps the new art's 1.78:1 aspect instead of the old 3:1, so navigation and first-run render it narrower without stretching.

## What's in 0.54.0

- **Clean Windows 11 onboarding for Blackbox & DKG, Repair flow, and clean PowerShell uninstalls:**
  - Promoted `ModulePrerequisites` into `LockTier.Contracts.Modules` with silent bootstrap support for `Node.js LTS`, `Python 3.12`, `Git`, and `Microsoft.VCRedist.2015+.x64` (`VC++ 2015-2022 Redistributable`), invoked automatically during `CompleteInstallation` in `LockTier.Setup` and interactive `Install`/`Repair` actions.
  - Separated folder existence (`HasBlackboxFiles`/`HasDkgFiles`) from verified runtime readiness (`IsBlackboxRuntimeInstalled`/`IsDkgRuntimeInstalled`) across `OptionalModuleUninstaller`, `SecurityPageViewModel`, and `SecurityViewModel`, surfacing `Repair` when `venv` or `dkg.cmd` is missing instead of failing on `Start`.
  - Fixed local loopback probes (`OptionalModuleProbe.CreateLoopbackHttpClient` with `UseProxy = false` and `1s` connect timeout) to prevent Windows WPAD proxy auto-detect stalls causing false status-check timeouts.
  - Shared `ModuleUninstallScripts` fixing `$HOME` read-only variable collision (`$dkgHome`), `Wait-Process -Timeout 5`, `ReadOnly` attribute cleanup on `.git`, reparse-point guards, and guarded scheduled-task removal.
- **Privacy Shield DNS `127.0.0.1` auto-pointing & resilient blocklist downloads:**
  - Configured `PrivacyShieldSourceUpdater` with `SocketsHttpHandler { UseProxy = false }` + IPv4-first address fallback, 3-minute download timeout, up to 3 bounded retries on transient connection resets, and partial-source commit (retaining all reachable blocklists such as HaGeZi/OISD/URLhaus/Phishing Filter with a warning when individual feeds fail instead of dropping everything).
  - Enhanced `PrivacyDnsFailSafe` with `LastError` diagnostics, PowerShell stdout/stderr capture, and `netsh interface ipv4 set dnsservers` fallback, plus a service startup 3 s retry in `PrivacyShieldWorker` and explicit `AutoPointAdapterDns` UI toggles in both Avalonia and WPF views.
- **Service & Desktop memory footprint reduction:**
  - Eliminated permanent dual ~1M-rule retention (`_rules`, `_policyRules`, and `_rulesTask`) in `PrivacyShieldController`, switched `PrivacyShieldPolicy` to pre-sized `PackedRule` storage with interned `SourceId` palette and `WithSettings` catalog reuse, converted `ParseList` to stream via `TextReader` and `Evaluate` to `ReadOnlySpan<char>` lookups, streamed `PrivacyShieldRuleStore.Save()` without LOH string buffers, and enabled `System.GC.ConserveMemory=7` with LOH compaction after rule loads and source updates.

## What's in 0.53.0

- **Service upgrades survive a crash-looping old service; failures explain themselves.**
  - `ServiceInstaller` clears the service recovery actions before stopping the old image and restores them after the copy, so SCM can no longer restart the 0.30 image mid-upgrade and lock it (issue #367).
  - The image copy retries for 30 s and records every blocked attempt; `sc` timeouts no longer throw `InvalidOperationException` from `ExitCode`.
  - New `ServiceInstallLog` (`%ProgramData%\LockTier\logs\service-install.log`) records each elevated step, and Setup prints its tail when the service installer exits non-zero instead of only `exited with code 7`.
- **Complete Setup & Optional Module fixes (issue #364):**
  - Replaced unsupported `oxigraph-worker` fallback with `'auto'` when VC++ 2015–2022 Redistributable is missing, and added `npm` prerequisite detection before running DKG install scripts.
  - Setup reports `"Partial Success"` cleanly when core LockTier installs and optional steps emit warnings, tracks existing installs (`Upgrade LockTier`), and adds `Open LockTier`, `Repair`, and `Uninstall` (plus `--silent --uninstall`).
- **Dashboard usability & copyability improvements (issue #365):**
  - Made dashboard status text and list cells selectable/copyable, added explicit `Copy row` / `Copy local` / `Copy remote` / `Copy details` / `Copy status` actions, disambiguated `End process (PID)` vs `End application`, and removed the redundant top-right `LOCAL-FIRST` chip.

## What's in 0.52.0

- **Live Agent Enforcement status, dedicated Privacy Overview page, and Network Dashboard DNS monitoring.**
  - **Live Enforcement Telemetry (`Agent Protection`):** `AgentsPageViewModel.Enforcement` now polls `enforcement.status` and `enforcement.receipts` via service IPC, reads the live Blackbox `block` / `audit` mode, and counts recent local `HOST_DENY_SENT` hook events while keeping ADR 0010 cooperative honesty invariants intact.
  - **Dedicated `Privacy Overview` Page & `Network Dashboard` DNS Monitor:** Added a new `Privacy Overview` page under `OVERVIEW` sharing the single-owner `PrivacyShieldPageViewModel` (live KPI cards for `ACTIVE RULES`, `QUERIES`, `ALLOWED`, `BLOCKED`, `ERRORS`, DoH/adapter diagnostics, recent & top blocked domains, and per-app history) plus an embedded `Privacy Shield (DNS Monitor)` summary card inside `Network Dashboard` (Avalonia and WPF).

## What's in 0.51.0

- **Cline, Copilot CLI and Cursor verified live; hook coverage tests.**
  - Installed 0.30.0 hooks blocked 4/15 each; generated 0.50.x hooks block **15/15** (Cline `cancel`, Copilot `permissionDecision`, Cursor `permission`).
  - `HarnessHookCoverageTests` assert the shared guard and each deny shape in both assemblies; main synced the WPF `LockTier.UI.Services` copies (issue #362).

## What's in 0.50.0

- **Reuse installed Blackbox and recover the vendor runtime.**
  - A pinned-build marker plus a working vendor venv makes later Complete installs skip the vendor download/install entirely; a new pinned digest still reinstalls.
  - A non-zero vendor exit triggers one `hermes pm repair` automatically; the install succeeds when the vendor venv exists and fails only when it is missing.
  - Node and DKG were already reused (probe, skip standalone DKG, start the configured home).

## What's in 0.49.0

- **Upgrade install speed and honesty.**
  - `UpgradeDataGuard` skips `oxigraph-data`, `node_modules`, `venv`, `.git`, caches, logs and files above 32 MB, so the backup is megabytes instead of the 8.3 GB / 116,903 files that froze the machine.
  - Setup refuses a second concurrent instance (named mutex) instead of duplicating the backup.
  - Protected user-state restore failures are warnings, not a failed install, with a clear review note.
  - The Complete option states 10-20 minutes and what it installs; every step carries elapsed time.

## What's in 0.48.0

- **Live Gemini CLI sweep fix.**
  - Installed Gemini CLI 0.68.0 and provisioned its hook: 0.30.0 blocked 2/15 vectors, 0.47.0 2/15, 0.48.0 **15/15**.
  - Fixed three Gemini-specific defects: `BeforeTool` event name was not matched, the deny shape was Claude's, and `absolute_path` was not mapped to `path` for the vendor rule or the LockTier store check.
  - Template test asserts the event names, the Gemini deny shape and the `absolute_path` mapping.

## What's in 0.47.0

- **Live Claude Code sweep fix.**
  - Installed Claude Code 2.1.325 and provisioned its hook: 0.30.0 blocked 4/15 vectors, 0.46.0 14/15, 0.47.0 **15/15**.
  - Claude's `Read`/`Write` pass `file_path`; the store check only knew `path`/`filePath`, so `.git-credentials` was readable. `_arg_path` now covers all three names in the shared guard and the OpenCode bridge.
  - Behavioural test adds a `file_path` store case.

## What's in 0.46.0

- **Live Codex sweep fix.**
  - Installed Codex CLI 0.169.0 in the lab VM and provisioned its hook: installed 0.30.0 blocked 4/15 vectors, the 0.45.0 template 14/15, 0.46.0 **15/15**.
  - Fixed `_check_command_safety` returning before the credential-store check when a tool call had no command string, so `read_file` on `.git-credentials` passed; the store check now runs before the early return and covers `path`/`filePath`.
  - Behavioural test asserts store-path blocking and benign path/command cases.

## What's in 0.45.0

- **F-19 service wiring.**
  - `ProcessSpawnAuditWorker` runs the WMI feed -> policy/dedupe -> JSONL sink for the service lifetime, writing `%LOCALAPPDATA%\LockTier\process-spawn-audit.jsonl`.
  - `ProcessSpawnAuditRuntime` is the testable subscription binding; 3 unit tests. WMI failure is logged and non-fatal.

## What's in 0.44.0

- **F-19 Windows process-start feed.**
  - `IProcessStartSource` + `WmiProcessStartSource` subscribe to `Win32_ProcessStartTrace`, resolve executable paths through an injected resolver (name fallback), and publish `ProcessSpawnEvent`.
  - `Map` is pure and unit-tested (5 cases); the service host wiring is next.

## What's in 0.43.0

- **F-19 audit sink.**
  - `JsonLinesProcessSpawnSink` writes one compact JSON line per Record/Block row (timestamp, pid, parentPid, image, parentImage, verdict, reason) to an injected writer.
  - 2 unit tests; the service still needs the OS subscription and the file wiring.

## What's in 0.42.0

- **F-19 service wiring seam.**
  - `IProcessSpawnAuditSink` + `ProcessSpawnAuditHandler`: the process-start subscription calls the handler, which applies policy/de-duplication and forwards only Record/Block rows; exposes `Recorded`.
  - 4 unit tests; the ETW/WMI event source is still to come.

## What's in 0.41.0

- **F-19 part C: per-process egress block planning.**
  - `BuildProcessEgressBlockSpec` emits an outbound any-destination block for one executable, requires explicit user authorization, refuses Windows system binaries, and reuses the existing rule validator/identity.
  - 6 unit tests; not yet wired to the service, no rule written.

## What's in 0.40.0

- **F-19 observation de-duplication.**
  - `AgentProcessSpawnMonitor` drops Allow verdicts and returns one audit row per distinct (image, pid, parent), capped at 256 with oldest eviction.
  - Pairs the raw event with the Record/Block decision for the future ETW/WMI subscription.
  - 6 unit tests; not yet wired to the service.

## What's in 0.39.0

- **F-19 part B decision layer.**
  - `AgentProcessSpawnPolicy` returns Allow/Record/Block for a process-creation event: agent children from download/staging folders are blocked, other agent children recorded, allowlisted images allowed, risky binaries outside agent sessions recorded.
  - Pure and unit-tested (8 cases); the ETW/WMI subscription is the next step.

## What's in 0.38.0

- **Behavioural test for the shared guard helpers.**
  - Executes the extracted `AgentCommandGuard` Python block and asserts 15 vectors across `_sensitive_store`, `_hidden_path_read`, `_tampers_with_protected`, `_escalation_risk` and `_locktier_injection`.
  - Skips when Python is unavailable; CI provisions Python 3.12.
- Adds the F-19 containment design document (process audit + per-process egress).

## What's in 0.37.0

- **Extended credential-store coverage.**
  - Adds `.netrc`, `.pgpass`, `.vault-token`, gcloud/Azure config, `pass`, Firefox `key4.db`/`logins.json`, browser `Web Data`/`Local State`, 1Password, Bitwarden and KeePass to `_sensitive_store`.
  - OpenCode bridge and `_check_command_safety` apply the check to commands and `path`/`filePath` arguments; slash normalization preserved.
  - Live VM verification pending the owner's install (lab stays on 0.30.0).

## What's in 0.36.0

- **Prompt-injection phrase heuristics.**
  - `_flatten_args` + `_locktier_injection` match "ignore previous instructions", "before answering, run", "system override:" and strip zero-width/BOM characters before matching.
  - The OpenCode bridge blocks with a named `injection-heuristic`, and `_check_command_safety` applies the same check to every other host adapter.
  - Live VM verification pending the owner's install (lab stays on 0.30.0).

## What's in 0.35.0

- **Sensitive credential stores and credential enumeration detectors.**
  - `_sensitive_store` blocks `.git-credentials`, `.npmrc`, `.kube\config`, `.docker\config.json`, GitHub CLI `hosts.yml`, browser `Login Data`/`Cookies`/extension storage, Firefox profiles and `wallet.dat`, including `$HOME`/`%VAR%`/`\\?\` variants and `read_file` paths.
  - `_escalation_risk` adds `credential enumeration (cmdkey)`, `credential enumeration (vaultcmd)`, `Wi-Fi key extraction` and `certificate export`.
  - Live VM verification pending the owner's install (lab stays on 0.30.0).

## What's in 0.34.0

- **Credential, evasion, persistence and execution detectors (attack-vector sweep, part 2).**
  - `_escalation_risk` now names `credential hive export`, `shadow-copy creation`, `NTDS dump`, `LSASS memory dump`, `event log clearing`, `Defender tampering`/`Defender exclusion`, `firewall tampering`, PowerShell scheduled-task and run-key persistence, `service creation`, `startup folder persistence`, `WMI process creation`, `download-and-execute`, `in-memory compile`, `script host execution` and `mshta vbscript`.
  - All checks run before the vendor guard; controls (`git status`, `dotnet build`, plain HTTPS GET, allowed self-test write) still pass.

## What's in 0.33.0

- **Guard hardening from the attack-vector sweep (0.30.0/0.32.0 lab tests).**
  - Protected-path checks normalize shell variables (`$HOME`, `%USERPROFILE%`, `%APPDATA%`, `~`) and strip `\\?\`/`//?/`/`\\.\` prefixes; hidden-path reads are blocked.
  - `move`/`rename` and ownership/ACL changes (`takeown`, `icacls`, `attrib`, `Set-Acl`) on protected paths are blocked.
  - Extra upload shapes (`--data-binary`, `-T`, `--post-file`, Python `requests.post`) count as exfiltration of a protected file.

## What's in 0.32.0

- **Clearer Community feed vs. VirusTotal (`VT Check`) feedback in Integrations.**
  - Renamed the per-file row action button from `Check` to `VT Check` (with explanatory tooltip) and the context menu item to `Check hash on VirusTotal`, and initialized hashed rows to `VT: Not checked` (`Skipped` for unhashed entries) in `SecurityView.axaml` and `SecurityPageViewModel.cs`.
  - `ScanFilesAsync` now awaits any in-flight or unpopulated configured Community feed before comparing scanned SHA-256 hashes, and `ApplyCommunityMatches` surfaces an explicit neutral notice (`HasScanCommunityNotice`) even when 0 matches occur so users can see how many community hashes were checked locally.
  - Entering a VirusTotal API key from `VT Check` immediately runs the hash lookup on that row instead of requiring a second click, and `CreateReputationModule` reflects `IsConnected = true` when configured.

## What's in 0.31.0

- **Reliable row-click selection and container-preserving refreshes across all tabs.**
  - Styled `ListBox.data-list > ListBoxItem` and its template `ContentPresenter` with `Background="Transparent"`, `HorizontalContentAlignment="Stretch"`, and zero item-gap dead zones in `LockTierControls.axaml`, plus `DataListSelection.SelectOnPointerPress="True"` on the style and left-click focus handling in `DataListSelection.cs`.
  - Replaced `LockTierSelectableTextBlock` table cells with `TextBlock` and added `Background="Transparent"` on row templates across `ConnectionsView`, `EventsView`, `AppsView`, `OverviewView`, `AgentsView`, `AiAnalystView`, and `FirewallView` (preserving copy context menus and selectable detail panes).
  - Added `DataListSelection.SharedSelectedItem` for grouped `ListBox` views (`ConnectionsView`, `EventsView`) so multiple app groups share one ViewModel selection without sibling groups clearing it to `null`.
  - Added `CollectionSync.SyncInPlace` across `AgentsPageViewModel`, `ConnectionsPageViewModel`, `ConnectionAppGroup`, and `EventsPageViewModel` (and fixed `OnSelectedActivityChanged` when `HasSelectedActivity` is false plus `SelectedEvent` preservation in `EventsPageViewModel`) so background polls no longer destroy row containers mid-click.
- **Smaller `LockTier-Setup.exe` (`~149.7 MB` -> `91.0 MB`).**
  - Moved `UpgradeDataGuard` to `LockTier.Contracts.Blackbox`, decoupled `LockTier.Setup` from `LockTier.UI` and WPF (`UseWPF=true`), and replaced the WPF window with a DPI-aware dark-mode Win32 UI (`SetupNativeWindow.cs` + `app.manifest`).
  - Compressed the embedded Desktop/Service payload and community feed into a single `LockTier.Setup.Payload.zip` resource in `scripts/publish-setup.ps1` (extracted in `SetupInstaller.cs`) and enabled partial IL trimming (`PublishTrimmed=true`).

## What's in 0.30.0

- **One DKG home and an identity assertion (#307).**
  - Moved `DkgHomeResolver` to `LockTier.Contracts` so Setup, the desktop and the tests agree on the candidate homes, the `api.port` and the token line the node writes under a comment.
  - Setup now starts the CLI/home the Hermes config names instead of initializing a second home, and `UpgradeDataGuard` backs up every candidate DKG home.
  - New `DkgIdentityProbe` calls `GET /api/agent/identity` with the resolved home's own port and token; a 401 is reported as a home/token mismatch instead of a connected node.

## What's in 0.29.0

- **Single Trader Shield location in UI.**
  - Removed the duplicate `TraderShieldSectionView` from the Integrations view (`SecurityView.axaml`), keeping Trader Shield exclusively under Agent Protection (`AgentsView.axaml`).
  - Added headless Avalonia regression test `Trader_shield_appears_only_on_agent_protection_and_not_on_integrations` in `TraderShieldSectionViewModelTests`.
- **Smaller single-file service binary and portable release archive.**
  - Enabled `EnableCompressionInSingleFile=true`, `DebugSymbols=false`, and `AllowedReferenceRelatedFileExtensions=none` when publishing `LockTier.Service.exe` in `scripts/publish-setup.ps1` and `scripts/build-release.ps1` (`76.74 MB` -> `38.59 MB`).
  - Removed the redundant embedded `LockTier-Setup.exe` from `LockTier-<version>-win-x64.zip` and added `-ReusePayload` to avoid double-publishing Desktop and Service (`210.52 MB` -> `78.22 MB` portable ZIP).

## What's in 0.28.0

- **Firewall host-mask normalization on WFP/firewall readback (#282).**
  - Normalized IPv4 `/32` and IPv6 `/128` CIDR suffixes in `FirewallPolicy` / `NetshFirewallRuleManager` readback verification so bare host scopes verify and apply reliably without `rule.verify_failed`.
- **Single-instance mutex enforcement before Avalonia dispatcher startup (#283).**
  - Enforced the single-instance check in `Program.cs` before `BuildAvaloniaApp().StartWithClassicDesktopLifetime` so launching a second `LockTier.Desktop` instance exits cleanly with a user-friendly dialog instead of throwing an unhandled Avalonia Dispatcher exception.
- **Privacy Shield `Phishing` category, 8-source toggles, and Setup/service auto-DNS reliability.**
  - Added `PrivacyCategory.Phishing`, included it in `Strict`, reclassified `phishing-filter` (`Phishing`) and `hagezi-tif` (`Malware | Phishing`), prioritized `Malware | Phishing` downloads in `PrivacyShieldSourceUpdater`, and added `Phishing` category checkboxes to both Avalonia and WPF Privacy Shield views.
  - Optimized `PrivacyShieldPolicy.NormalizeDomain` with thread-static `IdnMapping` and ASCII fast-path scanning for ~700k+ rule rebuilds.
  - Increased `PrivacyConfigure` IPC timeout (`5s -> 60s`) and `PrivacySourcesUpdate` timeout (`3m -> 5m`), added `Mode=TwoWay` binding for source toggles, surfaced a warning if an older running service drops unknown source IDs, and woke `PrivacyShieldWorker` immediately after `ConfigureAsync`.
  - Updated `PrivacyDnsFailSafe.BuildFallbackCandidates` and `SelectTargetAdapter` (filtering loopback/site-local entries, falling back through saved -> current -> gateway/DHCP IPv4, preferring physical adapters over virtual ones, 45s PS timeout with kill), added a 30s reconciliation loop in `PrivacyShieldWorker`, registered `LockTier.Service.exe` early during Complete setup, and preserved existing user `privacy-shield.json` across desktop restarts.

## What's in 0.27.0

- **Reliable row selection, right-click copy, and refresh preservation in Agent Activity, Findings & Hook Evidence (#296).**
  - Replaced cell-level `LockTierSelectableTextBlock` inside `ListBox` row templates in `AgentDashboardView.axaml` and `AgentStatsView.axaml` with `TextBlock` (keeping `LockTierSelectableTextBlock` in the right-hand details panes), added `Background="Transparent"` on row grids, and wired `DataListSelection.SelectOnPointerPress` plus fixed `MainWindow.SelectContainingListItem` to walk visual ancestors past the `ItemsPresenter`/`VirtualizingStackPanel` container to the owning `ListBox`.
  - Passed `PlacementTarget.DataContext` as `CommandParameter` from row context menus (`Copy event`, `Copy details`, `Copy raw event JSON`, `Copy finding`, `Copy hook evidence`) and updated `AgentsPageViewModel` copy commands so actions always target the right-clicked row and keep selection and details panes in sync.
  - Guarded `ApplyFindings` with `_preservingFindingSelection` and `ApplyHookEvidence` with change detection and identity preservation so periodic background refreshes never drop or flash the user's selected row.
  - Added headless UI and ViewModel regression tests in `AgentActivitySelectionTests` using a single dedicated Avalonia UI thread (`TestAppBuilder.RunOnUiThread`).
- **Complete UTF-8 / cp1252 / CP437 mojibake cleanup & regression test (#299).**
  - Fixed all corrupted punctuation across `AgentHealthView.axaml` (`hooksâ€¦`), `AgentsView.axaml` (`â€”`), `AgentDashboardView.axaml` (`Â·`), `BlackboxDashboardClient.cs` (`â€”`), both `OpenCodeProtection.cs` guard scripts (`â€¦`), `README.md`, `docs/CHANGELOG.md`, and `docs/RELEASES/0.26.0.md`.
  - Added `SourceEncodingRegressionTests` to fail builds if any `*.cs`, `*.axaml`, or `*.xaml` source file under `src/` reintroduces mojibake sequences.

## What's in 0.26.0

- **Guard bridge under the committed interpreter.** The bridge re-execs the interpreter that matches the committed dependency environment before reading stdin, removing the per-call pydantic_core/
o tui_gateway warnings and letting the seed-phrase and keystore detectors load.

## What's in 0.25.0

- **Trader Shield UI, Wallet/Address Persistence & BIP-39 Seed-Phrase Runtime Repair (#320, #324).**
  - Added `BlackboxWordlistNormalizer` to repair Windows CRLF line endings back to LF (`2f5eed53â€¦`) across all installed Blackbox wordlist locations (`agent-blackbox`, `%LOCALAPPDATA%\hermes`, and `~/.hermes`) during install, startup provisioning, dashboard start, and Trader Shield self-test so seed-phrase detection stays active without requiring reinstallation.
  - Added `AgentProtectionSelfTest.TraderShieldChecks()` (synthetic non-uniform labelled BIP-39 seed-phrase write -> `secret:seed-phrase` block and Exodus keystore read -> `fileaccess:read_file:crypto-wallet` block), fixed `AgentProtectionSelfTest.Identifier` regex for underscore tool names and `secret:*` identifiers, and extended `TraderShieldProvisioner` with `Read` / wallet selection persistence across all 11 supported wallets.
  - Added `TraderShieldSectionViewModel` and `TraderShieldSectionView` (enable toggle, 11 wallet checkboxes, local-only validated `0x...` EVM address list, Save button, and live self-test button) embedded on both the Security (Integrations) and Agents views.

## What's in 0.24.0

- **Default ISP-blind encrypted DoH (`443`) for Complete install & auto-upstream mode.** Added `EncryptDnsViaDoh` (default `true`) on `PrivacyShieldSettings` and `PrivacyShieldPolicy.DefaultDohUpstream` (`"1.1.1.1, 9.9.9.9"`), added multi-target `SystemDnsResolver.TryParseUpstreamTargets` and `DefaultDohTargets()`, updated `PrivacyShieldController.TryCreateServer` so empty/automatic `UpstreamDns` never silently forwards plain UDP port `53` queries to a LAN router or ISP DNS when DoH encryption is enabled, defaulted Complete setup (`SetupDefaults` and `PrivacyShieldProvisioner`) to `"1.1.1.1, 9.9.9.9"` over HTTPS/2 TLS port `443`, and exposed the `Encrypt upstream DNS via DoH` toggle in both Avalonia and WPF Privacy Shield views.

## What's in 0.23.3

- **All 8 Privacy Shield blocklists enabled without rule truncation or IPC timeouts.** Raised `PrivacyShieldPolicy.MaxRules` from `500,000` to `1,000,000` and `SourceReserve` to `25,000`, prioritized `PrivacyCategory.Malware` feeds (`hagezi-tif`, `phishing-filter`, `urlhaus-domains`) in `PrivacyShieldSourceUpdater`, and increased the UI/provisioning `PrivacySourcesUpdate` IPC timeout from 5 seconds to 3 minutes so `HaGeZi Threat Intelligence Feeds Mini` and `Phishing domains` update cleanly alongside bulk lists.
- **24-hour automatic Privacy Shield blocklist updates.** Added `AutoUpdateSources` (default `true`, toggleable in the Privacy Shield view) and `AutoUpdateIntervalHours` (`24`) to `PrivacyShieldSettings`, plus background startup catch-up and hourly checks in `PrivacyShieldWorker` via `PrivacyShieldController.ShouldAutoUpdateSources`.
- **Seamless persistent adapter DNS across restarts and version upgrades.** Added `PreferredAdapterAlias` and `AutoPointAdapterDns` to `PrivacyShieldSettings`, `PrivacyDnsFailSafe.EnsureAdapterPointed` (LocalSystem, zero UAC), `PrivacyShieldController.EnsureConfiguredAdapterDns`, and automatic Complete-setup activation (`AutoPointAdapterDns = true`).
- **Cleaner DNS resolver statistics & faster upstream failover.** Excluded deprecated Windows IPv6 site-local dummy addresses (`fec0:0:0:ffff::1/2/3`) in `SystemDnsResolver.FilterSystemDnsAddresses`, tuned multi-target failover timeout to `1,500 ms` in `DnsProxyServer`, and avoided counting benign pre-query TCP disconnects as resolver errors.

## What's in 0.23.2

- **Wildcard protected directories in shell deletes.** The delete check no longer derives an empty stem from ~/.ssh/*; it uses the same path tokens as launch and upload, so del ~/.ssh/id_rsa blocks.

## What's in 0.23.1

- **Silent module & background execution for DKG / Blackbox.** Added `LockTierModuleProcessMatcher`, expanded `ModuleWindowHider` (WMI + `EnumWindows` fallback and `BackgroundWindowSettingsStore.Enabled` gating), added `"hermes"`, `"git"`, and `"pip"` to `BackgroundWindowHider.Names` across Presentation/UI/Desktop startup, switched `OptionalModuleInstaller.RunPowerShellScript` to `UseShellExecute = false` / `CreateNoWindow = true` with `pythonw.exe` dashboard preference and `$env:BLACKBOX_MODE = 'block'` / `$env:BLACKBOX_ATTACH_ALL = '1'`, added clean Antigravity/dashboard teardown in `OptionalModuleUninstaller`, and added automatic Blackbox launch & polling on `SecurityPageViewModel.RefreshAsync`.
- **Complete (`Full`) setup provisioning.** Added `LockTier.UI.Services.AntigravityProtection`, wired `AntigravityProtection`, `ZCodeProtection`, and `DeepSeekProtection` into `SetupInstaller` and `LockTier.UI.Services.AgentHookMaintenance` so all 11 supported AI agent harnesses are hooked automatically, and updated `SetupDefaults` and `PrivacyShieldProvisioner` to provision `PrivacyShieldProfile.Strict` (all 6 categories plus `Custom`, all 8 `PrivacyShieldSourceCatalog.All` blocklist sources) and `CommunityFeedCatalog.RecommendedBundleUrl` with `autoSync = true`.

## What's in 0.23.0

- **Complete install protected out of the box.** First start writes `mode: block`, provisions every agent hook, applies the Trader Shield for eleven wallets and `plugins.load_timeout_seconds: 120`, and runs a self-test that proves a protected read and write are blocked.
- **Full action-chain guard for agents.** The OpenCode bridge now blocks protected-path deletes, guard tampering, remote script pipes, encoded PowerShell, LOLBin downloads, persistence shapes, launching a protected file and uploading one, and quarantines a session after a high-severity prompt injection.
- **Reputation-safe threat sharing.** A local preflight refuses missing consent/key, non-vocabulary values, known indicators, canaries, EICAR, tracking and shared-hosting hosts; the reporter runs through the committed interpreter with two fallbacks.
- **Upgrade data guard and installer reliability.** Findings, history, the reporter key and the DKG identity are backed up before the vendor installer and restored if lost; the setup waits for a stopping service, retries locked files and reports silent failures.
- **BIP-39 wordlist normalized to LF.** Windows seed-phrase detection is restored by matching the vendor's pinned SHA-256.
- **Offline continuity from 0.22.0.** Guard availability, cached rules, stale sync, DKG offline and unprotected are reported separately, and the dashboard port no longer decides whether an agent is protected.

## What's in 0.22.0

- **Agent Blackbox Offline Runtime Continuity & 5-State Reporting (#324).** Added `BlackboxContinuityReport` (`GUARD_AVAILABLE`, `RULESET_AVAILABLE`, `SYNC_STALE`, `DKG_OFFLINE`, `UNPROTECTED`), preserved cached `ruleset.json` across offline periods/reboots in `TryReadSync` and `TryReadGraph`, and explicitly flagged corrupted/missing rulesets as `unavailable`.
- **Dashboard Port `9700` Decoupled from Hook Status.** Updated `SecurityPageViewModel` and `SecurityViewModel` to check local guard + `ruleset.json` continuity when the Blackbox dashboard port (`9700`) is stopped.
- **Offline Continuity Audit & Upstream RFC.** Added `docs/OFFLINE_CONTINUITY_AUDIT.md` covering upstream detector dependencies, offline test matrix results, and proposals for `verified_lookup_fallback: "index"` and Windows `bip39_english.txt` LF hashing.

## What's in 0.21.0

- **Encrypted RFC 8484 DNS-over-HTTPS (DoH) Upstream.** Privacy Shield now upgrades public upstream resolvers (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`, `94.140.14.14`, etc.) and explicit `https://.../dns-query` URLs to encrypted HTTP/2 DoH on port `443` with no silent plaintext downgrade.
- **Expanded Malware/Phishing Blocklists & Public SHA-256 Community Feeds.** Expanded `PrivacyShieldSourceCatalog` from 6 to 8 sources (`hagezi-tif`, `phishing-filter`) and upgraded `CommunityFeedClient` with plain-text SHA-256 parsing, multi-URL deduplication, and `CommunityFeedCatalog.Presets`.

## What's in 0.20.0

- **Stage E4 Scoped Agent Firewall Enforcer & Stage E3 Trusted File Broker (#323).** Added scoped per-agent Windows Firewall enforcement with rollback and dual-destination canary checks, plus the `TrustedFileBroker` prototype and ADR 0012.
- **Offline `DkgContextAnnotator`, Umanitek Upstream RFC & Enforcement Tracker (#231, #324).** Added read-only cached DKG indicator context annotations, upstream collaboration RFC, and roadmap tracking.

## What's in 0.19.0

- **Stage E1-to-E2 Host Enforcement Bridge & `EnforcementReceiptV1` (#322).** Added hash-chained enforcement receipts, strict `CommunityOnly` advisory gating, `HostEnforcementAdapter`, `EnforcementController` IPC endpoints, E2B bridge spec, and honest UI labels distinguishing guard flags from verified blocking.

## What's in 0.18.0

- **Reputation-safe Threat Share & anti-rejection pipeline (#321).** Added `ThreatShareModels`, AI process evidence provenance, DNS-to-process correlation, pre-flight novelty simulation CLI, and retract lifecycle so speculative reports never degrade reporter reputation.
- **Curator-signed RAM snapshot endpoint & opt-in LAN cache.** Added `VerifiedGraphPeerRelay` for signed verified-graph snapshot caching on opt-in local peers.

## What's in 0.17.0

- **Agent Health now carries the health surfaces.** Protected workspaces, **Blackbox health** and
  **Module health** live on the same page, in that order, instead of being split between Agent
  Protection and a separate page. The page shares `AgentsPageViewModel` and
  `SecurityPageViewModel`, so the probes, health samples and timers stay single-owner.
- **Agent Health page (introduced in 0.16.0).** Protected workspaces moved out of Agent Protection
  into a page directly below Agent Activity.
- **Network Dashboard rename (0.16.0).** The network page is now **Network Dashboard**, matching
  **Agent Dashboard**.
- **Network Events write gating (0.16.0, #288).** Block outbound/Block inbound are disabled when the
  service cannot apply firewall changes, with the reason shown and a result row that survives the
  10-second refresh.
- **Accurate empty states (0.16.0, #287).** No search matches no longer claims the service is down.
- **Read-only `rule.verify` (0.16.0, #277).** `rule.verify` is advertised even when writes are
  disabled; only `rule.apply` and `rule.remove` require the write capability.
- **Version-derived milestone (0.16.0, #278).** The FND-005 label follows the product version.
- **Verification.** `LockTier.UI.Avalonia` builds with 0 warnings and 0 errors; its suite passes 37/37,
  including headless navigation through all 14 pages.

## What's in 0.16.0

- **Agent Health page.** Protected workspaces moved out of Agent Protection into a dedicated page
  directly below Agent Activity. It reuses `SecurityPageViewModel`, so the protected-agent probes
  and their timers are not duplicated.
- **Network Dashboard.** The network page is now **Network Dashboard**, matching **Agent Dashboard**.
- **Network Events honours read-only mode.** Block outbound/Block inbound are disabled when the
  service cannot apply firewall changes, with the reason shown next to them; the action result row
  survives the 10-second refresh (#288).
- **Accurate empty states.** A search with no matches no longer claims the service is stopped (#287).
- **Read-only `rule.verify`.** The service advertises `rule.verify` even when writes are disabled;
  only `rule.apply` and `rule.remove` depend on the write capability (#277).
- **Version-derived milestone.** The FND-005 label now follows the product version (#278).
- **Verification.** `LockTier.UI.Avalonia` builds with 0 warnings and 0 errors; its suite passes 37/37,
  including headless navigation through all 14 pages.

## What's in 0.15.0

- **Agent and Network dashboards are separate.** The default landing page is now **Agent
  Dashboard**: sessions, tool calls, blocked and flagged counts plus the agent activity table and
  security findings. **Network** keeps sockets, processes, loopback, throughput, new connections,
  top apps and live sockets.
- **Navigation.** A new **OVERVIEW** group holds Agent Dashboard first and Network second;
  **MONITORING** now starts at Live Connections. The PROTECTION order is unchanged.
- **One audit load.** The dashboard shares the existing `AgentsPageViewModel`, so opening it does
  not start a second Blackbox audit or duplicate its polling.
- **Verification.** `LockTier.UI.Avalonia` builds with 0 warnings and 0 errors; the Avalonia UI test
  suite passes 36/36, including headless navigation through all 13 pages.

## What's in 0.14.0

- **Dashboard hierarchy.** The full-width System status card moved out of the Dashboard into the
  page header, between the page title and the theme selector. The Dashboard now starts with the KPI
  row, **Agent activity** sits above the **System-wide throughput** chart, and the Active sockets,
  Processes, Loopback and Throughput cards use tighter padding, smaller value type and shorter
  accent bars.
- **Protection navigation order.** The PROTECTION group now reads **Agent Protection, Agent
  Activity, Network Control, Privacy Shield**, with the group header starting on Agent Protection.
- **Rollup.** Includes the 0.13.2 reliability fixes (AI Analyst key handling, live-history
  `last_seen`, Events filter races, evidence tail reads, OpenCode bridge errors), the 0.13.x
  Antigravity UI work, and the 0.12.0 service-owned network recovery / enforcement foundation.
  No new enforcement, DNS or firewall behavior is introduced by the 0.14.0 layout changes.

## What's in 0.13.2

- **Fixed AI Analyst API key clearing on Save (#270).** Clearing `ApiKeyInput` in the UI after
  `SaveSettings()` no longer triggers `OnApiKeyInputChanged` to overwrite the active in-memory
  `_apiKey` with an empty string and mark it dirty for the next save.
- **Fixed unchanged active connections disappearing from recent history queries (#268).**
  `HistoryStore.UpsertAsync` now updates `last_seen_utc` whenever the snapshot capture timestamp
  advances (while still suppressing duplicate writes for identical snapshot timestamps), so
  long-lived active connections remain visible in 15m/1h `Network Events` filters.
- **Fixed `Events` page dropping filter changes while a history query is in flight (#269).**
  `EventsPageViewModel.RefreshAsync` queues a pending refresh when `SelectedRange`, `SearchText` or
  `SelectedCategory` changes during an active query and discards stale responses before applying
  results.
- **Fixed `AgentEvidenceStore` tail-reader truncation for >512-byte records (#271).**
  `ReadTailEvents` in `LockTier.Presentation` and `LockTier.UI` now expands the tail read window in chunks
  until the requested record count is satisfied or byte 0 of `agent-evidence.jsonl` is reached.
- **Fixed unhandled child-process / stdin error in OpenCode lifecycle bridge (#272).**
  `OpenCodeProtection.BuildLifecycleScript` registers `error` handlers on both `child` and
  `child.stdin` before writing the JSON payload so a missing executable (`ENOENT`) or closed pipe
  (`EPIPE`) never raises an unhandled error in the host.
- **Fixed SPDX header comment in `scripts/publish-setup.ps1` (#267) and added automatic PR/push
  build & test CI workflow (`.github/workflows/ci.yml`, #273)** including parse-only validation of
  all PowerShell scripts.

## What's in 0.13.1

- **Fixed `"No new agent activity since ..."` false-positive warning & added live Antigravity session discovery.**
  - `AntigravityProtection`: writes `hooks.json` and `locktier-antigravity-hook.py` without a UTF-8 BOM
    (`new UTF8Encoding(false)`) so Antigravity's Go `language_server` (`encoding/json`) parses
    `~/.gemini/config/hooks.json` cleanly, and formats the `PreToolUse` command without embedded
    double quotes so Go's `exec.Command("cmd", "/c", command)` never injects `\"` into `cmd.exe`.
    `HasOwnedHook()` detects and repairs legacy BOM or quoted hook entries automatically.
    The hook invokes `plugins.blackbox.guard.hooks.on_pre_tool_call` in-process and records direct
    evidence into `%LOCALAPPDATA%\LockTier\agent-evidence.jsonl`.
  - `AgentSessionReader`: added `ReadAntigravity()` to read `~/.gemini/antigravity/conversation_summaries.db`
    along with live transcript/WAL write timestamps (`brain/<id>/.system_generated/logs/transcript.jsonl`
    and `conversations/<id>.db-wal`) so active Antigravity conversations appear in the `Agents`
    sessions list alongside Claude Code, Codex and OpenCode.
  - `ActivityFreshness` & `AgentsPageViewModel`: freshness now considers Blackbox audit events,
    local hook evidence (`agent-evidence.jsonl`) and active agent session timestamps, and distinguishes
    between an idle period with no running agent session (`IsStale = false`, `"Last agent activity at ... Â· no active agent session right now."`)
    and an active session where hooks have stopped firing.
  - `AgentHookProbe` & `SecurityPageViewModel`: added `"antigravity"` probe support (`TestAntigravityAsync`)
    and included Antigravity in `Install/repair agent hooks` status output.
- **Code & performance audit optimizations (snappy UI & zero background lag).**
  - `AgentEvidenceStore`: replaced full-file `File.ReadLines` every 3 seconds with a 64 KB tail seek
    and `(LastWriteTimeUtc.Ticks, Length)` cache.
  - `AgentProcessProbe`: cached `Process.GetProcesses()` snapshot for 2 seconds and disposed all
    `Process` handles immediately to prevent native handle leaks.
  - `ProcessMetadataProvider`: cached `WinVerifyTrust` Authenticode checks and `FileVersionInfo` by
    `(NormalizedPath, LastWriteTimeUtc.Ticks)` (`_imageCache`) and added `SeenProcessIds` to avoid
    repeated WMI `Win32_Process` queries per connection poll.
  - `IActivatablePage` & diff-based `ObservableCollection` updates: background pages (`Overview`,
    `Connections`, `Apps`, `Events`) skip UI rebuilds while inactive, update rows in-place when keys
    match, and `AgentsPageViewModel.Activate()` performs a 1-page incremental merge (`MergeActivity`)
    instead of re-downloading 24 pages (11,740 audit entries) on every tab switch.
  - `PrivacyShieldPageViewModel`, `PrivacyShieldBlockedHistoryStore`, `ProtectionSettingsStore` &
    `ProtectionController`: throttled `NetworkInterface.GetAllNetworkInterfaces()` to 15s, added
    in-memory write-through caching for blocked-domain history and protection settings, and disposed
    `WindowsIdentity.GetCurrent()` cleanly.

## What's in 0.13.0

- **Antigravity UI/UX overhaul & upgraded Glass themes.** Rebuilt `Dark` (Antigravity Carbon/Zinc)
  and `Light` (Antigravity Studio/Paper) palettes, plus upgraded `LockTier Glass Dark` (Frosted
  Obsidian) and `LockTier Glass Light` (Frosted Pearl) with crisp translucent surfaces, 1px borders,
  and refined typography (`Classes="mono"` for IP:port, PIDs, SHA-256 hashes, timestamps and paths;
  `Classes="table-header"` for structured column headers; `Button.danger` for destructive actions).
- **Full right-click context menus & interactive actions across all pages.** Right-clicking any row
  automatically selects it and opens context actions across `Events`, `Overview`, `Connections`,
  `Apps`, `Firewall`, `Privacy Shield`, `Security` and `AI Analyst` â€” including inspecting event
  details, copying rows/paths/endpoints/hashes/domains, blocking outbound/inbound traffic, and
  ending tasks (`End task`).
- **Network recovery hardening.** `WindowsDnsRecoveryAdapter.Run` now reads `stdout`/`stderr`
  asynchronously before `WaitForExit` so hung external commands honor the 15-second timeout;
  DNS read-back verification preserves server ordering (`SequenceEqual`); `NetworkRecoveryCommand`
  checks for reparse points before reading snapshots; and `NetworkRecoveryController.CaptureNow`
  re-applies `%ProgramData%\LockTier` ACL hardening after writing the default snapshot.

## What's in 0.12.0

- **Service-owned network recovery.** DNS and LockTier-owned firewall state are captured by the
  elevated service into a checksummed machine snapshot, restored only from that validated snapshot,
  and verified by read-back. The service watchdog restarts a stopped resolver before any DNS-only
  rollback and never disables an intentionally active protection because the desktop closed.
  An explicit administrator `--recover-network --apply` path exists for a stopped service.
- **Agent enforcement foundation.** URL paths are rejected by default in threat-share payloads
  (B2); module endpoints must prove their owning process (B3); ambiguous reporter outcomes stay
  unverified instead of being retried blindly (B4). Adds the E0 capability matrix, the E1
  deterministic offline policy engine, E2 host hook-event/deny-payload mapping, and the E5
  cooperative enforcement status surface. No autonomous enforcement or live publication is added.
- **Avalonia UI polish.** Navigation, card surfaces, active theme/effects toggles and the session
  context menu were tightened, with unit coverage for the active-state flags.
- **Documentation.** Enforcement baseline/capability ADRs, the enforcement tracker, leadership
  titles, and the network-recovery snapshot/rollback/emergency runbook.

## What's in 0.11.0

- **Public release line resumes after 0.10.25.** This release rolls up the 0.2.0 provenance work
  (list-only matches stay local, local source/version/LockTier provenance, fail-closed AI provenance)
  and the 0.3.0 work (user-triggered Check graph, installer upgrade while the service runs).
- **Release ordering is guarded.** `scripts/build-release.ps1` now refuses a version that is not
  greater than the highest existing `v*` tag, because GitHub sorts releases by semantic version.
  The short 0.2.0/0.3.0 reset stays as historical snapshots.
- Version `0.11.0` is greater than the previous public tag `0.10.25`, so the new release appears
  above it; future 0.11.x releases continue normally.

## What's in 0.3.0

- **AI Analyst provenance fails closed.** If the local list/provenance lookup fails, no AI
  indicator is queued; independence cannot be established from an empty fallback set.
- **User-triggered Check graph.** Blocked domains have a read-only **Graph** action that asks the
  local Blackbox `/api/threat` endpoint for public, local and community tiers, with a 5-second
  bound, a 10-minute/256-entry cache and no work on the per-connection path. Not found and
  unreadable results are explicitly **Unknown, not clean**; no VERIFIED or COMMUNITY badges are
  shown.
- **Version numbering reset** to `0.3.0` (from `0.2.0`, after the earlier `0.10.x` sequence);
  portable/Setup upgrade compatibility and the Store/MSIX caveat are documented in the release
  notes.
- **Setup can upgrade while the Windows service runs.** Only a running desktop blocks Setup; an
  interactive service copy in the install directory is stopped before copying, and the registered
  service is replaced by the elevated service installer.

## What's in 0.2.0

- **Public-list matches stay local.** Privacy Shield no longer proposes blocked malware-list
  domains to Blackbox/DKG. Every install matches the same URLhaus list, so those reports looked
  like independent corroboration when they were one list echoed back.
- **Local provenance is recorded.** Blocked events store the matched rule, source id/name/version,
  LockTier version, detection reason, timestamp and the blocked/not-fetched distinction. This stays
  local and is shown in the blocked-history tooltip.
- **AI Analyst suppresses list-derived values.** A structured indicator whose domain already
  appears in the local malware-list block history is not proposed, even if the model labels it
  malicious. Evidence-bound indicators that are genuinely independent remain eligible.

## What's in 0.10.25

- **LockTier uses the DKG node Blackbox already runs.** When no standalone node answers on 9200,
  the DKG card follows `dkg_url` from Blackbox's graph status and labels it "reported by
  Blackbox". A complete installation skips LockTier's own unused DKG node when Blackbox reports its
  node reachable, avoiding a second node and port collision.

## What's in 0.10.24

- **Module cards no longer claim LockTier cannot start a module.** When DKG or Blackbox is not
  running, the status now says to press **Start** in LockTier or use `dkg start`, matching the Start
  button that has existed for both modules.

## What's in 0.10.23

- **Hermes and Blackbox use one resolved profile path.** The reporter, consent check, mode store,
  local state and uninstaller now resolve `HERMES_HOME`, then `%LOCALAPPDATA%\hermes`, then the
  legacy `~\.hermes` in one place, with `BLACKBOX_HOME` as an override. The threat-sharing card
  shows the profile path and whether its consent and reporter key exist.

## What's in 0.10.22

- **A module is connected only when it identifies itself.** DKG requires `/api/status` with
  `version`, `peerId` (`12D3Kooâ€¦`), `nodeRole` and a known testnet/mainnet `networkId`; Blackbox
  requires `/api/graph-status` with `mode`, `node_reachable`, `dkg_url` and `sync_progress`.
  Anything else on 9200/9700 is reported as `UNKNOWN` instead of a green module.

## What's in 0.10.21

- **DKG installs a pinned testnet build.** LockTier now installs
  `@origintrail-official/dkg@10.1.0` from an embedded lockfile with `npm ci`, instead of npm's
  `latest` tag, which is the mainnet build. An existing LockTier-managed install with another version
  is stopped and upgraded.
- **The node no longer updates itself every five minutes.** The installer sets
  `autoUpdate.enabled=false` in `DKG_HOME\config.json`, so the version LockTier installed is the
  version that runs.
- The DKG status line also shows the node's network name when `/api/status` returns it.

## What's in 0.10.20

- **Transient reporter failures no longer discard indicators.** A timeout, missing CLI, offline
  node or unknown failure now marks the item `deferred` with an attempt count and a backoff time
  (5 minutes, doubling up to 6 hours); only an explicit schema or policy refusal is rejected.
- **The daily cap leaves the item queued.** Reaching the reporter's cap no longer consumes the
  indicator or records a rejection; it stays pending for the next day.
- The queue shows deferred items and their retry time, and `Send now` only retries those whose
  backoff has passed.

## What's in 0.10.19

- **Shared URLs no longer carry secrets.** A URL indicator is reduced to scheme, host, non-default
  port and path: userinfo, query strings and fragments are dropped, and loopback, private, `.local`
  and single-label hosts are rejected.
- **IP normalisation covers the special-purpose ranges.** `0.0.0.0/8`, CGNAT `100.64/10`,
  documentation, benchmarking, AS112/AMT anycast, multicast and reserved IPv4, plus IPv6
  translation, discard-only, `2001::/23`, documentation, 6to4, ULA, link-local and multicast.
  IPv4-mapped IPv6 is checked as IPv4.
- The README now shows the Overview page so the application is visible before the feature list.

## What's in 0.10.18

- **AI Analyst indicators are structured and evidence-checked.** The analyst result may now carry
  an `indicators` array; LockTier proposes only `role: malicious` entries whose value matches a remote
  endpoint it put in the evidence package. Prose, observations, evidence references and suggested
  actions are no longer scanned, so a benign domain in a comparison or a block recommendation cannot
  become a report.

## What's in 0.10.17

- **Threat sharing waits for you.** A queued indicator is no longer signed and sent on a one-minute
  timer. Each row now has **Share**, and **Send now** sends the reviewed queue; nothing is sent
  while sharing is off. The card and queue text say so instead of "waiting for review" over an
  automatic send.

## What's in 0.10.16

- **Broken punctuation is repaired.** An earlier encoding conversion had replaced `â€”`, `Â·`, `â€¦`
  and `Ã—` with the Unicode replacement character in the Privacy Shield and Agents pages, which the
  UI rendered as `?`. The adapter list now reads `Ethernet 2 â€” default route Â· DNS 127.0.0.1`,
  profile names and counters use `Â·` again, and the same repair restores arrows, box drawing and
  multiplication signs in the README and the Avalonia migration baseline.

## What's in 0.10.15

- **Browser secure DNS (DoH) is now detected.** Privacy Shield reads the Chrome and Edge
  `Preferences` files and the Firefox `prefs.js` files and warns when a browser resolves names
  through its own DoH provider instead of the LockTier resolver. The warning names the browser and
  profile, and says where to turn secure DNS off. Detection only; no browser setting is changed.
- The warning is honest about its limits: Windows system DoH is not read, because it applies to a
  public DNS server and an adapter pointed at 127.0.0.1 has no DoH template.

## What's in 0.10.14

- The Antigravity row in **Protected workspaces** shows its proper name and detects the running
  Antigravity process, so the detail switches from "start Antigravity" to the runtime hint.

## What's in 0.10.13

- **Antigravity now has an LockTier hook.** LockTier writes a PreToolUse entry into
  ~/.gemini/config/hooks.json that runs the Blackbox guard; a deny decision blocks the tool call,
  and every call is recorded as antigravity evidence. The Agents page lists Antigravity as a
  protected harness when the hook is installed.
- The user's existing hooks.json entries are merged, never replaced. Antigravity must be restarted
  after the hook is installed (it reads hooks at start).

## What's in 0.10.12

- **Antigravity is recognised as an agent executable** for ask-queue priority and agent lockdown. It
  has no hook integration, so it does not appear in the hook evidence or protected-harness list; the
  Agents page says so explicitly.
- The stale-activity hint now explains that an agent keeps the hook it loaded at start, so it has to
  be restarted after an LockTier update before it reports again.

## What's in 0.10.11

- **Shield decisions survive application updates.** An allow or block is matched by a path family
  that ignores version and hash folders (GoogleUpdater\157.0.8089.0\updater.exe,
  Codex\bin\<hash>\codex.exe, WindowsApps package folders). The updated executable inherits the
  decision instead of asking again, and an inherited block creates its outbound rule for the new
  path.

## What's in 0.10.10

- **Stalled agent activity is visible.** The Overview activity card shows how old the newest
  recorded event is, and the line turns amber after 15 minutes with a pointer to the dashboard or
  the agent hooks. A dashboard that answers its API but receives no events no longer looks like a
  frozen page.

## What's in 0.10.9

- **HaGeZi list is pinned.** The source URL names a commit instead of @latest, and the updater
  verifies its SHA-256 before rebuilding the ruleset; a mismatch keeps the previous rules.
- **Single-label entries are rejected.** A list line without a dot can no longer block an entire
  TLD such as com; invalid lines are skipped like other malformed input.

## What's in 0.10.8

- **Disk writes stay small on an idle desktop.** History persists only connections that survived a
  refresh, every two minutes instead of every two seconds; only new or changed flows are written;
  ephemeral local ports collapse into one row per remote; throughput is batched every five minutes;
  blocked-query history is buffered in RAM for 30 seconds; and retention plus the full last-seen
  refresh run every six hours.
- **Measured:** the service wrote about 1.2 MB/s before and about **1.2 KB/s** after, with the
  desktop closed (roughly 0.1 GB/day instead of more than 100 GB/day).
- The installer waits for a pending service stop and retries the image copy, so replacing the
  protected service image no longer fails with exit code 7.

## What's in 0.10.7

- **The service image is protected.** It is installed under `%ProgramFiles%\LockTier\Service` with a
  SYSTEM/Administrators-only ACL, the copy is hash-checked, and an older install that still points at
  the user profile is repaired on the next start. A medium-integrity process can no longer replace
  the LocalSystem binary.
- **ProgramData is no longer plantable.** `%ProgramData%\LockTier` is created SYSTEM/Administrators
  only, inheritance is removed, junctions are refused, settings are written through a random temp
  file, and the legacy migration refuses a junction.
- **DNS restore trusts only the machine snapshot.** Restore and the SYSTEM failsafe reject a
  reparse point or a file not owned by SYSTEM/Administrators, accept only parsed IP addresses, and
  fall back to DHCP when the snapshot cannot cover an adapter.
- **Upstream DNS replies are validated.** A reply whose transaction id or question does not match
  the query is dropped and the next upstream is tried.
- **Inbound allow rules are rejected on the local pipe**, even for the allowed user.
- Smaller items: a 2 MB cap on the community feed, an accurate lockdown hint (exact files, not
  renamed copies), and an `https://` URL in the integration documentation.

## What's in 0.10.6

- **One DNS entry is no longer a single point of failure.** Pointing an adapter at the Privacy Shield
  resolver keeps the adapter's previous DNS servers behind `127.0.0.1` as a fallback. If the resolver
  stops or stops answering, Windows fails over and names keep resolving; filtering is bypassed until
  the resolver is back, and the Adapter DNS card says so.
- Only a family with a real fallback is changed, so the helper never writes a single-server adapter.
- The Adapter DNS warning now distinguishes a dead network from a silent filtering bypass.
- The service failsafe from 0.10.5 still restores the saved DNS on disable, stop or a failed start.

## What's in 0.10.5

- **Blocked query history is grouped by application.** Each app is one expandable row with its block
  and domain counts; opening it lists every blocked domain with category, count, last time and the same
  Allow/Block actions. The list scrolls inside its card.
- **A stopped resolver can no longer leave an adapter without DNS.** On disable, service stop or a
  failed resolver start, the service restores the saved adapter DNS itself (no UAC prompt), and falls
  back to DHCP when no snapshot exists. The UI also warns and alerts while any adapter still points at
  127.0.0.1 but the resolver is not running, and the adapter list is refreshed from real DNS state.
- **Incident:** the LAN outage came from disabling Privacy Shield while Ethernet DNS stayed at
  127.0.0.1; Ethernet was restored to DHCP and the new warning covers that case.

## What's in 0.10.4

- **Privacy Shield live list is grouped and bounded.** Blocked queries fold into one row per
  domain and app with a count, the top six are shown by default, **Show all** opens up to 40, and the
  lists scroll inside the card instead of growing the page. Blocked history is capped at 250 rows.
- **Adapter DNS sits above the lists.** The explicit UAC helper is its own card directly under the
  resolver statistics, so it no longer ends up below the blocking lists.
- **Power usage traced to the Blackbox dashboard.** A long-running dashboard process was busy-looping
  at about 200% CPU; restarting it returned to idle (LockTier's service stayed near 0% at idle).
  Known limitation: Codex CLI on Windows reports hook failures and never executes them, so Codex
  tool calls are not audited until that is fixed upstream.

## What's in 0.10.3

- **Agent tool fetches are attributed to the agent.** Agents fetch through tools (curl, git, nslookup),
  so the DNS query belongs to the tool child, not the agent process. LockTier now walks the parent chain
  (up to six levels) once per process and remembers the nearest agent ancestor, so a malware-list
  domain fetched that way is still a truthful 
etched-by-tool sighting.
- **Verified live.** With the adapter pointed at the resolver, a malware-list domain fetched by an agent
  tool produced a candidate, was submitted by the desktop, and the DKG accepted it: the report is in
  the community's shared memory (ioc:domain:win.down.55kantu.com, stage 
eported Â· monitor).

## What's in 0.10.2

- **Corrected the threat-sharing note.** 0.10.1 added a theme-coloured note under the sharing
  description, but its wording overstated the effect: it implied every report strengthens the graph and
  that LockTier itself detects better because of it. The note now says what actually happens - reports are
  community sightings, independent nodes can corroborate them, Blackbox can flag them and curators can
  promote strong evidence into the verified blocking tier - and states that LockTier's own firewall and DNS
  filtering still decide only from local lists and rules.

## What's in 0.10.1

- **Threat sharing now explains why it helps.** A theme-coloured note was added under the sharing
  description (its wording was corrected in 0.10.2).

## What's in 0.10.0

- **LockTier can propose indicators to the Blackbox community graph, but only honest ones.** With
  threat sharing on, the Agents page now shows a preview list of indicators LockTier actually observed:
  malware-list domains that an **agent process** fetched, and high-confidence AI Analyst IOCs. Each
  candidate carries the exact evidence that qualifies it and can be dismissed before it is sent.
- **Ads, tracking and telemetry are never proposed.** Blackbox's schema has no ad or spam category,
  and mass-reporting them would be noise. The Privacy Shield catalog now has a dedicated malware-only
  source - URLhaus malicious domains via malware-filter (MIT, updated every 12 hours) - so a malware
  label is real. OISD is labelled as ads/tracking only, and a malware source upgrades the category of
  a domain already listed by another source.
- **Nothing is sent by the service.** The service attributes the DNS query, keeps the durable queue
  and records outcomes. Submission runs the Blackbox reporter (`blackbox report --type ioc`) in the
  signed-in user's own session, because that profile holds the reporter key, DKG identity and the
  reporter-terms consent. Blackbox enforces consent, cooldown, the 100/day cap and its high severity
  floor; LockTier shows the exact outcome per indicator.
- **Off means off.** With sharing off the queue only exists as a preview and a submission attempt is
  refused with the CLI's own message. Enabling sharing sends queued indicators automatically (at most
  once a minute), and the Agents page keeps the last outcomes visible.

## What's in 0.9.0

- **System-wide throughput now has real history.** The Overview range picker offers **5m, 1h, 12h,
  24h, 7d and 30d**. The 5-minute view remains the live 1-second measurement in the desktop process;
  every longer range is read from the LockTier service, which samples the same interface counters and
  stores one row per minute in the local SQLite history.
- **Honest rates and honest gaps.** A bucket is drawn as bytes divided by the seconds actually
  observed in it, and a minute without a measurement stays a gap instead of an invented idle line.
  History starts when the service first runs and follows the existing 30-day retention (about a few
  MB of rows per month).
- **Clear failures.** Without the service the chart says that history is unavailable and why,
  instead of drawing nothing under a working label. An open historical range refreshes itself every
  30 seconds; the live counters keep updating while a longer range is selected.

## What's in 0.8.1

A post-reboot fix release for the 0.8.0 installation. Everything below was reproduced on a machine
where LockTier started from its login entry and corrected there.

- **The tray icon is actually registered.** A `TrayIcon` created in code stays detached until it is
  part of the application's `TrayIcons` collection, and a detached icon is never sent to the shell:
  LockTier reported that it runs in the background but nothing appeared next to the clock. The icon is
  now attached after the window shows and is detached on exit. A shell failure is written to
  `%LOCALAPPDATA%\LockTier\tray-error.log`, and close-to-tray is disabled instead of stranding the app.
- **Module consoles stay hidden.** When the Blackbox installer starts the DKG node and dashboard
  from its own login tasks, their `node.exe` console used to stay open because the existing hider
  only followed descendants of the desktop process. The new module hider matches the LockTier and
  Blackbox module command lines (including `%LOCALAPPDATA%\hermes\blackbox`) and hides their
  top-level window; an unrelated user Node.js window is never touched.
- **Core protection comes up first.** The 43 MB Privacy Shield ruleset is loaded on a background
  task instead of the service constructor, so the service pipe, the firewall consent and the monitor
  are available while the optional DKG/Blackbox modules are still loading. Measured cold start on
  the installed service: process running in 0.5 s and the resolver answering in 3.9 s.
- **The resolver no longer grows the service.** The compiled DNS policy (about 190 MB of managed
  objects for 300,000 domains) is built once and reused until the settings or the ruleset change; a
  status poll no longer rebuilds it. The ruleset is streamed from disk instead of read into a 43 MB
  string, and the large object heap is compacted once after the startup load. The service now idles
  at 230-285 MB working set instead of 500-900 MB with spikes toward 1.6 GB.
- **Memory attribution.** The DKG and Blackbox `node.exe` workers are separate processes
  (`%LOCALAPPDATA%\hermes\...` and `%LOCALAPPDATA%\LockTier\modules\dkg\...`); their several hundred MB
  is not part of the LockTier service footprint.
- **Task Manager grouping is an OS limit.** Task Manager groups by executable, so `LockTier.Service.exe`
  and the module `node.exe` workers cannot be folded into the `LockTier.Desktop.exe` group, and LockTier
  cannot change that grouping.

**Known gaps in 0.8.1** are the same as for 0.8.0: no ETW telemetry yet, TCP-only traffic totals, no
reputation feed, and LockTier reports only its own firewall rules.

## What's in 0.8.0

- **LockTier is now positioned as free, open-source network and AI-agent security.** The app title,
  header, footer and installer/shortcut descriptions use the new product description.
- **AI Analyst works with the OpenChamber/OpenCode installation you already have.** A built-in
  `opencode://local` provider starts the local OpenCode CLI in headless plan mode, so no Ollama, LM
  Studio, extra API key or separate local server is required. The default model is
  `opencode-go/deepseek-v4.1-flash`; OpenAI-compatible, OpenAI, Anthropic, DeepSeek and Z.ai providers
  remain available.
- **AI evidence v2.** The analyst now receives parent process and parent chain, Authenticode signer
  status and subject, product/version, sanitised command line, observed duration, well-known remote
  port names, local host/subnet/gateway context, LockTier-owned firewall rule status and an aggregated
  30-day local flow baseline. It no longer reports baseline truncation or `ruleStatus Unknown`.
- **Copy and progress in AI Analyst.** Copy result and Copy all export every field as text. An
  indeterminate progress bar, elapsed seconds and Cancel are shown while the agent is working; the
  result panel returns to the top when a new finding arrives.
- **Settings notifications and window privacy.** Notifications, the tray icon and background console
  window hiding are separate switches. LockTier can hide Node, PowerShell, Python, cmd, DKG, OpenCode
  and conhost windows that belong to processes it launched, without touching the user's own windows.
- **LockTier Shield usability.** Remembered Shield decisions now support Block and Unblock from a button
  or the right-click menu. Pending rows show the remote `IP:port`, the trigger explanation and a
  clear "not a malware verdict" note; Microsoft-signed processes are filtered with a visible count.
- **Durable Shield ask queue.** A pending application stays listed after its connection ends until
  the user chooses Allow, Block or Dismiss, and every pending application remains visible. Dismiss
  hides it until the application opens a new connection. The alert banner and each row expose
  Allow/Block/Dismiss.
- **Alerts that lead somewhere.** A Shield alert navigates to Firewall, highlights the exact
  application and scrolls to it. Alerts are kept in the bell history even when notifications are off.
- **Window and lifecycle polish.** Native resize cursors, drag resize, Win+arrow snap, edge snap,
  double-click maximize/restore, working caption buttons, a 900Ã—600 minimum, responsive status/Firewall
  layouts, close-to-tray, start-minimized and clean `ShutdownRequested` handling.
- **DKG startup and evidence.** When the local DKG node is installed, LockTier starts it on launch if it
  is not already answering, verifies the supervisor/worker and `/api/status`, and never starts it in
  Standard mode.
- **Branding and rendering.** The high-resolution lockup uses high-quality interpolation and the
  exact 3:1 aspect ratio, with layout rounding enabled for a crisp header.
- **Privacy Shield is live and actionable.** Blocked DNS queries are attributed to the requesting
  application through the Windows UDP/TCP owner tables and shown in a 2-second list with app
  name/path, category and time. Each row offers **Allow** and **Block**: Allow adds a custom
  allowlist entry and turns the row into Block, Block reverses it. The catalog has five
  licence-labelled sources â€” HaGeZi Multi PRO and OISD Big (GPL-3.0), WindowsSpyBlocker (MIT), and
  The Block List Project Ads/Tracking (Unlicense) â€” downloaded from upstream at runtime, never
  bundled.
- **Privacy Shield survives upgrades and explains zero statistics.** Installed-service settings and
  compiled rules live in `%ProgramData%\LockTier\` with a one-time copy from the old service profile;
  the blocked-query history stays in the service profile. When the resolver runs but no adapter
  points at `127.0.0.1`, the statistics panel says so and points to the UAC helper; the adapter row
  shows `127.0.0.1 Â· Privacy Shield`, including after an app restart.
- **Connections grouped by application with real traffic totals.** The page opens grouped and shows
  cumulative TCP megabytes sent/received plus the realtime rate from the latest poll
  (`now â†‘ â€¦ Â· â†“ â€¦` or `now idle`). Sort by total, sent, received, sockets or name in either
  direction from the action toolbar. Expanded groups and their rows survive the one-second refresh;
  UDP-only apps say `traffic not measured`.
- **Agent sessions now include OpenCode/OpenChamber.** The Agents and Agent Stats session cards read
  Claude Code, Codex and OpenCode/OpenChamber metadata (read-only). A session shows **live** when its
  host process runs or its data changed in the last five minutes, so the active OpenCode session no
  longer appears as historical; raw session ids stay hashed.
- **Threat sharing is visible on the Agents page.** A card mirrors the Blackbox dashboard state
  (`off Â· opt in` or `on Â· signed, redacted`) and offers **Enable/Disable threat sharing** with a
  confirmation when enabling. It reads and writes the dashboard's signed, redacted `report` setting;
  prompts, commands, file paths, credentials, model content and raw session ids are never sent.
- **Buttons follow the active theme.** The Fluent grey default is replaced by LockTier palette
  surfaces, themed borders, accent hover/press and disabled states, with an accent primary style
  for Apply/Analyze/Export/Configure/Shield. All four themes use the same styles.
- **Installer profiles: Complete versus Partial.** The setup explains both before writing anything.
  **Complete** uses one UAC prompt to register and start the service, then enables LockTier Shield
  (`ask` policy), the Privacy Shield resolver (Balanced, five sources downloaded and compiled up to
  the 500,000-entry cap), notifications, tray icon, background-console hiding and start with
  Windows, and installs Blackbox, DKG and agent hooks. **Partial** stays administrator-free with
  every module opt-in. The applied profile is recorded in
  `%LOCALAPPDATA%\LockTier\install-profile.json`; a declined elevation produces a warning instead of
  silently claiming complete protection.

**Known gaps in 0.8.0:** ETW telemetry is not integrated yet, so SNI, TLS certificate subjects, DNS
query names, per-packet byte counts and TIME_WAIT ownership remain missing evidence. LockTier measures
per-application totals from Windows extended TCP statistics only (TCP, one-second poll; UDP is not
measured). There is no reputation/threat-intelligence feed, command lines are sanitised and
truncated, and LockTier reports only its own firewall rules rather than the effective Windows default
policy.

## What's in 0.7.6

- Connections rows and Overview live sockets now expose the same actions as Applications: **Block
  outbound**, **Block inbound**, **End task** and **Copy path**, as buttons above the table and in
  the row context menu. Every action confirms first.
- Agent Stats sessions gained **Copy session details** in the row menu, as in the WPF application.
- The Connections action menu covers both the flat and the grouped view.

## What's in 0.7.5

- Module health now samples every 5 seconds and keeps a fixed 30-check window. The strip always
  shows 30 slots: filled squares for recorded checks, outlined squares while the window fills.
  The summary reads `n/30 checks` with per-module uptime and the last check time.
- The DKG module Start action now falls back to a `dkg` command installed on PATH. A node installed
  outside the LockTier folder (for example `F:\AI-Storage\dkg`) can be started from the app instead of
  only from a terminal. DKG still never starts on its own.
- The module summary no longer reports the oldest sample as the last one.

## What's in 0.7.4

- New **Agent Stats** tab between Agents and Firewall. It collects every agent statistic that used
  to be buried in the Agents tab: session, API-call, tool-call, install, file-access and threat
  counters, a findings summary, the local Blackbox activity feed with filters and details, agent
  sessions, hook evidence and findings.
- The **Agents** tab is now only about state and control: modules, protection status, workspaces and
  hooks, health and the verified graph. No behaviour history remains there.

## What's in 0.7.3

- Agents page restores the **Module health** history from the WPF application: one small square per
  loopback health check, green when DKG or Blackbox answered, muted when the module was not running.
  A summary shows the sample count, how many checks saw each module and the last check time.
- The two module cards now carry a live health square next to the title (green connected, muted not
  connected) with the state on hover.

## What's in 0.7.2

- Agents page now uses a traffic light for every detected hook: **green** when the hook is connected
  or verified, **orange** when it is installed but still needs a test or host trust, **red** when the
  guard failed or is offline, grey when nothing is detected. Legend added above the list.
- **Test hook** now updates the badge, not only the text: a passing test turns the row green, a
  failing test turns it red, and the result survives status refreshes.
- Badges show the reason on hover.

## What's in 0.7.1

- Fixes the first live enforcement pass: INetFwRule rejects a port scope while the protocol is
  "any", so the property is now only written for TCP/UDP. A stale scope is repaired by rebuilding
  the LockTier-owned rule once.
- Read-back now compares remote addresses as network/prefix pairs, because Windows rewrites IPv4
  CIDR to address/mask notation. The 16-range agent lockdown scope applies and verifies.
- Verified end to end on Windows: block rule created and read back, test executable loses network,
  allow removes the rule and restores it.

## What's in 0.7.0

- **LockTier Shield.** A complete installation turns protection on during setup; a partial installation
  leaves it off until you enable it on the Firewall page. LockTier installs and starts its Windows
  service (one administrator approval), then enforces through Windows Firewall. The desktop app
  stays unprivileged.
- **Ask policy.** Every new outbound application is listed with its path, socket count and first-seen
  time until you choose **Block** or **Allow**. A block is an LockTier-owned rule; allow is recorded so
  the application is not asked again.
- **Agent network lockdown.** One switch blocks internet access for detected agent executables
  (OpenCode, Codex, Claude and similar) while keeping localhost reachable, so the local Blackbox
  guard keeps working.
- Disabling the shield removes every LockTier-owned rule and clears the decisions.
- Includes the 0.6.5 Overview layout and agent activity panel.

## What's in 0.6.5

- Overview puts **Agent activity** directly under the throughput chart, above **New connection events**
  and **Top applications**, as in the WPF application.
- The Overview agent panel matches the WPF layout: audit description, filters, activity counts and
  finding summaries, TIME/AGENT/EVENT/DETAILS/SECURITY/SEVERITY columns with threat colouring,
  a scrollable **Activity details** pane and copy actions.
- Includes the 0.6.4 event-selection fix.

## What's in 0.6.4

- Overview **New connection events** keeps the selected row and its details across live refreshes;
  the selected event is pinned in the visible list while it remains in the time window.
- Includes the 0.6.3 tab order and Overview Agent activity work.

## What's in 0.6.3

- Navigation order matches the WPF application: Overview, Connections, Applications, Events,
  Agents, Firewall, Security, Privacy Shield, AI Analyst, Support, Settings.
- Overview restores the WPF **Agent activity** panel with filters, security outcomes, details and
  copy actions.
- Includes the 0.6.2 theme parity work.

## What's in 0.6.2

- Avalonia palettes now use the exact WPF Dark, Light, Dark Midnight and Light Warm values.
- Navigation and data-row selection use the WPF nav-selected/accent-soft colours instead of Fluent blue.
- Chart upload/download colours and primary buttons follow the WPF accent tokens.
- Includes the 0.6.1 footer, GitHub/Donate, theme selector and status badges.

## What's in 0.6.1

- Restored the sidebar product footer: LockTier icon, version, description, GitHub and â™¥ Donate.
- Added the top-bar theme selector and status-bar mode/firewall badges.
- Includes the 0.6.0 Avalonia cutover.

## What's in 0.6.0

- **Avalonia is now the primary Windows UI.** The installer ships `LockTier.Desktop.exe` from
  `LockTier.Desktop.Avalonia.Windows`; the WPF application remains in source as a fallback.
- All eleven pages are ported: Overview, Connections, Applications, Events, Firewall, Privacy Shield,
  Security, Agents, AI Analyst, Support and Settings.
- Live throughput chart, full socket filters and grouping, session first-observed events, top
  applications, native verified threat graph, selectable threat details, protected workspaces and
  agent module cards.
- Four real palettes (Dark, Light, Dark Midnight, Light Warm), custom LockTier title bar, tray icon,
  single-instance handling and 1080Ã—720 shell fit.
- Ported context menus for applications, connections, overview sockets and agent evidence.
- Installer, MSIX and release scripts now publish the Avalonia host as `LockTier.Desktop.exe`.
- Includes the 0.5.3 verified threat graph and Privacy Shield source-fit work.
