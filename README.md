# LockTier Agent Shield

**Local-first, privacy-first 13-layer endpoint & AI-agent security suite (no analytics telemetry; optional cloud sharing & Edge Judge OFF by default) for Windows, Linux, macOS, and Headless CLI — published under [`OpenDKG/LockTier`](https://github.com/OpenDKG/LockTier) (created by [`a-51-50`](https://github.com/a-51-50)).**

> *Note: **LockTier Agent Shield** ([`OpenDKG/LockTier`](https://github.com/OpenDKG/LockTier), created by [`a-51-50`](https://github.com/a-51-50)) is an independent open-source security project — not affiliated with `pry0cc/locktier` or `locktier.co`.*

[Download Latest Release + SHA256SUMS](https://github.com/OpenDKG/LockTier/releases/latest)
· [2-Page SME & Bank Trust Pack](docs/TRUST_PACK.md)
· [Capability & Boundary Matrix](docs/CAPABILITY_MATRIX.md)
· [CLI & AI Gateway Guide](docs/CLI_AND_GATEWAY.md)
· [Security Audit](docs/AUDIT.md)
· [AI DevSecOps](https://opendkg.org/locktier/enterprise)
· [Web3 Shield](https://opendkg.org/locktier/web3)
· [Setup Guides](https://opendkg.org/locktier/guides/)
· [Integrations (DKG / Blackbox)](docs/INTEGRATIONS.md)
· [Project Website](https://opendkg.org/locktier/)
· [Privacy Policy](PRIVACY.md)
· [GPL-3.0-or-later](LICENSE)

---

## What LockTier Protects

- **AI Coding Agents & Harnesses** — **100% Python-free** real-time hooks and policy enforcement for all 11 harnesses: Claude Code, Cursor, Codex, OpenCode/OpenChamber, Windsurf, Copilot, Gemini CLI, Cline, Antigravity, ZCode, and DeepSeek.
- **MCP Servers & Tool Calls (`mcp-wrap`)** — fail-closed stdio wrapper with SHA-256 Schema Pinning (blocks tool rug pulls & schema drift), prompt-smuggling & tool-poisoning detection, and ECDSA-signed action receipts.
- **LLM Traffic & Secrets (2-Way DLP AI Gateway)** — local reverse proxy that blocks or redacts API keys, private keys, PII, and `.env` leaks across requests, multi-vendor SSE streams, and responses.
- **Agent Secret Vault (Layer 11)** — encrypted local vault (`lt_vault_<alias>`) so AI agents never see raw API keys or credentials; swapped only at the outbound HTTPS boundary and scrubbed on echo.
- **Multi-Rail Agentic Payments Guard (`x402` · `ERC-8183` Escrow · `Stripe MPP`, Non-Custodial)** — spend velocity caps, loop breakers, `ERC-8183` escrow evaluator/hook/expiry inspection, `Stripe MPP` session spend caps, and EVM calldata inspection blocking unlimited ERC-20 `approve`/`permit`, `setApprovalForAll`, and blind signing — without ever holding private keys.
- **OS Outbound Firewall** — per-app TCP/UDP visibility, offline GEO country attribution, and native OS firewall rules (`WFP` on Windows, `nftables`/eBPF on Linux, `pf` on macOS).
- **DNS Privacy & Ad/Tracker Blocking** — local DNS-over-HTTPS (`DoH`) filtering that blocks ads, trackers, phishing, and malware domains while automatically deferring to active VPN tunnels.
- **Offline Threat Intelligence (LockTier Guard)** — ECDSA-signed `~368 KB` Bloom filter (`307,800+` IOCs) and 17 signed Runtime Shields with `~0.01 ms` local lookups and full Strict Offline mode.
- **Anti-Ransomware & Webshell / AOF Defense** — mass-rename & canary detection with Block-mode Windows Restart Manager process-tree termination & ransom-note quarantine (complements Defender CFA), shadow-copy/LOLBin command deobfuscation, and ARTEX/AOF web-server → child-shell blocking.
- **Downloads & Safe Quarantine** — real-time SHA-256 checks on new downloads and Temp/Downloads binaries with reversible `.quar` isolation.
- **Repositories, Configs & Extensions (`scan-org`, `scan-mcp`, `scan-extensions`, `scan-secrets`)** — zero-privilege audits for leaked secrets, AI-config attacks (`LT-AI-001..008`), Shadow MCP, 12 browsers, and VS Code / Cursor / Windsurf extensions.
- **Clipboard, Hybrid ClickFix / FileFix & Crypto-Clippers (Layer 10)** — stops fake-CAPTCHA ClickFix/FileFix command lures (with narrow grey-zone Neural AI verification for obfuscated payloads and 0% benign false positives), silent wallet-address swaps, and accidentally copied tokens.
- **OS Security Posture & Persistence (Layer 12 + Self-Defense)** — interactive OS hardening checks with safe 1-click fixes/rollback, startup & `hosts` tamper monitoring, and service auto-recovery.
- **LockTier Neural Behavioral AI & Native Pre-Execution Agent Guard (Layer 13)** — **100% local by default**: open-source Rust ONNX sidecar (`locktier-neurald`, ~2–3 ms local CPU, ~59 MB RAM, `$0` tokens) scores **5 live surfaces** (`mcp_agent_tool` across all 11 Python-free AI harnesses, MCP-response `gateway_dlp`, `clipboard_event`, `process_spawn`, and `network_flow`). The optional stateless Edge Neural Judge (`guard.opendkg.org/v1/neural/judge`) is **OFF by default** (`EdgeJudgeEnabled = false`); when explicitly opted in, suspicious sequences (`>= 0.35`) verify via anonymous numeric embeddings (no raw text, paths, PII, or server storage; silenced in Strict Offline). Includes ECDSA P-256 signed packages, user-confirmed Safe Quarantine, opt-in zero-PII Pattern Sharing (OFF by default), and Enterprise MDM (`ForceNeuralGuardOn` + `SuppressUserPrompts`) + OCSF v1.1 / CEF SIEM support. See [docs/NEURAL_MODEL_LICENSE.md](docs/NEURAL_MODEL_LICENSE.md).

---

## How LockTier Compares

![How LockTier Compares — 13-Layer Local-First Endpoint & AI Agent Defense](docs/assets/locktier-comparison.svg)

> **Designed to complement — not replace — Windows Defender or existing kernel EDR.** Because LockTier runs locally with no analytics telemetry, all optional sharing & Edge Judge features OFF by default, and Strict Offline air-gapping, endpoint processing stays on-device (typically out of cloud sub-processor scope, subject to customer legal review). See the **[2-Page Trust & Security Pack](docs/TRUST_PACK.md)**.

---

## Quick Start (Zero-Privilege CLI Scanner & Desktop App)

### 1. Zero-Privilege CLI Scanner & AI Security Gateway (`Windows`, `Linux`, `macOS`)

Download the single-file `locktier` binary for your platform from [GitHub Releases](https://github.com/OpenDKG/LockTier/releases/latest) and verify its checksum against `SHA256SUMS.txt` (or verify its GitHub SLSA build provenance attestation with `gh attestation verify <file> --owner OpenDKG`). No admin/root privileges, no background daemon, and no account required:

```bash
# Full 10-second AI & MCP Risk Check (LT-AI-001..008: hooks, settings.local.json secrets, MemoryTrap, rotsquatting, Git RCE/bare repos, devcontainer.json, GhostAction workflows, CDP 9222, 0.0.0.0 Vite/Ollama & IDE extensions; 0 bytes uploaded)
locktier scan-org . --local-audit --format md

# Fail-closed stdio MCP wrapper with SHA-256 Schema Pinning, PreToolUse guard & ECDSA-signed action receipts (Zero EDR Conflict)
locktier mcp-wrap --server my-mcp -- npx -y @modelcontextprotocol/server-filesystem .
locktier mcp-wrap --verify-receipts

# Audit local AI/MCP configs for hidden Unicode prompt smuggling, tool poisoning, and malicious packages
locktier scan-mcp

# Audit installed Browser (12 browsers) & IDE (VS Code, Cursor, Windsurf) extensions
locktier scan-extensions

# Audit any local repo/folder for leaked API keys, private keys, or .env tokens (CI exit code 2)
locktier scan-secrets .

# Anonymous HIBP k-anonymity password/token breach check (sends ONLY 5-char SHA-1 prefix)
locktier breach-check

# Layer 10: Inspect clipboard for ClickFix lures, crypto-clipper swaps, or exposed secrets
locktier clipboard-check

# Layer 11: Store an API key in the encrypted Agent Secret Vault (agent holds only `lt_vault_openai`)
locktier vault set openai --host api.openai.com

# Layer 12: Cross-platform OS security posture score & safe 1-click hardening (with rollback)
locktier harden

# Layer 13: LockTier Neural Behavioral AI (local ONNX sidecar status, ECDSA bundle verification & sync)
locktier neural status --json
locktier neural verify

# Unified 1-shot workstation health, threat, MCP, extension & OS posture scan
locktier total-scan --json

# Run LockTier as a local AI Security Gateway reverse proxy in front of Azure OpenAI / OpenAI / Anthropic
locktier gateway --upstream https://<your-resource>.openai.azure.com --listen http://127.0.0.1:8787/ --mode block --redact
```

### 2. Cross-Platform Desktop App (`Windows`, `Linux`, `macOS`)

Download the verified installer or portable archive directly from **[GitHub Releases](https://github.com/OpenDKG/LockTier/releases/latest)** and verify with `SHA256SUMS.txt`. All desktop builds include the Avalonia UI with **32 theme-aware vector icons**, top-bar **`Total Scan`** (4 tabs, red `CRITICAL` triage), **direct click-to-finding critical alerts**, local DNS/DoH Privacy Shield, **307,800+** TUF ECDSA-signed LockTier Guard (`guard.opendkg.org`) Bloom & **17** signed Runtime Shields, **Layer 13 LockTier Neural AI (`locktier-neurald` + ONNX Runtime)**, OWASP MCP 10/10 + Shadow MCP guard, 12-browser & IDE extension guard, Local 2-Way DLP, offline `GEO` country-flag attribution, and **3×2 6-card Mini Mode** — with **zero heavy local servers** (**Full Install** includes the lightweight Blackbox & OriginTrail DKG thin-relays alongside LockTier's primary Native Neural Agent Guard; **Partial/Slim** omit them and heavy local DKG/Blackbox nodes are never installed by default):

- **Windows x64:** `LockTier-Setup.exe` (auto-sizing theme-aware installer with **4 profiles: `Full`, `Partial`, `Slim`, `Custom`** + dedicated **`Enterprise`** tab, custom install folder picker, bundled `locktier.exe` CLI, and silent MDM mode) or portable `.zip` — native Windows Filtering Platform (WFP) firewall + background service + `locktier-neurald`. *(Windows binaries are currently unsigned `NotSigned` — verify against `SHA256SUMS.txt` and GitHub SLSA provenance; EV Authenticode signing is on the roadmap.)*
- **Linux (Ubuntu 24.04 amd64):** `locktier-firewall_<version>_amd64.deb` — native `nftables`/eBPF firewall + desktop UI + `locktier-neurald`.
- **macOS (Apple Silicon `arm64` & Intel `x64`):** `LockTier-macOS-*.zip` — native `pf` / Network Extension firewall + desktop UI + `locktier-neurald` (ad hoc-signed app archive; Network Extension has separate activation requirements).

<details>
<summary>Optional SHA-256 verified install scripts (PowerShell / Bash)</summary>

If you prefer an automated script installer (inspect the script source before running; both verify `SHA256SUMS.txt`):

**Desktop App — Windows x64 (PowerShell):**
```powershell
& ([scriptblock]::Create((Invoke-RestMethod 'https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-from-github.ps1'))) -PublicRelease
```

**Desktop App — Ubuntu 24.04 & macOS (Bash):**
```bash
installer="$(curl -fsSL https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-from-github.sh)" && bash -c "$installer"
```

**Headless CLI — Windows x64 (PowerShell):** (add `-Profile ai-only` for zero-EDR-conflict AI DevSecOps install)
```powershell
& ([scriptblock]::Create((Invoke-RestMethod 'https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-cli.ps1')))
```

**Headless CLI — Linux x64 & macOS (Bash):** (add `-s -- --profile ai-only` for zero-EDR-conflict install)
```bash
curl -fsSL https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-cli.sh | bash
```

</details>

LockTier works **100% standalone** without an account, cloud backend, or third-party integrations. Optional OriginTrail DKG, Umanitek Agent Blackbox, and LockTier Guard Observatory integrations are documented separately in **[docs/INTEGRATIONS.md](docs/INTEGRATIONS.md)**.

> **Development build - use at your own risk.** LockTier is under active development and may contain
> defects, incomplete features or regressions. Firewall changes can interrupt connectivity, DNS
> changes can break name resolution, and agent hooks can block tools or files. Do not rely on it as
> your only security control. Where possible, test firewall and DNS changes in a VM, keep backups
> and keep a recovery path.

## Project Leadership & Founding Team

**LockTier** is an independent, open-source network and AI-agent security project developed by its
founding team.

**Founder & Original Creator**

[@a-51-50](https://github.com/a-51-50)

Original project creator, initiator and developer of the initial Windows implementation.

**Co-Founders & Core Maintainers**

[@dreddster](https://github.com/dreddster)

[@brxtrac](https://github.com/brxtrac)

Members of LockTier's founding development team, contributing to its long-term technical direction,
cross-platform development and maintenance. The team is expanding LockTier across Windows, Linux and
macOS; platform-specific responsibilities and actual implementations are documented separately as
development progresses.

**Special Thanks**

- [@hottogo](https://github.com/hottogo) — Community contributor & issue reporting
- [@Klarame](https://github.com/Klarame) — Community contributor & Windows Codex PowerShell hook reporting ([#2](https://github.com/OpenDKG/LockTier/issues/2))

**Public source, contributions and downloads:** [OpenDKG/LockTier](https://github.com/OpenDKG/LockTier)

**Affiliation:** [OpenDKG](https://github.com/OpenDKG)

Project leadership titles do not automatically transfer repository or intellectual-property
ownership.

See [AUTHORS.md](AUTHORS.md) and [Repository Stewardship](docs/REPOSITORY_STEWARDSHIP.md) for
additional information.

> These public credits do not replace any applicable signed founder or contributor agreements.
![LockTier Dashboard in LockTier Glass Dark: live sockets, system-wide throughput and local-only counters](docs/assets/screenshots/locktier-glass-dark-full.png)

LockTier is a local-first, cross-platform network monitor, firewall policy manager, and AI coding-agent
security suite (**Windows, Linux, macOS & Headless CLI**). It shows which applications use the network,
which endpoints they talk to, and what happened over time, while protecting AI coding agents (Claude Code,
Cursor, Codex, OpenCode, Windsurf, Copilot, Gemini CLI, DeepSeek) with zero cloud telemetry. It manages
only its own rules in the built-in OS firewall; the OS remains the enforcement authority. Core functions
need no account, no cloud backend, no Python/Node runtime, and no heavy local servers; LockTier has no
advertising or analytics telemetry. **Full Install** includes the lightweight **Blackbox** and
**OriginTrail DKG** thin-relays (working alongside LockTier's primary Native Neural Pre-Execution Guard
with zero heavy local servers, toggleable anytime in *Agent Dashboard*), while **Partial / Slim**
profiles omit them and heavy local DKG/Blackbox nodes are never installed by default.

LockTier brings together **13 integrated protection layers** across **Windows, macOS (Apple Silicon & Intel), and Linux** (Desktop App + Headless CLI & AI Security Gateway) — working cleanly alongside built-in OS security (such as Windows Defender or existing EDR/VPNs via `--profile ai-only`) with zero telemetry and zero heavy local servers required in **Slim / Simple Mode**:

- **OS-Level Outbound Firewall Shield** — real-time visibility for TCP/UDP IPv4/IPv6 sockets and applications, enforcing LockTier-owned firewall rules (`WFP`, `nftables`/`eBPF`, `pf`) with automatic outbound blocking for verified critical threats in **Block** mode.
- **Privacy Shield (Local DNS Blocker + DoH)** — blocks ads, trackers, telemetry, and malicious domains locally over IPv4 (`127.0.0.1:53`) & IPv6 (`::1:53`) before connections open, encrypts DNS via DNS-over-HTTPS (`1.1.1.1` / `9.9.9.9` or system DNS), and **automatically defers to 11 active VPN clients** (Cloudflare WARP, NordLayer, Cisco AnyConnect, Palo Alto GlobalProtect, FortiClient, Zscaler, Proton VPN, Mullvad, WireGuard, OpenVPN, Tailscale) so your VPN's DNS routing is never hijacked.
- **LockTier Guard Cloud Intelligence (Thin Relay — `https://guard.opendkg.org`)** — read-only sync of a compact `~368 KB` SHA-256 & ECDSA-verified Bloom filter (**`307,800+`** open-license indicators) plus **17 embedded ECDSA P-256 signed Runtime Shields** so 99.9% of clean lookups resolve locally in `~0.01 ms` — with **zero persistent device/node ID**, **zero auto-uploads by default** (community sharing is strictly opt-in), and full **Strict Offline Mode** (`LOCKTIER_OFFLINE=1` or `"offlineMode": true`).
- **Local Data Protection (2-Way DLP, Secret Guard & `LT-AI-001..008` Organization Scanner)** — detects leaked API keys, PEM private keys, Luhn/IBAN/SSN/GDPR PII, and cloud/AI tokens in local MCP configs, `.claude/settings.local.json`, command-line exfiltration attempts, custom org JSON regex packs (`NonBacktracking`, fail-closed), and full repo/workstation audits via **`locktier scan-org`** (`LT-AI-001`–`LT-AI-008`: multi-agent hooks, MemoryTrap `MEMORY.md`, Skill Rotsquatting, Chrome CDP `9222`, `0.0.0.0` Vite/Ollama/MCP ports, Git config RCE & nested bare repos, `.devcontainer/devcontainer.json` host execution, `.github/workflows/*.yml` GhostAction secret exfil, and IDE extensions) — plus anonymous HIBP `k-anonymity` password breach checks.
- **Headless CLI, AI Security Gateway (`locktier gateway`), Fail-Closed MCP Wrapper (`locktier mcp-wrap`) & Non-Custodial Payment / `x402` Guard** — single-file cross-platform CLI (`Windows`, `Linux`, `macOS`) with `--profile ai-only` (**Zero EDR Conflict**): HTTP reverse proxy with strict **Anti-DNS-Rebinding**, 2-Way DLP (`--redact`), **Vault Rehydration Boundary** (never injects secrets into `tool_use`/URL/Markdown contexts), **Non-Custodial Agent Payment & `x402` Guard** (blocks unlimited ERC-20 `approve`/`permit`, `setApprovalForAll`, blind signing, `HTTP 402` loop drains, and unknown assets — with zero private-key custody), plus user-space stdio **`locktier mcp-wrap`** with **SHA-256 Schema Pinning** (blocks MCP rug pulls), deterministic `PreToolUse` exfil/OAuth guards, and **ECDSA P-256 hash-chained Signed Action Receipts**.
- **Anti-Ransomware Shield, Command-Line Deobfuscator & ARTEX/AOF Webshell Guard** — watches `Documents` & `Desktop` for 48+ known ransomware extensions, ransom note drops, and rapid mass-rename bursts (actively terminating non-allowlisted user-mode encryptor process trees via Windows Restart Manager and quarantining ransom notes in **Block** mode while complementing Defender CFA); monitors high-risk binaries (`vssadmin`, `wbadmin`, `wmic`, `bcdedit`, `powershell`, `mshta`, `certutil`, `curl`, `wget`) for shadow-copy deletion, ClickFix, and credential exfiltration; and blocks web/CMS server parents (`w3wp`, `nginx`, `httpd`, `apache2`, `caddy`, `php-fpm`, `tomcat`, `uvicorn`, `gunicorn`) from spawning interactive shells or chained AOF webshell recon while keeping developer workflows unblocked.
- **Real-Time Downloads Watcher & Safe Quarantine Vault** — checks newly downloaded executables/scripts and Temp/Downloads outbound binaries via SHA-256; isolates confirmed threats into `.quar` (never auto-deleted) with one-click **Restore & Trust** (`SHA-256` local allowlist) and **Revoke**.
- **Standalone Offline AI Agent, MCP & Browser/IDE Extension Guard** — scans local MCP configs (Claude Desktop, Cursor, Windsurf, VS Code, Antigravity) for Hidden Unicode prompt smuggling (`U+E0000–E007F`, BiDi overrides), tool poisoning, silent `SHA-256` rug-pull tampering, and malicious `npx`/`uvx`/`pip` packages, plus scans installed browser extensions (**Chrome, Edge, Brave, Vivaldi, Opera / Opera GX, Chromium, Arc, Firefox, LibreWolf, Waterfox, Zen**) and IDE extensions (**VS Code, Cursor, Windsurf**) — with optional **OriginTrail DKG v10 (WM/SWM)** and **Umanitek Blackbox** integration.
- **Persistence, `hosts` File & Self-Defense (Tamper Protection)** — monitors startup persistence entries, system `hosts` file `SHA-256` baselines, and OS service auto-recovery (`1s/2s/5s`) with unclean-termination alerts.
- **Layer 10: Clipboard & ClickFix / Crypto-Clipper Shield (`locktier clipboard-check`)** — catches fake-CAPTCHA ClickFix shell injections (`powershell -w hidden`, `mshta`, `certutil`), silent EVM/BTC/SOL/TRON wallet address swaps, and accidentally copied API tokens.
- **Layer 11: Agent Secret Vault (`locktier vault`)** — AES-256-GCM local secret vault where AI coding agents hold only opaque placeholders (`lt_vault_<alias>`) swapped strictly at the outbound HTTPS gateway boundary and scrubbed on echo.
- **Layer 12: OS Security Posture & 1-Click Hardening (`locktier harden` + `Device Shield` tab)** — cross-platform posture scoring (Windows Defender/CFA/LSA, Linux UFW/nftables/SSH, macOS Gatekeeper/SIP/FileVault) with plain-English explanations, UAC Admin `Apply Fix` & `Undo`, and a dedicated **`Device Shield`** tab uniting Layers 10, 11, and 12 (live Clipboard Shield detections, inline `+ Add Secret` Vault UI, and OS Hardening).
- **Layer 13: LockTier Neural Behavioral AI (`locktier neural` + `Neural Dashboard`)** — **100% local by default**: local Rust ONNX Runtime sidecar (`locktier-neurald` on `127.0.0.1`) scores **5 live surfaces** (`mcp_agent_tool`, MCP-response `gateway_dlp`, `clipboard_event`, `process_spawn`, `network_flow`) across 7 attack families, while the optional stateless Hybrid Edge Neural Judge (`guard.opendkg.org/v1/neural/judge`) is **OFF by default** (`EdgeJudgeEnabled = false`; when explicitly enabled, local scores `>= 0.35` verify via anonymous numeric embeddings with zero raw text/paths/server storage; silenced in Strict Offline). Includes ECDSA P-256 signed model bundles, `AutoSyncModel`, Inspector explanations + user-confirmed Safe Quarantine (`.quar`), opt-in zero-PII Pattern Sharing (OFF by default) feeding the **8th Observatory cluster** (`guard.opendkg.org/?focus=neural`), and Enterprise MDM (`ForceNeuralGuardOn`) + secret-free OCSF v1.1 (`class_uid 2004`) SIEM export. Open-Core client code is GPL-3.0; signed model weights are governed by [docs/NEURAL_MODEL_LICENSE.md](docs/NEURAL_MODEL_LICENSE.md).

Blackbox and OriginTrail DKG are optional. LockTier works without either; when present, they add
agent-level guardrails and signed threat-intelligence context respectively.

## Downloads

| Platform | Published build |
| --- | --- |
| Windows x64 | [Latest release](https://github.com/OpenDKG/LockTier/releases/latest), installer and portable ZIP. |
| Linux amd64 | [Linux release](https://github.com/OpenDKG/LockTier/releases/latest), Ubuntu 24.04 Debian package (`locktier-firewall_<version>_amd64.deb`). |
| macOS (Apple Silicon & Intel) | [macOS release](https://github.com/OpenDKG/LockTier/releases/latest), ad hoc-signed app archives (`arm64` & `x64`) + standalone CLI. The system extension has separate activation and signing requirements. |

For Windows, choose **LockTier-Setup.exe** for installation or the ZIP for the portable build.
Verify the package against its published SHA-256. Check the release notes for platform-specific
signing or network extension activation details.

### Quick links

- [Capability & Boundary Matrix](docs/CAPABILITY_MATRIX.md) — transparent breakdown of what LockTier deterministically blocks, what it warns/audits on, and what inherently requires an OS/container/kernel sandbox.
- [CLI & AI Security Gateway Guide](docs/CLI_AND_GATEWAY.md) — cross-platform headless CLI and server-to-cloud reverse proxy for Azure AI / OpenAI / Anthropic.
- [Install and first-run modes](docs/INSTALL.md) — core vs Complete setup and required privileges.
- [Architecture](docs/ARCHITECTURE.md) — Avalonia UI, local service, Windows Firewall and optional components.
- [Security model](docs/SECURITY_MODEL.md) — what stays on-device, what can leave and where protection can fail open.
- [Threat intelligence lifecycle](docs/THREAT_INTELLIGENCE.md) - LockTier sightings, Blackbox reports, community sharing, verified graph and SWM/VM provenance.
- [Appearance, Themes & Offline Fonts](docs/APPEARANCE.md) - 10 built-in themes (`Sovereign Platinum`, `Sovereign Light`, `Glass Dark`, `Glass Light`, etc.), 7 bundled zero-network OFL font presets, and tray/taskbar defense status icons.
- [Support](https://opendkg.org/support) — free and open-source software; back ongoing LockTier and OpenDKG development.
- [Full historical changelog](docs/CHANGELOG.md) — release-by-release detail from earlier README versions.

> **Do not equate a locally connected module with fresh DKG synchronization, or a signed community report with a verified threat.** Agent hooks can fail open when their local guard is unavailable. A DNS fallback can preserve connectivity while bypassing Privacy Shield filtering.

## Security audit results

Across **116 consecutive red-team hardening, adversarial fuzzing, autonomous adversary, Neural AI stress & zero-FP soak, and Lean 4 formal verification rounds (`R1–R116`)** completed through December 2026 (**290+ remediated findings across `v1.2.x–v1.3.0`**, **0 Critical**; **4,700+ automated regression tests** passing across Community, Enterprise, & Rust `locktier-neurald`; `0` build warnings/errors), every confirmed finding across OS firewall enforcement, corporate VPN-safe DoH DNS (`Cloudflare WARP`, `NordLayer`, `Cisco AnyConnect`, `GlobalProtect`, `FortiClient`, `Zscaler`, `WireGuard`, `Tailscale`, `Proton`, `Mullvad`), Strict Offline zero-egress (including DNS, ThreatShare, update downloads, and Enterprise SIEM channel drain), Layer 13 Neural AI & Native Pre-Execution across all 11 AI harnesses, Layer 10 Hybrid ClickFix, Setup custom-path reparse-point safety, Total Scan / Safe Quarantine hardening, CLI & Unix installer parity, Windows/Linux/macOS service & IPC isolation, installer SHA-256 payload manifest integrity, mandatory TUF Bloom verification, ARTEX/AOF webshell defense, Multi-Rail Non-Custodial Agent Payment Guard (`x402` / `ERC-8183` / `Stripe MPP`), AI Gateway 2-way DLP & SSE split-secret inspection, Agent Secret Vault boundary, fail-closed `mcp-wrap` schema pinning & anti-disk-thrashing `McpAuditLog` (25.6× faster under soak), and Enterprise fail-closed `managed-policy.json` (`ForceNeuralGuardOn`, `SuppressUserPrompts`, OCSF v1.1 & CEF SIEM) has been remediated and verified.

Key quantitative verification milestones (`v1.2.x–v1.3.0`):
- **5 Lean 4 (`code-proof`) Formal Proofs (`R56–R60`):** Formalized invariants for `AgentPaymentGuardEngine`, `AgentSecretVault` (2 counterexamples found and fixed in `R57`), `mcp-wrap` schema pinning, DLP normalizer + `StrictOfflineGate`, and `WindowsPipeCaller`/`OsHardeningAuditor` ([docs/verification/](docs/verification/)).
- **Zero-FP Deterministic Guards & Soak Verification (`R111–R116`):** **0.00% false positives** across 38,000+ benign sessions (SME/Bank, gaming, chat, dev, DevOps) in `ClipboardClickFixGuard`, `AgentCommandGuard`, `LocalThreatHeuristics`, `LocalDataProtectionGuard`, and 66,000+ benign MCP calls in `McpStdioWrapperGuard`; bounded RAM/disk/handle soak across 44,000+ simulated events and **25.6× faster** `McpAuditLog` hash-chain persistence.
- **Layer 13 Behavioral AI Verification (`R110–R116`):** Verified `~2–3 ms` local CPU inference, zero memory leaks under sustained load, fail-closed ECDSA bundle integrity, **0.00% false positives** on 18,000 SME/Bank/Dev/Gaming evaluation sessions (incl. 3,000 blind OOD sessions), and **100.0% detection** (**99.3% family accuracy**) on 2,000 blind 2026 attack sessions (Python supply-chain `.pth` stealers, OWASP `MCP01–10`, Multi-Rail payment drains, and obfuscated ClickFix/LOLBin chains).
- **Regex Latency & ReDoS Guarantee (`R93`):** All **110** static/generated/inline patterns verified `< 5 ms` on 64 KB adversarial inputs (worst `4.62 ms`).
- **Memory & Handle Stability (`R92`):** 10,000 steady-state iterations across DLP/Deobfuscator/Policy/Bloom/Payment (`+132 KiB` heap, `+0` handles).
- **Controlled VM Harness Baseline:** **3,189 blocks** and **810 allows** from **3,999 explicit hook decisions** across 11 harness categories.

See **[docs/TRUST_PACK.md](docs/TRUST_PACK.md)** for the 2-page SME/MSP & Bank PoC security pack, **[docs/CAPABILITY_MATRIX.md](docs/CAPABILITY_MATRIX.md)** for our honest three-tier boundary table (*Deterministically Blocks* vs. *Warns / Audits* vs. *Requires OS / Kernel Sandbox*), **[docs/AUDIT.md](docs/AUDIT.md)** for the executive assurance summary, and **[opendkg.org/locktier/audit](https://opendkg.org/locktier/audit)** for the public audit gallery.

## What it covers

### Mini, Simple & Advanced interface modes

- **1-Click Master Defense Toggle, Top-Bar `Total Scan` & Direct Critical Alerts** — top-bar `DEFENSE ACTIVE` / `DEFENSE OFF` pill flips the window header, Windows taskbar icon, and crisp system-tray shield icon between **Emerald Green** (all active protections ON) and **Ruby Red** (any layer OFF). Next to it, **`Total Scan`** opens a compact 4-tab audit popup (`Threats`, `Protections` + `Enable All`, `OS Hardening`, `Review` with red `CRITICAL` badge and calibrated `Flagged` heuristic triage). Critical threats (Malware, Ransomware, ClickFix, Crypto-Clipper, High-Confidence Neural) trigger clickable 18-second desktop alerts that jump directly to the exact finding in its Inspector.
- **Mini Mode (3×2 Grid)** auto-sizes into a compact monitor without the sidebar, showing all 6 core modules (**Firewall**, **Privacy**, **Guard**, **Device**, **AI Agents**, and **Neural Dashboard**) with quick toggles, pending approvals, and one-click expand.
- **Simple Mode** (default for everyday users and `Slim` installs) auto-sizes cleanly and presents plain-language cards for every active shield without technical jargon.
- **Advanced Mode** auto-sizes cleanly and exposes collapsible sidebar sections with a **unified 32-icon theme-aware vector pack**: **Overview** (6 dashboards ordered by security priority: `Neural Dashboard`, `Guard Dashboard`, `Device Dashboard`, `Agent Dashboard`, `Privacy Dashboard`, `Network Dashboard` — redundant `Agent Activity` removed), **AI & Agents**, **Network & Privacy**, **Enterprise** (incl. Enterprise Neural Governance & Fleet Console), and **System** (Settings with 10 themes + 7 offline OFL font presets + `Compact / Comfortable / Large` UI scale + `Slim → Full` upgrade). Switch instantly from the `Mini | Simple | Advanced` control in the top bar.

### Per-application network visibility

- TCP and UDP sockets for IPv4 and IPv6, read from the Windows IP Helper owner tables.
- Process attribution by PID, executable name and resolved path; unresolved or protected processes
  are marked as partial instead of being guessed.
- Local and remote endpoints, **100% offline GEO country attribution** (bundled embedded IP-to-country flags with zero network queries), connection state, direction, loopback detection and the first time a
  flow was observed.
- **Group by app** with cumulative TCP megabytes sent and received per application, the realtime
  rate from the latest poll, and sorting by total, sent or received traffic in either direction.
  TCP totals come from Windows extended TCP statistics; UDP and flows shorter than one poll are
  marked as not measured instead of guessed.
- A sortable, filterable, virtualized table that stays responsive with hundreds of processes and
  thousands of rows.

### Agent protection

- Detects supported coding-agent workspaces and installs only LockTier-managed hook files. Existing
  user-authored hooks are preserved and backed up.
- Supported harnesses (100% Python-free native hooks): **OpenCode/OpenChamber, Codex, Claude Code, Cursor, GitHub Copilot CLI,
  Gemini CLI, Windsurf Cascade, Cline, Antigravity, ZCode and DeepSeek Harness**.
- **Agent sessions** include Claude Code, Codex and OpenCode/OpenChamber metadata. The OpenCode
  database is read-only; a session is **live** when its host process runs or its data changed in the
  last five minutes, and raw session ids stay hashed.
- Uses five lifecycle points where the host supports them: session start, user prompt, pre-tool,
  post-tool and stop. ZCode uses its user-level `hooks.events`; DeepSeek Harness uses its Claude
  Code-compatible bridge.
- The **Agents** page separates `HOOKED`, `CONNECTED`, `VERIFIED`, `TRUST REQUIRED`, `AUDIT ONLY`
  and `DEGRADED` states. An installed hook is never presented as proof of runtime blocking.
- Agent activity is loaded from the local Blackbox audit store, with a separate bounded LockTier hook
  evidence feed. Sessions, API steps, tool calls, package installs, file access and threats can be
  filtered and copied from the UI.
- The **Verified graph sync** card mirrors the local dashboard's state machine: downloaded versus
  compiled assets, triples, verified rules and verified-answer lookup health. It draws the verified
  threat graph natively from the same local `/api/graph` data, grouped by the dashboard's categories
  and coloured by severity. **Sync now** triggers the dashboard's own `POST /api/sync`; LockTier does
  not run a second DKG sync loop. **Auto-sync**, off by default, requests incremental catch-up approximately once an hour when enabled, so existing local assets stay in place and new graph entries are fetched without
  repeating the full download. Missing values stay unknown and an offline node is never shown as a
  clean graph.
- Agent configuration, sessions and databases are fingerprinted during install, hook repair and
  uninstall. Unexpected deletions or edits are reported and, where possible, restored.
- **Codex still requires its own `/hooks` trust approval.** LockTier installs the definitions but does
  not bypass, forge or pre-approve Codex trust. DeepSeek Harness also requires the official
  `@deepseek-ai/dsh-hooks-claude-code` bridge package in a DSH profile.

### Local history

- A local SQLite database stores connection metadata with UTC timestamps.
- Search by application, path, remote endpoint or PID, with time ranges from minutes to days.
- Paging, retention limits and CSV export to a path the user chooses.
- Database corruption is detected and the damaged file is preserved before a clean database is
  created.

### Firewall policy management

- Rules are path-scoped and bound to a direction and Windows network profile.
- Every rule owned by the application has a deterministic name,
  `LockTier::{rule-id}::{OUT|IN}`, so it can be found and removed without touching anyone
  else's rules.
- A rule is reported as applied only after an OS read-back of the created rule; an external block or
  Group Policy remains authoritative.
- The application never performs wildcard deletes, never resets the Windows Firewall and never
  disables Defender, BFE or another product's filters.
- Write operations stay off until consent. A **Complete** or **Light / Partial** installation enables
  **LockTier Shield** during setup: it registers and starts the LockTier Windows service (one
  administrator approval) and then may create or remove `LockTier::{id}::{OUT|IN}` rules. Only a Windows
  **Optional** installation lets you leave Shield off. Every change is confirmed, read back and
  audited; disabling the shield removes every LockTier-owned rule and the saved Allow and Block decisions.

### Privacy by default

- Monitoring data is processed locally. Some network features are **on by default**: the release
  update check and the verified-graph snapshot fetch; and, after a Complete or Light install,
  Privacy Shield (adapter DNS pointed at `127.0.0.1`, with allowed queries sent over
  DNS-over-HTTPS to Cloudflare and Quad9, and daily blocklist updates) and the Community Feed
  download. The AI Analyst and automatic threat sharing are off until you set them up. See
  [PRIVACY.md](PRIVACY.md).
- No mandatory LockTier account, LockTier-hosted analytics, advertising or data sales. Optional DKG/Blackbox synchronization involves external peers, and optional cloud AI/reputation integrations may make network requests.
- Local storage includes connection metadata, locally blocked DNS history, firewall audit records, AI findings and optional Blackbox-related state. Allowed DNS browsing history is not stored as blocked-event history; packet payloads and TLS contents are not captured. The optional AI evidence package includes process metadata, process command lines (passed through a pattern-based sanitiser), this computer's IP addresses, gateway addresses and DNS suffix, and a local flow baseline. See the detailed [data and egress inventory](docs/SECURITY_MODEL.md).
- Optional intelligence modules (file reputation, threat feeds, DKG/Blackbox) are separate and never
  sit on the per-connection enforcement path. A Complete or Light install turns on the lightweight
  read-only LockTier Guard Bloom sync (`~368 KB`); heavy third-party modules (**Blackbox** and **DKG v10**)
  are **never** installed automatically and remain strictly opt-in from the optional integrations panel.

## Optional modules

The Standard build is the local monitor and firewall policy manager. Everything in this section is
an optional, separately enabled module: none of it is required, none of it starts a background
process while disabled, and none of it sits on the per-connection firewall path.

The Security page probes a running Blackbox dashboard or DKG node on loopback and reports
`CONNECTED`, `NOT RUNNING` or `UNAVAILABLE`. The Install buttons launch the official third-party
installer only after an explicit confirmation; nothing runs silently. Setup steps are in
[Optional integrations](docs/INTEGRATIONS.md).

### Privacy Shield

A local DNS filter with Basic/Balanced/Strict profiles, custom allow and block lists and a loopback
resolver. A **Complete** or **Light / Partial** installation turns it on with the Strict profile and
all eight catalogued sources, and points the network adapters' DNS at the local resolver
(`127.0.0.1`). In a Windows **Optional** installation you choose whether to turn it on. Adapter
configuration and rollback are documented in [Privacy Shield](docs/PRIVACY_SHIELD.md).
Eight HTTPS sources are catalogued with their licenses: HaGeZi Multi PRO, HaGeZi Threat
Intelligence Feeds (Mini) and OISD Big (GPL-3.0); WindowsSpyBlocker (MIT); The Block List Project Ads
and Tracking (Unlicense); the URLhaus domain list compiled by malware-filter (CC0-1.0 / MIT); and the
phishing domain list compiled by malware-filter (CC-BY-SA-4.0). They are downloaded at
runtime, not bundled. These licenses cover the lists as published; the original feeds can set their
own terms ([third-party notices](THIRD_PARTY_NOTICES.md)).
Counters are in memory; a bounded local history of blocked domains/categories/timestamps and the
requesting application (when Windows exposes it) is kept and can be cleared. Recent blocks refresh
every 2 seconds and offer Allow/Block actions. Allowed queries are never stored. DoH/DoT/DoQ,
hardcoded IPs and VPN traffic are not covered. Optional catalogued HTTPS sources are bounded and
atomically updated; VM test coverage is tracked in
[the VM test plan](docs/PRIVACY_SHIELD_VM_TEST_PLAN.md).

### AI Security Analyst

An optional, default-disabled read-only analyst for the current bounded connection snapshot. The
primary seamless provider uses the **OpenChamber/OpenCode CLI already signed in on the PC**
(`opencode://local`), so no separate local inference server is needed; OpenAI-compatible, OpenAI,
Anthropic, DeepSeek and Z.ai providers remain available. API keys are protected with Windows DPAPI,
local paths are redacted by default and only bounded structured findings are stored. The analyst
cannot change firewall rules, execute commands or read arbitrary files. See
[AI Security Analyst](docs/AI_ANALYST.md).

### File tracker and local reputation

- Watches only the folders the user selects (for example Downloads, optionally Desktop), never the
  whole disk. The Security page also has an on-demand **Scan** action that hashes a chosen folder
  locally with SHA-256.
- Debounces file events, computes SHA-256 in the background with size and I/O limits, and reads
  Authenticode signer metadata for PE files.
- Shows local provenance, first/last seen and an explicit `unknown` result. It never uploads,
  deletes or quarantines a file automatically, and never turns an unknown hash into "malware".

### External reputation (VirusTotal gate)

- The default build sends no file, URL, hash or IP to VirusTotal.
- The Security page has a **Setup** action for an opt-in, hash-only provider. The API key is stored
  with Windows DPAPI for the current user; only a SHA-256 is sent when you press **Check**.
- The safe fallback is manual: copy the SHA-256 or open the VirusTotal website in the browser.
- A provider-neutral adapter may be added only after the concrete use is confirmed to be allowed by
  the provider. Such an adapter would be opt-in, use the user's own key, perform hash-only lookups,
  respect the published rate limits, cache results and never auto-upload files.
- A VirusTotal result is one source with a timestamp, not a verdict.

### Native AI Agent Guard & Optional Blackbox Integration

LockTier's **primary AI Agent Guard** runs **100% Python-free** across all 11 supported harnesses (Node.js / PowerShell / POSIX sh hooks installed directly by LockTier) and enforces `Block`, `Audit`, or `Off` mode (`agent-guard-mode.txt`), protected workspaces (`agent-guard-paths.json`), inline secret DLP, Permit2/ERC-20/blind-sign guardrails, executable script-write escalation checks, native `UserPromptSubmit` prompt-injection quarantine, and optional local Layer 13 Neural pre-execution without requiring Python or Blackbox.

**Umanitek Guardian Agent Blackbox** is a strictly optional third-party local agent-safety layer (never installed automatically in `Full`, `Partial`, `Slim`, or `Enterprise` profiles). If you explicitly install Blackbox:

- The Blackbox dashboard and guard stay on loopback (`127.0.0.1:9700`); LockTier never opens it to the
  network and does not run Hermes, OpenClaw, Node or Docker in the background.
- When Blackbox is installed alongside LockTier's native hooks, optional bridge forwarding can also record audit events in Blackbox's local dashboard.
- Agent hooks are **fail-open by default** (an availability trade-off so a crashed hook or stopped sidecar never bricks your IDE; strict fail-closed is opt-in via `LOCKTIER_GUARD_FAIL_CLOSED=1` or `guard-failure-policy.txt`).
- Blackbox is third-party software. No official partnership or endorsement is implied. Codex trust
  remains a Codex-owned decision.
- When the optional Blackbox dashboard's Python packages go missing, LockTier reinstalls them from a hash-locked list.
  **It does not do this on Intel Macs**: the pinned `cryptography` release has no Intel macOS build, and
  the older releases that have one have published security advisories.

### OriginTrail DKG V10

OriginTrail's Decentralized Knowledge Graph (DKG) is an optional knowledge and provenance layer. It
is not a firewall engine and is not required for local monitoring or enforcement.

- Core Windows Firewall policy and locally stored DNS lists do not require a wallet, TRAC, token, live DKG node or VM publication to work.
- Heavy local DKG nodes and standalone Blackbox server daemons are **never installed by default** — **Full Install** includes only the lightweight Blackbox & OriginTrail DKG thin-relays (toggleable anytime in *Agent Dashboard*, omitted in **Partial / Slim** profiles). When connected, the dashboard exposes a locally synchronized verified graph and can request incremental sync; offline cached data is last-known evidence, not a fresh consensus check.
- LockTier does not yet perform general verified/community graph lookups on every connection or automatically turn graph sightings into Windows Firewall rules.
- The user may explicitly submit normalized threat reports through Blackbox, but LockTier does not directly publish paid VM assets or assume TRAC/gas costs. See [Threat intelligence](docs/THREAT_INTELLIGENCE.md).
- For agent memory continuity across Claude Code, Codex, Cursor, OpenClaw, and Hermes, LockTier includes an opt-in loopback DKG v10 HTTP client (`DkgMemoryClient`) and 4 cross-platform stdio MCP tools in `LockTier.McpServer` (`locktier_dkg_status`, `locktier_record_threat_memory_wm`, `locktier_share_threat_memory_swm`, `locktier_query_threat_memory`).
- All Working Memory (WM) writes and Shared Working Memory (SWM) shares scrub home paths, tokens, and private keys before generating PROV-O/RDF quads, perform zero on-chain Verifiable Memory writes, and remain strictly advisory (`EnforcesBlock = false`). See [DESIGN.md](DESIGN.md) and [DKG v10 Demo Guide](docs/DKG_V10_DEMO.md).
- DKG is never on the per-flow Windows Firewall enforcement path.
- Signed data is evidence, not automatic truth. Publishing to a test network is a separate,
  explicit action with its own budget and approval.

**How they fit together:** Blackbox is the local **agent guard and audit trail**; DKG is the
optional **verified knowledge layer** that can supply signed rules and threat context. They are
independent: LockTier works with neither installed, a DKG outage does not disable the firewall, and an
offline Blackbox does not stop local monitoring.

### Threat sharing and community intelligence

LockTier can offer suspicious public indicators for optional sharing through Blackbox. Candidates are stored locally and **are not sent until you choose Share or Send now**. Community reports do not automatically create firewall rules. LockTier can display the synchronized verified threat graph when Blackbox is available.

Shared Memory is intended for time-limited reports; Verifiable Memory is designed for independently verifiable, longer-lived publications. LockTier does not publish directly to paid VM or require users to pay TRAC/gas fees. Learn how reports, identity and offline caching work in [Threat intelligence](docs/THREAT_INTELLIGENCE.md).

The optional community feed can display reputation evidence from a chosen HTTPS source. The bundled starter feed includes a test indicator only; it is not live threat intelligence.

### Privacy and safety of optional features

- Optional network integrations require configuration and, where applicable, explicit consent.
- Local Windows Firewall and DNS protection use their own stored policies rather than querying a remote service for each connection.
- A reputation result has a source and age; unknown does not mean safe.
- Review the privacy terms of each third-party provider before enabling it.

## How it works

```text
Unprivileged Avalonia UI (WPF fallback retained in source)
   │  local Named Pipe (explicit ACL, client SID check)
   ▼
Windows Service
   ├─ IP Helper inventory and process attribution
   ├─ bounded aggregation and local SQLite history
   └─ owned-rule coordinator → Windows Firewall
```

- The UI never runs as administrator and never receives a generic shell or "execute" command.
- The service is the privileged boundary. It validates every request, enforces message limits and
  keeps monitoring running when the UI is closed.
- The local pipe is not reachable over SMB: network, anonymous and guest logons are denied.
- Byte accounting uses platform counters where they exist; values carry a source and a quality flag,
  and partial data is shown as partial rather than as an exact measurement.

## Security and privacy

- **Least privilege:** the UI is `asInvoker`; only the service can eventually change firewall state.
- **IPC:** explicit pipe DACL, client SID verification, typed commands, request size limit, rate
  limit, idle timeout and no generic execution endpoint.
- **Firewall safety:** only owned rules, deterministic names, read-back verification, targeted
  removal and a documented recovery path.
- **Data at rest:** bounded local SQLite network metadata plus separate blocked-DNS history, audit, findings and opt-in module state; no packet payload capture; credential storage and optional egress are detailed in the security model.
- **Honest status:** the interface distinguishes observed data, estimates, partial attribution,
  unavailable adapters and external policy conflicts. On the Simple Home screen, the Home headline
  says protected only with a verified OS result, and so does the Shield label in Mini mode. Windows
  Firewall reports no such result, so there they say "Protection settings on" and "Settings on"; shield
  colours show the configured state.
- **Supply chain:** pinned NuGet versions, committed lock files, warnings-as-errors and a generated
  third-party license inventory.

## Platform and requirements

- Windows 11 x64, or Windows 10 x64 with best-effort support.
- The published Windows installer is self-contained; installing the core app does not require a separate .NET runtime.
- Core monitoring runs locally. Turning on LockTier Shield or changing an adapter's DNS settings can require Windows administrator approval.

### Installation (core per-user setup; optional modules require additional consent)

The recommended release asset is **`LockTier-Setup.exe`** (published alongside **`LockTier-<version>-win-x64.zip`**, **`Dockerfile.fleet`**, and **`SHA256SUMS.txt`**). Double-click it, choose from **4 profiles (`Full`, `Partial`, `Slim`, `Custom`)** — or switch to the dedicated **`Enterprise`** tab for offline ECDSA `.lic`/`.key` verification, `managed-policy.json` provisioning, and 1-click Hardened/Air-Gap presets — optionally pick a custom installation folder via **`Change…`**, inspect **`What's included ⓘ`**, and click **Install LockTier** (or **Update LockTier**). Enterprise administrators can also run unattended MDM/Intune/SCCM silent deployment (`LockTier-Setup.exe --silent /S /qn --accept-risk --profile enterprise --license-file <path> --policy-file <path>`); see [Enterprise Deployment](docs/ENTERPRISE_DEPLOYMENT.md). On upgrade, Setup performs a **Clean Binary Refresh** in the install directory while preserving 100% of `%LOCALAPPDATA%\LockTier` and `%ProgramData%\LockTier` (history, rules, quarantine, models, and settings).

The desktop connects to the bundled local service and `locktier-neurald` sidecar, which provisions the machine-scope default enforcement policy (`%ProgramData%\LockTier\enforcement-policy.json`) if no operator policy exists yet. VirusTotal remains optional (now with safe local-path Drag & Drop + single-file hash lookup under *Integrations*).

**Linux package:** a `.deb` built by `scripts/linux/package.sh` installs
the desktop app and `locktier-neurald` + `libonnxruntime` under `/usr/lib/locktier-firewall` (launched through `/usr/bin/locktier-firewall`),
the app-grid entry and icon, the polkit action and registers
the `locktierd` systemd service (nftables + optional eBPF enforcement) in its postinst; no terminal
or password prompt at first launch. `.rpm` is built with nfpm but untested. Details:
[docs/LINUX_PACKAGING.md](docs/LINUX_PACKAGING.md).

**Full installation** enables LockTier's complete **lightweight native 13-layer stack** (Desktop UI, local service, OS Firewall Shield, Privacy Shield DNS/DoH, read-only LockTier Guard Bloom + 17 signed Runtime Shields, **Layer 13 LockTier Neural Behavioral AI (`locktier-neurald`)**, native `McpGuard` / `membridged` companions, and AI coding-agent hooks — with **zero Python/Node runtime required** and **NO heavy Blackbox or DKG node downloaded**; community threat sharing and Neural Pattern Sharing remain **opt-in / off by default**). **Partial installation** enables all OS/network/device/neural layers while leaving local AI coding-agent config files untouched. **Slim installation** delivers clean, lightweight personal PC protection (Firewall, Privacy DNS, Guard Block, Device Shield, and zero-config Neural AI in Simple mode) with a **1-click free `Update to Full Version…`** option in Settings. Optional third-party integrations (**OriginTrail DKG v10** and **Umanitek Agent Blackbox**) are strictly opt-in and can be installed separately from the UI only if you explicitly choose to use them. Codex still requires its own one-time `/hooks` trust review when agent protection is enabled.

For installation and recovery details, see [Installing LockTier](docs/INSTALL.md). A core-only Microsoft Store package, where offered, excludes Blackbox/DKG installation and third-party agent hooks.

## Documentation

- [Install and first run](docs/INSTALL.md)
- [Privacy Shield and DNS filtering](docs/PRIVACY_SHIELD.md)
- [Blackbox, DKG and optional integrations](docs/INTEGRATIONS.md)
- [Threat sharing, SWM and VM](docs/THREAT_INTELLIGENCE.md)
- [DKG v10 design brief](DESIGN.md) and [live WM/SWM demo guide](docs/DKG_V10_DEMO.md)
- [Security and privacy](docs/SECURITY_MODEL.md)
- [Firewall recovery](docs/FIREWALL_RECOVERY.md)
- [AI Analyst](docs/AI_ANALYST.md)
- [Release readiness & security validation](docs/validation/RELEASE_READINESS_MATRIX.md)
- [Security audit and guard evidence](docs/AUDIT.md)
- [LockTier Neural Model License](docs/NEURAL_MODEL_LICENSE.md)
- [Historical changelog](docs/CHANGELOG.md)
- [Licensing](docs/LICENSING.md)

## License and copyright

Copyright (C) 2026 The LockTier contributors.

LockTier is an independent open-source project affiliated with the [OpenDKG initiative](https://opendkg.org).

The desktop application, the Windows service and the core libraries are licensed under
**GNU GPL v3.0 or later**. See [`LICENSE`](LICENSE) for the full text and [`NOTICE`](NOTICE) for the
copyright and grant. Third-party components and their licenses are listed in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md); names and logos are covered by
[`TRADEMARKS.md`](TRADEMARKS.md). The roles of creators, copyright holders, maintainers and
contributors are described in [`AUTHORS.md`](AUTHORS.md).

The installed application shows the same information under **Settings → About LockTier**, including the
full GPL text, the notice, the third-party list and the source repository. Those documents are
embedded in the application, so they remain readable offline.

Contributions are accepted under the same license with a Developer Certificate of Origin
(`git commit -s`); see [`CONTRIBUTING.md`](CONTRIBUTING.md). Security reports go through the private
advisory process described in [`SECURITY.md`](SECURITY.md). Licensing decisions, dependency
compatibility and the rules for optional integration modules are documented in
[`docs/LICENSING.md`](docs/LICENSING.md) and
[`docs/ADR/0005-license-gpl-3.0-or-later.md`](docs/ADR/0005-license-gpl-3.0-or-later.md).
