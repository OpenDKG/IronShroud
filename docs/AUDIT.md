# LockTier Security Audit & Assurance Summary

This document provides the public executive summary of LockTier's **116 consecutive red-team hardening, adversarial fuzzing, autonomous adversary, Neural AI zero-FP & soak marathon, and Lean 4 formal verification rounds (`R1–R116`)** across LockTier Desktop, LockTier CLI, AI Security Gateway, LockTier Neural AI (`locktier-neurald` + Edge Judge), Enterprise Fleet Console, and LockTier Guard Edge.

> **Responsible Disclosure & IP Boundary:** In line with industry security practice, this public summary reports verified scope, security domains, benchmarks, and architectural boundaries without publishing exploit recipes, internal ML architecture/calibration recipes, or unpatched-version attack blueprints. Full technical remediation dossiers are available to Enterprise security teams under NDA. Report suspected vulnerabilities through [`SECURITY.md`](../SECURITY.md). Also see our **[2-Page SME & Bank Trust Pack](TRUST_PACK.md)**.

---

## 1. Assurance Snapshot (`v1.3.1+`)

| Metric | Verified Result |
| --- | --- |
| **Red-Team, Fuzzing & Formal Verification Rounds** | **116 rounds** (`R1–R116`, incl. Layer 10–13 hardening, `R111–R116` agent/ClickFix/SME/Bank/StrictOffline/soak verification, & Lean 4) · **290+ remediated findings in `v1.2.x–v1.3.x`** (**0 Critical**) |
| **Lean 4 (`code-proof`) Formal Verification** | **5 / 5** core security modules verified (`R56–R60`; 2 vault counterexamples fixed in `R57`) |
| **Automated Regression Suite** | **4,700+ tests** passing across Community, Enterprise, & Rust `locktier-neurald` (`0` build warnings, `0` errors) |
| **Zero-FP Deterministic Guards (`R91`, `R112`, `R114–R116`)** | **0.00%** false positives across 38,000+ real-world benign sessions (SME/Bank, gaming, chat, dev, DevOps) and 66,000+ benign MCP tool calls |
| **Layer 13 Behavioral AI & Opt-In Edge (`R110–R116`)** | Local CPU runtime (`~2–3 ms` p50, `~59 MB` RSS, zero memory leaks under sustained load), fail-closed ECDSA bundle integrity, **0.00% FP** on 18,000 SME/Bank/Dev/Gaming sessions (incl. 3,000 blind OOD), **100.0% TPR / 99.3% family accuracy** on 2,000 blind 2026 attacks, and **opt-in (OFF by default)** stateless Edge Judge verification (anonymous numeric embeddings only, no raw text/paths/PII/storage, silenced in Strict Offline) |
| **Anti-Disk-Thrashing & Soak Stability (`R92`, `R114–R116`)** | 44,000+ simulated soak events (clipboard, network flows, SQLite WAL, `McpAuditLog` 25.6× speedup, bounded memory & handles) |
| **Regex Latency & ReDoS Guarantee (`R93`)** | **110 / 110** patterns `< 5 ms` on 64 KB adversarial inputs (worst `4.62 ms`) |
| **Memory & Handle Torture (`R92`)** | **10,000** steady-state iterations (`+132 KiB` heap, `+0` handles) |
| **Live Workstation Capture** | **378,337** outbound flows across **1,265** processes and **17,028** endpoints |
| **AI Coding-Agent Audit** | **1,923** live tool calls audited (**32.5%** shell executions) |
| **Public MCP Repo Benchmark** | **64,670** files across 7 public MCP/AI repos (**0.00%** production false positives) |
| **Controlled VM Harness Baseline** | **3,999** explicit hook decisions (**3,189** blocks, **810** allows) across 11 harnesses |

For a transparent three-tier breakdown of what LockTier **deterministically blocks**, what it **warns/audits on**, and what **inherently requires an OS/container/kernel sandbox**, see **[CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md)**.

---

## 2. Verified Security Domains

| Security Domain | Assurance Scope & Verified Controls | Status |
| --- | --- | --- |
| **OS Firewall & Privacy DNS** | Native outbound enforcement (Windows WFP, Linux nftables/eBPF, macOS pf), encrypted DoH resolution with automatic VPN deferral, and Strict Offline zero-egress enforcement. | **VERIFIED** |
| **Service Isolation & Local IPC** | Authenticated local IPC transport, binary integrity verification, privilege-isolated runtime extraction, and symlink-safe atomic configuration writes. | **VERIFIED** |
| **AI Agent, Webshell & Multi-Rail Payment Guard** | Canonicalized protected-scope enforcement, **ARTEX / AOF Webshell & Server-Child-Shell Guard** (blocks web/CMS server parents from spawning shells & detects PHP/ASPX/JSP webshell drops and chained AOF recon), **Non-Custodial Multi-Rail Agent Payment Guard** (blocks unlimited ERC-20 `approve`/`permit`, `setApprovalForAll`, blind signing, `HTTP 402` loop drains, runaway **Stripe MPP / Tempo** payment sessions via `MaxSessionUsd`, and untrusted **ERC-8183 escrow** evaluators/hooks/missing-expiry jobs with zero private-key custody), fail-closed `locktier mcp-wrap` stdio wrapper with SHA-256 Schema Pinning, `PreToolUse` guard & ECDSA P-256 hash-chained Signed Action Receipts, hidden-Unicode smuggling & MemoryTrap (`MEMORY.md`) detection, 12-browser & IDE (VS Code/Insiders/Cursor/Windsurf) extension risk & publisher impersonation auditing, and full `LT-AI-001`–`LT-AI-008` multi-agent static + workstation risk audit (hooks, `.claude/settings.local.json` inline secrets, ToxicSkills, skill rotsquatting, Chrome CDP `9222` & `0.0.0.0` Vite/Ollama/MCP ports, Git config RCE & nested bare repos, `.devcontainer/devcontainer.json` host execution, and `.github/workflows/*.yml` GhostAction secret exfiltration). | **VERIFIED** |
| **AI Security Gateway & 2-Way DLP** | Bidirectional secret and PII inspection across nested fixed-point normalized views (MIME-wrapped Base64, UTF-16LE/BE, C-style hex, Unicode/URL unescaping), multi-layer compressed payloads (strict 4 MiB decompressed cap), multi-delta SSE streaming, RFC 3986 `userinfo@host` / bare-domain / `3xx` redirect URL inspection, high-value crypto lookalike blocking, strict Anti-DNS-Rebinding (`Host` loopback + browser `Origin` blocking), host-bound Agent Secret Vault injection with **Rehydration Boundary** (never rehydrating inside `tool_use`/URL/Markdown contexts) and response scrubbing, linear-time custom rule evaluation, and SSRF-hardened upstream transport. | **VERIFIED** |
| **Enterprise Licensing, EU Compliance & Fleet Console** | Offline ECDSA P-256 license verification (`pro`, `team`, `enterprise`; per-human licensing with unlimited local AI agents) with MDM machine-wide anti-downgrade precedence, MDM managed policy enforcement (`LockProtectionOn` / `ForceStrictOffline` / `LockPrivacyShieldOn` / `ForceNeuralGuardOn` / `SuppressUserPrompts` including `FailClosed` mode), offline ECDSA P-256 workstation-signed **EU AI Act (Art. 9/12/15) / NIS2 (Art. 21) / DORA (Art. 6/9/17)** compliance evidence bundles (`v3` + `VerifyComplianceBundleZip`), split least-privilege Fleet Admin/Ingest tokens (`*_TOKEN_FILE`), per-IP auth rate limiting (scoped so Ingest heartbeats never reset Admin failures), CSRF/Origin & `script-src 'self'` CSP, SQLite/BiDi sanitization, fixed `Dockerfile.fleet`, SSRF-hardened SIEM webhook validation (IPv6/NAT64/6to4/metadata/DNS), OCSF v1.1 PEM/IBAN redaction, and NFKC/zero-width semantic prompt normalization. | **VERIFIED** |
| **Layer 13 Neural Behavioral AI & Opt-In Edge Judge** | Local loopback-only Rust ONNX sidecar (`locktier-neurald`) with fail-closed in-memory ECDSA+SHA-256 bundle verification, anti-rollback version floor, bounded memory protection, Windows Job Object lifecycle cleanup, PGP/PEM redaction, Native Pre-Execution across all 11 Python-free AI harnesses & `mcp-wrap`, user-confirmed Safe Quarantine (`.quar`), opt-in zero-PII Pattern Sharing (OFF by default), and **opt-in (OFF by default)** stateless Hybrid Edge Neural Judge (anonymous numeric embeddings only, zero server storage, strictly silenced under `StrictOfflineGate`). | **VERIFIED** |
| **Privacy & Threat Intelligence** | No analytics telemetry (optional sharing & Edge Judge OFF by default; Strict Offline blocks all outbound traffic), local RAM Bloom-filter lookups (`~0.01 ms`), cryptographically signed feed verification, calibrated developer-friendly Layer 10 Clipboard Shield (HTTPS remote-pipe tiering, multi-paragraph prose exemption, single-use `Allow Once` restore, Unicode/BOM CSV formula neutralization), Setup custom install-path reparse-point safety, and automatic sharing cutoff under commercial licenses. | **VERIFIED** |

---

## 3. Known Architectural Limits (Transparent Disclosure)

- **Windows Privacy Shield DNS fail-safe:** By default, LockTier retains the adapter's previous router DNS as a secondary fail-safe so a stopped service cannot break internet connectivity. On Windows, the OS DNS client may fall back to the secondary server unless loopback-only DNS or NRPT is configured.
- **OS Outbound Firewall default (`ask`):** LockTier starts with `defaultPolicy: "ask"` so a fresh install never disrupts connectivity silently; active block rules are created once the operator approves rules or enforces Block mode on verified threats.
- **User-space architecture & binary signing status:** LockTier operates in user-space with OS service crash recovery (not a kernel ELAM/PPL driver against an elevated Administrator). Release binaries ship with verifiable `SHA256SUMS.txt` and GitHub SLSA Build Provenance on [GitHub Releases](https://github.com/OpenDKG/LockTier/releases/latest); **Windows binaries are currently unsigned (`NotSigned`) and macOS builds are ad-hoc signed `.zip` archives** (EV Authenticode & Apple Developer ID notarization are on the roadmap).

---

The public audit overview and historical VM evidence gallery are published at **[opendkg.org/locktier/audit.html](https://opendkg.org/locktier/audit.html)**.
