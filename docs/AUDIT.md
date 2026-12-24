# LockTier Security Audit & Assurance Summary

This document provides the public executive summary of LockTier's **100+ consecutive red-team hardening, adversarial fuzzing, autonomous adversary (Decepticon & ARTEX/AOF), and Lean 4 formal verification rounds** across LockTier Desktop, LockTier CLI, AI Security Gateway, Enterprise Fleet Console, and LockTier Guard Edge.

> **Responsible Disclosure Policy:** In line with industry security practice, this public summary reports verified scope, security domains, benchmarks, and architectural boundaries without publishing exploit recipes, internal implementation thresholds, or unpatched-version attack blueprints. Full technical remediation dossiers are available to Enterprise security teams under NDA. Report suspected vulnerabilities through [`SECURITY.md`](../SECURITY.md).

---

## 1. Assurance Snapshot (`v1.2.3` + `R103–R104` on `main`)

| Metric | Verified Result |
| --- | --- |
| **Red-Team, Fuzzing & Formal Verification Rounds** | **104 rounds** (`R1–R104`, incl. Decepticon, ARTEX/AOF & Lean 4) · **208 remediated findings in `v1.2.x`** (`83H / 94M / 31L / 0 Critical`, incl. `R101-03` in `v1.2.3` and `R103–R104` on `main` queued for `v1.2.4`; `R102` had `0` new findings — 7/7 overlap with `R47/R52/R55/R63/R65`) |
| **Lean 4 (`code-proof`) Formal Verification** | **5 / 5** core security modules verified (`R56–R60`; 2 vault counterexamples fixed in `R57`) |
| **Automated Regression Suite** | **4,500+ tests** passing across Community & Enterprise (`0` build warnings, `0` errors) |
| **Developer False-Positive Corpus (`R91`)** | **0.00%** false positives across curated developer repos & everyday commands |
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
| **AI Agent, Webshell & Payment Guard** | Canonicalized protected-scope enforcement, **ARTEX / AOF Webshell & Server-Child-Shell Guard** (blocks web/CMS server parents from spawning shells & detects PHP/ASPX/JSP webshell drops and chained AOF recon), **Non-Custodial Agent Payment & `x402` Guard** (blocks unlimited ERC-20 `approve`/`permit`, `setApprovalForAll`, blind signing, and `HTTP 402` loop drains with zero private-key custody), fail-closed `locktier mcp-wrap` stdio wrapper with SHA-256 Schema Pinning, `PreToolUse` guard & ECDSA P-256 hash-chained Signed Action Receipts, hidden-Unicode smuggling & MemoryTrap (`MEMORY.md`) detection, 12-browser & IDE (VS Code/Insiders/Cursor/Windsurf) extension risk & publisher impersonation auditing, and full `LT-AI-001`–`LT-AI-008` multi-agent static + workstation risk audit (hooks, `.claude/settings.local.json` inline secrets, ToxicSkills, skill rotsquatting, Chrome CDP `9222` & `0.0.0.0` Vite/Ollama/MCP ports, Git config RCE & nested bare repos, `.devcontainer/devcontainer.json` host execution, and `.github/workflows/*.yml` GhostAction secret exfiltration). | **VERIFIED** |
| **AI Security Gateway & 2-Way DLP** | Bidirectional secret and PII inspection across nested fixed-point normalized views (MIME-wrapped Base64, UTF-16LE/BE, C-style hex, Unicode/URL unescaping), multi-layer compressed payloads (strict 4 MiB decompressed cap), multi-delta SSE streaming, RFC 3986 `userinfo@host` / bare-domain / `3xx` redirect URL inspection, high-value crypto lookalike blocking, strict Anti-DNS-Rebinding (`Host` loopback + browser `Origin` blocking), host-bound Agent Secret Vault injection with **Rehydration Boundary** (never rehydrating inside `tool_use`/URL/Markdown contexts) and response scrubbing, linear-time custom rule evaluation, and SSRF-hardened upstream transport. | **VERIFIED** |
| **Enterprise Licensing & Fleet Console** | Offline ECDSA P-256 license verification (including modular `ai-devsecops`, `web3-shield`, and `enterprise` tiers) with MDM machine-wide anti-downgrade precedence, MDM managed policy enforcement (`LockProtectionOn` / `ForceStrictOffline` / `LockPrivacyShieldOn`), split least-privilege Fleet Admin/Ingest tokens (`*_TOKEN_FILE`), per-IP auth rate limiting (scoped so Ingest heartbeats never reset Admin failures), CSRF/Origin & `script-src 'self'` CSP, SQLite/BiDi sanitization, fixed `Dockerfile.fleet`, SSRF-hardened SIEM webhook validation (IPv6/metadata/DNS), and NFKC/zero-width semantic prompt normalization. | **VERIFIED** |
| **Privacy & Threat Intelligence** | Zero-telemetry architecture, local RAM Bloom-filter lookups (`~0.01 ms`), cryptographically signed feed verification, calibrated developer-friendly Layer 10 Clipboard Shield (HTTPS remote-pipe tiering, single-use `Allow Once` restore, Unicode/BOM CSV formula neutralization), and automatic sharing cutoff under commercial licenses. | **VERIFIED** |

---

## 3. Known Architectural Limits (Transparent Disclosure)

- **Windows Privacy Shield DNS fail-safe:** By default, LockTier retains the adapter's previous router DNS as a secondary fail-safe so a stopped service cannot break internet connectivity. On Windows, the OS DNS client may fall back to the secondary server unless loopback-only DNS or NRPT is configured.
- **OS Outbound Firewall default (`ask`):** LockTier starts with `defaultPolicy: "ask"` so a fresh install never disrupts connectivity silently; active block rules are created once the operator approves rules or enforces Block mode on verified threats.
- **User-space architecture:** LockTier operates in user-space with OS service crash recovery (not a kernel ELAM/PPL driver against an elevated Administrator). Release binaries ship with verifiable `SHA256SUMS.txt` on [GitHub Releases](https://github.com/OpenDKG/LockTier/releases/latest).

---

The public audit overview and historical VM evidence gallery are published at **[opendkg.org/locktier/audit.html](https://opendkg.org/locktier/audit.html)**.
