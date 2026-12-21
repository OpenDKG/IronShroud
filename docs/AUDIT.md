# IronShroud Security Audit & Assurance Summary

This document provides the public executive summary of IronShroud's **28 consecutive internal red-team hardening, architecture, fuzzing, and adversarial audit rounds** across IronShroud Desktop, IronShroud CLI, AI Security Gateway, Enterprise Fleet Console, and ThreatBridge Edge.

> **Responsible Disclosure Policy:** In line with industry security practice, this public summary reports verified scope, security domains, benchmarks, and architectural boundaries without publishing exploit recipes, internal implementation thresholds, or unpatched-version attack blueprints. Full technical remediation dossiers are available to Enterprise security teams under NDA. Report suspected vulnerabilities through [`SECURITY.md`](../SECURITY.md).

---

## 1. Assurance Snapshot (`v1.1.0`)

| Metric | Verified Result |
| --- | --- |
| **Internal Red-Team Rounds Completed** | **28 / 28** (Nov–Dec 2026) · **0 open Critical or High findings** |
| **Automated Regression Suite** | **1,490+ tests** passing (`0` build warnings, `0` errors) |
| **Live Workstation Capture** | **378,337** outbound flows across **1,265** processes and **17,028** endpoints |
| **AI Coding-Agent Audit** | **1,923** live tool calls audited (**32.5%** shell executions) |
| **Public MCP Repo Benchmark** | **64,670** files across 7 public MCP/AI repos (**0.00%** production false positives) |
| **Controlled VM Harness Baseline** | **3,999** explicit hook decisions (**3,189** blocks, **810** allows) across 11 harnesses |

---

## 2. Verified Security Domains

| Security Domain | Assurance Scope & Verified Controls | Status |
| --- | --- | --- |
| **OS Firewall & Privacy DNS** | Native outbound enforcement (Windows WFP, Linux nftables/eBPF, macOS pf), encrypted DoH resolution with automatic VPN deferral, and Strict Offline zero-egress enforcement. | **VERIFIED** |
| **Service Isolation & Local IPC** | Authenticated local IPC transport, binary integrity verification, privilege-isolated runtime extraction, and symlink-safe atomic configuration writes. | **VERIFIED** |
| **AI Agent & Supply-Chain Guard** | Canonicalized protected-scope enforcement, fail-closed MCP SHA-256 pinning, hidden-Unicode smuggling detection, browser/IDE extension risk auditing, and `v1.1.0` multi-agent static + workstation risk audit (`IS-AI-001`–`IS-AI-004`: malicious hooks across Claude Code/Cursor/Codex/OpenCode/Windsurf/Cline/Copilot/Gemini CLI/DeepSeek/VS Code, ToxicSkills, skill rotsquatting, drive-by `~/Downloads` configs, and exposed `0.0.0.0` AI/MCP bridge ports). | **VERIFIED** |
| **AI Security Gateway & 2-Way DLP** | Bidirectional secret and PII inspection across nested fixed-point normalized views (MIME-wrapped Base64, UTF-16LE/BE, C-style hex, Unicode/URL unescaping), multi-layer compressed payloads (strict 4 MiB decompressed cap), multi-delta SSE streaming, RFC 3986 `userinfo@host` / bare-domain / `3xx` redirect URL inspection, high-value crypto lookalike blocking, host-bound Agent Secret Vault injection with response scrubbing, linear-time custom rule evaluation, and SSRF-hardened upstream transport. | **VERIFIED** |
| **Enterprise Licensing & Fleet Console** | Offline ECDSA P-256 license verification (including modular `ai-devsecops`, `web3-shield`, and `enterprise` tiers), MDM managed policy enforcement, live endpoint compliance posture reporting, and bounded server concurrency and storage limits. | **VERIFIED** |
| **Privacy & Threat Intelligence** | Zero-telemetry architecture, local RAM Bloom-filter lookups (`~0.01 ms`), cryptographically signed feed verification, and automatic sharing cutoff under commercial licenses. | **VERIFIED** |

---

## 3. Known Architectural Limits (Transparent Disclosure)

- **Windows Privacy Shield DNS fail-safe:** By default, IronShroud retains the adapter's previous router DNS as a secondary fail-safe so a stopped service cannot break internet connectivity. On Windows, the OS DNS client may fall back to the secondary server unless loopback-only DNS or NRPT is configured.
- **OS Outbound Firewall default (`ask`):** IronShroud starts with `defaultPolicy: "ask"` so a fresh install never disrupts connectivity silently; active block rules are created once the operator approves rules or enforces Block mode on verified threats.
- **User-space architecture:** IronShroud operates in user-space with OS service crash recovery (not a kernel ELAM/PPL driver against an elevated Administrator). Release binaries ship with verifiable `SHA256SUMS.txt` on [GitHub Releases](https://github.com/OpenDKG/IronShroud/releases/latest).

---

The public audit overview and historical VM evidence gallery are published at **[opendkg.org/ironshroud/audit.html](https://opendkg.org/ironshroud/audit.html)**.
