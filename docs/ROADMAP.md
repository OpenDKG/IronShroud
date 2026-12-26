# Roadmap

This is the public milestone roadmap for **LockTier** ([`OpenDKG/LockTier`](https://github.com/OpenDKG/LockTier), created by [`a-51-50`](https://github.com/a-51-50)). Direction only — no fixed dates are promised.

## Shipped (`v1.0.0 – v1.3.1+`)

| Milestone | Scope | State |
|---|---|---|
| **Core Engine & Cross-Platform UI** | Avalonia Desktop UI (Windows, Linux, macOS Apple Silicon & Intel), native OS firewall adapters (`WFP`, `nftables`/eBPF, `pf`), Privacy Shield DoH DNS with IPv6 `::1` & VPN deferral, SQLite history, offline GEO flags, 10 themes, 7 OFL fonts, 32-icon vector pack, and 3-mode auto window sizing (`Mini 3×2 / Simple / Advanced`). | ✅ Shipped |
| **AI Agent, MCP & Gateway Defense** | **100% Python-free** native hooks across 11 AI harnesses (with `Block`/`Audit`/`Off` UI modes, native `UserPromptSubmit` quarantine, script-write escalation & Permit2/ERC-20 guardrails), fail-closed `locktier mcp-wrap` (SHA-256 Schema Pinning + ECDSA receipts), 2-Way Secret & PII DLP AI Gateway, `LT-AI-001..008` `scan-org`, Multi-Rail Non-Custodial `x402` / `ERC-8183` Escrow / `Stripe MPP` Payment Guard, Block-mode Windows Restart Manager anti-ransomware containment, Layer 10 ClickFix/Crypto-Clipper Shield (with multi-paragraph prose exemption), Layer 11 Agent Secret Vault, Layer 12 OS Hardening, and 12-browser/IDE extension audits. | ✅ Shipped |
| **Layer 13: LockTier Neural Behavioral AI** | 100% local by default: unlimited local Rust ONNX Runtime sidecar (`locktier-neurald`) across 5 live surfaces (`mcp_agent_tool`, MCP-response `gateway_dlp`, `clipboard_event`, `process_spawn`, `network_flow`) + **opt-in (OFF by default)** stateless Edge Neural Judge (`60 checks/hr` Free · `1,000 checks/hr` Pro · `5,000 checks/hr` Team & Enterprise), ECDSA P-256 signed model packages, `AutoSyncModel`, Inspector + user-confirmed Safe Quarantine, opt-in 8th Observatory cluster sharing, Enterprise MDM (`ForceNeuralGuardOn`, `SuppressUserPrompts`) + OCSF v1.1 / CEF SIEM, and `locktier neural` / `locktier total-scan` CLI parity. | ✅ Shipped (`v1.3.0–v1.3.1`) |
| **Redesigned 5-Profile Installer & Sovereign Compliance v3** | `Full`, `Partial`, `Slim` (+ `Update to Full Version…`), `Custom`, and `Enterprise` tab with offline ECDSA check, custom folder picker, Clean Binary Refresh, top-bar 4-tab `Total Scan`, direct click-to-finding critical alerts, Zero-Popup Managed Mode (`SuppressUserPrompts`), corporate VPN deference, CEF + OCSF v1.1 SIEM, CycloneDX SBOM + SLSA provenance, and offline ECDSA-attested EU AI Act / NIS2 / DORA / UAE PDPL / CBUAE Compliance Bundles (`v3`). | ✅ Shipped (`v1.3.0`) |
| **Security Assurance & Formal Proofs** | 116 consecutive internal red-team, adversarial fuzzing, autonomous adversary (Decepticon & ARTEX/AOF), Neural AI & soak stress, and 5 Lean 4 (`code-proof`) formal verification rounds across Community & Enterprise (290+ remediated findings in `v1.2.x–v1.3.0`, 0 Critical). | ✅ Ongoing |

## Next (In Progress / Planned)

- **Native Purple-Team Verifier & External Report Attestation (`v1.4.0`):**
  - `locktier verify --local` — 100% offline deterministic self-test of all 13 local layers using safe synthetic canaries (0 API tokens, 0 cloud calls) proving `gateway` DLP, `lt_vault_*` boundaries, `mcp-wrap` SHA-256 rug-pull blocking, Multi-Rail `x402`/`ERC-8183`/`Stripe MPP` caps, Hybrid ClickFix, and `locktier-neurald` are active.
  - `locktier attest --import-garak / --import-sarif` — strict native parser for external CI scan artifacts (`.report.jsonl`, `.hitlog.jsonl`, AVID, Promptfoo SARIF) that catches silent scanner failures (`exit code 0`, truncated JSONL, `total_evaluated == 0`), correlates findings against active LockTier runtime shields, and seals signed evidence bundles — with **zero Python/PyTorch/LiteLLM dependencies** inside LockTier packages.
  - **OWASP Agentic & MCP Top 10 Auditor:** Expanded `scan-mcp` / `scan-org` coverage mapped to **OWASP Agentic Top 10 (`ASI01–ASI10`)**, **OWASP MCP Top 10 (`MCP01–MCP10`)**, **OWASP AIVSS 1.0**, and **MCP Spec `2026-07-28`** (blocking remote `$ref` auto-resolution, `tools/list` poisoning, Shadow MCP, and inline MCP secrets).
- **Post-Quantum Crypto-Agility (Q1 2027):** Hybrid **ECDSA P-256 + NIST FIPS 204 ML-DSA-65** signatures for offline `islic1.` licenses, TUF manifests, signed model bundles, and EU AI Act / DORA / NIS2 / CRA compliance attestations.
- **Release Signing & Independent Third-Party Audit:** Windows EV Authenticode code signing, Apple Developer ID macOS notarization (Hardened Runtime, zero embedded Python/PyTorch bundles), and independent external security audit.
- **Native Packaging Expansion:** Automated `.rpm` / Flatpak / Homebrew taps alongside Ubuntu `.deb` and Windows `LockTier-Setup.exe`.
- **Enterprise Governance Enhancements:** Expanded OCSF/CEF/SARIF SIEM mappings, multi-tenant VPC Fleet views, and custom org policy templates.

## Ground rules

- Never fabricate `Protected`, `Blocked`, `Scanned`, or `Connected` states — distinguish local observations, OS read-back, and cooperative hooks honestly (see [CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md)).
- Zero mandatory telemetry, zero accounts, and strict offline compatibility (`LOCKTIER_OFFLINE=1` / MDM `ForceStrictOffline`).
- Every release ships with `SHA256SUMS.txt`, CycloneDX SBOM (`locktier-sbom.cdx.json`), SLSA build provenance, and regression test coverage.
