# Roadmap

This is the public milestone roadmap for **LockTier** (`OpenDKG/LockTier`). Direction only — no fixed dates are promised.

## Shipped (`v1.0.0 – v1.3.0`)

| Milestone | Scope | State |
|---|---|---|
| **Core Engine & Cross-Platform UI** | Avalonia Desktop UI (Windows, Linux, macOS Apple Silicon & Intel), native OS firewall adapters (`WFP`, `nftables`/eBPF, `pf`), Privacy Shield DoH DNS with VPN deferral, SQLite history, offline GEO flags, 10 themes, 7 OFL fonts, 32-icon vector pack, and 3-mode auto window sizing (`Mini 3×2 / Simple / Advanced`). | ✅ Shipped |
| **AI Agent, MCP & Gateway Defense** | 11 AI harness hooks, fail-closed `locktier mcp-wrap` (SHA-256 Schema Pinning + ECDSA receipts), 2-Way Secret & PII DLP AI Gateway, `LT-AI-001..008` `scan-org`, Non-Custodial `x402` Payment Guard, Layer 10 ClickFix/Crypto-Clipper Shield, Layer 11 Agent Secret Vault, Layer 12 OS Hardening, and 12-browser/IDE extension audits. | ✅ Shipped |
| **Layer 13: LockTier Neural Behavioral AI** | Local Rust ONNX Runtime sidecar (`locktier-neurald`), ECDSA P-256 signed model bundles (`guard.opendkg.org/v1/neural/*`), `AutoSyncModel`, Inspector + user-confirmed Safe Quarantine, opt-in zero-PII Pattern Sharing (8th Observatory cluster), Enterprise MDM `ForceNeuralGuardOn` & OCSF v1.1 (`class_uid 2004`) SIEM, and `locktier neural` / `locktier total-scan` CLI parity. | ✅ Shipped (`v1.3.0`) |
| **Redesigned 5-Profile Installer & UX** | `Full`, `Partial`, `Slim` (+ `Update to Full Version…`), `Custom`, and `Enterprise` tab with offline ECDSA check, custom folder picker, Clean Binary Refresh, top-bar 4-tab `Total Scan`, and direct click-to-finding critical alerts. | ✅ Shipped (`v1.3.0`) |
| **Security Assurance & Formal Proofs** | 108+ consecutive red-team, adversarial fuzzing, autonomous adversary (Decepticon & ARTEX/AOF), and 5 Lean 4 (`code-proof`) formal verification rounds across Community & Enterprise. | ✅ Ongoing |

## Next (In Progress / Planned)

- **Continuous Neural Model Retraining (`v1.2+` ONNX bundles):** Incorporating multi-wave unseen-app, gaming, developer, and Enterprise stress-marathon hard negatives into signed ECDSA model updates delivered via `guard.opendkg.org/v1/neural/*`.
- **Release Signing & Outside Reviews:** Windows Authenticode code signing, Apple macOS notarization, and independent third-party security audits.
- **Native Packaging Expansion:** Automated `.rpm` / Flatpak / Homebrew taps alongside Ubuntu `.deb` and Windows `LockTier-Setup.exe`.
- **Enterprise Governance Enhancements:** Expanded OCSF SIEM mappings, multi-tenant VPC Fleet views, and custom org policy templates.

## Ground rules

- Never fabricate `Protected`, `Blocked`, `Scanned`, or `Connected` states — distinguish local observations, OS read-back, and cooperative hooks honestly (see [CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md)).
- Zero mandatory telemetry, zero accounts, and strict offline compatibility (`LOCKTIER_OFFLINE=1` / MDM `ForceStrictOffline`).
- Every release ships with `SHA256SUMS.txt`, SLSA build provenance, and regression test coverage.
