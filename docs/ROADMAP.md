# Roadmap

This is the public milestone roadmap for **LockTier** (primary upstream [`a-51-50/LockTier`](https://github.com/a-51-50/LockTier), mirrored at [`OpenDKG/LockTier`](https://github.com/OpenDKG/LockTier)). Direction only — no fixed dates are promised.

## Shipped (`v1.0.0 – v1.3.0`)

| Milestone | Scope | State |
|---|---|---|
| **Core Engine & Cross-Platform UI** | Avalonia Desktop UI (Windows, Linux, macOS Apple Silicon & Intel), native OS firewall adapters (`WFP`, `nftables`/eBPF, `pf`), Privacy Shield DoH DNS with VPN deferral, SQLite history, offline GEO flags, 10 themes, 7 OFL fonts, 32-icon vector pack, and 3-mode auto window sizing (`Mini 3×2 / Simple / Advanced`). | ✅ Shipped |
| **AI Agent, MCP & Gateway Defense** | 11 AI harness hooks, fail-closed `locktier mcp-wrap` (SHA-256 Schema Pinning + ECDSA receipts), 2-Way Secret & PII DLP AI Gateway, `LT-AI-001..008` `scan-org`, Multi-Rail Non-Custodial `x402` / `ERC-8183` Escrow / `Stripe MPP` Payment Guard, Layer 10 ClickFix/Crypto-Clipper Shield, Layer 11 Agent Secret Vault, Layer 12 OS Hardening, and 12-browser/IDE extension audits. | ✅ Shipped |
| **Layer 13: LockTier Neural Behavioral AI** | Hybrid behavioral AI: local Rust ONNX Runtime sidecar (`locktier-neurald`) + stateless Edge Neural Judge (`60/h` Community · `1,000/h` Pro · `5,000/h` Enterprise), Native Pre-Execution across all 11 AI harnesses & `mcp-wrap`, Layer 10 Hybrid ClickFix, ECDSA P-256 signed model packages, `AutoSyncModel`, Inspector + user-confirmed Safe Quarantine, opt-in 8th Observatory cluster sharing, Enterprise MDM (`ForceNeuralGuardOn`, `SuppressUserPrompts`) + OCSF v1.1 / CEF SIEM, and `locktier neural` / `locktier total-scan` CLI parity. | ✅ Shipped (`v1.3.0`) |
| **Redesigned 5-Profile Installer & Sovereign Compliance v3** | `Full`, `Partial`, `Slim` (+ `Update to Full Version…`), `Custom`, and `Enterprise` tab with offline ECDSA check, custom folder picker, Clean Binary Refresh, top-bar 4-tab `Total Scan`, direct click-to-finding critical alerts, Zero-Popup Managed Mode (`SuppressUserPrompts`), corporate VPN deference, CEF + OCSF v1.1 SIEM, CycloneDX SBOM + SLSA provenance, and offline ECDSA-attested EU AI Act / NIS2 / DORA / UAE PDPL / CBUAE Compliance Bundles (`v3`). | ✅ Shipped (`v1.3.0`) |
| **Security Assurance & Formal Proofs** | 114+ consecutive internal red-team, adversarial fuzzing, autonomous adversary (Decepticon & ARTEX/AOF), Neural AI & soak stress, and 5 Lean 4 (`code-proof`) formal verification rounds across Community & Enterprise (270+ remediated findings in `v1.2.x–v1.3.0`, 0 Critical). | ✅ Ongoing |

## Next (In Progress / Planned)

- **Post-Quantum Crypto-Agility (`v1.5`):** Hybrid ECDSA P-256 + ML-DSA signature support for offline `islic1.` licenses, TUF manifests, and compliance attestations.
- **Release Signing & Independent Third-Party Audit:** Windows Authenticode code signing, Apple macOS notarization, and independent external security audit.
- **Native Packaging Expansion:** Automated `.rpm` / Flatpak / Homebrew taps alongside Ubuntu `.deb` and Windows `LockTier-Setup.exe`.
- **Enterprise Governance Enhancements:** Expanded OCSF SIEM mappings, multi-tenant VPC Fleet views, and custom org policy templates.

## Ground rules

- Never fabricate `Protected`, `Blocked`, `Scanned`, or `Connected` states — distinguish local observations, OS read-back, and cooperative hooks honestly (see [CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md)).
- Zero mandatory telemetry, zero accounts, and strict offline compatibility (`LOCKTIER_OFFLINE=1` / MDM `ForceStrictOffline`).
- Every release ships with `SHA256SUMS.txt`, CycloneDX SBOM (`locktier-sbom.cdx.json`), SLSA build provenance, and regression test coverage.
