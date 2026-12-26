# LockTier Trust & Security Architecture Pack (SME, MSP & Regulated PoC Summary)

**Project & Repository:** [github.com/OpenDKG/LockTier](https://github.com/OpenDKG/LockTier) · **Creator:** [`a-51-50`](https://github.com/a-51-50)  
**License:** GPL-3.0-or-later (Community Core) · Commercial Enterprise Overlay (`LICENSE-COMMERCIAL.md`)  
**Platforms:** Windows 10/11, macOS (Apple Silicon & Intel), Linux (x64 & arm64) · Desktop App + Headless CLI

---

## 1. Executive Summary — Why Zero Telemetry Eliminates Sub-Processor Friction

LockTier is a **13-layer, local-first endpoint and AI-agent security suite** combining an OS-native outbound firewall (`WFP` / `nftables` / `pf`), VPN-safe DoH Privacy DNS, local 2-Way DLP, AES-256-GCM Agent Secret Vault, fail-closed MCP schema pinning, Hybrid ClickFix/FileFix clipboard protection, non-custodial multi-rail AI payment controls (`x402` / `ERC-8183` / `Stripe MPP`), and Layer 13 Local-First Behavioral AI.

> **Key Global Compliance Shortcut (GDPR · UK GDPR · US CCPA/CPRA · HIPAA · UAE/Saudi PDPL · PIPEDA · LGPD · PDPA · APPI · DPDP):**  
> Because LockTier executes **100% locally on the endpoint** with zero default cloud data collection—and supports hardware/MDM-enforced **Strict Offline (Air-Gap) Mode** (`0` outbound bytes)—LockTier and M3VC FZE do **not** ingest, store, or process customer prompts, source code, PHI, DNS history, or internal hostnames on third-party servers. In local and air-gapped deployments, M3VC FZE does **not** act as a cloud data sub-processor (no GDPR DPA/SCCs, no HIPAA BAA, and no cross-border data transfer approvals required).

---

## 2. Clean Data-Flow Overview

| Component | Default Data Handling | Outbound Egress | Strict Offline / Air-Gap Mode |
|---|---|---|---|
| **OS Firewall & Privacy DNS (DoH)** | Local enforcement via OS firewall & loopback DNS | DNS queries only to user/org-chosen resolver; automatically defers to active corporate VPNs | 100% local |
| **AI Agent Guard, 2-Way DLP & Secret Vault** | Local pre-execution inspection across 11 AI coding harnesses + `mcp-wrap`; AES-256-GCM local vault | **0 bytes** (never sends source code, prompts, or secrets) | 100% local |
| **Layer 13 Behavioral AI (`locktier-neurald`)** | 99.9% scored locally on CPU (~2–3 ms, `$0` tokens) via ECDSA-verified local package | Optional stateless Edge verification for ~0.1% suspicious events (irreversible anonymized numeric signals only; zero text, paths, PII, or server storage; 1-click toggle) | **0 bytes** (Edge disabled automatically) |
| **LockTier Guard Threat Intelligence** | Read-only local Bloom lookup (~0.01 ms in RAM; 307k+ signed indicators) | Optional read-only signed bundle sync; Community Sharing is **OFF by default** | **0 bytes** (local cache only) |
| **Blackbox & OriginTrail DKG Thin-Relays** | Lightweight thin-relays included in **Full Install** (omitted in **Partial / Slim**; heavy local nodes never installed by default) | Toggleable ON/OFF anytime in Agent Dashboard | Disabled automatically |

---

## 3. Coexistence, IT Ops & Safe Failover

- **Zero EDR & VPN Conflict:** Designed to **complement — not replace — Windows Defender, CrowdStrike, SentinelOne, Bitdefender, or ESET**. Use `--profile ai-only` for headless AI/MCP/DLP protection on EDR-managed fleets. Privacy DNS automatically defers to active **Cloudflare WARP, NordLayer, Cisco AnyConnect, Palo Alto GlobalProtect, FortiClient, Zscaler, WireGuard, Tailscale, OpenVPN, Proton VPN, and Mullvad** tunnels.
- **Zero-Popup Managed Mode & Silent Rollout:** Enterprise `managed-policy.json` supports **`suppressUserPrompts: true`** (zero interactive user Allow/Block popups), tamper-resistant read-only policy enforcement (fails closed on symlink/tamper), and ready-to-deploy **Microsoft Intune / SCCM PowerShell, macOS Jamf / Kandji, Linux Ansible, and MSP RMM** silent rollout scripts.
- **SIEM & Compliance Evidence:** Secret-free **OCSF v1.1 JSON** and **CEF (Common Event Format)** output for Splunk, IBM QRadar, and Microsoft Sentinel, plus offline ECDSA-signed **EU AI Act / NIS2 / DORA / CBUAE-aligned** compliance evidence bundles.
- **Safe Failover & Clean Uninstall:** Built-in **1-Click Network Restore** cleanly removes LockTier-owned firewall/DNS rules without touching unrelated corporate firewall policies; uninstall cleanly restores host networking.

---

## 4. Transparent Assurance & Certification Status

We believe CISOs, CTOs, and TPRM reviewers deserve radical honesty—we never conflate internal testing with third-party certifications:

| Assurance Control | Status Today (`v1.3`) | Enterprise / Pilot-Funded Roadmap |
|---|---|---|
| **Security Testing & Formal Verification** | **116 consecutive internal red-team, adversarial fuzzing, soak & zero-FP rounds (`R1–R116`)** + **5 Lean 4 formal proofs** + **4,700+ automated regression tests** | Annual accredited third-party penetration test (**CREST / independent firm**) |
| **Build Integrity & Supply Chain** | Published `SHA256SUMS.txt`, ECDSA P-256 signed model/shield manifests, reproducible builds, CycloneDX/SPDX SBOM workflow | HSM-backed EV Authenticode MSI & Apple-notarized enterprise PKG |
| **Compliance & Governance** | Local-first non-sub-processor architecture, Strict Offline air-gap mode, EU AI Act / NIS2 / DORA / CBUAE evidence packs | Pilot-funded **ISO 27001** / **SOC 2 Type II** attestation & dedicated SLA/cyber-insurance schedules |

---

## 5. Two-Track Adoption Path

1. **SMEs & MSPs (10–250 seats — 5-Minute Rollout):** Deploy via silent Intune/Jamf/RMM config with `suppressUserPrompts: true`, zero workflow friction on Slack/Zoom/Teams/Git/VPNs, and transparent flat per-human licensing (unlimited AI agents).
2. **Banks & Regulated Innovation Labs (Scoped DevSecOps PoC):** Start in an engineering/AI-agent workstation sandbox using **100% Air-Gapped Strict Offline Mode**, OCSF/CEF SIEM export, tamper-locked `managed-policy.json`, and signed local compliance packs—with zero core-banking exposure.
