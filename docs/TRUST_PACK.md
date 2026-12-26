# LockTier Trust & Security Architecture Pack (SME, MSP & Regulated PoC Summary)

**Project & Repository:** [github.com/OpenDKG/LockTier](https://github.com/OpenDKG/LockTier) · **Creator:** [`a-51-50`](https://github.com/a-51-50)  
**License:** GPL-3.0-or-later (Community Core) · Commercial Enterprise Overlay (`LICENSE-COMMERCIAL.md`)  
**Platforms:** Windows 10/11, macOS (Apple Silicon & Intel), Linux (x64 & arm64) · Desktop App + Headless CLI

---

## 1. Executive Summary — Local-First Privacy Architecture

LockTier is a **13-layer, local-first endpoint and AI-agent security suite** combining an OS-native outbound firewall (`WFP` / `nftables` / `pf`), VPN-safe DoH Privacy DNS, local 2-Way DLP, AES-256-GCM Agent Secret Vault, fail-closed MCP schema pinning, Hybrid ClickFix/FileFix clipboard protection, non-custodial multi-rail AI payment controls (`x402` / `ERC-8183` / `Stripe MPP`), and Layer 13 Local-First Behavioral AI.

> **Local-First Compliance Architecture:**  
> Because LockTier executes **locally on the endpoint** with no analytics telemetry, all optional sharing & Edge Judge features **OFF by default**, and MDM-enforced **Strict Offline (Air-Gap) Mode** (`0` outbound bytes), LockTier and M3VC FZE do **not** ingest, store, or process customer prompts, source code, PHI, DNS history, or internal hostnames on third-party servers. In local and Strict Offline deployments, endpoint processing is typically out of cloud data sub-processor scope (subject to each customer's own legal and procurement review).

---

## 2. Clean Data-Flow Overview

| Component | Default Data Handling | Outbound Egress | Strict Offline / Air-Gap Mode |
|---|---|---|---|
| **OS Firewall & Privacy DNS (DoH)** | Local enforcement via OS firewall & loopback DNS | DNS queries only to user/org-chosen resolver; automatically defers to active corporate VPNs | 100% local |
| **AI Agent Guard, 2-Way DLP & Secret Vault** | Local pre-execution inspection across 11 AI coding harnesses + `mcp-wrap`; AES-256-GCM local vault | **0 bytes** (never sends source code, prompts, or secrets) | 100% local |
| **Layer 13 Behavioral AI (`locktier-neurald`)** | **100% scored locally by default** on CPU (~2–3 ms, `$0` tokens) via ECDSA-verified local package across 5 live surfaces | **Hybrid Edge Neural Judge is OFF by default** (`AutoSyncModel` signed read-only GET is ON by default, toggleable); when Edge is opted in, local scores `>= 0.35` verify via anonymous numeric embeddings only (zero text, paths, PII, or server storage) | **0 bytes** (sync & Edge disabled automatically) |
| **LockTier Guard Threat Intelligence** | Read-only local Bloom lookup (~0.01 ms in RAM; 307k+ signed indicators) | Optional read-only signed bundle sync; Community Sharing is **OFF by default** | **0 bytes** (local cache only) |
| **Blackbox & OriginTrail DKG Integrations** | Strictly optional / off by default (`blackboxInstalled: false`, `dkgInstalled: false` across all profiles; lightweight local `membridged` SQLite companion only) | Never installed or started unless explicitly chosen by the operator | Disabled automatically |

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
| **Build Integrity & Supply Chain** | Published `SHA256SUMS.txt`, GitHub SLSA provenance, ECDSA P-256 signed model/shield manifests, CycloneDX SBOM. **Windows binaries are currently unsigned (`NotSigned`) and macOS builds ship as ad-hoc signed `.zip` archives** | HSM-backed EV Authenticode MSI & Apple-notarized enterprise PKG |
| **Compliance & Governance** | Local-first architecture (typically out of sub-processor scope in local/offline deployments, subject to customer legal review), Strict Offline air-gap mode, EU AI Act / NIS2 / DORA / CBUAE evidence packs | Pilot-funded **ISO 27001** / **SOC 2 Type II** attestation & dedicated SLA/cyber-insurance schedules |

---

## 5. Two-Track Adoption Path

1. **SMEs & MSPs (10–250 seats — Fast Silent Rollout):** Deploy Windows silent scripts (`Intune / SCCM / RMM`), Linux `.deb`/Ansible, or macOS `.zip`/CLI profiles with `suppressUserPrompts: true`, zero workflow friction on Slack/Zoom/Teams/Git/VPNs, and transparent flat per-human licensing (unlimited AI agents). *(Note: Apple-notarized `.pkg` for zero-touch Jamf/Kandji MDM is on the roadmap.)*
2. **Banks & Regulated Innovation Labs (Scoped DevSecOps PoC):** Start in an engineering/AI-agent workstation sandbox using **100% Air-Gapped Strict Offline Mode**, OCSF/CEF SIEM export, tamper-locked `managed-policy.json`, and signed local compliance packs—with zero core-banking exposure.
