# What LockTier is

LockTier is an **agent-first endpoint security** application. It protects the computer **from the
agents that run on it**, and it protects those agents **from the world they read**. It does that by
putting a verifiable guard around agent tool calls, an operating-system boundary around agent
network traffic, and a shared, verifiable memory behind both.

The project's centre of gravity is the agent, not a browser or a firewall page. A modern desktop
runs coding agents, assistants and automation that read files, execute commands, install packages
and fetch pages. Those agents are the new privileged user. LockTier is built for that assumption.

## The two directions of the threat

1. **Agent → machine.** An agent can read `.ssh`, `.env`, wallet keys or browser data, copy them
   out, delete evidence, launch a downloaded binary, or run a remote script. LockTier's guard decides
   each tool call locally, in the user's session, before the tool runs.
2. **World → agent.** A page, a skill, a package or a prompt can hijack the agent. LockTier scans
   prompt text and tool output, quarantines a session on a high-severity injection finding, and
   keeps dependency and skill rules next to the file and execution rules.

Both directions share one decision path: an observed action, a local rule or model, a recorded
decision, and a UI that says honestly whether the action was blocked by the agent hook, blocked at
the OS boundary, or only flagged.

## The 13 Protection Layers (`v1.3.1+`)

| Layers | What they do | Where they run |
|---|---|---|
| **01–02: OS Outbound Firewall & Privacy Shield DNS** | Native per-app outbound rules (`WFP`, `nftables`/eBPF, `pf`) with offline GEO flags, plus local DNS-over-HTTPS ad/tracker/malware filtering that automatically defers to active VPNs. | OS Firewall & local `127.0.0.1:53` resolver |
| **03: LockTier Guard Cloud Intelligence** | Compact `~368 KB` ECDSA P-256 signed Bloom filter (`307,800+` IOCs) + 17 signed Runtime Shields synced from `guard.opendkg.org` (`~0.01 ms` RAM lookup, full Strict Offline support). | Local RAM + optional edge relay sync |
| **04–05: 2-Way DLP, `scan-org` & AI Gateway (`x402` / `ERC-8183` / `Stripe MPP`)** | Local secret/PII redaction across requests/SSE streams, `LT-AI-001..008` repo/workstation scanning, loopback AI reverse proxy, and Multi-Rail Non-Custodial Agent Payment Guard (`x402`, `ERC-8183` escrow evaluator/hook/expiry checks, `Stripe MPP` session caps). | Local CLI (`locktier gateway`) & Desktop |
| **06–07: Anti-Ransomware, ARTEX/AOF & Safe Quarantine** | Mass-rename & canary detection with Block-mode Windows Restart Manager encryptor termination & ransom-note quarantine (complements Defender CFA), shell deobfuscation, web-server child-shell blocking, and SHA-256 Downloads watcher with reversible `.quar` quarantine. | Local LockTier service & Desktop |
| **08–09: AI Agent Hooks, `mcp-wrap`, Extensions & Persistence** | 100% Python-free native hooks across 11 AI coding harnesses, fail-closed stdio `locktier mcp-wrap` with SHA-256 Schema Pinning & ECDSA receipts, 12-browser + IDE extension audits, and startup/`hosts` tamper defense. | Agent harnesses, CLI & LockTier service |
| **10–12: Device Shield (ClickFix, Secret Vault, OS Hardening)** | Fake-CAPTCHA ClickFix & Crypto-Clipper guard, AES-256-GCM host-pinned Agent Secret Vault (`lt_vault_*`), and cross-platform OS Security Posture with 1-click fixes & rollback. | Local Desktop (`Device Shield`) & CLI |
| **13: LockTier Neural Behavioral AI (`locktier-neurald` + Opt-In Edge Judge)** | 100% local by default: open-source Rust ONNX Runtime sidecar (`127.0.0.1`, `~2–3 ms`, `~59 MB` RAM, fail-closed in-memory ECDSA bundle verification) scores 5 live surfaces (`mcp_agent_tool`, MCP-response `gateway_dlp`, `clipboard_event`, `process_spawn`, `network_flow`). **Hybrid Edge Neural Judge is OFF by default** (`EdgeJudgeEnabled = false`); when opted in, local scores `>= 0.35` verify via anonymous numeric embeddings (no raw text/paths/PII/storage; `60 checks/hr` Free · `1,000 checks/hr` Pro · `5,000 checks/hr` Team & Enterprise; silenced in Strict Offline), with user-confirmed Safe Quarantine, opt-in 8th Observatory cluster sharing, and Enterprise MDM + OCSF v1.1 / CEF SIEM. | Local `127.0.0.1` sidecar + opt-in stateless Edge Judge |

LockTier deliberately does **not** install a kernel driver and does **not** rewrite the user's ACLs.
File protection for an agent that runs as the signed-in user is enforced cooperatively at the hook layer,
while network rules are enforced by the OS firewall (`WFP`/`nftables`/`pf`). The UI names
the difference instead of claiming a kernel boundary that does not exist (see [CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md)).

**Scope of the command check:** the guard inspects local shell text; it is not a sandbox. Remote
commands, script files and interpreters fed from files are out of scope. The check judges a command
by what its text names, including for changes made through a pipe, so it does not follow every
effect that a command can have when it runs.

Values on a command line that name a command to run on this computer are checked too, such as options of
`rsync` and `ssh`, and git settings and variables. `GIT_SSH` and the `-S` option of `scp` and `sftp` name
only a program to run, and their values are not checked this way.

Some less common ways of editing files in place, and of stopping or reconfiguring LockTier's processes
and services, are not detected.

## Optional Blackbox and OriginTrail DKG integrations

LockTier works **100% standalone** with its native 13-layer stack (including 100% Python-free Native Agent Guard hooks). Heavy third-party **Blackbox** and **OriginTrail DKG** nodes are **never installed by default** (`blackboxInstalled: false`, `dkgInstalled: false` across `Full`, `Partial`, `Slim`, and `Enterprise` profiles; Full Install bundles only the lightweight local `membridged` SQLite loopback companion). When explicitly installed by the user:

- **Agent Blackbox** adds optional external audit/dashboard visibility (`127.0.0.1:9700`) and community reporting;
- **OriginTrail DKG v10** adds optional decentralized Working Memory (WM) / Shared Working Memory (SWM) knowledge graph provenance.

Both remain strictly opt-in, off the per-connection firewall path, and cleanly isolated from Strict Offline Mode.

## Computer protection, not only agent protection

The same install also protects the machine around the agents: a scoped Windows Firewall enforcer
for agent processes, a DNS resolver that blocks eight lists and encrypts allowed lookups, and a
privacy layer that does not proxy or decrypt TLS. Those controls are opt-in where the OS requires
consent, and the UI reports their real state.

## The update contract

An update must never cost the user their history:

- findings, audit, ruleset, reporter key, consent, verified state and the DKG identity are backed up
  before the vendor installer runs and restored if they disappear (`UpgradeDataGuard`);
- block mode, protected paths, the Trader Shield and the plugin load deadline are re-applied after
  an upgrade and are idempotent, so a restart does not rewrite the config;
- the installer waits for a stopping service, retries a locked file and prints the reason when a
  silent run fails;
- the BIP-39 wordlist is normalized to LF, restoring seed-phrase detection on Windows.

## Open-Core Licensing & Commercial Architecture (`v1.3.0`)

- **Free / Community Core (`GPL-3.0-or-later`, `$0` forever for personal use):** Full 13-layer Desktop app (Windows, macOS Apple Silicon & Intel, Linux), local service, CLI (`locktier`), Host-Pinned Secret Vault, 12-browser wallet extension guard, Multi-Rail Payment Guard (`x402`, `ERC-8183`, `Stripe MPP`), Strict Offline Mode, **unlimited local CPU Neural AI** (`locktier-neurald`), and `60 optional cloud AI checks/hr` on the stateless Edge Neural Judge.
- **Neural ONNX Model Weights:** Signed local packages distributed via `guard.opendkg.org/v1/neural/*` are free for personal non-commercial use under [NEURAL_MODEL_LICENSE.md](NEURAL_MODEL_LICENSE.md); private Edge Judge verification runs exclusively server-side inside the stateless Edge Neural Judge.
- **Commercial Tiers (M3VC FZE — Offline ECDSA P-256 `islic1.` keys, zero phone-home, flat per-human pricing with unlimited local AI agents & MCP servers; self-serve checkout at [opendkg.org/locktier/enterprise](https://opendkg.org/locktier/enterprise)):**
  - **Pro (`$8/mo` or `$80/yr` · or prepaid 1–24 months):** Unlocks **2-Way PII DLP** (local outbound & inbound redaction), **`1,000 optional cloud AI checks/hr`** (vs. 60/hr Free), commercial-use rights for signed Neural AI weights & threat feeds, and instant offline `islic1.` email delivery.
  - **Team (`$15/human seat/mo` or `$150/seat/yr` · 1–500 seats, monthly/annual/prepaid):** Everything in Pro + **custom ReDoS-proof org DLP rules**, **CEF & OCSF v1.1 SIEM** export, **Self-Hosted Fleet Console** (Docker + SQLite), **`5,000 optional cloud AI checks/hr`**, Approved MCP Allowlist, and 1 multi-seat offline `islic1.` key for your entire team (unlimited local AI agents & MCP servers).
  - **Enterprise (Custom SLA + 48-Hour MCP Hardening Audit `$4,500` credited to annual license):** Everything in Team + unattended MDM fail-closed locks (`ForceNeuralGuardOn`, `ForceStrictOffline` locked Air-Gap, `AllowedRelayHost` private VPC Guard relay, `EnforceApprovedMcpOnly`, and `SuppressUserPrompts` Zero-Popup Managed Mode), corporate VPN deference, and offline ECDSA-attested **EU AI Act (Art. 9/12/15) / NIS2 (Art. 21) / DORA (Art. 6/9/17) / UAE PDPL / CBUAE** Compliance Bundles (`v3`). See [TRUST_PACK.md](TRUST_PACK.md) for the 2-page SME & Bank procurement summary.

## Milestones & Current Status

- **`v1.0.0 – v1.2.4`** — Cross-platform Desktop + Headless CLI (`Windows`, `Linux`, `macOS`), 12 core protection layers, AI Security Gateway, Non-Custodial `x402` Payment Guard, Agent Secret Vault, ClickFix/Crypto-Clipper Shield, OS Hardening, Enterprise Fleet Console, and **108 consecutive red-team, fuzzing & Lean 4 formal verification rounds** (212 remediated findings in `v1.2.x`).
- **`v1.3.0`** — **Layer 13 LockTier Neural Behavioral AI & Native Pre-Execution Agent Guard (11 AI harnesses + `mcp-wrap`)**, **Layer 10 Hybrid ClickFix / FileFix Shield**, **Multi-Rail `x402` / `ERC-8183` Escrow / `Stripe MPP` Payment Guard**, **EU AI Act / NIS2 / DORA / UAE PDPL / CBUAE offline ECDSA-signed Compliance Bundles (`v3`)**, **Zero-Popup MDM (`SuppressUserPrompts`) + CEF SIEM + Corporate VPN deference**, **116 red-team & soak rounds (`R1–R116`, 5 Lean 4 proofs)**, redesigned 5-profile (`Full`, `Partial`, `Slim`, `Custom`, `Enterprise`) installer with custom folder picker & Clean Binary Refresh, top-bar 4-tab `Total Scan`, direct click-to-finding critical alerts, 32-icon vector pack & 3×2 Mini Mode, and full CLI/Linux/macOS/Apple Silicon parity.

See [SECURITY_MODEL.md](SECURITY_MODEL.md), [CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md), [NEURAL_MODEL_LICENSE.md](NEURAL_MODEL_LICENSE.md), [ARCHITECTURE.md](ARCHITECTURE.md), and [THREAT_INTELLIGENCE.md](THREAT_INTELLIGENCE.md) for detailed contracts.
