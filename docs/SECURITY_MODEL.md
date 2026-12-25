# LockTier security and privacy model

**Applies to:** LockTier `v1.3.0` (Windows, Linux, macOS & Headless CLI). LockTier is a user-space local-first security suite with OS firewall/DNS adapters and cannot guarantee prevention of every threat. For the detailed three-tier boundary table, see [CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md).

## Trust boundaries and responsibilities

| Component | Runs where | Main authority | Important boundary |
|---|---|---|---|
| Avalonia desktop | Signed-in OS user | UI, local display, Total Scan, explicit user actions | No silent elevation; no generic remote control |
| LockTier service (`LockTier.Service` / `locktierd`) | Local host (Shield service: LocalSystem/root; portable: per-user) | Observations, bounded stores, and privileged LockTier rule coordinator | Service validates typed IPC; OS firewall (`WFP`/`nftables`/`pf`) enforces packets |
| LockTier Neural sidecar (`locktier-neurald`) | Local loopback (`127.0.0.1`) per-user Rust ONNX process | Local Stage-1 behavioral encoding & sequence scoring (99.9% of events stay local; Layer 13) | Air-gapped on loopback; verifies ECDSA P-256 + SHA-256 model manifests fail-closed; never uploads files/prompts; user confirms Safe Quarantine |
| OS Firewall (`WFP` / `nftables` / `pf`) | Operating System | Applies persistent rules | LockTier manages only its own named rules |
| Privacy Shield | Local LockTier service | Loopback DNS resolution (`127.0.0.1:53`) and blocklists + DoH | DNS filtering only; automatically defers to active VPN tunnels |
| LockTier Guard Thin Relay & Edge Neural Judge (`guard.opendkg.org`) | Public edge relay (or private VPC relay) | Publishes ECDSA-signed Bloom filter (`~368 KB`), 17 Runtime Shields, signed Neural ONNX bundles, and stateless Stage-2 Edge Judge (`v1.2.0-edge` at `POST /v1/neural/judge`; `60/h` Community · `1,000/h` Pro · `5,000/h` Teams/Enterprise) | Read-only sync & stateless numeric-vector verdict (~0.1% suspicious events only, 0 text/paths/PII, 0 server storage, 1-click toggleable); disabled completely in Strict Offline Mode; opt-in sharing is OFF by default |
| Blackbox / OriginTrail DKG thin-relays | Lightweight thin-relays included in **Full Install** (omitted in **Partial / Slim**; heavy local nodes never installed by default) | Optional additional agent audit & graph provenance alongside LockTier's primary Native Neural Agent Guard | Toggleable ON/OFF anytime in *Agent Dashboard*; disabled in Strict Offline Mode |
| AI provider / VirusTotal | Opt-in third-party endpoints | External inference or hash-only reputation evidence | May transmit bounded data only upon explicit user configuration/action; VirusTotal sends SHA-256 hashes only |
| Read-only MCP adapter | Local stdio process | Read-only queries through LockTier pipe | No arbitrary file, shell, process kill, OS-rule write or generic execution tool |

## Local IPC and privileged firewall writes

The Named Pipe `\\.\pipe\LockTier.Service.v1` uses an explicit DACL, caller SID verification, bounded NDJSON requests/responses and rate limits. The service rejects unsupported or unauthorized commands; its IPC is not a remote HTTP management API.

LockTier Shield requires explicit consent and an installed privileged Windows service. Only that service can add/remove LockTier-owned Windows Firewall rules (form `LockTier::{id}::{OUT|IN}`), followed by read-back and audit; it must not edit unrelated user or third-party firewall rules. An installed rule remains Windows-managed if the UI closes or the service stops. Turning Shield off deliberately removes LockTier-owned rules. The documented legacy environment overrides exist for isolated testing, **not** for normal users. See [firewall recovery](FIREWALL_RECOVERY.md).

## What is stored locally

| Data | Where / retention | External transmission |
|---|---|---|
| Network flow metadata and measured traffic history | LockTier SQLite, with versioned retention (network flow history commonly 30 days) | Not automatically shared |
| LockTier-owned firewall decisions and rule audit | Local service database/configuration | Not automatically shared |
| Privacy Shield settings and compiled DNS rules | Local installed-service data (ProgramData); portable mode may use LocalAppData | List **downloads** contact selected upstream sources |
| Blocked DNS request history | Bounded local blocked-event store (only blocked requests, with optional best-effort app identity); allowed requests are not retained as blocked history | Not published as raw browsing history |
| AI Analyst findings/settings | Bounded local findings; configured API keys DPAPI-protected for current user | Opt-in analysis may send sanitized evidence to the selected provider |
| Threat-sharing candidates/outcomes | Local `threat-share.json` preview queue, capped at 500 saved items | Only approved normalized candidates can be submitted through Blackbox |
| Agent hook evidence and Blackbox audit/profile | Separate local Blackbox/Hermes stores, managed partly by upstream components | Third-party Blackbox reporting/network sync follows its own consent and configuration |
| Offline Compliance Attestation Key & Bundles (`v3`) | Local per-workstation ECDSA P-256 key (`compliance-attestation.p8`, `0600` on Unix) & exported ZIP bundles (`EU AI Act`, `NIS2`, `DORA`, `SOC 2`, `ISO 27001/42001`, `HIPAA`, `GDPR`) | 100% offline local signing & verification (`VerifyComplianceBundleZip`); zero cloud calls |
| Reporter identity, signing key and sharing consent | Resolved local Hermes/Blackbox profile | Reporter uses signing identity for approved reports; do not publish private key |
| Optional VirusTotal/community feed keys | Windows DPAPI for current user where implemented | Requests go to selected endpoint only when configured and invoked |

Local data is **not automatically public**. "No telemetry" means LockTier does not implement its own analytics/data-sale pipeline; it does **not** mean that enabled DKG, Blackbox, AI or reputation integrations are network-silent.

LockTier's own database is not generally encrypted at rest. File ACLs, restricted service directories and DPAPI for selected credentials do **not** mean every local history file is encrypted. The local Blackbox dashboard can expose more raw audit detail than the redacted LockTier UI view; protect its endpoint and profile accordingly.

## What can leave the machine?

| Capability | Default / trigger | Typical outbound data | Notes |
|---|---|---|---|
| Core monitoring, local firewall | Local, no account needed | None required | Continues without DKG, Blackbox or internet |
| Release update check | Enabled by default (*Settings -> Updates*) | HTTPS GET to `api.github.com/repos/OpenDKG/LockTier/releases/latest` on startup & every 6 h while the app runs | Toggleable in Settings; no device/install ID sent |
| Verified Graph snapshot | Default Threat Intelligence initialization | Read-only HTTPS GET for signed snapshot (`github.com/a-51-50/locktier-verified-graph`) | ECDSA P-256 verified; disable via `LOCKTIER_GRAPH_SNAPSHOT_DISABLE=1` |
| DNS resolution with Privacy Shield | **On after a Complete or Light install, which also points adapter DNS at `127.0.0.1`**; otherwise when the user enables it | Allowed DNS questions to the upstream DoH resolvers, by default both Cloudflare `1.1.1.1` and Quad9 `9.9.9.9` | Local blocked names receive NXDOMAIN; bypass/fallback can alter filtering |
| Blocklist update | With Privacy Shield on: at install and automatically every 24 h; also when the user updates sources | HTTPS source requests | Existing local rules retained on failed source update |
| AI Analyst | Explicitly configured and invoked; automatic analysis optional and off by default; no provider endpoint or model configured by default | Evidence about current connections, including process command lines, local IP addresses and subnets, gateway addresses and the DNS suffix (full list in [PRIVACY.md](../PRIVACY.md)) | Remote provider sees the evidence. Path redaction covers the program path field only; command-line sanitising is pattern-based |
| VirusTotal hash lookup | Opt-in API key and user checks hash | File SHA-256, not the file bytes | Provider can correlate lookups |
| Community feed | **Enabled by a Complete or Light install** with the recommended bundle; fetched when the desktop app starts, and on *Refresh feed* | HTTPS fetch from each list host; optional bearer token for a configured feed | The bundle holds an offline starter list plus remote lists (`botvrij.eu` and a personal GitHub repository) |
| LockTier Guard Bloom, Runtime Shields, Neural ONNX sync & Hybrid Edge Judge | Read-only HTTPS sync + optional stateless Stage-2 Edge Judge (`POST /v1/neural/judge`) when Strict Offline is inactive (`AutoSyncModel` & `EdgeJudgeEnabled` toggleable) | Read-only HTTPS GET for ECDSA P-256 signed bundles; for ~0.1% suspicious events, POST of irreversible 128-dim INT8 embeddings + `dt` (`<= 8 KiB`, 0 text/paths/PII, optional `X-LockTier-License`) | Zero server-side storage or logging; fails safe to local Stage-1 on offline/429; blocked completely in Strict Offline Mode (`LOCKTIER_OFFLINE=1` or MDM `ForceStrictOffline`). See [NEURAL_MODEL_LICENSE.md](NEURAL_MODEL_LICENSE.md) |
| Neural Pattern Sharing (Layer 13) | **Strict opt-in (`off` by default)** | Fixed schema-validated enums only (attack family, confidence bucket, OS class, model version) to `guard.opendkg.org/v1/neural/observations` | Strictly zero file names, paths, command lines, process names, usernames, or IP addresses |
| DKG/Blackbox installation and sync | **Strict opt-in (`off` by default — never installed automatically in `Full`, `Partial`, `Slim`, or `Enterprise`)** | Network package downloads, DKG peer traffic and sync metadata only if explicitly installed | Localhost API reads are local, but the underlying third-party node is networked when enabled |
| Community IOC report | Explicit **opt-in** consent (`off` by default) and manual or approved sharing | Signed, normalized threat indicator and reporter identity | Automatic sharing starts unchecked in Setup and First-Run setup |
| VM publication | Not implemented directly in LockTier | None by LockTier | Any TRAC/gas-funded publishing belongs to an external, explicitly approved integration |

The normalized IOC sharing path excludes loopback, private/local/special-use destinations and drops URL userinfo, query and fragment. It is **not** authorized to publish raw prompts, network browsing histories, private IPs, command lines, files, credentials or session IDs. See [threat intelligence](THREAT_INTELLIGENCE.md).

## Offline operation and safety trade-offs

- Existing LockTier-owned Windows Firewall rules remain active under Windows, even when LockTier's UI is closed or its optional network services are down.
- Locally compiled DNS policy continues working **while the LockTier resolver is running and receiving queries**. If it stops, a saved-adapter restore or fallback DNS may restore name resolution **without filtering**. This is a deliberate connectivity failsafe.
- Cached DKG/Blackbox verified-graph data is last-known evidence. No remote refresh occurs without connectivity. `CONNECTED` (local module), `SYNCED` (graph state), `VERIFIED` (specific data) and `PROTECTED` (guard/enforcement) must not be used interchangeably.
- An unavailable Blackbox guard causes supported hooks to fail open by design. Do not claim agents are protected in this state.
- A failed reporter call can be retained as a deferred local candidate. Retry requires a later explicit sharing action; turning the internet back on does not license silent sending.

## Protection and limitations

| Threat / failure | Mitigation | Remaining limitation |
|---|---|---|
| Other-user or remote pipe invocation | DACL, SID check, bounded commands | Same-user compromise remains an important boundary |
| Unexpected firewall changes | Explicit Shield consent, LockTier-only identities, read-back and audit | Administrator/Windows policy can override; GUI status must be verified |
| DNS outage after resolver stop | Adapter snapshot, safe fallback and service restore failsafe | DNS may bypass Privacy Shield while online connectivity survives |
| Untrusted AI analysis or malicious text | Structured bounded evidence, model output treated as untrusted, no executable AI action field | Model findings can be wrong; do not auto-block |
| Threat-graph poisoning / false positives | User-reviewed IOC reporting and independent upstream curation | Signed and consensus-endorsed claims are not automatically factual |
| Leaking sensitive agent/user data | Local-first collection, sanitized indicator pipeline, explicit submission | Optional cloud/Blackbox/DKG components have their own processing/privacy terms |
| Misleading status LEDs | Distinct health/sync/hook/canary states | A hook file or localhost listener alone does not prove active protection |
| Tampered binaries / supply chain | Pinned dependencies and installer hash verification | Portable public binaries are not yet Authenticode-signed; hashes alone are not publisher identity |
| Unexpected changes to agent configuration | Marker-owned hooks, backups, user-state fingerprinting and restoration attempts | Some third-party agent hook APIs/versions remain unstable |

## Supported packaging modes

- **Windows `LockTier-Setup.exe` & Unix `install-from-github.sh`:** 4 personal/dev profiles (`Full`, `Partial`, `Slim`, `Custom`) plus a dedicated `Enterprise` provisioning mode (offline ECDSA `.lic`/`.key` + `managed-policy.json`). None of these profiles automatically install third-party Blackbox or DKG nodes.
- **Standalone Headless CLI (`locktier`):** Single-file cross-platform binary (`Windows`, `Linux`, `macOS`) including `--profile ai-only` for zero-EDR-conflict AI DevSecOps deployments.
- **Microsoft Store MSIX:** Core-only; optional Blackbox/DKG installers and third-party agent hooks excluded. See [Store](STORE.md).

## Vulnerability reporting

Use [SECURITY.md](../SECURITY.md) and the repository's private GitHub security advisory workflow. Never publish real keys, user paths, database exports or private network details in a public bug report.

## Enforcement status in the Agents page

The Agents page opens with an enforcement card that separates detector health from enforcement
strength:

- **COOPERATIVE - NOT VERIFIED** is the only state this build may show. A Blackbox guard verdict,
  an installed hook file or a passing unit test does not prove that a host refused an operation.
- The card states that the managed runner and file broker are not implemented (ADR 0010) and that
  the offline policy engine exists in the library but is not wired to hooks.
- `VERIFIED BLOCKING` can only appear after a live host canary proves the deny and the absent side
  effect, or after an OS boundary is demonstrated.
