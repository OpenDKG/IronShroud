# IronShroud — Complete Capabilities & Feature Catalog (2026)

> Reference catalog of every verified Community (GPL-3.0) and Enterprise (`islic1.`) capability in **IronShroud**, structured for the upcoming `opendkg.org/ironshroud` website, product documentation, and enterprise buyer decks.

---

## 1. Core Local-First Endpoint & Network Defense (Community — Free Forever, GPL-3.0)

1. **OS-Enforced Application Firewall (`Windows`, `macOS`, `Linux`)**
   - Per-application outbound egress control with OS read-back verification (`Windows Firewall`, macOS Network Extension, Linux `nftables`).
   - **OS Boundary Canary Self-Test:** live synthetic blocked-packet probe (`203.0.113.1:443`) proving OS firewall rules are genuinely enforced at the kernel/OS boundary.
   - **1-Click Master Defense Toggle, Dynamic Tray & Appearance Customization:** single switch in the top title bar (`DEFENSE ACTIVE` / `DEFENSE OFF`, theme-matched across light & dark palettes) flips the window header, Windows taskbar icon, and crisp system tray icon (with right-click quick actions) between **Emerald Green** (all active defenses ON) and **Ruby Red** (any layer OFF/degraded). Ships **10 built-in themes** (`Sovereign Platinum`, `Sovereign Light`, `Glass Dark`, `Glass Light`, etc.), **7 bundled zero-network OFL font presets** persisted across updates, and collapsible expanded-by-default navigation groups.
   - **100% Offline Endpoint Geo Attribution:** bundled IP-to-country lookup renders destination country codes and flags directly inside **Connections** and **Traffic** with zero DNS/GeoIP network calls.
2. **VPN-Safe Encrypted Privacy DNS (`DoH`)**
   - 700,000+ local tracker, ad, and malware domain rules with lazy memory loading (0 MB RAM used for the compiled ruleset while Privacy Shield is off).
   - Automatic VPN adapter detection (ProtonVPN, WireGuard, OpenVPN, Mullvad, NordVPN, Tailscale) so IronShroud never hijacks active VPN DNS resolvers.
3. **Zero-Telemetry & Verified 0-Packet Strict Offline Mode**
   - Zero persistent node IDs, zero tool fingerprinting headers, strictly opt-in threat sharing, and `IRONSHROUD_OFFLINE=1` silencing every outbound client.
   - **Zero-Query Local Bloom Threat Intel:** Ed25519-signed local Bloom filter (`0` network queries for clean files/domains).

---

## 2. AI Agent Runtime & MCP Security (Community + Enterprise)

4. **AI Coding Agent Runtime Guard (11 IDEs & CLI Tools)**
   - Protects Claude Code, Cursor, Windsurf, Codex, Cline, Copilot, OpenCode, Gemini CLI, and more.
   - Canonicalizes `%ENV%`, loopback UNC shares (`\\127.0.0.1\C$\`), and NTFS junctions/symlinks before matching protected scopes (`.ssh`, `.aws`, `.kube`).
   - **Per-Run Denial Circuit Breaker:** automatically escalates to OS Agent Lockdown after repeated blocked probing attempts (default 5 denials / 60s).
5. **Fail-Closed MCP Pinning & Rug-Pull Guard**
   - Cryptographically pins MCP server binaries and tool definitions; rejects blank baselines and fails closed on corrupted pin stores or silent tool-schema drift.
6. **AI Security Gateway & 2-Way DLP (`ironshroud gateway`)**
   - Inspects **both outbound prompts and inbound LLM responses** (including `gzip`/`deflate`/`br` compression, Base64/Hex/URL/HTML/Unicode decoding, 512-char SSE streaming sliding window, `CL+TE` smuggling rejection, WebSocket `501`, and loopback drive-by `Host`/`Origin` defense).
   - **Zero-Bloat Local Semantic Prompt-Injection Guard (`LocalSemanticPromptGuard`):** offline multi-signal intent scorer (instruction override, role hijack, exfiltration intent, delimiter spoofing, tool-abuse coercion, and multilingual jailbreak cues) catching paraphrased prompt attacks without sending prompts to any third-party cloud.
7. **Shadow AI & MCP Organization Scanner (`ironshroud scan-org`)**
   - Local CLI scanner that walks org workspaces/repositories (skipping symlinks and build artifacts) to discover hidden AI agent configs, shadow MCP servers, unpinned endpoints, and leaked API keys — outputs CI/CD JSON or human-readable reports with exit code `2` on findings.

---

## 3. Enterprise Governance, MDM & Compliance (`islic1.` Commercial License)

8. **Offline ECDSA P-256 Cryptographic Licensing (`islic1.`)**
   - Zero license phone-home; verifies signature, `nbf`, `exp`, `tier`, `seats`, and offline CRL strictly locally. Works in air-gapped networks.
9. **Inbound & Outbound PII / GDPR / HIPAA DLP + Fail-Closed Custom Org Rules**
   - Luhn-verified payment cards, ISO 7064 mod-97 verified IBANs (compact & spaced), US SSNs, personal emails, `\uXXXX` / NFKC / zero-width normalization, and custom organization JSON regex packs compiled strictly with `RegexOptions.NonBacktracking` (un-convertible patterns rejected fail-closed so ReDoS is impossible).
10. **Tamper-Resistant MDM Policy Locking (`managed-policy.json`) & Admin Provisioning UI**
    - Locks Firewall Shield, Privacy Shield, Strict Offline, Circuit Breaker, 2-Way PII DLP, and Gateway Auth so standard users cannot disable protections; managed directly via **Enterprise → License & Admin** and **Deployment Guide**.
11. **Unattended Silent Enterprise Deployment (`Intune / SCCM / Jamf / Ansible`)**
    - `IronShroud-Setup.exe --silent /S /qn --accept-risk --license-file <path> --policy-file <path>` with fail-closed offline ECDSA verification and atomic provisioning.
12. **Self-Hosted Enterprise Fleet Console (`Dockerfile.fleet`) + Compliance Evidence Export**
    - Lightweight Docker + SQLite (`WAL`) dashboard hosted strictly inside the customer's own VPC (0 third-party cloud telemetry), now featuring **3 selectable UI themes** (`Dark Sovereign`, `Light Sovereign Warm`, and `Crisp Light`).
    - **1-Click Compliance Evidence Export (`/api/v1/compliance-export`):** generates a SHA-256 integrity-hashed SOC2 / ISO 27001 / GDPR compliance attestation report across all company endpoints.
    - Secret-free, query-stripped HTTPS SIEM webhook emitter (bounded 16-slot dispatch) for Microsoft Sentinel, Splunk HEC, and Datadog.

---

## 4. Independent Verification Record

- **19 Red-Team, Static, Fuzzing & Enterprise VM Assessment Rounds (`K1–K100`)** documented in `AUDIT-REMEDIATION-LEDGER.md` & `security-audit.html`.
- **~1,430+ automated regression tests** passing; **0 Warnings, 0 Errors** across all .NET 10 Release builds (Windows, macOS, Linux, CLI, Setup, Fleet).
