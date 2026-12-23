# LockTier v1.2.2 — Honest Capability & Boundary Matrix

**Scope:** Community Edition and Enterprise overlay as verified through Rounds R1–R97 (baseline `19b8d5b` + R66–R97 commits). Evidence tags: `[LOCAL-HARNESS]`, `[FUZZ-CORPUS]`, `[HEADLESS-UI]`; no live OS firewall/registry/Defender mutation tests were performed.

> **Boundary statement:** LockTier is a **cooperative, user-mode security layer** plus OS-firewall/IPC adapters. "Deterministic block" below means the LockTier path reliably returns a block/deny verdict or refuses the action **when that path is actually used** (hook, bridge, proxy, scanner, wrapper, or service API). It is not a kernel sandbox and cannot stop code that bypasses those paths. Items that require OS/container/kernel enforcement are listed separately in Section 3.

---

## 1. What LockTier deterministically blocks

### 1.1 AI agent hooks, command guard & shell deobfuscation
| Capability | Where | Verified behavior |
|---|---|---|
| Protected credential/secret/hook path **reads, writes, deletes, permission changes, execution, exfiltration** | `AgentCommandGuard` Python helper (all harness hooks), `AgentPolicyEngine`, native runner | Canonicalizes paths (POSIX/Windows, `~`, `$HOME`, short 8.3 names, ADS `:stream`, trailing dots/spaces, double slashes, Unicode/ANSI-C/brace expansion, caret/backtick/quote/backslash obfuscation, `\\?\` prefixes); checks delete → write → read → hidden-read → permissions → exfiltration → execution; inbound/outbound redirects and redirection arguments separated. |
| In-place edits (`sed -i`, `perl -i`, `tee`), copy/move/install/rsync/scp/redirection/xargs/find `-exec` writes to protected paths | Python helper | Classified as `write`/`permissions`/`blocked`; write label precedes indirect-read label so in-place edits are not downgraded to `read`; command-substitution closing parentheses normalized. |
| Shell nesting / uninspectable obfuscation | Python hook helper | Unwraps `sh -c`, `bash -lc`, PowerShell `-Command/-EncodedCommand`, cmd, Python/Node inline, `eval/exec`, base64/hex/ANSI-C/brace/IFS; fails closed at recursion/work/depth budgets or unclosed substitutions. |
| Agent hook self-defense / tampering | Guard helper + native runner | Blocks hook-disable payloads (the `disable` + `AllHooks` key in escaped Unicode/zero-width/control-char, fullwidth/confusable/multilingual forms), and blocks stopping/disabling LockTier service/process or modifying hook config scripts. |
| Indirect reads and exfiltration | Guard helper | Blocks inline interpreters reading protected files, stdin redirection `<`, non-HTTP exfil clients (`nc`, `ncat`, `socat`, `ssh`, `scp`, `rsync`, `curl`, `wget`, etc.) and pipes carrying protected data; client names matched as command tokens so `~/.ssh` paths do not false-positive. |
| Destructive/privileged actions | `AgentPolicyEngine` | Destructive shell (`rm -rf /`, `del /f /s /q`, `format c:`, `sudo`, `chmod 777`) returns **Ask** (approval), not silent allow; explicit credential exfil/malicious command patterns return **Block**. |
| Malicious/injection content in MCP configs and agent instruction writes | `LocalMcpAgentGuard`, `AgentPolicyEngine`, `AiAgentConfigAuditScanner` | Hidden Unicode (tags, BiDi, zero-width, variation selectors), prompt-injection phrases (English + multilingual, homoglyph/accent/fullwidth/NFKC, JSON `\uXXXX` escapes), tool-poisoning patterns, insecure `http://` remote MCP URLs, workspace shadow MCP configs (flag unless approved), lifecycle hook payloads (curl|sh, PowerShell enc, mshta, certutil, etc.). |
| Rug-pull drift of pinned MCP configs | `LocalMcpAgentGuard` | Stores path→SHA-256 baseline; changed config without explicit approval reports `skill:mcp-rugpull`; corrupt/truncated pin store fails closed with `skill:mcp-pin-store-corrupt` and is not auto-rewritten unless `approvePins` explicitly rebuilds it (R90-01). |
| Malicious AI/MCP package supply chain | `LocalMcpAgentGuard`/`AiAgentConfigAuditScanner` + Bloom filter | Flags packages matching a loaded signed/threshold Bloom filter; optional CLI `--verify-registries` detects npm/PyPI 404 rotsquatting **only when Strict Offline is inactive**; offline callers get 0 registry requests (R95-01). |

### 1.2 DLP, secret scanning & gateway
| Capability | Where | Verified behavior |
|---|---|---|
| Known API keys, private keys, tokens, DB connection strings, hardcoded passwords | `LocalDataProtectionGuard.ScanText`, `LockTierGatewayEngine` | Regex rules for PEM/PGP/PuTTY, OpenAI/Anthropic, Stripe live/webhook, GitHub/GitLab/npm/PyPI/HuggingFace/OpenDuckG/Telegram/Slack/Google/AWS/Azure, JWT, Bearer, DB URLs, hardcoded secret env names. Visible Unicode-obfuscated secrets are also scanned after invisible-character stripping. |
| Developer placeholder/documentation false-positive suppression | `LocalDataProtectionGuard.IsKnownPlaceholderOrDocExample` | Suppresses documented samples (`AKIA…EXAMPLE`, jwt.io sample), `xxxxxxxx`/`00000000`, placeholder/test-fixture markers (`replace`, `with_your`, `your_*`, `change-me/change_me/changeit`, `dummy/fake/mock/sample/fixture`, `test-/_/-test`, `qwerty`, etc.) and local-dev DB hosts; real-looking controls remain detected (R91-01). |
| Gateway outbound/inbound secret & PII enforcement | `LockTierGatewayEngine` (+ Enterprise `EnterpriseDlpEngine`) | `block` mode rejects outbound DLP hits (HTTP 403), redacts in place when configured, inspects response headers/body/SSE chunks, blocks non-redactable encoded/obfuscated secrets, handles binary/streaming/SSE/442/compressed bodies with bounded decompression and 4 MiB inspection cap; Enterprise PII/custom DLP + SIEM events when licensed. |
| Gateway request parsing hardening | `LockTierGatewayEngine` | Rejects duplicate/conflicting `Content-Length` + `Transfer-Encoding`, duplicate `Content-Length`, oversized header counts (100), non-loopback Host / Host confusion, browser `Origin` CSRF/DNS rebinding, WebSocket upgrades, TRACE/CONNECT/TRACK, header smuggling, gateway-auth token leakage; peer/body limits fail closed; response writes bounded; IPC dispatcher write/read timeouts. |
| SSE split-secret DLP | Gateway SSE inspector | Per-field semantic buffers and generic JSON-leaf extraction plus compressed-SSE bounded decode prevent cross-field/cross-chunk and unlisted vendor-field secret splitting (R77). |
| Secret-vault boundary | Gateway + `AgentSecretVault` | Injected vault secrets are not allowed to leak into responses/headers; placeholder substitution is host-scoped, refuses unsafe body contexts (tool_use/URL/Markdown), and vault master key uses OS keystore/DPAPI (R83, R70-era). |
| Clipboard ClickFix / crypto-clipper | `ClipboardClickFixGuard` | Blocks ClickFix lures (padded/trimmed head+tail surfaces, hidden PowerShell tabs/encoded, `iwr/irm|iex`, curl/wget/process-substitution pipes, mshta, certutil) and rapid cross-chain/zero-width-obfuscated crypto address swaps; warns/auto-clears high-risk clipboard secrets (R85). |
| Enterprise DLP packs | `EnterpriseDlpPacks` | Curated packs compile with `RegexOptions.NonBacktracking` and are validated before save; unknown pack IDs rejected; atomic/safe writes (R68). |

### 1.3 Non-custodial agent payment guard
| Capability | Where | Verified behavior |
|---|---|---|
| Payment/signing tool classification | `AgentPaymentGuardEngine` | Canonicalizes tool names (NFKC, homoglyphs, zero-width, camelCase, separators) and matches payment/signing tokens; fails closed for blind signing (`eth_signTypedData*`, `personal_sign`, Solana signAll), authority changes (`setAuthority`, `updateAuthority`), raw transaction fields/methods (`eth_sendRawTransaction`, `raw_tx`, etc.) (R84). |
| Outbound x402/L402 HTTP payments | `AgentPaymentGuardEngine` + `PaymentSpendLedger` | Blocks duplicate payment headers, malformed payloads, missing/unknown/negative/NaN/Infinity/overflow amounts, disallowed domains/tokens/recipients; enforces per-tx/hour/day USD caps and tx/minute; cross-process lock + atomic ledger save; `50×$0.05` concurrency caps verified (R84). |
| Payment policy corruption | `AgentPaymentGuardPolicyStore`/engine | Corrupt ledger/policy fails closed for payment contexts; atomic temp+move writes; allowlist/stablecoin registry canonicalized. |

### 1.4 Local persistence, crash recovery, OS posture & installation
| Capability | Where | Verified behavior |
|---|---|---|
| Corrupt SQLite history DB | `HistoryStore` | Recovers from `SQLITE_CORRUPT` (11) and `SQLITE_NOTADB` (26) by moving aside DB/WAL/SHM and recreating schema; unique millisecond+GUID `.corrupt-*` backups with `overwrite:false` preserve multiple forensic copies (R90-02/04). |
| Guard failure policy store | `AgentGuardFailurePolicyStore` + generated Python/OpenCode hooks | Atomic temp+move write, 128-byte bound; existing truncated/empty/oversized/unrecognized policy fails **closed**; explicit `fail-open` token or missing file remains default open; env strict override preserved (R90-03). |
| Other atomic/safe stores | Approved MCP allowlist, enterprise admin config, compliance evidence bundle, payment policy/ledger, protection settings | Unique/bounded names, reparse-point checks, `overwrite:false`, fail-closed corruption handling; compliance bundle writes executable/sanitized fields; fixed millisecond/guid filenames (R66–R67, R90). |
| OS hardening audit | `OsHardeningAuditor` | Registry reads tri-state: missing/unreadable yields **WARN** not PASS; Privacy Shield check honors active `LOCKTIER_DATA_DIR`/Local/Common paths and requires bounded valid JSON with `enabled:true`; Linux/macOS helper processes bounded, killed on timeout; remediation/rollback IDs exact-match constants (no interpolation/injection); UAC elevation via absolute System32 paths, cancel returns clean no-change result (R87). |
| Setup/payload integrity | `LockTier.Setup` | Checks embedded zip path traversal; publish generates payload SHA-256 manifest embedded in Setup; verifier fails closed on missing/empty/malformed/traversal/tampered/missing/unlisted/extra files and planted temp manifest; dev fallback retains PE header validation (R88). |
| PowerShell resolution in module installer | `OptionalModuleInstaller` | Ignores user-writable PATH; only Program Files `PowerShell\7\pwsh.exe` then absolute System32 Windows PowerShell; Unix fixed absolute paths (R88-01). |

### 1.5 Ransomware / clipboard / downloads / persistence guards
| Capability | Where | Verified behavior |
|---|---|---|
| Known ransomware extensions and note filenames | `AntiRansomwareWatcher` | Alerts on known extensions (`.lockbit`, `.akira`, `.blackcat`, `.alphv`, `.royal`, `.play`, `.rhysida`, `.clop`, etc.) and known ransom-note patterns; markdown recovery docs are not flagged. |
| Mass-rename bursts | `AntiRansomwareWatcher` | ≥8 renames of unknown extensions within 3 s in document paths alerts as `ioc:behavior:ransomware-mass-rename-burst`, with developer-path/temp-extension exclusions for 0-FP controls. |
| Downloads re-hash and coverage | `DownloadsThreatWatcher` | Subscribes `Created`/`Changed`/`Renamed`; per-path generation versioning rehashes after partial writes/rename-away-back; covers `.lnk/.wsf/.wsh/.vbe/.cpl/.msc/.reg/.psm1/.psd1/.jar` plus code/scripts/archives (R85). |
| Hosts file tampering | `PersistenceAndHostsGuard` | Tracks SHA-256 + domain→address mapping; alerts on new domains, changed mapping for existing domains, removed mappings, single-label names (`wpad`, `intranet`), ignoring standard localhost/ip6 names and `.local/.internal` domains (R89). |
| Startup persistence entries | `PersistenceAndHostsGuard` | Tracks every Startup file except `desktop.ini` (no vendor-prefix allowlist); new/changed entries alert with SHA-256; baseline scan records existing entries without alert (R89). |

### 1.6 Enterprise licensing, compliance, deployment & strict offline
| Capability | Where | Verified behavior |
|---|---|---|
| Offline Enterprise license validation | `LockTierLicenseVerifier` (Enterprise overlay ECDSA P-256 `islic1.`; Community stub fails closed) | No phone-home; expired/tampered/revoked/spoofed keys rejected; features/modules gate Enterprise UI and DLP/SIEM features. |
| Enterprise compliance evidence bundle | `ComplianceEvidencePackBuilder` + `EnterpriseCompliancePageViewModel` | 1-click local zip with JSON/markdown/csv/SHA-256 manifest; bounded sanitized fields, no raw secrets; local MCP asset discovery and DLP pack selection are filesystem-only. |
| Deployment kit | `EnterpriseDeploymentKitGenerator` | Deterministic, sanitized MDM/Intune/Jamf/Ansible/Fleet/CI templates with HTTPS-only fleet endpoint validation, known DLP pack allowlist, pinned checksums/scripts; pure text generation, no network. |
| Strict Offline Mode | `StrictOfflineGate` + `LockTierGuardModeStore` | Active via `LOCKTIER_OFFLINE=1/true`, `offlineMode:true` in `locktierguard-mode.json`/`LOCKTIER_OFFLINE_CONFIG`, or managed policy `ForceStrictOffline` (via `LockTierGuardModeStore` paths). Verified zero outbound calls in: community feed, VirusTotal, OpenDKG relay, Guard push/relay, Privacy Shield source updater, Runtime Shields refresh, UpdateCheckService, HIBP breach check, scanner registry verification, Gateway upstream forwarding (HTTP 503 `locktier_gateway_offline`), and Enterprise Fleet heartbeat. |
| IPC/service authorization | `IpcRequestDispatcher`, Windows pipe DACL/SID + Unix peer-uid checks | Bounded read/write timeouts, max frame size/rate, duplicate-JSON-key rejection, read-only/public redaction; write/private commands require verified installed client/elevated admin (Windows) or root/admin group (Unix). |

---

## 2. What LockTier warns/audits on (not a hard stop by itself)

| Area | Behavior / limit |
|---|---|
| Agent policy destructive commands | `sudo`, `rm -rf`, `chmod 777`, format commands return **Ask** (requires explicit approval) rather than automatic Block; `Ask` depends on host harness honoring it. |
| MCP tool poisoning, unpinned `@latest`, shadow configs | Static indicators produce findings/warnings; workspace-local `.mcp.json/.cursor/.vscode` configs are flagged until explicitly approved; legitimate MCP servers with no indicator are not proven benign. |
| Local MCP/Bloom package check | Only flags packages present in the loaded signed/threshold Bloom index (no online reputation unless opt-in registry check); unpinned packages are medium warnings; first-time registration of a new MCP config is pinned as baseline unless workspace shadow. |
| DLP scanning boundaries | `ScanText` is text-based and pattern-based; binary/large files (>2 MiB full scan; >20 MiB skipped), zero-length files, symlinks skipped; unknown secret formats, encrypted archives, images/OCR/audio, or secrets split across unrelated files are not detected; placeholder suppression can skip tokens containing dummy markers (`test_`, `example`, repeated/sequential patterns not filtered globally to preserve true-positive test vectors). |
| Gateway inspection caps | Bodies >4 MiB, base64/hex decode counts beyond per-request budgets, or unredactable encoded secrets are **blocked fail-closed** in `block` mode, but in `audit`/non-block mode findings are logged/audited only; SSE/streaming inspection is bounded by buffers; unknown content encodings fail closed rather than decode. |
| Anti-ransomware watcher | Heuristic, not kernel minifilter: only reacts to `FileSystemWatcher` `Created`/`Renamed` events (not in-place rewrites or open/write handles), burst counting deliberately skips build/VCS/temp path segments (`.git`, `node_modules`, `bin`, `obj`, `target`, `.venv`, etc.) and temporary extensions (`~$*`, `.tmp`, `.part`) for developer FP control; no `FileSystemWatcher.Error` overflow handler; known extension/note checks still apply regardless; does not prevent encryption or restore files. |
| Downloads watcher | Hashes after ~450 ms settle on `Created`/`Changed`/`Renamed`; skips files >150 MB and non-watched extensions; `.env`/`.png` not watched; verdict/reaction is callback/UI-driven; no active file quarantine by itself. |
| Clipboard guard | Inspects head/tail (16 KiB each after trim) of oversized clipboard text; content in the middle beyond those windows is not scanned; OS clipboard APIs are only mutated by explicit clear actions; clipboard is user-controlled input. |
| Persistence/Startup & hosts guard | Detects after-the-fact hosts/startup changes on a ~60 s periodic poll (not real-time prevention, no automatic revert); files >32 MiB are represented as `"present"` rather than content-hashed; same-user state file is user-writable; only Startup directory + hosts file, not registry Run keys/services/scheduled tasks; standard `.local/.internal` hosts domains are treated benign. |
| OS hardening audit | Posture is **read-only by default**; warnings (WARN) do not remediate automatically; auto-remediation is opt-in via explicit UI/CLI `--apply` and can require UAC; Linux/macOS rollback routes are not wired to CLI rollback; missing registry values inside an existing key may follow Windows defaults; audit does not guarantee CIS/STIG compliance. |
| Enterprise license/compliance | Offline ECDSA verification proves key signature/expiry/feature claims, not organizational intent; Community mode uses stub verifier failing closed; compliance bundle is a local self-attestation snapshot, not third-party audited attestation; MCP discovery scans configured local IDE locations (bounded to 16 MiB/4096 assets/depth 64) and is not exhaustive of every disk location; DLP packs are curated regex/inspection rules, not legal certification. |
| Strict Offline Mode | Enforced cooperatively by LockTier components that check the gate; it is not an OS firewall/DNS sink for other processes. `StrictOfflineGate.IsActive()` alone does not read Core managed policy; paths using `LockTierGuardModeStore.IsStrictOfflineActive()` also honor managed `ForceStrictOffline`. Loopback probes for local optional modules (`OptionalModuleProbe`, local runtime ports) remain local IPC, not internet egress. Same-user can edit user-writable `locktierguard-mode.json` to turn mode off (tamper is outside same-user threat model). |
| Release/setup residual | Setup/desktop still elevate a user-writable per-user `LockTier.Service.exe` via UAC; `install-cli.sh` resolves system tools from PATH (pre-existing residual; R88 audit). `LockTier.Fleet.csproj` is outside `LockTier.sln` and not built by R97. |
| Settings store residual | Some user preference stores (`CommunityFeedSettingsStore`, `FirewallDefaultsStore`, `DkgContextAnnotator`, `UpgradeDataGuard`) still use direct `File.WriteAllText`; a crash can reset user preferences/false-positive lists, no privilege boundary/credential exposure (R90 residual). |

---

## 3. What inherently requires an OS / container / kernel sandbox

These cannot be solved reliably by a user-mode, cooperative scanner or proxy and require OS controls (firewall/WFP/BPF, AppContainer/seccomp/Job Objects, kernel minifilter/ETW/AMSI, signed OS installer/elevation broker, hardware/TPM, or VM isolation):

| Threat / scenario | Why LockTier user-mode cannot deterministically stop it | Recommended boundary |
|---|---|---|
| Arbitrary dynamic Python/Node/Ruby/shell string construction executed **after** the hook approves a tool call, or non-cooperative code/IDE/agent processes | A static/deobfuscation parser cannot decide every runtime-built string/encoded payload; hooks are advisory unless harness enforces them | OS/container sandbox (AppContainer/Job Object/seccomp/landlock), EDR/AMSI/kernel driver, network egress allowlist at host firewall/VPC |
| Unhooked processes reading `~/.ssh`, browser credentials, wallet files, or sending them out | LockTier file/bash hooks only see agent tool calls routed through them; arbitrary processes bypass them | OS ACLs/EDR/least privilege, seccomp/AppContainer, full-disk/memory encryption, hardware keystore |
| Actual firewall/network enforcement (connections, DNS interception, per-app egress) | LockTier's adapters call OS firewall/DNS APIs (Windows Defender Firewall/nftables/PF); without installed service/OS permissions LockTier cannot block packets | OS firewall (WFP/nftables/pf), network policy, VPN/proxy with enforcement |
| Ransomware encryption prevention/rollback | `AntiRansomwareWatcher` is an event heuristic, not a kernel minifilter; cannot pre-empt file writes or restore shadow copies | Controlled Folder Access/minifilter/EDR, offline immutable backups, least privilege |
| Enforcing Strict Offline across the whole machine | LockTier gates its own outbound components; other processes can still reach the network; user-mode settings are same-user writable | Network namespace/firewall egress deny, DNS blackhole, air-gap/VLAN policy |
| Protection of LocalAppData/ProgramData configs, license, guard-mode file from same-user admin/malware or pre-UAC binary replacement | Same-user can write user AppData; Setup/desktop elevates user-writable per-user service binary; UAC consent prompts are an OS boundary | Installer/service in admin-owned Program Files with signed installer/MSI, service hardening, OS ACLs, secure boot/TPM, signed binaries |
| Memory-resident secrets, keylogging, screen capture, malicious driver/firmware, physical/USB attacks | Outside text/IPC/proxy inspection scope | OS hardening, memory protection, secure hardware/TPM, endpoint DLP/EDR, physical controls |
| Semantic/novel prompt injection and social engineering | LockTier uses normalized phrase/pattern/homoglyph heuristics + local semantic scoring; human-language novelty can evade; no model-level guarantee | Treat model/agent output as untrusted; least privilege tool allowlists, human approval, sandboxed execution |
| Smart-contract transaction final semantics / off-chain payment verification | Payment guard validates tool names, selectors, caps, recipients/domains, amounts and fails closed on blind signing/raw tx, but cannot simulate arbitrary contract effects or verify on-chain state offline | Wallet hardware confirmation, transaction simulation, on-chain policy/account abstraction, separate signer with allowlists |
| Content inside encrypted/encoded archives or binary executables, OCR/images | DLP/gateway text/regex scanning cannot inspect encrypted payloads or arbitrary binary behavior; gateway with unknown encoding fails closed but benign encrypted files are opaque | Sandbox detonation, EDR/AV, format-aware decryption gateways, data classification at source |
| Platform-conditional Linux/macOS/Unix kernel/BPF/nftables behavior on Windows host | Test projects are `IsTestProject=false` on Windows and could not execute here | Run the platform suites natively on Linux/macOS CI/VMs (and enterprise Fleet console if in scope) |

---

## 4. Verification status and residual notes (honest accounting)

- **R96 full sweep:** Presentation 667/667, UI.Avalonia 279/279, Contracts P0 3344/3344 (after fixing 44 guard regressions), Persistence 27/27, McpServer 39/39, Service 172/172, Service.Hosting 62/62, Infrastructure.Windows 177/177, Core 227/229 (2 env symlink privilege failures only). Seven platform-conditional test projects execute on Linux/macOS only.
- **R97 dual-edition build:** Community and Enterprise overlay both 0 warnings/0 errors; Enterprise tests 12/12.
- **R92 performance:** 10,000 iterations across DLP/Deobfuscator/Policy/Bloom/Payment kept heap +132 KiB and handles +0; no undisposed streams.
- **R93 regex latency:** all 110 reflected static/generated patterns + complex inline patterns <5 ms on 64 KB adversarial corpus after fixes (worst ~4.6 ms; host-dependent).
- **R94 headless UI:** 2 cycles × 19 pages, 3 Agent Protection sub-tabs, 10 themes, Simple/Mini/Advanced switching with layout — 0 exceptions; headless only (no GPU/native window manager verification).
- **R95 strict offline:** Scanner registry (R95-01), Gateway upstream (R95-02), Enterprise Fleet heartbeat (R95-03) now fail closed with zero outbound requests; HIBP/RuntimeShields/Compliance/MCP discovery/Deployment Kit controls held.
- **Known pre-existing/limitation items:** Core symlink tests need Windows `SeCreateSymbolicLinkPrivilege`; Unix/macOS desktop/service suites run only on native hosts; `LockTier.Fleet.csproj` not part of solution; user-writable config/elevation residual; direct-write preference stores residual; R88/R89/R90/R93/R95 limits listed above.
