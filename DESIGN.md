# IronShroud DKG v10 Integration Design Brief

**Integration:** IronShroud (`a-51-50/Ironshroud`)  
**Maintainer:** [@a-51-50](https://github.com/a-51-50) (`51-50`) — committed to at least 6 months of active maintenance and cross-platform support across Windows, Linux, and macOS  
**License:** `GPL-3.0-or-later` ([`LICENSE`](LICENSE))  
**Requires DKG Node:** OriginTrail DKG Edge Node `>= 10.1.2` (`--role edge --store oxigraph`)  
**Memory Layers (Round 1 Scope):** Working Memory (`WM`) and Shared Working Memory (`SWM`)  
**Public Interfaces Used:** Local loopback HTTP API (`http-api` over `127.0.0.1`) and local stdio MCP server (`mcp`)  

---

## 1. Problem & Target User

Developers and security operators running local AI coding and automation agents (**OpenClaw**, **Hermes**, **Claude Code**, **Claude Desktop**, **Cursor**, **Codex**, and generic MCP clients) face three recurring operational gaps:

1. **Fragmented local security memory:** When IronShroud's firewall, Agent Command Guard, or AI Analyst observes a suspicious outbound domain, malicious package, prompt-injection skill, or blocked command on one agent session, that knowledge stays trapped inside host-local SQLite/JSONL logs. Peer agents or secondary sessions repeat the same mistakes instead of querying shared, structured memory.
2. **Unsanitized telemetry risk:** Blindly forwarding raw workstation logs, command lines, or API credentials into shared graphs leaks sensitive user paths and tokens.
3. **Unsafe auto-enforcement:** Treating unverified community or peer claims as binding firewall rules creates availability and self-DoS risks.

IronShroud solves this with an **agent-first, local-first security memory layer**: security findings stay private in local **Working Memory (WM)** by default, get scrubbed of user paths and credentials before RDF quad generation, and can be explicitly promoted into **Shared Working Memory (SWM)** within bound Context Graphs so collaborating agents can query them — while keeping firewall enforcement strictly operator-controlled and advisory (`EnforcesBlock = false`).

---

## 2. Architecture & DKG v10 Interface Discipline

IronShroud interacts with a local OriginTrail DKG v10 Edge Node **exclusively through public interfaces** (`DkgMemoryClient` in `src/IronShroud.Contracts/Dkg/DkgMemoryClient.cs` and `DkgMemoryTools` in `src/IronShroud.McpServer/DkgMemoryTools.cs`):

- **Zero internal coupling:** IronShroud does not import `@origintrail-official/dkg-*` Node internals and does not modify DKG node source code.
- **Loopback + Bearer auth binding:** `DkgMemoryClient` rejects non-loopback URIs (`ArgumentException`), reads the active port (`api.port`, defaulting to `9200` or `9320` for bundled installs) and `auth.token` from the resolved DKG home via `DkgHomeResolver`, and sends `Authorization: Bearer <token>` on authenticated HTTP requests.
- **Cross-platform IPC & runtime parity:** Runs on **Windows**, **Linux**, and **macOS** (`IronShroud.Contracts`, `IronShroud.Presentation`, `IronShroud.McpServer`, `IronShroud.Desktop.Avalonia.*`). On Unix, `IronShroud.McpServer` communicates with `IronShroud.Service` over `/var/run/ironshroud/ironshroud.sock` (or `IRONSHROUD_IPC_SOCKET`) and locates `~/.dkg` / `~/.local/share/hermes/blackbox/dkg` / `DKG_HOME`; on Windows, it uses named pipe `IronShroud.Service.v1` and `%LOCALAPPDATA%\IronShroud\modules\dkg-home` / `hermes\blackbox\dkg`.

```text
+-------------------------------------------------------------------+
| AI Agent (OpenClaw / Hermes / Claude Code / Cursor / Codex)       |
+---------------------+-------------------------------+-------------+
                      | stdio MCP                     | guarded cmds
                      v                               v
+----------------------------------+    +---------------------------+
| IronShroud.McpServer (net10.0 stdio)  |    | IronShroud Service & Guard     |
|  - ironshroud_dkg_status              |    |  - Sockets / DNS / Rules  |
|  - ironshroud_query_threat_memory     |    |  - AI Analyst triage      |
|  - ironshroud_record_threat_memory_wm |    +-------------+-------------+
|  - ironshroud_share_threat_memory_swm |                  |
+---------------------+------------+                  | opt-in save
                      |                               v
                      |        +------------------------------------+
                      +------->| DkgMemoryClient (loopback HTTP +   |
                               | Bearer auth.token, privacy-redacted|
                               | PROV-O / RDF triples)              |
                               +------------------+-----------------+
                                                  | 127.0.0.1:9200/9320
                                                  v
                               +------------------------------------+
                               | Local DKG v10.1.2+ Edge Node       |
                               |  - Context Graph (WM -> SWM)       |
                               |  - Oxigraph Store + SPARQL /query  |
                               +------------------------------------+
```

---

## 3. Memory Layers & DKG v10 Primitives Used

IronShroud maps its threat-intelligence lifecycle directly onto DKG v10 primitives:

| DKG v10 Primitive / Layer | How IronShroud Uses It | Endpoints / Operations |
| --- | --- | --- |
| `ContextGraph` | Scoped workspace container (`ironshroud-security-memory` or operator-chosen graph id, defaulting to `accessPolicy: 1` private) | `GET /api/context-graph/list`, `GET /api/context-graph/exists`, `POST /api/context-graph/create` |
| `KnowledgeAsset` & `Assertion` | One sanitized threat finding per named Knowledge Asset using PROV-O + `https://ironshroud.opendkg.org/ns/threat#` triples | `POST /api/knowledge-assets`, `POST .../wm/write`, `POST .../wm/finalize`, `GET .../wm/quads` |
| **Working Memory (`WM`)** | Private local staging & investigation memory (`view: "working-memory"` scoped by `agentAddress` via `GET /api/agent/identity`) | `WriteFindingToWorkingMemoryAsync`, `ReadWorkingMemoryQuadsAsync`, `QueryThreatMemoryAsync` |
| **Shared Working Memory (`SWM`)** | Explicit operator/agent promotion of finalized threat Knowledge Assets so peer agents in the bound Context Graph can query shared security warnings | `POST /api/knowledge-assets/{name}/swm/share` (`entities: "all", skipSeal: false`), `POST /api/query` |
| `Entity` & `Curator` | Finding subjects (`.../threat#finding/{id}`), attributed components (`prov:wasAttributedTo`), and signed curator context annotations in `DkgContextAnnotator` | `DkgContextAnnotator.QueryLiveContextAsync` + local false-positive overrides (`EnforcesBlock = false`) |

### Privacy-by-Default & Redaction Pipeline

Before any quad leaves the local process (`DkgThreatQuadBuilder.Sanitize`), IronShroud automatically strips:
- Windows (`C:\Users\<name>\...`) and Unix (`/Users/<name>/...`, `/home/<name>/...`) home directory usernames -> `<USER_HOME>`
- `Bearer <token>` headers, `sk-*`, `ghp_*`, `AIza*` API keys, and `-----BEGIN ...-----` PEM private key blocks -> `<REDACTED_TOKEN>` / `<REDACTED_PEM>`
- All `POST /api/query` filter strings pass through `EscapeSparqlLiteral` to prevent SPARQL injection.
- No on-chain Verifiable Memory write calls exist anywhere in the Round 1 implementation.

---

## 4. Promotion Path to Verifiable Memory & Context Oracles (Round 2)

In Round 1, IronShroud operates strictly within **WM** and **SWM** (zero on-chain writes). For Round 2, the natural graduation path connects IronShroud's threat observations to **Verifiable Memory (`VM`)** and **Curator-backed Context Oracles**:

1. **Multi-Agent Corroboration Threshold in SWM:** Multiple distinct agent identities (verified via `/api/agent/identity`) record independent sightings of the same normalized indicator (domain, IP, npm/PyPI package, skill hash, or command signature) within a shared Context Graph.
2. **Curator Attestation & False-Positive Filtering:** A designated human/service curator reviews corroborated SWM assertions alongside IronShroud's local false-positive ledger before signing an endorsement.
3. **Verifiable Memory Anchoring & Context Oracles:** Approved high-confidence threat collections graduate to on-chain Verifiable Memory via DKG VM endpoints (`vm/publish` / UAL anchoring), allowing downstream agents and network Context Oracles to query cryptographically anchored provenance (`kaUal`, `merkleRoot`, `authorAddress`) while IronShroud still keeps automated firewall blocking strictly opt-in under explicit operator policy.

---

## 5. Security Notes, Verification & Maintenance Commitment

- **No automatic remote writes:** Both GUI actions (`SaveSelectedFindingToDkgWmCommand`, `ShareLastFindingToDkgSwmCommand`) and MCP tools (`ironshroud_record_threat_memory_wm`, `ironshroud_share_threat_memory_swm`) run only on explicit invocation.
- **No silent firewall mutation:** Live DKG queries populate `DkgContextAnnotation` with `EnforcesBlock => false`; local false-positive marks always take precedence.
- **Test coverage:** Unit tests (`DkgMemoryClientTests`, `IronshroudDkgToolsTests`, `DkgContextAnnotatorTests`) mock every DKG v10 HTTP route, error path, and redaction rule; gated live integration tests (`DkgMemoryLiveIntegrationTests` via `scripts/test-dkg-live.ps1` / `scripts/test-dkg-live.sh` with `IRONSHROUD_DKG_LIVE_TEST=1`) exercise end-to-end WM write, quad readback, SWM share, and scoped SPARQL query against a running local DKG v10 Edge Node.
- **Support & Maintenance:** Maintainer [@a-51-50](https://github.com/a-51-50) commits to maintaining compatibility with OriginTrail DKG v10 updates and IronShroud releases across Windows, Linux, and macOS for at least 6 months following initial integration.
