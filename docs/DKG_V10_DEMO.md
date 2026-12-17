# Ironshroud + OriginTrail DKG v10 Live Demo & Verification Guide

This walkthrough demonstrates Ironshroud reading and writing sanitized AI-agent threat findings in a local **OriginTrail DKG v10.1.2+ Edge Node** across **Working Memory (WM)** and **Shared Working Memory (SWM)** using public HTTP and MCP interfaces on **Windows**, **Linux**, or **macOS**.

---

## 1. Prerequisites

1. **Ironshroud `v1.5.4+`** (installed from [Releases](https://github.com/a-51-50/Ironshroud/releases) or built from source with `.NET 10`).
2. **Node.js (`>= 22.23.5`, `24.22.3`, or `26.13.1` per DKG `10.1.2` `node-security` check)** and a running **OriginTrail DKG v10.1.2+ Edge Node** (`--role edge --store oxigraph`).
   - Standalone Ironshroud DKG home listens on `http://127.0.0.1:9200` (`~/.dkg`, `%LOCALAPPDATA%\Ironshroud\modules\dkg-home`, or `$DKG_HOME`).
   - Optional Blackbox-bundled DKG home listens on `http://127.0.0.1:9320`.
3. Verify the local node responds with its agent identity:

```bash
curl -s http://127.0.0.1:9200/api/status
```

---

## 2. Automated End-to-End Integration Test (Live Node)

Run the gated live integration test suite against your local running DKG v10 Edge Node:

**Windows (PowerShell):**
```powershell
.\scripts\test-dkg-live.ps1
# Optional custom DKG_HOME:
.\scripts\test-dkg-live.ps1 -DkgHome "$env:LOCALAPPDATA\Ironshroud\modules\dkg-home"
```

**Linux / macOS (Bash):**
```bash
chmod +x ./scripts/test-dkg-live.sh
./scripts/test-dkg-live.sh
# Optional custom DKG_HOME:
./scripts/test-dkg-live.sh "$HOME/.dkg"
```

Expected flow executed by `DkgMemoryLiveIntegrationTests`:
1. Connects to `127.0.0.1:{api.port}` with `Authorization: Bearer <auth.token>` from DKG home.
2. Calls `GET /api/agent/identity` and verifies active agent DID/address.
3. Ensures private Context Graph `ironshroud-live-test-cg` exists (`POST /api/context-graph/create`).
4. Writes a redacted PROV-O threat finding into Working Memory (`POST /api/knowledge-assets` + `wm/finalize`).
5. Reads back WM quads via `GET /api/knowledge-assets/{name}/wm/quads`.
6. Shares the finalized asset to Shared Working Memory (`POST /api/knowledge-assets/{name}/swm/share` with `{ "entities": "all", "skipSeal": false }`).
7. Executes a scoped `POST /api/query` on `shared-working-memory` and asserts the indicator returns cleanly.

---

## 3. MCP Interactive Walkthrough (3–5 Minute Demo Script)

Start Ironshroud's cross-platform stdio MCP server (`src/Ironshroud.McpServer`):

```bash
dotnet run --project src/Ironshroud.McpServer -c Release
```

Connect your agent client (**OpenClaw**, **Hermes**, **Claude Code**, **Claude Desktop**, **Cursor**, or a JSON-RPC stdin session) and run the 4 DKG memory steps:

1. **Verify DKG node & Context Graphs (`ironshroud_dkg_status`):**
   - Expect `status: "OK"`, active `agentAddress`, `agentDid`, and `contextGraphCount`.
2. **Record a sanitized finding into private Working Memory (`ironshroud_record_threat_memory_wm`):**
   - Arguments: `contextGraphId: "ironshroud-security-memory"`, `assetName: "demo-c2-finding"`, `indicator: "evil-c2.example"`, `indicatorType: "domain"`, `category: "c2-beaconing"`, `severity: "high"`, `summary: "Blocked suspicious script under C:\\Users\\alice\\agent with Bearer secret-token-12345"`.
   - Note that user paths (`alice`) and tokens (`secret-token-12345`) are automatically redacted before quads hit the DKG node.
3. **Promote the finding to Shared Working Memory (`ironshroud_share_threat_memory_swm`):**
   - Arguments: `contextGraphId: "ironshroud-security-memory"`, `assetName: "demo-c2-finding"`.
   - Expect `swmShared: true` and `promotedCount > 0`.
4. **Query from a peer agent (`ironshroud_query_threat_memory`):**
   - Arguments: `contextGraphId: "ironshroud-security-memory"`, `indicator: "evil-c2.example"`, `view: "shared-working-memory"`.
   - Expect structured match telemetry plus `enforcesBlock: false` (advisory-only).
