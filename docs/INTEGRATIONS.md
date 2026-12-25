# Optional integrations

LockTier's standard build is the local network monitor and firewall policy manager. Blackbox and
OriginTrail DKG are **optional third-party integrations**. LockTier checks their local loopback status,
can explicitly install/start the modules and provides a Blackbox settings/sync/report interface.
These operations require the user's choice or a separately enabled auto-sync preference; none of
them is on the per-connection firewall enforcement path.

> **Independent project notice:** LockTier is an independent open-source project by OpenDKG contributors
> and is not affiliated with, endorsed by, or sponsored by Umanitek or OriginTrail.

### LockTier Guard Thin Relay, Observatory & Signed Neural Model Sync (Open-License Threat Intel)

LockTier's Guard Dashboard, Neural Dashboard, and `locktier check` / `locktier neural` / `locktier gateway` CLI can optionally sync:
- the compact `~368 KB` SHA-256 & ECDSA P-256 verified local Bloom filter (`307,800+` open-license indicators) plus **17 ECDSA P-256 signed Runtime Shields** (`~0.01 ms` local negative checks, 3-node quorum for community flags),
- **ECDSA P-256 signed LockTier Neural AI ONNX bundles** (`https://guard.opendkg.org/v1/neural/*`, controlled by `AutoSyncModel`, governed by [NEURAL_MODEL_LICENSE.md](NEURAL_MODEL_LICENSE.md)), and
- **strictly opt-in zero-PII Neural Pattern Sharing** (OFF by default; emits fixed attack-family enums only) feeding the **8th Observatory cluster**.

- **Live LockTier Guard Observatory (8 Clusters):** <https://guard.opendkg.org/graph>
- **LockTier Neural AI Cluster Focus:** <https://guard.opendkg.org/?focus=neural>
- **Open Blackbox/DKG Ruleset Feed:** <https://guard.opendkg.org/v1/blackbox/ruleset>

### Hash-Only VirusTotal Lookup (`Integrations → Local file scan`)
Users with their own free or commercial VirusTotal API key can drop local files/folders into the **Drag & Drop** zone or use **`Choose file…`** / **`Choose folder…`**. LockTier validates every path fail-closed via `FileScanner.IsSafeLocalPath` (rejecting UNC/SMB shares, DOS device paths, mapped network drives, NTFS ADS, and reparse-point ancestors — `R108`), computes SHA-256 strictly locally, and never uploads file bytes. Strict Offline Mode and Enterprise MDM `ForceStrictOffline` block all VirusTotal requests (`R104`/`R105`).

Clicking **Open Dashboard** on the Agent Protection page opens the local Blackbox dashboard (`http://127.0.0.1:9700`) if a self-hosted Blackbox node is running; otherwise it opens LockTier's built-in offline **LockTier Agent & Threat Graph** window (zero Node.js required).

For Unix installs with explicit profile control (`--profile full|partial|slim|custom|enterprise`, `--install-dir`, `--license-file`, `--policy-file`), use `scripts/install-from-github.sh`.

Both **status probes** accept only loopback URLs; a non-loopback module endpoint is rejected.
This does not mean the third-party node, its package installer, sync or approved report submission
is offline-only: those components may communicate with peers or external endpoints.

The Microsoft Store MSIX build is **core-only**. It does not include these integrations, the
Blackbox/DKG installers or any agent-hook adapter. See [STORE.md](STORE.md).

Privacy Shield is a separate optional local DNS resolver; it is documented in
[PRIVACY_SHIELD.md](PRIVACY_SHIELD.md) and does not change adapter DNS automatically.

## Install buttons

The Security page has an **Install** button next to each module that is not connected. It opens a
visible PowerShell window only after a confirmation dialog:

- **DKG**: installs the pinned `@origintrail-official/dkg@10.1.2` into `%LOCALAPPDATA%\LockTier\modules\dkg` with `npm ci` from the embedded
  `package-lock.json`, sets a per-user `DKG_HOME`, runs the official interactive testnet setup
  (`--network testnet --role edge --store oxigraph`), disables the package's five-minute
  auto-updater, and starts the node. An existing LockTier-managed install with another version is
  stopped and upgraded.
- **Blackbox**: downloads the official Umanitek Windows installer to
  `%LOCALAPPDATA%\LockTier\modules\blackbox`, verifies its SHA-256 against the pinned digest in
  `OptionalModuleInstaller` (`261122F5E879596E88D63C30D5D36D12B4E155986F83AA3EB83ADEB406E41179`)
  and refuses to run on a mismatch, then runs it with `-StoreBackend oxigraph` (no Docker). Update
  the pin only after reviewing a new official vendor release. It then repairs the Python dependencies the dashboard
  needs (`aiohttp`, `cryptography`, `psutil`, FastAPI, uvicorn) and starts the dashboard at
  `http://127.0.0.1:9700`. The status probe only treats the dashboard as connected when
  `/api/graph-status` returns `mode`, `node_reachable`, `dkg_url` and `sync_progress`; another
  listener on 9700 is reported as `UNKNOWN`.

LockTier additionally checks **who owns the listening port**. On Windows the probe reads the owner
from the IP Helper TCP tables and resolves its name, path and command line without elevation:

- **Process observed**: the port belongs to the module runtime and its path or command line names
  the module. The status detail shows the process and PID.
- **Unverified**: the owner could not be read (protected process, non-Windows host). The documented
  contract still decides the status, but the endpoint is never trusted for settings writes.
- **Mismatch**: the port belongs to an unrelated process, so the module is reported as `UNKNOWN`
  even when the JSON looks right. `OptionalModuleStatus.CanReceivePrivilegedSettings` is true only
  for an observed process; no current code sends settings to these endpoints.

If Blackbox or DKG is installed but not running, its own action is **Start**; it starts the existing
dashboard/node without reinstalling. **Start local modules** starts the DKG node first and then the
Blackbox dashboard. Starting checks the port first: a runtime that already owns it is left alone, so
the vendor login task and LockTier do not race and leave duplicate processes. The node/dashboard runs
in the background, and child console windows created by third-party launchers are hidden. The button
changes to **Starting...** and stays disabled while LockTier waits for the loopback probe; it returns
to **Start** only after a timeout or a failed launch. Nothing is installed silently. Close the
PowerShell window only after it reports success, then click **Check again**. **Restart LockTier** is
available for a clean restart after installation.

### Repair, restart and power loss

**Repair** is a separate action on each module card. It stops a stale or duplicated runtime, starts
exactly one copy, and waits for the port before reporting. Before starting the dashboard it checks
the venv imports and reinstalls any dependency a vendor update left out (the dashboard otherwise
exits with `ModuleNotFoundError: No module named 'cryptography'`). A module without a usable runtime
still goes through the normal Install/Repair path so the vendor installer can rebuild it.

LockTier starts an installed module on launch and retries it (at most five times, three minutes apart)
when it crashes later. Because the Complete installation starts LockTier with Windows, this restores
the dashboard and node after a reboot or power loss. The DKG card accepts both the historical
standalone port **9200** and Blackbox's bundled node on **9320**, so a healthy node is not reported
as "not running" while the dashboard is down. The probe allows 12 seconds for a synced node to
answer, so a busy DKG is not shown as offline.

### Prerequisites

Blackbox's vendor installer accepts **Python 3.11-3.13** only (3.12 is the pinned choice), plus
Node.js/npm and Git. LockTier validates the interpreter version before an install; an unrelated
`python.exe` such as 3.15 is reported as missing and Setup installs 3.12 through winget. The
compatible interpreter is put first on the installer PATH. LockTier validates `python` directly and no
longer creates a `py.cmd` shim that could fall back to an incompatible interpreter. If the
prerequisites still cannot be satisfied, a Complete install
skips the vendor step with a clear message instead of running it into a Python traceback.

### Uninstall

The **Uninstall** button for Blackbox or OriginTrail DKG is displayed only when a full self-hosted local node runtime is actually installed on disk (it stays hidden in lightweight thin-relay / `membridge` mode). Uninstall removes only LockTier-owned module files, the managed Hermes plugin, the LockTier and vendor
login tasks and the local runtime. Process matching is limited to LockTier's own paths, so uninstalling
LockTier's DKG copy cannot stop an unrelated Blackbox or user DKG node. Other Hermes profiles, global
Python/npm packages, user data and user-authored agent files are kept. The cleanup runs on Windows
PowerShell 5.1 and reports the remaining path rather than pretending success when a running process
still holds a file.
The activity strip shows the last 30 loopback checks; it is a health indicator, not module event
content. The Agents page also shows a **Threat sharing** card that reads the dashboard's `report`
setting (`off · opt in` or `on · signed, redacted`) and can enable or disable signed, redacted
community sharing after confirmation. Only privacy-safe indicators are queued; prompts, commands,
file paths, credentials, model content and raw session ids are never sent. A queued indicator is
signed and sent only when the user presses **Share** on it or **Send now** for the queue — LockTier
never sends on a timer. A timeout, missing CLI or offline node marks the item **deferred** with a
retry time instead of rejecting it; a daily cap leaves it pending for the next day. Only an explicit
schema or policy refusal is recorded as rejected.

The card also shows which Hermes profile the reporter uses and whether its consent and
`reporter_key.pem` are present. LockTier resolves the profile once: `HERMES_HOME` when set, then
`%LOCALAPPDATA%\hermes`, then the legacy `~\.hermes`. `BLACKBOX_HOME` overrides the Blackbox folder
inside it.

Agent workspace labels are deliberately not interchangeable:

- **HOOKED**: the LockTier hook is installed and Blackbox is reachable, but no recent runtime
  invocation has been observed. Evidence older than five minutes is not treated as live.
- **CONNECTED**: the hook has produced recent runtime evidence and reached the local guard.
  End-to-end blocking is still not claimed unless it is explicitly verified.
- **TRUST REQUIRED**: Codex has the hook definitions, but its own `/hooks` review has not trusted
  the current hashes. LockTier never writes Codex trust state.
- **AUDIT ONLY**: runtime evidence exists, but Blackbox is in `audit` mode; the hook observes
  rather than blocks.
- **VERIFIED**: a guard-level canary test returned a block. The real host process was not
  exercised unless a host-level test is explicitly documented.
- **PROTECTED**: Hermes/OpenClaw reports an attached protected workspace through Blackbox.

An installed hook is never treated as proof of runtime blocking. Agent executables are also
discovered on `PATH`, so an installed host is detected even before it creates its config directory.

### OpenCode and OpenChamber

OpenCode is protected through its native plugin API; OpenChamber uses the same
`~/.config/opencode` plugin directory. LockTier provisions LockTier-managed hooks for every detected
harness **once per build at startup**; no second setup dialog is required. Existing user-authored
hooks and unrelated settings are preserved, and Codex still owns its `/hooks` trust decision.
The setup's **Full installation** installs LockTier's full lightweight native **13-layer** protection stack, managed agent hooks (wired to LockTier's Native Neural Pre-Execution Guard *before* Blackbox), and the lightweight **Blackbox** & **OriginTrail DKG** thin-relays with **zero heavy local servers** (both relays are toggleable ON/OFF anytime in **Agent Dashboard**, omitted in **Partial / Slim** profiles, and heavy local DKG/Blackbox nodes are never installed by default). On the Agents page, **Install/repair agent hooks...** remains available
to repair immediately or to choose:

- **Complete installation** to add/repair the LockTier guard hooks for detected agents;
- **Partial installation** to leave every OpenCode/OpenChamber/Codex/ZCode/DeepSeek hook file unchanged.

A complete OpenCode/OpenChamber installation writes:

- `~/.config/opencode/plugins/locktier-blackbox/index.ts`, a V2 directory plugin using
  `Plugin.define` and `ctx.tool.hook("execute.before", ...)`;
- `~/.config/opencode/plugins/locktier-blackbox.ts`, a V1 flat-file fallback that is a no-op when
  OpenCode V2 loads it;
- `%LOCALAPPDATA%\LockTier\modules\blackbox\agent-blackbox\locktier-guard-bridge.py`, which calls
  Blackbox's Python guard with the tool name and arguments.

The plugin also observes OpenCode's native `/api/event` stream using the local server port and
password. It emits a session-start event on the first observed session, a pre-API-request event on
each `session.step.started`, and a session-end event when a session is deleted. This fills the
Sessions and API-call categories without reading prompts, messages, paths or file contents. A
process-wide guard prevents the V1 fallback and V2 directory plugin from registering twice.

Existing LockTier-managed files are backed up beside the originals before replacement. User-authored
plugins at the same paths, reparse points/junctions and unrelated settings are never overwritten.
`IsInstalled` requires the V2 `Plugin.define`/`ctx.tool.hook` entrypoint, not just a marker string.
Status refresh remains read-only. The current Blackbox mode applies: `audit` records findings,
`block` rejects confirmed threats. Bridge or Blackbox failures fail open, like the Hermes hooks.
Restart OpenCode/OpenChamber after the first install so the plugin is loaded. Uninstalling Blackbox
removes the plugin; the bridge lives inside the Blackbox folder. This is an LockTier adapter, not an
official Blackbox attachment kind.

### Codex

Codex user hooks are read from `~/.codex/hooks.json`. After **Complete installation** on the
Agents page, LockTier merges the full lifecycle set: `SessionStart`, `UserPromptSubmit`,
`PreToolUse`, `PostToolUse` and `Stop`. The existing file is backed up to a timestamped
`.locktier-backup-*` file; unrelated hooks are preserved. Each handler has a 30 second timeout and
passes its framework/workspace identity to the same Blackbox guard. `apply_patch` input is
normalised so the target path is visible to file-access rules.

Codex still requires its own trust review. The Agents page reads Codex's `config.toml` hook-state
hashes and reports **TRUST REQUIRED** until every current lifecycle definition is trusted. Open
Codex, run `/hooks`, trust the LockTier hooks and restart Codex. Changing the hook command or bridge
version invalidates trust again. LockTier never edits Codex's trust state or bypasses its review.
**Partial installation** leaves Codex hook files unchanged. Uninstalling Blackbox removes the LockTier
hook entries and script.

### Claude Code

Claude Code user hooks are read from `~/.claude/settings.json`. After **Complete installation**,
LockTier merges marker-owned `SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse` and `Stop`
entries and installs `locktier-claude-hook.py` in the Blackbox folder. The existing settings file is
backed up beside the original; unrelated settings and hooks are preserved. The hook passes prompt
and tool-call events to the same Blackbox guard with a 30 second timeout, normalises `apply_patch`
targets and returns `hookSpecificOutput.permissionDecision: deny` only on a block.
**Partial installation** leaves Claude settings unchanged. Claude Code may require a hook approval
or restart; an installed hook is not proof of runtime blocking. Uninstalling Blackbox removes only
the LockTier hook entries and script.

### Host sessions

The Agents and Agent Stats pages read Claude's live session descriptors, Codex's local
`state_*.sqlite` thread metadata and OpenCode/OpenChamber's read-only `opencode.db` (`session_v2`)
rows, group them by provider and show host-owned names instead of submitted prompts. A session is
marked **live** when its host process is running or its data changed within the last five minutes;
older rows are historical, not errors. Raw session ids are hashed before they reach the view model.
The reader is read-only, bounded and fail-open; missing or locked host data never blocks hook
installation or protection status.

### Cursor

Cursor user hooks are read from `~/.cursor/hooks.json`. Only after **Complete installation** does
LockTier merge a marker-owned `preToolUse` entry and install `locktier-cursor-hook.py` in the
Blackbox folder. Existing hooks and unrelated keys are preserved; the file is backed up before a
change. The hook maps Cursor's `tool_name`/`tool_input` to the same Blackbox guard and returns
`permission: deny` only when Blackbox blocks. **Partial installation** leaves Cursor files unchanged.
Restart Cursor or reload hooks after installation; an installed hook is not proof of runtime
blocking. Uninstalling Blackbox removes only the LockTier hook entry and script.

### GitHub Copilot CLI

Copilot CLI user hooks are read from `~/.copilot/hooks/*.json`. Only after **Complete installation**
does LockTier create its own `~/.copilot/hooks/locktier.json` and install
`locktier-copilot-hook.py`; other hook files are never rewritten. The hook maps Copilot's
`toolName`/`toolArgs` to the Blackbox guard and returns `permissionDecision: deny` only when
Blackbox blocks. **Partial installation** leaves Copilot files unchanged. Copilot `preToolUse`
command hooks are fail-closed on crashes/non-zero exits, so the LockTier script always emits one
valid JSON decision. Restart Copilot CLI if it was already running. Uninstalling Blackbox removes
only the LockTier hook file and script.

### Gemini CLI

Gemini CLI user hooks are read from `~/.gemini/settings.json`. LockTier detects Gemini only when
that settings file exists, not merely because the shared `~/.gemini` directory is present. Complete
installation merges a marker-owned `BeforeTool` entry and installs `locktier-gemini-hook.py`.
Unrelated settings, MCP definitions, Antigravity history/conversations and other files under
`~/.gemini` are not modified. The hook returns `decision: deny` only when Blackbox blocks; partial
installation changes nothing. Antigravity CLI may expose a different hook surface and is not assumed
to be Gemini-compatible.

### Windsurf Cascade

Windsurf user hooks are read from `~/.codeium/windsurf/hooks.json`. Complete installation merges
marker-owned entries for `pre_run_command`, `pre_write_code` and `pre_mcp_tool_use`, and installs
`locktier-windsurf-hook.py`. Other hooks and settings are preserved. The script maps Cascade's
`tool_info` to the Blackbox guard and blocks by writing the reason to stderr and exiting with code
2; it exits 0 to allow. **Partial installation** changes nothing. Restart Cascade if it was already
running. Antigravity/Gemini history and MCP files are never touched by this adapter.

### Cline

Cline user hooks use `~/Documents/Cline/Hooks/PreToolUse.py`. Complete installation writes a
marker-owned Python hook there and never overwrites a user-authored `PreToolUse.py`; project-level
`.cline`/`.clinerules` hooks are never touched. The hook maps Cline's `tool_call.name`/`tool_call.input`
to the Blackbox guard and returns `cancel: true` with an `errorMessage` only when Blackbox blocks.
**Partial installation** changes nothing. Cline hooks must be enabled and Cline may need a restart.

### ZCode

ZCode user hooks live in `~/.zcode/cli/config.json` under `hooks.events`. LockTier sets
`hooks.enabled: true`, preserves unrelated hooks and keys, and adds the five lifecycle handlers
(`SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `Stop`) as `process` hooks that
invoke `locktier-zcode-hook.py`. ZCode ignores project-level hook configuration; LockTier never writes
project `.zcode` or `zcode.json` files. Restart ZCode or start a new session after installation
because ZCode snapshots hooks at session start. **Partial installation** changes nothing.

### DeepSeek Harness (DSH)

DeepSeek Harness does not read a hook file by itself. LockTier writes the Claude-compatible lifecycle
file to `~/.dsh/locktier-hooks.json` and adds one managed row to `~/.dsh/cordis.patch.yml` mounting
DeepSeek's `@deepseek-ai/dsh-hooks-claude-code` bridge at that absolute path. Existing hooks and
patch rows are preserved. The Agents page reports `DETECTED` until the bridge package is installed
in a DSH profile; LockTier does not install or upgrade npm packages automatically. Once the bridge is
present, restart DSH. The file uses the same five lifecycle events and the
`locktier-deepseek-hook.py` adapter. **Partial installation** changes nothing.

### User-state protection

Installation, hook repair, complete setup and uninstall are scoped to LockTier-owned files and the
marker-owned hook entry. Before each operation LockTier fingerprints user-owned state across:

- OpenCode/OpenChamber config, credentials, sessions, projects, chats and state databases.
- Codex `config.toml`, `hooks.json`, `auth.json`, sessions, sqlite databases and state files.
- Claude, Cursor and Copilot config, credentials and session state.
- ZCode user configuration/instructions and DeepSeek Harness hook/config/profile state.
- Hermes config, memories, skills, tools, hooks, pairing data and sessions.
- Gemini and Antigravity config, MCP files, conversations, brain, cache and history databases.
- LockTier theme, tray, reputation, community and onboarding settings.

Small files are hashed and can be restored byte-for-byte. Large agent databases are fingerprinted
by length and last-write time so a multi-gigabyte database is never loaded or rehashed during every
action; small session/history files are hashed. Junctions and reparse points are recorded and never
traversed; install and uninstall cleanup refuses to recurse through a reparse point. Unexpected
changes are restored where possible; setup stops if restoration fails and
uninstall reports any path it could not restore. Uninstall deletes an OpenCode plugin only when it
contains the `Managed by LockTier` marker, and leaves Codex `hooks.json` byte-identical when no
LockTier hook is present.

Complete installation shows the exact paths and hook entry it may write. The official Blackbox/DKG
installers are allowed to change only their documented LockTier module paths and the Hermes plugin
config/mode files; any other protected change is treated as out of scope. Hermes YAML is edited with
a line-preserving editor that changes only `plugins.entries.blackbox.mode`, so comments, key order
and quoting survive the mode update. LockTier does not write Codex `config.toml`.

## Blackbox control center

The Agents page reads the local dashboard at `http://127.0.0.1:9700`. LockTier does not open a
public API listener; **dashboard API calls remain on loopback**, while a user-requested graph
sync or approved reporter submission may cause the separate Blackbox/DKG components to contact
external peers. The local-only API boundary must not be confused with network-silent integration.

- **Configure** opens a native settings dialog. It reads `GET /api/settings`, edits only requested
  fields, and posts a patch to `POST /api/settings` with the per-process `X-Blackbox-Token` from
  `GET /api/session`. It then reads the settings back and verifies mode, severity, protected paths,
  detection toggles and sharing state before reporting success.
- **Protected paths** from the Blackbox settings are editable with Add file/folder/pattern and
  Remove (with confirmation). Existing defaults are preserved unless explicitly removed. These are
  Blackbox path rules, not Windows Firewall rules.
- **Agent activity** loads the complete local audit history in 500-row pages when the Overview page
  is selected (bounded at 20,000 rows), then merges the newest page periodically. It shows recorded
  sessions, API calls, tool calls, package installs, file access and threats, with filter buttons for
  each category. Counts are therefore all-time, not just the newest page; **Load more** remains only
  for histories above the bound. A Security column labels each event `PASSED` (green) or
  `BLOCKED`/`FLAGGED` (red), with audit-mode flags kept distinct from actual blocks. Selecting a
  row opens a native detail pane with the session,
  tool, command/path, model/provider, package, result, duration, decision, severity and a redacted
  raw event. Right-click copies the selected event, all details or the raw redacted JSON; individual
  detail values, findings, hook evidence, agents and host sessions also expose copy actions.
  Obvious tokens, passwords and long hex values are masked in the UI; the local dashboard may expose
  more raw data. Only an explicit `decision: block` is counted as blocked; high severity alone is not
  proof of blocking.
- **Health** reads `GET /api/graph-status`, distinguishes the dashboard's configured DKG node from
  LockTier's standalone DKG, and shows verified/community rule counts and last sync. A running
  dashboard is never presented as proof that the verified graph is synchronized.
- **Verified graph sync** reads `GET /api/verified-sync` and `GET /api/graph?tier=public` from the
  local dashboard. The card shows the server-owned state (`synced`, `syncing`, `node offline`,
  `unknown`), downloaded versus compiled assets, triples, verified rules and verified-answer lookup
  health. The native graph view groups the first loaded verified threats by the dashboard's
  categories and uses severity rings, so it does not need a WebView or a second browser process.
  `Sync now` sends `POST /api/sync` with the `X-Blackbox-Token` from `GET /api/session`; LockTier does
  not start a second DKG sync loop. When the dashboard is busy with a long node read, LockTier falls
  back to the local `authoritative-sync.json`, `sync_progress.json` and `ruleset.json` files for the
  last known counts and graph sample instead of falsely reporting the node offline. Null values are
  shown as `—`, never as zero, and an offline node is never presented as an empty or clean graph.
  **Auto-sync is opt-in and off by default**; when enabled, LockTier asks the local dashboard for
  incremental catch-up approximately once an hour. A graph drawn from the local fallback files
  is last-known state, not proof of a new remote verification.
- **Test Protection** creates a temporary harmless canary, adds it to protected paths, requires
  Block mode, calls the local guard, restores the original paths and removes the canary. Its result
  is explicitly labelled guard-level; it does not claim that an agent hook was executed.
- The OpenCode/OpenChamber/Codex rows show `HOOK INSTALLED` until a real protection test verifies
  activation; a hook file alone is not presented as `PROTECTED`. Connected/configured states
  (`HOOK INSTALLED`, `HOOK LOADED`) are green, while `AUDIT ONLY` is amber and `DEGRADED`/`OFFLINE`
  are red.

For the complete IOC lifecycle, SWM/VM distinctions, local retry semantics, upstream curation,
provenance and paid VM publishing boundaries, see [Threat intelligence](THREAT_INTELLIGENCE.md).
LockTier currently does not directly pay TRAC/gas or publish VM assets.

## Reputation provider (VirusTotal, opt-in)

The **Reputation provider** row has a **Setup** action. Enter your own VirusTotal API key and enable
hash-only lookups. The key is stored with Windows DPAPI for the current user and is never written in
plaintext or logged.

- Only the 64-character SHA-256 is sent to `https://www.virustotal.com/api/v3/files/{hash}`.
- Files, paths, URLs and names are never uploaded.
- A result is one source with a timestamp, not a verdict; provider rate limits and terms apply.
- Leave the key empty or disable the checkbox to keep the provider off.
- After scanning a folder, use **Check** on a row to perform the lookup.

The Community feed card provides **Test feed** (validates the configured URL/token and reports the entry count without replacing the visible list) and **Refresh feed** (fetches and replaces the visible entries). Neither action uploads local files, paths or connection data.

## Community feed (opt-in)

The **Community feed** row has a **Setup** action. Enter an HTTPS URL and an optional bearer token;
the token is stored with Windows DPAPI. The feed is evidence, not a verdict.

First-run setup can instead enable the bundled `locktier://starter` feed. It reads
`community/feed.json` next to the executable, contains one clearly labelled EICAR test entry and
makes no network call. Replace it with an HTTPS source when one is available; the starter feed is
not live threat intelligence.

```json
{
  "entries": [
    {
      "sha256": "64-char-hex",
      "name": "optional display name",
      "verdict": "optional provider label",
      "source": "optional source",
      "updatedUtc": "optional ISO-8601 timestamp"
    }
  ]
}
```

Only entries with a valid 64-character SHA-256 are accepted. **Refresh feed** fetches the configured
URL; nothing is published and no local path or connection data is sent.

## OriginTrail DKG V10

Requirements: Node.js and npm, per the official DKG V10 documentation (DKG `10.1.2` expects Node.js `>= 22.23.5`, `24.22.3`, or `26.13.1` to satisfy its `node-security` check; `26.13.1` is required if enabling Graph Computer).

```powershell
npm install -g @origintrail-official/dkg@10.1.2
dkg init --network testnet --role edge --store oxigraph
dkg start
```

LockTier's own installer pins the same reviewed release in a lockfile and turns off the node's
auto-updater; a global install follows npm's tags and is the user's own choice. Note that starting
with `10.1.2`, the DKG dashboard prompts for the node token once per browser tab by default
(`dkg auth show` prints it).

Verify the node directly:

```powershell
Invoke-RestMethod http://127.0.0.1:9200/api/status
```

Then open LockTier -> **Security** -> **Check again**. A running node shows `CONNECTED` with its
version, peer id, role and network. The probe only accepts the documented `/api/status` identity
fields and a known testnet/mainnet `networkId`; any other listener on 9200 is reported as
`UNKNOWN`, not connected. The default endpoint is `http://127.0.0.1:9200`; override it only with a
loopback URL:

```powershell
$env:LOCKTIER_DKG_URL = "http://127.0.0.1:9200"
```

DKG is not on the per-flow firewall path. If the node is offline, the local firewall keeps working.

### DKG_HOME discovery & log resolution

LockTier resolves local DKG v10 Edge Node homes in priority order across Windows, Linux, and macOS:

1. `LOCKTIER_DKG_HOME` / `DKG_HOME` environment variable
2. `dkg_home` in Hermes `config.yaml` (`%LOCALAPPDATA%\hermes\config.yaml` or `~/.hermes/config.yaml`)
3. Bundled Blackbox homes (`LockTier\modules\blackbox\agent-blackbox\.dkg`, `hermes\blackbox\dkg`, `~/.local/share/hermes/blackbox/dkg`, `~/.hermes/blackbox/dkg`, and `hermes\blackbox\node\.dkg` for `daemon.log` diagnostics)
4. Standalone LockTier DKG homes (`LockTier\modules\dkg-home`, `LockTier\modules\dkg`, or `~/.local/share/LockTier/modules/dkg-home`)
5. Default DKG v10 home `~/.dkg` (`%USERPROFILE%\.dkg` on Windows)

From the resolved home, LockTier reads `api.port` (defaulting to `9200`; bundled Blackbox nodes commonly listen on `9320`) and the loopback bearer `auth.token` without importing internal DKG packages or bypassing the node's HTTP API.

### Working Memory (WM), Shared Working Memory (SWM) & MCP tools

`LockTier.McpServer` exposes four cross-platform stdio MCP tools backed by `DkgMemoryClient` over loopback HTTP (`http://127.0.0.1:<api.port>` with `Authorization: Bearer <auth.token>`):

| MCP Tool | Layer / Access | Action |
|---|---|---|
| `locktier_dkg_status` | Loopback HTTP `GET` | Probes local node identity (`GET /api/agent/identity`) and lists bound Context Graphs (`GET /api/context-graph`). |
| `locktier_record_threat_memory_wm` | WM (opt-in write) | Ensures a local Context Graph, builds privacy-scrubbed PROV-O/RDF quads (redacting local home paths, Bearer/API tokens, PEM keys), writes & finalizes a WM asset (`POST /api/knowledge-assets`, `wm/finalize`). |
| `locktier_share_threat_memory_swm` | SWM (opt-in promote) | Explicitly promotes a finalized WM Knowledge Asset into Shared Working Memory (`POST /api/knowledge-assets/{name}/swm/share`). |
| `locktier_query_threat_memory` | WM / SWM (read-only) | Queries sanitized threat findings via `POST /api/query` (`shared-working-memory` or `working-memory`) with `enforcesBlock: false`. |

AI Analyst (`Agents` / `AI Analyst`) keeps all WM/SWM promotions strictly opt-in, executes zero on-chain Verifiable Memory writes, and never auto-creates firewall block rules.

- Design brief & promotion path: [DESIGN.md](../DESIGN.md)
- Live verification walkthrough: [DKG v10 Demo Guide](DKG_V10_DEMO.md)
- Registry entry manifest: [locktier.json](dkg-integrations/locktier.json)
- Official DKG documentation: <https://docs.origintrail.io/>

## Blackbox

Blackbox is Umanitek's runtime security product for AI agents. Follow Umanitek's official
prerequisites and review the installer before running it. The Windows installer is:

```powershell
iwr -useb https://blackbox-w.umanitek.ai | iex
```

The installer sets up Hermes, the Blackbox plugin and a local DKG node; the dashboard listens on
loopback at `http://127.0.0.1:9700`. Verify it directly:

```powershell
Invoke-RestMethod http://127.0.0.1:9700/api/graph-status
```

Then open LockTier -> **Security** -> **Check again**. A running dashboard shows `CONNECTED`. The
default endpoint is `http://127.0.0.1:9700`; override it only with a loopback URL:

```powershell
$env:LOCKTIER_BLACKBOX_URL = "http://127.0.0.1:9700"
```

Official documentation: <https://github.com/umanitek/agent-blackbox>

## Blackbox mode

After Blackbox is installed, the Security page shows **Audit** and **Block** buttons next to it.
They update only `plugins.entries.blackbox.mode` in the resolved Hermes profile's `config.yaml`
(`HERMES_HOME`, then `%LOCALAPPDATA%\hermes`, then `~\.hermes`); no reinstall or admin is needed.

- **Audit** logs and reports findings without stopping agent actions. Recommended for first use.
- **Block** stops confirmed threats at or above the configured `block_severity` (default `critical`).
  Use it only after the ruleset is synced and false positives have been reviewed.

The current mode is shown in the Blackbox detail text. A missing config is created with `audit` as
the default when a mode is selected.

## Uninstall

An **Uninstall** button appears when LockTier detects an installed/configured module:

- **Blackbox**: stops processes whose command line points into
  `%LOCALAPPDATA%\LockTier\modules\blackbox`, removes that folder, the
  `%USERPROFILE%\.local\bin\blackbox.cmd` shortcut, the resolved Blackbox home (usually
  `%LOCALAPPDATA%\hermes\blackbox`, or `~\.hermes\blackbox` on legacy profiles) and the
  `Agent Blackbox DKG node` scheduled task if present. Other Hermes profiles, logs and global
  Python/npm packages are kept.
- **DKG**: stops local processes under the LockTier DKG folders and removes
  `%LOCALAPPDATA%\LockTier\modules\dkg` and `dkg-home`. No global npm package is removed.
- **Reputation provider**: deletes the stored VirusTotal key and disables the provider.
- **Community feed**: deletes the stored URL/token.

The cleanup runs in a visible PowerShell window after a confirmation. It never touches Windows
Firewall rules, other applications or unrelated user data.

## Status meanings

| Status | Meaning |
|---|---|
| `CONNECTED` | An expected local module identity/status payload was returned; does **not** prove fresh graph sync or active agent blocking. |
| `NOT RUNNING` | The configured local endpoint did not answer. Use the explicit Start action if installed. |
| `UNKNOWN` | A listener answered but did not identify as the expected module. |
| `UNAVAILABLE` | An invalid/non-loopback module endpoint was rejected; no probe was sent. |
| `CHECKING` | The initial probe is still running. |

Graph sync has separate `synced`, `syncing`, `node offline` and `unknown` states; a hook has
separate installed, loaded, audited and confirmed-blocked states.

## Security boundaries

- Install buttons launch the official installer only after explicit confirmation; nothing runs
  silently.
- Uninstall stops only processes whose command line points into the LockTier module folder; it does
  not stop unrelated agents or global services.
- LockTier can explicitly configure Blackbox settings/mode, trigger a local-dashboard sync,
  start an installed module and run user-approved reporter submissions. It does **not** silently
  write third-party agent configurations outside its documented marker-owned adapters.
- Local status probes are loopback-only, but selected feeds, AI providers, VirusTotal and the
  underlying DKG/Blackbox components can access external endpoints when enabled.
- LockTier stores selected opt-in provider/feed credentials using DPAPI, while Blackbox has its own
  local profile, signing identity and consent files. A local status probe alone does not require a
  DKG wallet.
- No DKG wallet or token is required for the status probe.
- Neither module is on the per-connection firewall enforcement path.
- A `CONNECTED` status is not a malware verdict and does not replace Windows Firewall.
