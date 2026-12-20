# IronShroud CLI & AI Security Gateway (`v1.0.10`)

**Cross-platform headless security CLI and server-to-cloud AI Security Gateway reverse proxy for Windows, Linux, and macOS.**

IronShroud CLI ships all **12 Core Protection Layers** in a single self-contained native binary with zero GUI or Python dependencies — including **Local & Enterprise 2-Way DLP**, **14 ECDSA P-256 Runtime Shields**, the **267,000+ indicator local ThreatBridge Bloom filter**, **Layer 10 Clipboard & ClickFix Shield**, **Layer 11 Agent Secret Vault (Zero-Knowledge Proxy)**, and **Layer 12 OS Security Posture & 1-Click Hardening**.

---

## One-Shot Install

### Linux (x64) & macOS (Apple Silicon + Intel)

```bash
curl -fsSL https://raw.githubusercontent.com/OpenDKG/IronShroud/main/scripts/install-cli.sh | bash
```

### Windows (x64 · PowerShell)

```powershell
& ([scriptblock]::Create((Invoke-RestMethod 'https://raw.githubusercontent.com/OpenDKG/IronShroud/main/scripts/install-cli.ps1')))
```

Both installers download the matching release archive from [OpenDKG/IronShroud Releases](https://github.com/OpenDKG/IronShroud/releases/latest), verify its SHA-256 hash against `SHA256SUMS.txt`, and install `ironshroud` into your `PATH`.

Verify installation:

```bash
ironshroud version
```

---

## AI Security Gateway (`ironshroud gateway`) — Reverse Proxy for Cloud AI

When your backend application server talks directly to cloud AI endpoints (**Microsoft Azure OpenAI**, **Azure AI Foundry**, **OpenAI**, **Anthropic**, or any OpenAI-compatible LLM API), desktop endpoint agents on developer laptops cannot see that server-to-cloud traffic.

**`ironshroud gateway`** solves this by sitting directly as a lightweight HTTP reverse proxy layer between your backend server and your cloud AI endpoint (inside your own server, Docker container, or Azure VNet):

```text
[Your Application Server / Backend]
        │  http://127.0.0.1:8787  (or private VNet IP)
        ▼
[IronShroud AI Security Gateway (`ironshroud gateway`)]
   ├─ Outbound Request: DLP & Secret Guard (blocks or auto-redacts leaked API keys, PEM keys, tokens)
   ├─ Outbound Request: 14 Signed Runtime Shields (prompt injection, hidden Unicode, tool poisoning)
   ├─ Outbound Boundary: Layer 11 Agent Secret Vault (`is_vault_<alias>` host-bound secret injection)
   ├─ Inbound Response: Bounded 4 MiB multi-layer decompression, semantic SSE delta reconstruction & 2-way PII/secret redaction
   └─ Zero Data Exposure: prompts NEVER leave your network/VNet
        │  HTTPS (preserves api-key, Authorization, Azure paths, query params & SSE streaming)
        ▼
[Microsoft Azure OpenAI / Foundry / OpenAI / Anthropic]
```

### 1. Start the Gateway

**Block + Auto-Redact mode (recommended for production):**
Automatically redacts leaked API keys/secrets into `[IRONSHROUD-REDACTED:...]` before requests leave your server, while blocking prompt injections and malicious AI responses with `HTTP 403` / `502`:

```bash
ironshroud gateway \
  --upstream https://<your-resource>.openai.azure.com \
  --listen http://127.0.0.1:8787/ \
  --mode block \
  --redact
```

**Strict Block mode (rejects any request containing a leaked secret with `HTTP 403`):**

```bash
ironshroud gateway \
  --upstream https://<your-resource>.openai.azure.com \
  --listen http://127.0.0.1:8787/ \
  --mode block
```

**Audit-only mode (ideal for initial rollout — logs findings without blocking traffic):**

```bash
ironshroud gateway \
  --upstream https://<your-resource>.openai.azure.com \
  --listen http://127.0.0.1:8787/ \
  --mode audit
```

### 2. Point Your Application to IronShroud (1 Config Change)

No business logic or auth changes required — IronShroud transparently preserves `api-key`, `Authorization: Bearer ...`, Azure deployment paths (`/openai/deployments/...`), query strings (`?api-version=...`), and Server-Sent Events (`text/event-stream`) streaming.

```env
# Before
AZURE_OPENAI_ENDPOINT=https://<your-resource>.openai.azure.com

# After
AZURE_OPENAI_ENDPOINT=http://127.0.0.1:8787
```

- **Python (`openai` / `AzureOpenAI`):** `AzureOpenAI(azure_endpoint="http://127.0.0.1:8787", api_key=..., api_version="2024-06-01")`
- **Node.js / TypeScript:** `new AzureOpenAI({ endpoint: "http://127.0.0.1:8787", apiKey: ..., apiVersion: "2024-06-01" })`
- **C# / .NET:** `new AzureOpenAIClient(new Uri("http://127.0.0.1:8787"), new AzureKeyCredential(...))`

### 3. Health Check & Verification

```bash
# Live health & counters (Kubernetes / Azure Container Apps health probe)
curl http://127.0.0.1:8787/_ironshroud/health

# Test DLP blocking without touching Azure AI
curl -i -X POST http://127.0.0.1:8787/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"messages":[{"role":"user","content":"My token is ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD"}]}'
```

### 4. Production Linux `systemd` Service

```ini
# /etc/systemd/system/ironshroud-gateway.service
[Unit]
Description=IronShroud AI Security Gateway
After=network-online.target

[Service]
ExecStart=/usr/local/bin/ironshroud gateway --upstream https://<your-resource>.openai.azure.com --listen http://127.0.0.1:8787/ --mode block --redact
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now ironshroud-gateway
```

---

## CLI Command Reference

All inspection commands use standard CI/CD exit codes: **`0`** = Clean / OK, **`1`** = Usage or network error, **`2`** = Security finding / threat detected.

| Command | Purpose |
| --- | --- |
| `ironshroud scan-secrets <dir> [--json]` | Scans a local repository or folder for exposed API keys (OpenAI/Anthropic, Stripe, GitHub, AWS, Slack, Google, Telegram, OpenDKG) and PEM private keys. Outputs strictly masked previews only. |
| `ironshroud breach-check [--secret <val>]` | Anonymous Have I Been Pwned `k-anonymity` check (`Add-Padding: true`). Computes SHA-1 locally and sends **only the first 5 hex characters** — your password/token never leaves the machine. |
| `ironshroud check <indicator> [--relay <url>]` | Checks a domain, IP, SHA-256 hash, or package (`dep:...`) against local heuristics + ThreatBridge Thin Relay. |
| `ironshroud scan-mcp [--json]` | Audits local AI/MCP configs (Claude Desktop, Cursor, Windsurf, VS Code, Antigravity) using 14 signed Runtime Shields + Local DLP. |
| `ironshroud scan-extensions [--json]` | Audits installed browser extensions (**Chrome, Edge, Brave, Vivaldi, Opera, Opera GX, Chromium, Arc, Firefox, LibreWolf, Waterfox, Zen**) and IDE extensions (**VS Code, Cursor, Windsurf**) against signed Runtime Shields + 267k+ Bloom index. |
| `ironshroud scan-org <dir> [--json]` | Walks local workspaces/repositories (skipping symlinks & build folders) to discover Shadow AI agents, unauthorized MCP servers, and leaked secrets (exit code `2` on findings). |
| `ironshroud license-info [--license <key>]` | Offline ECDSA P-256 verification of `islic1.` Enterprise keys (0 phone-home). |
| `ironshroud gateway --upstream <url> [opts]` | Runs the headless AI Security Gateway reverse proxy (`--listen`, `--mode block\|audit`, `--redact`, `--pii-dlp`, `--dlp-rules`, `--siem-webhook`, `--relay`). |
| `ironshroud version` | Prints the installed IronShroud CLI version. |

### Gateway Safety & Resource Bounds
- **4 MiB body inspection cap** (`HTTP 413` on oversized payloads across all `Content-Type`s) to keep gateway memory bounded and predictable.
- **ReDoS-immune custom rules & fail-closed timeout:** custom DLP regexes run under `RegexOptions.NonBacktracking` (`250 ms` fallback timeout triggers a fail-closed block), rule names are control-char sanitized (`K94`), and malformed rule files degrade safely (`K100`).
- **Unicode & encoding normalization (`K91`/`K92`):** inspects both raw wire payloads and normalized projections (JSON `\uXXXX` unescape, zero-width stripping, NFKC) plus Luhn cards (dotted/spaced/hyphenated), ISO-7064 mod-97 IBANs (compact/spaced/lowercase), SSNs, and 1-char local emails.
- **Bounded secret-free SIEM telemetry (`K95–K97`):** emits structured JSON across outbound & inbound findings via a 16-slot non-blocking concurrency gate (`5s` timeout) with all query strings stripped from `path`.
- **Automatic gzip / deflate / brotli decompression** + **`LocalSemanticPromptGuard`** offline intent scoring on both requests and responses.
- **Zero telemetry:** Prompts, responses, and raw secrets are never logged to disk or emitted to SIEM/ThreatBridge (`https://threatbridge.opendkg.org`).

---

## Enterprise Add-Ons (`v2.1+` · Offline ECDSA License Key)

For organizations deploying `ironshroud gateway` in production (Azure VNet, Kubernetes, Docker), an offline cryptographically signed `IRONSHROUD_LICENSE_KEY` unlocks:

- **PII / GDPR / HIPAA DLP (`--pii-dlp`):** Luhn-validated payment card numbers, IBANs, US SSNs, and email redaction.
- **Custom Organization DLP Rules (`--dlp-rules <rules.json>`):** Block or auto-redact internal project codes and custom regex patterns.
- **SIEM Webhook Export (`--siem-webhook <url>`):** Stream secret-free structured JSON security events to Microsoft Sentinel, Splunk, Datadog, or Teams/Slack.
- **Hardened Container Image (`Dockerfile.gateway`):** Ready for Azure Container Apps and Kubernetes.

```bash
# Verify your offline Enterprise license key
ironshroud license-info --license "$IRONSHROUD_LICENSE_KEY"

# Run Enterprise AI Security Gateway
ironshroud gateway \
  --upstream https://<your-resource>.openai.azure.com \
  --listen http://127.0.0.1:8787/ \
  --mode block \
  --redact \
  --pii-dlp \
  --dlp-rules ./org-dlp-rules.json \
  --siem-webhook https://<your-sentinel-or-splunk-webhook>
```

---

## Layers 10–12 CLI Commands (`v1.0.7+`)

### Layer 10: Clipboard & ClickFix Shield (`ironshroud clipboard-check`)

Inspects the OS clipboard (Windows, macOS, Linux) or piped `--text` for ClickFix fake-CAPTCHA command injections (`powershell -w hidden`, `mshta`, `certutil`, base64-to-shell pipes), rapid Crypto-Clipper address swaps (EVM, BTC, SOL, TRON), and accidentally copied API tokens:

```bash
# Inspect live OS clipboard (exit code 2 on ClickFix / Crypto-Clipper)
ironshroud clipboard-check

# Inspect and auto-clear OS clipboard if a ClickFix or Crypto-Clipper payload is detected
ironshroud clipboard-check --clear --json
```

### Layer 11: Agent Secret Vault — Zero-Knowledge Proxy (`ironshroud vault`)

Stores API credentials encrypted at rest (`AES-256-GCM`, `0600` user-only permissions) so AI coding agents only ever hold an opaque placeholder (`is_vault_<alias>`). When requests pass through `ironshroud gateway`, the placeholder is swapped for the real key **strictly at the outbound HTTPS boundary** (optionally pinned to `--host`), never written to logs or SIEM, and automatically scrubbed if echoed back in an LLM response:

```bash
# Pipe secret via stdin (keeps keys out of shell history) and bind to a specific upstream host
printf '%s' "$OPENAI_API_KEY" | ironshroud vault set openai --host api.openai.com

# List aliases & masked previews (never prints plaintext secrets)
ironshroud vault list

# Delete an entry
ironshroud vault delete openai
```

Then configure your AI agent with `OPENAI_API_KEY=is_vault_openai` and `OPENAI_BASE_URL=http://127.0.0.1:8787/v1`. Pass `--no-vault` to `ironshroud gateway` if you want to disable vault substitution.

### Layer 12: OS Security Posture & Safe 1-Click Hardening (`ironshroud harden`)

Computes a cross-platform OS security posture score (Windows Defender/CFA/LSA/SMBv1, Linux UFW/nftables/SSH/daemon, macOS Firewall/Gatekeeper/SIP/FileVault) and supports opt-in safe, reversible remediations with explicit rollback commands:

```bash
# Read-only OS posture audit & score
ironshroud harden --json

# Apply a specific safe remediation (prints the exact rollback command)
ironshroud harden --apply win.defender.cfa
```

---

Learn more or request an Enterprise Pilot at [opendkg.org/ironshroud/enterprise.html](https://opendkg.org/ironshroud/enterprise.html).
