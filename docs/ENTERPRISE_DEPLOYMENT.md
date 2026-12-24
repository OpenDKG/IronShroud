# LockTier Enterprise Silent Deployment Guide (Intune, SCCM, Jamf, Linux MDM)

LockTier supports fully unattended, zero-telemetry deployment across Windows, macOS, and Linux endpoints with machine-wide cryptographic licensing (`islic1.`, **flat per-human licensing with unlimited local AI agents & MCP servers**), tamper-resistant MDM policy locking (`managed-policy.json`), and offline ECDSA-signed **EU AI Act (Art. 9/12/15) / NIS2 (Art. 21) / DORA (Art. 6/9/17)** compliance bundles (`locktier.compliance.bundle.v3`).

---

## 1. Windows Deployment (Interactive `Enterprise` Tab & Silent MDM / Intune / SCCM)

### Interactive Enterprise Setup (`LockTier-Setup.exe` → `Enterprise` Tab)
IT administrators onboarding individual workstations can switch to the top **`Enterprise`** tab inside `LockTier-Setup.exe` (`Personal & Dev | Enterprise`):
- Select a `.lic` / `.key` file with **live offline ECDSA P-256 verification** (zero phone-home),
- Optionally attach a custom `managed-policy.json` or apply 1-click **Hardened** / **Air-Gap** presets,
- Choose a custom installation folder via **`Change…`**, and provision everything atomically to `%ProgramData%\LockTier\`.

### Silent Install (Unattended MDM / Intune / SCCM / GPO)
```powershell
LockTier-Setup.exe --silent --accept-risk --profile enterprise --no-launch `
  --license-file "\\fileserver\deploy\locktier\license.key" `
  --policy-file "\\fileserver\deploy\locktier\managed-policy.json"
```

Supported silent aliases: `--silent`, `/silent`, `/S`, `/qn`, `/quiet`.

### Common Flags
| Flag | Purpose |
|---|---|
| `--silent` / `/S` / `/qn` | Unattended installation with zero modal UI prompts. |
| `--accept-risk` | Required with `--silent` to confirm unattended deployment. |
| `--profile <full\|partial\|slim\|custom\|enterprise>` | Selects the deployment profile (`--complete` / `--light` aliases remain supported). |
| `--no-launch` | Do not launch the desktop UI during SYSTEM/Intune deployment. |
| `--no-shortcut` | Skip desktop shortcut creation. |
| `--install-dir=<path>` | Custom local installation directory (rejects UNC/symlink targets). |
| `--license-file=<path>` | Verifies the signed `islic1.` key offline and installs it atomically to `%ProgramData%\LockTier\license.key`. Fails closed if invalid. |
| `--policy-file=<path>` | Validates JSON and installs it atomically to `%ProgramData%\LockTier\managed-policy.json`. |
| `--uninstall --silent` | Unattended removal (add `--remove-data` to purge local data). |

### Exit Codes (Intune / SCCM)
| Exit Code | Meaning |
|---|---|
| `0` | Success (all components + Enterprise MDM files provisioned cleanly). |
| `1` | Installation or MDM license/policy verification failed. |
| `2` | Invalid CLI arguments or missing `--accept-risk`. |
| `3` | Another LockTier Setup instance is already running. |
| `4` | Partial success (core installed; inspect stderr log for optional warnings). |

### Microsoft Intune Win32 App (`.intunewin`) Detection Rule
- **Rule Type:** File
- **Path:** `%ProgramData%\LockTier` (or `%LocalAppData%\Programs\LockTier`)
- **File:** `LockTier.Service.exe` (or Windows Service `LockTier` exists)

---

## 2. macOS Silent Deployment (Jamf Pro / Kandji / Mosyle)

Deploy the notarized LockTier `.pkg` via MDM, then provision the root-owned Enterprise files:
```bash
sudo mkdir -p /etc/locktier
sudo install -m 0644 -o root -g wheel /path/to/license.key /etc/locktier/license.key
sudo install -m 0644 -o root -g wheel /path/to/managed-policy.json /etc/locktier/managed-policy.json
sudo launchctl kickstart -k system/org.opendkg.locktierd
```

---

## 3. Linux Silent Deployment (Ansible / Puppet / systemd)

```bash
sudo mkdir -p /etc/locktier
sudo install -m 0644 -o root -g root /path/to/license.key /etc/locktier/license.key
sudo install -m 0644 -o root -g root /path/to/managed-policy.json /etc/locktier/managed-policy.json
sudo systemctl restart locktierd
```

---

## 4. Example `managed-policy.json`
```json
{
  "lockProtectionOn": true,
  "lockPrivacyShieldOn": true,
  "forceStrictOffline": true,
  "forceNeuralGuardOn": true,
  "enforceCircuitBreaker": true,
  "circuitBreakerMaxDenials": 5,
  "forceOutboundPiiDlp": true,
  "forceInboundPiiDlp": true,
  "requireGatewayAuth": true,
  "enforceApprovedMcpOnly": true,
  "approvedMcpServers": ["github-mcp", "filesystem-readonly"],
  "allowedRelayHost": ""
}
```
> **Fail-Closed Guarantee:** `managed-policy.json` activates **only** when a cryptographically verified Enterprise `islic1.` license with the `managed-policy` feature is present. Standard users cannot disable locked protections (`lockProtectionOn`, `lockPrivacyShieldOn`, `forceNeuralGuardOn`) or bypass `forceStrictOffline` / `enforceApprovedMcpOnly` from the UI, CLI, or IPC.

---

## 5. Enterprise SIEM Integration (Gateway DLP + OCSF v1.1 Neural Behavioral Events)

Start the AI Security Gateway with an HTTPS SIEM webhook (Microsoft Sentinel, Splunk HEC, Datadog):
```bash
locktier gateway \
  --upstream https://your-org.openai.azure.com \
  --mode block \
  --redact \
  --pii-dlp \
  --dlp-rules /etc/locktier/custom-dlp.json \
  --siem-webhook https://siem.internal.corp/ingest/locktier \
  --auth-token "$GATEWAY_TOKEN"
```
All SIEM events are secret-free structured JSON — raw prompts, API keys, file paths, and PII values are **never** emitted, webhook URLs reject private/metadata/IPv6-ULA/loopback-alias targets and strip query strings (`?sig=`/`?token=`) on log serialization, dispatch uses a bounded 16-slot async queue, and custom `--dlp-rules` patterns compile fail-closed with `RegexOptions.NonBacktracking` (preventing ReDoS).

**Layer 13 Neural Behavioral SIEM (OCSF v1.1 · `class_uid: 2004`):** When a verified Enterprise license is active, high-confidence detections from `locktier-neurald` can be exported as secret-free **OCSF v1.1 Detection Finding (`class_uid 2004`)** JSON records (configured under **Enterprise → Policies & Compliance**) containing attack family, confidence tier, model version, and remediation status without leaking raw paths or user data.

---

## 6. Offline ECDSA-Signed Compliance Attestations (`EU AI Act`, `NIS2`, `DORA`) & Self-Hosted Fleet Console

Under **Enterprise → Policies & Compliance**, administrators can export a 1-click tamper-evident ZIP bundle (`locktier.compliance.bundle.v3`) mapped to **EU AI Act (Art. 9/12/15)**, **NIS2 (Art. 21)**, **DORA (Art. 6/9/17)**, **SOC 2**, **ISO 27001/42001**, **HIPAA**, and **GDPR** (including Layer 13 Neural Guard posture). Each bundle contains `evidence.json`, `COMPLIANCE_REPORT.md`, `mcp-receipts-status.json`, `SHA256SUMS.txt`, and an offline per-workstation **ECDSA P-256 signature (`attestation.sig.json`)** verifiable strictly offline via `ComplianceEvidencePackBuilder.VerifyComplianceBundleZip` with zero code upload or telemetry.

For organizations managing 50–5,000+ endpoints that want a central green/red compliance view **without** sending telemetry to any third-party cloud (accessible from **Enterprise → Fleet Console** in the desktop UI or in any browser with **Dark Sovereign**, **Light Sovereign Warm**, and **Crisp Light** themes, custom ThreatGraph / ThinRelay node notes, and 1-click SHA-256 EU AI Act / NIS2 / DORA / SOC 2 / ISO 27001 / GDPR compliance export):

```bash
docker build -f Dockerfile.fleet -t locktier-fleet:latest .
docker run -d --name locktier-fleet \
  -p 8443:8443 \
  -v locktier_fleet_data:/data \
  -e LOCKTIER_FLEET_ADMIN_TOKEN="$(openssl rand -hex 24)" \
  -e LOCKTIER_FLEET_INGEST_TOKEN="$(openssl rand -hex 24)" \
  locktier-fleet:latest
```
*(Split least-privilege Admin vs. Ingest tokens — also supported via `*_TOKEN_FILE` — isolate endpoint heartbeat ingestion from Admin dashboard/export/delete routes, backed by flood-resistant scoped rate limiting and strict `script-src 'self'` CSP.)*

Place behind your internal TLS reverse proxy (Nginx, Caddy, Envoy, Azure App Gateway) and point `managed-policy.json` to your internal HTTPS endpoint:
```json
{
  "fleetEndpoint": "https://fleet.internal.corp/api/v1/heartbeat",
  "fleetToken": "<same-bearer-token>"
}
```
> **Zero-Telemetry Guarantee:** Community editions never contact any fleet endpoint. Even in Enterprise mode, fleet reporting is strictly opt-in and only activates when a verified `islic1.` license and an explicit `https://` `fleetEndpoint` are deployed by the organization's IT administrator.

