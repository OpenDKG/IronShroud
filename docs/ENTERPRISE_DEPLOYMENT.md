# IronShroud Enterprise Silent Deployment Guide (Intune, SCCM, Jamf, Linux MDM)

IronShroud supports fully unattended, zero-telemetry deployment across Windows, macOS, and Linux endpoints with machine-wide cryptographic licensing (`islic1.`) and tamper-resistant MDM policy locking (`managed-policy.json`).

---

## 1. Windows Silent Deployment (Microsoft Intune / SCCM / GPO)

### Silent Install (Complete + Enterprise MDM Provisioning)
```powershell
IronShroud-Setup.exe --silent --accept-risk --complete --no-launch `
  --license-file "\\fileserver\deploy\ironshroud\license.key" `
  --policy-file "\\fileserver\deploy\ironshroud\managed-policy.json"
```

Supported silent aliases: `--silent`, `/silent`, `/S`, `/qn`, `/quiet`.

### Common Flags
| Flag | Purpose |
|---|---|
| `--silent` / `/S` / `/qn` | Unattended installation with zero modal UI prompts. |
| `--accept-risk` | Required with `--silent` to confirm unattended deployment. |
| `--complete` (default) / `--light` | Complete (Firewall + Privacy Shield + AI Agent Hooks) or Light (core only, no hooks). |
| `--no-launch` | Do not launch the desktop UI during SYSTEM/Intune deployment. |
| `--no-shortcut` | Skip desktop shortcut creation. |
| `--install-dir=<path>` | Custom installation directory. |
| `--license-file=<path>` | Verifies the signed `islic1.` key offline and installs it atomically to `%ProgramData%\Ironshroud\license.key`. Fails closed if invalid. |
| `--policy-file=<path>` | Validates JSON and installs it atomically to `%ProgramData%\Ironshroud\managed-policy.json`. |
| `--uninstall --silent` | Unattended removal (add `--remove-data` to purge local data). |

### Exit Codes (Intune / SCCM)
| Exit Code | Meaning |
|---|---|
| `0` | Success (all components + Enterprise MDM files provisioned cleanly). |
| `1` | Installation or MDM license/policy verification failed. |
| `2` | Invalid CLI arguments or missing `--accept-risk`. |
| `3` | Another IronShroud Setup instance is already running. |
| `4` | Partial success (core installed; inspect stderr log for optional warnings). |

### Microsoft Intune Win32 App (`.intunewin`) Detection Rule
- **Rule Type:** File
- **Path:** `%ProgramData%\Ironshroud` (or `%LocalAppData%\Programs\Ironshroud`)
- **File:** `Ironshroud.Service.exe` (or Windows Service `Ironshroud` exists)

---

## 2. macOS Silent Deployment (Jamf Pro / Kandji / Mosyle)

Deploy the notarized IronShroud `.pkg` via MDM, then provision the root-owned Enterprise files:
```bash
sudo mkdir -p /etc/ironshroud
sudo install -m 0644 -o root -g wheel /path/to/license.key /etc/ironshroud/license.key
sudo install -m 0644 -o root -g wheel /path/to/managed-policy.json /etc/ironshroud/managed-policy.json
sudo launchctl kickstart -k system/org.opendkg.ironshroudd
```

---

## 3. Linux Silent Deployment (Ansible / Puppet / systemd)

```bash
sudo mkdir -p /etc/ironshroud
sudo install -m 0644 -o root -g root /path/to/license.key /etc/ironshroud/license.key
sudo install -m 0644 -o root -g root /path/to/managed-policy.json /etc/ironshroud/managed-policy.json
sudo systemctl restart ironshroudd
```

---

## 4. Example `managed-policy.json`
```json
{
  "lockProtectionOn": true,
  "lockPrivacyShieldOn": true,
  "forceStrictOffline": true,
  "enforceCircuitBreaker": true,
  "circuitBreakerMaxDenials": 5,
  "forceOutboundPiiDlp": true,
  "forceInboundPiiDlp": true,
  "requireGatewayAuth": true,
  "allowedRelayHost": ""
}
```
> **Fail-Closed Guarantee:** `managed-policy.json` activates **only** when a cryptographically verified Enterprise `islic1.` license with the `managed-policy` feature is present. Standard users cannot disable locked protections from the UI or IPC.

---

## 5. Enterprise SIEM Integration (Zero-Cloud Telemetry)

Start the AI Security Gateway with an HTTPS SIEM webhook (Microsoft Sentinel, Splunk HEC, Datadog):
```bash
ironshroud gateway \
  --upstream https://your-org.openai.azure.com \
  --mode block \
  --redact \
  --pii-dlp \
  --dlp-rules /etc/ironshroud/custom-dlp.json \
  --siem-webhook https://siem.internal.corp/ingest/ironshroud \
  --auth-token "$GATEWAY_TOKEN"
```
All SIEM events are secret-free structured JSON — raw prompts, API keys, and PII values are **never** emitted, webhook URLs strip query strings (`?sig=`/`?token=`) on log/diagnostic serialization, dispatch uses a bounded 16-slot async queue, and custom `--dlp-rules` patterns compile fail-closed with `RegexOptions.NonBacktracking` (preventing ReDoS).

---

## 6. Self-Hosted Enterprise Fleet Console (Optional, Customer VPC Only)

For organizations managing 50–5,000+ endpoints that want a central green/red compliance view **without** sending telemetry to any third-party cloud (accessible from **Enterprise → Fleet Console** in the desktop UI or in any browser with **Dark Sovereign**, **Light Sovereign Warm**, and **Crisp Light** themes, custom ThreatGraph / ThinRelay node notes, and 1-click SHA-256 SOC2 / ISO 27001 / GDPR compliance export):

```bash
docker build -f Dockerfile.fleet -t ironshroud-fleet:latest .
docker run -d --name ironshroud-fleet \
  -p 8443:8443 \
  -v ironshroud_fleet_data:/data \
  -e IRONSHROUD_FLEET_TOKEN="$(openssl rand -hex 24)" \
  ironshroud-fleet:latest
```

Place behind your internal TLS reverse proxy (Nginx, Caddy, Envoy, Azure App Gateway) and point `managed-policy.json` to your internal HTTPS endpoint:
```json
{
  "fleetEndpoint": "https://fleet.internal.corp/api/v1/heartbeat",
  "fleetToken": "<same-bearer-token>"
}
```
> **Zero-Telemetry Guarantee:** Community editions never contact any fleet endpoint. Even in Enterprise mode, fleet reporting is strictly opt-in and only activates when a verified `islic1.` license and an explicit `https://` `fleetEndpoint` are deployed by the organization's IT administrator.

