// SPDX-License-Identifier: GPL-3.0-or-later
namespace LockTier.Setup;

internal sealed record SetupProfileDetails(
    SetupInstallMode Mode,
    string Name,
    string Badge,
    string Tagline,
    string Footprint,
    string[] InstalledItems,
    string[] ProtectedAgainst,
    string NotIncludedNote);

internal static class SetupProfileCatalog
{
    public static SetupProfileDetails Get(SetupInstallMode mode) => mode switch
    {
        SetupInstallMode.Complete => new SetupProfileDetails(
            Mode: SetupInstallMode.Complete,
            Name: "Full Protection",
            Badge: "RECOMMENDED",
            Tagline: "All 13 local protection layers enabled out of the box — ready for everyday & developer PCs.",
            Footprint: "~45 MB disk · ~65 MB RAM (incl. Neural AI CPU sidecar) · ~30–60 sec setup",
            InstalledItems:
            [
                "LockTier Windows Service & Outbound Firewall Shield (ON)",
                "Privacy Shield DNS-over-HTTPS Ad & Tracker Blocker (ON, Strict)",
                "Guard Dashboard (307k+ TUF-signed Bloom, Block mode + Safe Quarantine)",
                "Device Shield (ClickFix Fake-CAPTCHA, Crypto-Clipper & Layer 12 OS Hardening)",
                "LockTier Neural AI (Local CPU ONNX behavioral guard + Auto-Sync ON)",
                "AI Agent Guard (Block mode) + hooks for 11 coding agents & MCP Guard",
            ],
            ProtectedAgainst:
            [
                "Malware, ransomware, infostealers & unauthorized outbound connections",
                "Ads, trackers, phishing domains & DNS hijacking (original DNS preserved)",
                "Fake-CAPTCHA ClickFix shell lures & silent crypto wallet clipboard swaps",
                "Multi-step stealth / zero-day behavior locally on CPU (~2 ms, 0 cloud calls)",
                "Rogue AI agent shell/credential reads, prompt injection & supply-chain MCPs",
                "Malicious browser/IDE extensions, Downloads SHA-256 & hosts tampering",
            ],
            NotIncludedNote: "Heavy self-hosted legacy Blackbox / Node.js DKG nodes are omitted (lightweight native stack is built in)."),

        SetupInstallMode.Light => new SetupProfileDetails(
            Mode: SetupInstallMode.Light,
            Name: "Partial (Core + Neural)",
            Badge: "NO AGENT HOOKS",
            Tagline: "Complete PC, network, Guard & Neural AI protection without modifying AI agent configs.",
            Footprint: "~45 MB disk · ~65 MB RAM · Zero changes to IDE/CLI hook files",
            InstalledItems:
            [
                "LockTier Windows Service & Outbound Firewall Shield (ON)",
                "Privacy Shield DNS-over-HTTPS Ad & Tracker Blocker (ON, Strict)",
                "Guard Dashboard (Block mode + Safe Quarantine + Downloads/Extension scan)",
                "Device Shield (ClickFix, Crypto-Clipper & OS Hardening)",
                "LockTier Neural AI (Local CPU ONNX + Auto-Sync ON)",
                "Passive MCP & Browser Extension audit (read-only)",
            ],
            ProtectedAgainst:
            [
                "Outbound leaks, C2 callbacks, phishing domains, ads & telemetry trackers",
                "Malicious downloads, ransomware & fake-CAPTCHA ClickFix clipboard attacks",
                "Crypto-Clipper wallet address hijacks & accidentally copied API keys",
                "Stealth behavioral attacks via LockTier Neural AI (100% local CPU)",
                "Malicious Chrome/Edge/Firefox/VS Code extensions & hosts file changes",
            ],
            NotIncludedNote: "AI coding agent hooks (Claude/Cursor/Codex/OpenCode/Antigravity) are NOT installed. Upgrade to Full anytime in Settings."),

        SetupInstallMode.Slim => new SetupProfileDetails(
            Mode: SetupInstallMode.Slim,
            Name: "Slim (Personal Essentials)",
            Badge: "PERSONAL",
            Tagline: "Clean, distraction-free personal PC security — zero Enterprise or AI developer clutter.",
            Footprint: "~42 MB disk · ~60 MB RAM · Opens directly in Simple Mode",
            InstalledItems:
            [
                "Outbound Firewall Shield (ON — simple Allow/Block prompts)",
                "Privacy Shield DNS-over-HTTPS Ad, Tracker & Phishing Blocker (ON)",
                "Guard Dashboard (Block mode + 1-click Safe Quarantine Vault)",
                "Device Shield (ClickFix Fake-CAPTCHA & Crypto-Clipper protection)",
                "LockTier Neural AI (Zero-config local behavioral AI + Auto-Sync ON)",
                "Streamlined Simple UI with 'Update to Full Version' in Settings",
            ],
            ProtectedAgainst:
            [
                "Viruses, ransomware, spyware & dangerous downloaded executables",
                "Fake-CAPTCHA clipboard traps & crypto wallet address hijackers",
                "Ads, tracking networks, phishing websites & rogue outbound apps",
                "Zero-day stealth malware via private on-device LockTier Neural AI",
            ],
            NotIncludedNote: "Excludes AI Agent Guard, MCP/CLI Firewall, coding-agent hooks & Enterprise tabs. Switch to Full anytime in Settings → Install Profile (100% free, history preserved)."),

        SetupInstallMode.Enterprise => new SetupProfileDetails(
            Mode: SetupInstallMode.Enterprise,
            Name: "Enterprise Managed Suite",
            Badge: "ENTERPRISE",
            Tagline: "Automated workstation provisioning with offline ECDSA P-256 license & MDM policy.",
            Footprint: "~48 MB disk · ~70 MB RAM · Zero phone-home · OCSF v1.1 & Fleet ready",
            InstalledItems:
            [
                "All 13 LockTier protection layers enabled & hardened automatically",
                "Offline ECDSA P-256 license verification → %ProgramData%\\LockTier\\license.key",
                "Managed MDM policy deployment → %ProgramData%\\LockTier\\managed-policy.json",
                "Enterprise PII DLP packs, Secret Vault Proxy & Circuit Breaker",
                "LockTier Neural AI with MDM lock + secret-free OCSF v1.1 SIEM export",
                "Community threat sharing strictly OFF by default (air-gap compatible)",
            ],
            ProtectedAgainst:
            [
                "Endpoint malware, ransomware, ClickFix lures & zero-day lateral behavior",
                "Corporate PII / source-code / API-key exfiltration through AI tools & MCPs",
                "Unauthorized tampering with Firewall, Privacy DNS or Neural AI controls",
                "Shadow MCP servers & unapproved AI tool chains across developer fleets",
            ],
            NotIncludedNote: "Works both interactively here and headlessly via /silent --accept-risk --no-launch --enterprise --license-file=... --policy-file=..."),

        _ => new SetupProfileDetails(
            Mode: SetupInstallMode.Optional,
            Name: "Custom Selection",
            Badge: "CUSTOM",
            Tagline: "Pick individual protection shields and optional components yourself.",
            Footprint: "Depends on selected modules · Clean binary updates preserve all settings",
            InstalledItems:
            [
                "Toggle Outbound Firewall Shield & Windows Service",
                "Toggle Privacy Shield DNS-over-HTTPS Blocker",
                "Toggle Device Shield (ClickFix & Crypto-Clipper)",
                "Toggle LockTier Neural AI (Local CPU ONNX)",
                "Toggle AI Coding Agent Hooks (11 harnesses) & Autostart",
                "Optional collapsible legacy self-hosted Blackbox / DKG nodes",
            ],
            ProtectedAgainst:
            [
                "Only the protection modules you explicitly check are configured",
                "Existing firewall rules, audit history & quarantine are always preserved",
                "You can re-run Setup or upgrade to Full anytime from Settings",
            ],
            NotIncludedNote: "Unchecked components are skipped cleanly without modifying their configs."),
    };
}
