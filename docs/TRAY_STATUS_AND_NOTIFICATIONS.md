# System Tray, Status Icons & Direct Click-to-Finding Critical Alerts

## System Tray & Live Status
- Adds a lightweight, theme-aware vector shield icon to the notification area for the running LockTier desktop process, synchronized with the top-bar `DEFENSE ACTIVE / DEFENSE OFF` master pill (**Emerald Green** when active protections are ON, **Venetian Ruby** when any layer is OFF).
- Hovering reports **measured** system-wide upload and download rates in B/s, KB/s, MB/s, or GB/s with autoscaling (no fabricated attribution).
- Left-click opens/focuses LockTier; right-click provides live rates, quick defense toggles, `Mini / Simple / Advanced` view switching, notification toggle, and Exit.
- Closing the window hides it to the tray while **Show tray icon** is enabled (`%LOCALAPPDATA%\LockTier\tray-notifications.txt`).
- **Hide background console windows** (`hide-background-windows.txt`) prevents black console flashes from LockTier-launched child helpers (including `locktier-neurald` and optional runtimes) without hiding UAC prompts or interactive installers.

## Direct Click-to-Finding Critical Security Alerts (`v1.3.0`)
LockTier distinguishes **critical computer-threatening events** from routine informational traffic so users are never spammed, yet never miss an urgent attack:
- **Which events trigger a critical desktop toast (`LockTierAlertService` + `AlertCenter`):**
  - Malware / suspicious download quarantine (`DownloadsThreatWatcher`),
  - Anti-Ransomware detections (`AntiRansomwareWatcher`),
  - Verified critical LockTier Guard & Command Guard process blocks,
  - Layer 10 **ClickFix** & **Crypto-Clipper** clipboard auto-clears,
  - Layer 13 **High-Confidence LockTier Neural AI** behavioral alerts.
- **What stays quiet (no toast spam):** Routine `FLAGGED` warnings (e.g. plain HTTPS developer install pipes), normal outbound app allowances, and routine AI agent audit entries are logged silently in their dashboards.
- **Click-to-Finding Navigation:** Critical alerts display a high-contrast red-bordered toast for **18 seconds** — even if LockTier is currently open on a different tab — while still respecting **Notify On/Off** (`notifications.txt`) and **fullscreen gaming / Focus Assist** suppression. Clicking anywhere on the toast restores/focuses LockTier, navigates directly to the originating dashboard (`Neural Dashboard`, `Device Dashboard`, `Guard Dashboard`, etc.), and **pre-selects the exact finding in the right-hand Inspector** so you can inspect, restore, or confirm Safe Quarantine immediately.
- **In-app alert history:** Every alert is also retained in the local in-app alert center regardless of OS toast suppression.
