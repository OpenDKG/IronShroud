# Installing LockTier — core, Complete and optional modules

> **Development build - use at your own risk.** LockTier is under active development and may contain
> defects, incomplete features or regressions. Firewall changes can interrupt connectivity, DNS
> changes can break name resolution, and agent hooks can block tools or files. Do not rely on it as
> your only security control. Keep a backup of your existing network settings and a way to
> restore connectivity if a rule or DNS change causes problems. The setup keeps
> **Install LockTier** disabled until you acknowledge these risks.

The **core portable installer** can install the desktop application for the current Windows user
without administrator rights, Windows service registration, a driver or firewall changes.
**Complete installation** installs LockTier's full **lightweight native 12-layer stack** (Desktop UI,
local service, OS Firewall Shield, Privacy Shield DNS/DoH, read-only LockTier Guard Bloom sync, native
`McpGuard` / `membridged` companions, and local AI coding-agent hooks) with **zero heavy third-party
servers** — **neither OriginTrail DKG nor Umanitek Blackbox is installed by default**. Enabling
**LockTier Shield** requires an explicit administrator approval to install the privileged Windows service.

The recommended GitHub release asset is `LockTier-Setup.exe`: a single self-contained setup
executable with the desktop and service payload embedded and a theme-aware interface matching the
selected LockTier theme. Double-click it, choose **Complete** or **Partial**, and click
**Install LockTier** (or **Update LockTier**). It installs for the current user, creates a Start Menu
shortcut, automatically launches LockTier upon completion, and exits the installer cleanly. No .NET
runtime, administrator rights, service registration or firewall change is required for core setup.

Where a Microsoft Store edition is available, it contains the core features but excludes optional
DKG/Blackbox installers and AI-agent hooks.

The setup's **Complete installation** option installs the full native LockTier protection stack
(Desktop UI, local service, Firewall Shield, Privacy Shield DNS/DoH, native `McpGuard` / `membridged`,
and managed AI-agent hooks) cleanly in seconds without downloading Python, Node.js, DKG, or Blackbox.
Uncheck it for **Light / Partial installation** if you only want core LockTier monitoring/firewall/DNS
without modifying any local AI coding-agent hook files (Claude Code, Cursor, Codex, OpenCode, Windsurf,
DeepSeek). Optional third-party integrations (**OriginTrail DKG v10** and **Umanitek Blackbox**) are
never installed automatically — they are strictly opt-in from the UI later if you explicitly choose to
add them. Codex still requires its own one-time `/hooks` trust review. VirusTotal is optional and its
API key is configured later on the Security page.

The portable installer copies two
self-contained executables (desktop and optional service), verifies their SHA-256 and creates a
Start Menu shortcut.

## Requirements

- Windows 11 x64 (Windows 10 x64 is best-effort).
- No .NET runtime: the published build is self-contained.
- No administrator rights for **core portable copying/launching**; LockTier Shield and some optional
  actions can require elevation.
- A local core archive can be installed without internet. The online bootstrap, Complete
  installation, source-list updates and third-party integrations require connectivity.

## Install

The shortest scripted path from a GitHub release is the bootstrap installer. **Review the remote
script before executing it**; alternatively download the LockTier-Setup.exe binary from an authorized
release and inspect its published SHA-256. The bootstrap downloads the latest
`LockTier-<version>-win-x64.zip`, verifies `SHA256SUMS.txt`, installs for the current user and starts
the app:

```powershell
irm https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-from-github.ps1 | iex
```

The bootstrap installs from the public `OpenDKG/LockTier` releases by default; `-PublicRelease` is
still accepted for backwards compatibility and forces that public source.

This command executes a downloaded script immediately. Use it only if you trust the repository and
have reviewed the script. You can instead download the graphical installer or release ZIP and run
it locally. The core install does not modify Windows Firewall; enabling LockTier Shield is a separate
action with additional consent.

To install from a downloaded release ZIP without the online bootstrap, extract the archive and
run `install-portable.ps1` from the extracted folder. The ordinary graphical installer is
recommended for most users.

Defaults:

| Item | Location |
|---|---|
| Executable | `%LOCALAPPDATA%\Programs\LockTier\LockTier.Desktop.exe` |
| Service (optional, run manually) | `%LOCALAPPDATA%\Programs\LockTier\LockTier.Service.exe` |
| Manifest (version, SHA-256, time) | `%LOCALAPPDATA%\Programs\LockTier\install.json` |
| Start Menu shortcut | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\LockTier.lnk` |
| Local data (created by the service) | `%LOCALAPPDATA%\LockTier` |

Use `-NoShortcut` to skip the shortcut and `-InstallDir` to choose another directory.

## First run

The desktop starts the bundled `LockTier.Service.exe` automatically when it sits next to the
executable. This is a per-user console process, not a registered Windows service. If it cannot start,
the app falls back to in-process monitoring.

The first run can offer optional module setup. **Core monitoring, LockTier Shield, DNS-adapter changes
and third-party agent hooks are different consent surfaces.** Do not assume selecting Complete
means the firewall is already enforcing policy; verify LockTier Shield status separately.

The first-run wizard:

- built-in service and local file scanner are listed as already present;
- DKG and Blackbox are optional and unchecked by default;
- the warning lists downloads, third-party terms, possible UAC and local node/wallet creation;
- **Apply** stays disabled until you accept the terms; **Skip for now** continues without installing;
- selected official installers open in a visible PowerShell window.

VirusTotal and the community feed are configured later on Security; they are not installed by the
wizard.

## Uninstall

```powershell
.\scripts\uninstall-portable.ps1
```

This removes only the installed executable, the manifest and the shortcut. Local data is kept by
default; add `-RemoveData` to delete the LockTier database (`locktier.db` and WAL sidecars). Unknown
files in the installation directory are never deleted. Junction and symbolic-link paths are skipped
so cleanup cannot recurse into user data outside the installation.

## Upgrading from an earlier build

When upgrading with `LockTier-Setup.exe` (via UI or `--silent`), Setup automatically closes running
`LockTier.Desktop` processes cleanly without blocking prompts, preserves existing configuration and
local state while updating binaries in place, automatically launches the updated LockTier build, and
closes the installer. (If overwriting manually via the portable ZIP scripts instead of Setup, stop
any running LockTier instance first.)

The public product name changed to LockTier. On first start from pre-LockTier builds, LockTier runs a
one-time local migration: it moves legacy data into `%LOCALAPPDATA%\LockTier`, renames the database
to `locktier.db`, migrates the starter-feed URL and removes legacy startup/shortcut entries. Existing
legacy firewall rules are still recognized as LockTier-owned so they can be migrated when the write
gate is enabled.

## Code signing and SmartScreen

The portable GitHub release is not code-signed. Windows SmartScreen may warn on first launch. The
Microsoft Store package is signed by Microsoft as part of Store submission; see [STORE.md](STORE.md).

Verify the published SHA-256 before running an archive downloaded from the internet:

```powershell
Get-FileHash .\LockTier-<version>-win-x64.zip -Algorithm SHA256
```

Compare it with `SHA256SUMS.txt` from the same release.

## What the core `install-portable.ps1` copy step does not do

The items below describe the core copy script, **not** all possible Complete setup, Shield and
optional module actions.

- It copies `LockTier.Service.exe` and the desktop starts it as a per-user console process; it does
  not register or start a Windows service.
- It does not create, change or remove Windows Firewall rules.
- It does not add itself to startup. You can enable **Start LockTier with Windows** later in Settings; this writes only the per-user startup Run value.
- It does not request administrator rights or elevation.
- It does not download anything.

The core portable script is separate from the consented LockTier Shield Windows service registration
and from optional Blackbox/DKG installation. Portable release artifacts are not yet Authenticode
signed; verify their provenance before installing and keep a recovery path for firewall/DNS changes.
