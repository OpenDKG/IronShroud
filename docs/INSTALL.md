# Installing LockTier — Profiles, Enterprise Setup & Cross-Platform Installers

> **Security notice:** LockTier is a local-first endpoint and AI-agent security suite. Firewall changes can interrupt connectivity, DNS changes can affect name resolution, and agent hooks can block tools or files. Keep a recovery path for firewall/DNS changes. Graphical setup keeps **Install LockTier** / **Update LockTier** disabled until you explicitly confirm the compact risk acknowledgement bar.

The recommended Windows release asset is **`LockTier-Setup.exe`**: a single self-contained, theme-aware, auto-sizing installer with the Desktop app, Service, and **LockTier Neural AI (`locktier-neurald` + `onnxruntime`)** payload embedded and SHA-256 verified against its embedded manifest.

## Install Profiles (`Personal & Dev` | `Enterprise`)

`LockTier-Setup.exe` (Windows) and `scripts/install-from-github.sh` (Linux & macOS) share the exact same **5-profile model** so personal users, developers, and IT/MDM administrators get predictable, zero-bloat defaults — **neither OriginTrail DKG nor Umanitek Blackbox is ever installed automatically** in any profile:

| Profile | Best for | What is enabled out of the box | UI default |
|---|---|---|---|
| **`Full`** *(recommended)* | Developers, power users & AI coding workstations | All **13 protection layers** enabled immediately: OS Firewall Shield, Privacy Shield DNS/DoH, LockTier Guard Bloom + 17 Runtime Shields, Device Shield (Layers 10–12), **LockTier Neural AI (Layer 13)**, plus native `McpGuard` / `membridged`, bundled `locktier` CLI, and 100% Python-free managed AI-agent hooks across all 11 harnesses. | Advanced / Simple switchable |
| **`Partial`** | Users who want full OS/network/device protection without touching IDE/agent hook files | Core Firewall Shield, Privacy Shield DNS/DoH, LockTier Guard, Device Shield, and **LockTier Neural AI**, without modifying local AI coding-agent configs (Claude Code, Cursor, Codex, OpenCode, Windsurf, DeepSeek). | Simple / Advanced |
| **`Slim`** | Everyday PC users who want lightweight, zero-clutter personal protection | Firewall Shield, Privacy DNS, LockTier Guard Block, Device Shield, and zero-config **LockTier Neural AI** — hides AI Agent/MCP/Enterprise views. Includes a **1-click free `Update to Full Version…`** button in *Settings → Install Profile* that preserves 100% of history and rules. | Simple |
| **`Custom`** | Operators choosing exact components | Pick individual components (Firewall Shield, Privacy Shield, LockTier Guard, Neural AI, AI Agent Hooks, Autostart) before installing. | User choice |
| **`Enterprise` tab** | IT / Security teams & managed fleets | Dedicated top switcher (`Personal & Dev` \| `Enterprise`) with live **offline ECDSA P-256** verification for `.lic`/`.key` files, `managed-policy.json` picker, and 1-click **Hardened** / **Air-Gap** presets written atomically to `%ProgramData%\LockTier\` (Windows) or `/etc/locktier/` (Linux/macOS). | Policy-locked |

Every profile in `LockTier-Setup.exe` includes an in-window **`What's included ⓘ`** breakdown and a native folder picker (**`Change…`**) so personal users and enterprises can choose any safe local installation folder (UNC network paths and symlink targets are rejected; choosing a shared root automatically appends `\LockTier`).

Where a Microsoft Store edition is available, it contains the core features but excludes optional DKG/Blackbox installers and AI-agent hooks. Codex still requires its own one-time `/hooks` trust review. VirusTotal is optional and configured later under *Integrations*.

## Requirements

- **Windows:** Windows 11 x64 (Windows 10 x64 supported).
- **Linux:** Ubuntu 24.04 amd64 (`.deb` package or `install-from-github.sh` + standalone CLI).
- **macOS:** Apple Silicon (`arm64`) and Intel (`x64`) app archives + standalone CLI.
- No .NET, Python, or Node.js runtime required: published Desktop, CLI, and `locktier-neurald` builds are self-contained.
- No administrator rights for **core portable copying/launching**; OS Firewall Shield, Privacy Shield DNS, and Enterprise machine-wide MDM provisioning request explicit elevation.
- A local archive can be installed without internet. Online bootstrap, blocklist updates, Neural model sync, and optional third-party integrations require connectivity.

## Install (Windows, Linux & macOS)

### Graphical Installer (Recommended on Windows)
Download `LockTier-Setup.exe` from [GitHub Releases](https://github.com/OpenDKG/LockTier/releases/latest), verify its SHA-256 against `SHA256SUMS.txt`, choose your profile (`Full`, `Partial`, `Slim`, `Custom`, or switch to the `Enterprise` tab), optionally pick a custom install folder via **`Change…`**, and click **Install LockTier** (or **Update LockTier**).

### Scripted Bootstrap Installers (SHA-256 Verified)
Review remote scripts before running; both verify `SHA256SUMS.txt`:

**Windows x64 (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-from-github.ps1 | iex
```

**Linux (amd64) & macOS (Apple Silicon `arm64` / Intel `x64` · Bash):**
```bash
# Default Full Desktop install (supports --profile full|partial|slim|custom|enterprise, --license-file, --policy-file)
curl -fsSL https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-from-github.sh | bash

# Example: Lightweight Slim profile
curl -fsSL https://raw.githubusercontent.com/OpenDKG/LockTier/main/scripts/install-from-github.sh | bash -s -- --profile slim
```

The bootstrap installs from the public `OpenDKG/LockTier` releases by default; `-PublicRelease` is still accepted on Windows for backwards compatibility.

To install from a downloaded release ZIP on Windows without the online bootstrap, extract the archive and run `install-portable.ps1` from the extracted folder.

Defaults (Windows):

| Item | Location |
|---|---|
| Executable | `%LOCALAPPDATA%\Programs\LockTier\LockTier.Desktop.exe` (or chosen custom folder) |
| Service | `%LOCALAPPDATA%\Programs\LockTier\LockTier.Service.exe` (or `C:\Program Files\LockTier\Service\` when Shield service is installed) |
| Neural AI sidecar | `%LOCALAPPDATA%\Programs\LockTier\locktier-neurald.exe` + `onnxruntime.dll` |
| Manifest (version, SHA-256, time) | `<InstallDir>\install.json` |
| Start Menu shortcut | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\LockTier.lnk` |
| Local data (history, rules, quarantine, models) | `%LOCALAPPDATA%\LockTier` and `%ProgramData%\LockTier` |

Use `-NoShortcut` to skip the shortcut and `-InstallDir` (or `--install-dir=<path>` in `LockTier-Setup.exe`) to choose another directory.

## First run

The desktop starts the bundled `LockTier.Service.exe` automatically when it sits next to the
executable. This is a per-user console process, not a registered Windows service. If it cannot start,
the app falls back to in-process monitoring.

The first run can offer optional module setup. **Core monitoring, LockTier Shield, DNS-adapter changes
and third-party integrations are different consent surfaces.** Do not assume selecting `Full`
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

## Upgrading from an earlier build (Clean Binary Refresh)

When upgrading with `LockTier-Setup.exe` (via UI or `--silent`), Setup automatically:
1. Closes running `LockTier.Desktop`, `locktier-neurald`, and companion processes cleanly without blocking prompts.
2. Runs **Clean Binary Refresh (`CleanStaleInstallDirBinaries`)** inside the installation directory to remove obsolete DLL/EXE files left over from older versions — while **strictly preserving** `%LOCALAPPDATA%\LockTier` and `%ProgramData%\LockTier` (your SQLite history, firewall rules, quarantine vault, signed neural models, license, and settings).
3. Verifies the new embedded payload SHA-256 manifest, launches the updated LockTier build automatically, and exits cleanly.

*(If you installed the `Slim` profile and later want all AI Agent/MCP/Enterprise features, click **Settings → Install Profile → Update to Full Version…** — zero re-download required, 100% history preserved.)*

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
