# Appearance, Themes & Zero-Network Typography

LockTier includes **10 curated desktop themes** and **7 bundled free (OFL) font presets**:

- **Sovereign Platinum** (Italian quiet-luxury piano-obsidian, warm alabaster-platinum & mineral emerald/ruby jewels)
- **Sovereign Light** (Italian quiet-luxury warm travertine, cashmere ivory & brushed bronze CTAs)
- **Glass Dark** (default translucent smoked obsidian glass)
- **Glass Light** (translucent frosted ice-quartz glass)
- **Dark** (pure matte obsidian & graphite, zero green tint)
- **Light**
- **Dark Midnight**
- **Light Warm**
- **Matte Carbon**
- **Brushed Platinum**

The **top header quick-switch bar** (and **Settings > Appearance**) switches **Theme**, **Font preset**, and **Interface scale** (`Compact`, `Comfortable`, `Large`) live with two-way synchronization. Preferences are stored under `%LOCALAPPDATA%\LockTier\` (`theme.txt`, `font-preset.txt`, and `ui-scale.txt`) so your chosen theme, typography, and scale persist across restarts and application updates.

### Bundled Offline Font Presets (OFL — Zero Network Calls)

All font weights are embedded directly inside `LockTier.UI.Avalonia` (`Assets/Fonts/`):
- `Auto (Theme Default)` — `Cormorant Garamond` + `Inter` on Sovereign themes; system sans (`Segoe UI Variable Text`) on classic themes
- `Milano Editorial` (`Cormorant Garamond` + `Inter`)
- `Inter`
- `Playfair Display`
- `Space Grotesk`
- `JetBrains Mono`
- `System Classic` (`Segoe UI Variable Text` / `Segoe UI`)

## Navigation, 32-Icon Vector Pack & 3-Mode Auto Window Sizing

LockTier v1.3.0 ships a **unified 32-icon theme-aware 24×24 vector icon pack** (`LockTierIcons.axaml` / `PageIconConverter.cs`) across the sidebar, top bar, dashboards, Mini Mode, About, and Guides — automatically adapting stroke/accent contrast across all 10 light and dark themes with zero mojibake.

The sidebar groups pages in security-priority order:
- **OVERVIEW:** `Neural Dashboard`, `Guard Dashboard`, `Device Dashboard`, `Agent Dashboard`, `Privacy Dashboard`, `Network Dashboard` *(redundant `Agent Activity` removed — unified into `Agent Dashboard`; `Slim` install profile hides AI/Enterprise items until upgraded via `Settings → Install Profile → Update to Full Version…`)*
- **AI:** `Agent Protection`, `Agent Health`, `AI Analyst`
- **NETWORK & PRIVACY:** `Device Shield`, `Network Control`, `Privacy Shield`, `Integrations`
- **ENTERPRISE:** `Enterprise` (License & Fleet, Policies & Compliance incl. Enterprise Neural Governance, Deployment Kit, Enterprise Guide)
- **GENERAL:** `Settings`, `Community Guide`, `About LockTier`

Groups open expanded by default and collapse/expand on click (`▾ / ▸`). Blocked agent activity and security findings are highlighted with a high-contrast red border (`Border.blocked-row`), and informative text across all views is selectable for copy/paste.

### Top Bar, `Total Scan` & Window Modes
- **1-Click `DEFENSE ACTIVE / DEFENSE OFF` master switch** synchronized with edge-to-edge **Emerald Green / Venetian Ruby** taskbar and system-tray icons.
- **`Total Scan` button** in the top header launches a compact 4-tab report popup (`Threats`, `Protections` + `Enable All`, `OS Hardening`, `Review` with red `CRITICAL` badges and calibrated `Flagged` heuristic triage) where clicking `Open` closes the popup and jumps straight to the target module.
- **3-Mode Auto Window Sizing (`Mini | Simple | Advanced`):** switching modes automatically resizes the desktop window to fit content cleanly without manual dragging — including the **3×2 6-card Mini Mode** (`Firewall`, `Privacy`, `Guard`, `Device`, `AI Agents`, `Neural Dashboard`).

## Native backdrop: what is actually used

The window is transparent with an opaque fallback; for the two Glass themes the host requests, in
this order:

1. `AcrylicBlur`
2. `Mica`
3. `Blur`
4. `None`

The achieved level is read from `ActualTransparencyLevel`; the UI reports that value instead of
assuming success.

**Verified on this machine:** Windows 10 21H2, build 19044 (x64). The window reports
`AcrylicBlur (native backdrop active)`, captured in `glass-settings-native.png`.

**Not verified:** Mica (needs Windows 11), macOS and Linux backdrops. Those are **NOT TESTED**, not
PASS. On platforms without a native material the same themes render with the simulated glass
layers and an opaque base, so the desktop never shows through unblurred.

## Visual effects preference

**Settings > Appearance > Visual effects** offers four real options; none is decorative:

| Option | Requested backdrop |
|---|---|
| Auto | Strongest supported material (AcrylicBlur, then Mica, then Blur) |
| Full | Same strong request; no downgrade |
| Reduced | `Blur` only |
| Off | `None`; glass themes keep layered surfaces over an opaque base |

The preference is stored as one word in `%LOCALAPPDATA%\LockTier\visual-effects.txt`. The status line
under the buttons shows both the preference and the backdrop the window actually reported. All four
buttons are wired to the same host service used by the window; there are no fake switches.

## Glass design

- **Shared palette** in `LockTier.UI.Avalonia/Themes/LockTierPalette.axaml`: translucent window gradients,
  glass sidebar, card gradients, gradient card borders, soft ambient glow and colour wash.
- **LockTier Glass Dark:** smoked obsidian translucent base (`AcrylicBlur` / `Mica` composited underneath),
  frosted charcoal-glass sidebar, header and cards, platinum-chrome accent lines (`#E2E8F0`),
  sky/indigo traffic indicators, and cool silver specular ambient light in the upper-left.
- **LockTier Glass Light:** frosted ice-quartz translucent base, luminous white frosted glass cards with
  titanium edge bevels, gunmetal graphite accents (`#383E46` / `#1E2228`) matched to the monochrome
  shield mark, and crisp crystal sheen and soft shadows.
- **Cards** take the gradient border and an inset top highlight in glass themes only, plus a soft
  drop shadow; the classic themes keep flat solid surfaces with no shadow.
- **Dense tables** keep solid or near-opaque surfaces for legibility; translucency is limited to the
  shell, headers and cards.
- The throughput chart takes grid, upload, download and muted brushes from the active theme, so
  light themes no longer draw dark grid lines.

The distinction is intentional and visible: the standard Dark and Light themes are conventional
flat surfaces, while Glass adds depth, translucency and light. See `glass-vs-dark.png`.

## Screenshots

Full-window captures from the running application (not mockups, not cropped dashboards):

- `docs/assets/screenshots/glass-dark-native.png` - LockTier Glass Dark, Dashboard
- `docs/assets/screenshots/glass-light-native.png` - LockTier Glass Light, Dashboard
- `docs/assets/screenshots/theme-dark.png` - standard Dark, Dashboard
- `docs/assets/screenshots/theme-light.png` - standard Light, Dashboard
- `docs/assets/screenshots/glass-settings-native.png` - Settings with the effects status line
- `docs/assets/screenshots/glass-vs-dark.png` - side-by-side comparison

The README uses `locktier-glass-dark-full.png`, which is the same capture as `glass-dark-native.png`.

## Not implemented yet

- Native Mica was not tested because no Windows 11 host was available; it is requested as a hint
  only and is never claimed.
- macOS/Linux native backdrops are not tested; the portable styles fall back to simulated glass.
- Motion preferences, UI density and a high-contrast variant are future work.
- Formal WCAG 2.2 AA measurement across all six themes is still required; contrast was checked
  visually on the rendered surfaces.
- Startup time and memory were not benchmarked for this change; the backdrop adds no timers or
  polling work.

## Accessibility and safety

Theme and effects changes do not modify firewall, DNS, IPC, agent-hook, DKG or service behaviour,
and the UI adds no telemetry or network requests. Text selection, focus, hover and list selection
behaviour are unchanged; the four classic themes remain available and preserve saved preferences.
