#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build the Linux packages of LockTier (docs/LINUX_PACKAGING.md):
#
#   build/linux/locktier-firewall_<version>_<amd64|arm64>.deb        (dpkg-deb; fakeroot when present)
#   build/linux/locktier-firewall-<version>-1.<x86_64|aarch64>.rpm   (nfpm, only when `nfpm` is on PATH)
#
# Usage:
#   scripts/linux/package.sh [deb|rpm|all] [--arch x64|arm64] [--skip-publish] [--no-bpf] [--snapshot]
#                             [--local <suffix>]
#
#   deb (default) / rpm / all   which package formats to produce
#   --arch x64|arm64            .NET RID linux-<arch> (default x64; the BPF objects are CO-RE and
#                               arch-neutral, the events helper is compiled for the build host)
#   --skip-publish              reuse build/linux/locktierd and build/linux/LockTier from a previous run
#   --no-bpf                    do not build/ship the eBPF objects (daemon degrades to nft-only)
#   --snapshot                  version <props>~git<yyyymmdd>.<sha> (sorts before the release)
#   --local <suffix>            version <props>+<suffix> (an upgradable local test build; the
#                               upstream release version stays 0.59.0 in the app and docs)
#
# Steps: 1. `make` the BPF objects when clang is available (otherwise reuse out/ or ship without),
#        2. `dotnet publish` locktierd (self-contained) into build/linux/locktierd and the desktop into
#           build/linux/LockTier (its PublishBundledDaemon target copies locktierd/ into the bundle),
#        3. stage the package root under build/linux/root (payload in /usr/lib/locktier-firewall,
#           /usr/bin/locktier-firewall, desktop entry, icons, polkit action, docs), 4. compute
#           Depends with dpkg-shlibdeps, 5. dpkg-deb, lintian when present, 6. nfpm for the .rpm
#           from the same root and maintainer-script logic.
#
# Environment: DOTNET (default: dotnet on PATH, then ~/.dotnet/dotnet), DOTNET_WRAPPER (command
# prefix for dotnet, e.g. a flock wrapper), LOCKTIER_DOTNET_ARGS (extra dotnet publish arguments,
# default "-m:2 -nr:false -p:UseSharedCompilation=false").
set -euo pipefail

cd "$(dirname "$0")/../.."
ROOT=$(pwd)

FORMATS=deb
ARCH=x64
SKIP_PUBLISH=0
NO_BPF=0
SNAPSHOT=0
LOCAL=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    deb|rpm|all) FORMATS=$1 ;;
    --arch) ARCH=$2; shift ;;
    --skip-publish) SKIP_PUBLISH=1 ;;
    --no-bpf) NO_BPF=1 ;;
    --snapshot) SNAPSHOT=1 ;;
    --local) LOCAL=$2; shift ;;
    -h|--help) sed -n '3,32p' "$0"; exit 0 ;;
    *) printf 'package.sh: unknown argument %s\n' "$1" >&2; exit 64 ;;
  esac
  shift
done

log() { printf '==> %s\n' "$*" >&2; }
die() { printf 'package.sh: %s\n' "$*" >&2; exit 1; }

case "$ARCH" in
  x64) DEB_ARCH=amd64; RPM_ARCH=x86_64 ;;
  arm64) DEB_ARCH=arm64; RPM_ARCH=aarch64 ;;
  *) die "unsupported --arch $ARCH (x64 or arm64)" ;;
esac
RID=linux-$ARCH

VERSION=$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' "$ROOT/Directory.Build.props" | head -n 1)
[[ -n "$VERSION" ]] || die "no <Version> in Directory.Build.props"
if [[ $SNAPSHOT -eq 1 ]]; then
  VERSION="${VERSION}~git$(date -u +%Y%m%d).$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
fi
if [[ -n "$LOCAL" ]]; then
  VERSION="${VERSION}+${LOCAL}"
fi

OUT="$ROOT/build/linux"
DAEMON="$OUT/locktierd"
APP="$OUT/LockTier"
STAGE="$OUT/root"
PKG="$ROOT/packaging/linux"
NATIVE="$ROOT/src/LockTier.Infrastructure.Linux/Bpf/native"
DEB="$OUT/locktier-firewall_${VERSION}_${DEB_ARCH}.deb"
mkdir -p "$OUT"

# ---------------------------------------------------------------------------------------------
# 1. BPF objects (docs/LINUX_EBPF.md): the Service csproj ships Bpf/native/out/* under bpf/ when
#    the objects exist, so building them before the publish is all that is needed.
# ---------------------------------------------------------------------------------------------
if [[ $NO_BPF -eq 1 ]]; then
  log "BPF objects skipped (--no-bpf): the daemon runs nft-only"
elif command -v clang >/dev/null 2>&1; then
  log "make BPF objects ($NATIVE)"
  make -C "$NATIVE" >/dev/null
elif [[ -f "$NATIVE/out/locktier_connect.bpf.o" ]]; then
  log "no clang on this host; reusing $NATIVE/out/locktier_connect.bpf.o"
else
  log "no clang and no prebuilt BPF objects: the package ships without the eBPF layer (nft-only)"
fi

# ---------------------------------------------------------------------------------------------
# 2. Publish
# ---------------------------------------------------------------------------------------------
if [[ $SKIP_PUBLISH -eq 0 ]]; then
  DOTNET=${DOTNET:-$(command -v dotnet || echo "$HOME/.dotnet/dotnet")}
  [[ -x "$DOTNET" ]] || die "dotnet not found (set DOTNET or use --skip-publish)"
  read -r -a WRAP <<<"${DOTNET_WRAPPER:-}"
  read -r -a DOTNET_ARGS <<<"${LOCKTIER_DOTNET_ARGS:--m:2 -nr:false -p:UseSharedCompilation=false}"
  rm -rf "$DAEMON" "$APP"
  log "dotnet publish LockTier.Service -> locktierd ($RID)"
  "${WRAP[@]}" "$DOTNET" publish "$ROOT/src/LockTier.Service/LockTier.Service.csproj" \
    -f net10.0 -c Release -r "$RID" --self-contained true -nologo -v:q "${DOTNET_ARGS[@]}" \
    -p:UseAppHost=true -o "$DAEMON"
  log "dotnet publish LockTier.Desktop.Avalonia.Linux ($RID, bundles $DAEMON)"
  "${WRAP[@]}" "$DOTNET" publish "$ROOT/src/LockTier.Desktop.Avalonia.Linux/LockTier.Desktop.Avalonia.Linux.csproj" \
    -c Release -r "$RID" --self-contained true -nologo -v:q "${DOTNET_ARGS[@]}" \
    -p:UseAppHost=true -p:PublishSingleFile=false -p:LockTierDaemonPublishDir="$DAEMON/" -o "$APP"
  "$DOTNET" build-server shutdown >/dev/null 2>&1 || true
  log "note: a RID publish adds sections to packages.lock.json; discard them with: git checkout -- '*.lock.json'"
fi
[[ -x "$APP/LockTier" ]] || die "missing $APP/LockTier (publish first)"
[[ -x "$APP/locktierd/locktierd" ]] || die "missing $APP/locktierd/locktierd (the PublishBundledDaemon target did not run)"

# ---------------------------------------------------------------------------------------------
# 3. Stage the package root
# ---------------------------------------------------------------------------------------------
log "staging $STAGE"
rm -rf "$STAGE"
PAYLOAD="$STAGE/usr/lib/locktier-firewall"
mkdir -p "$PAYLOAD" "$STAGE/usr/bin" "$STAGE/usr/share/applications" "$STAGE/usr/share/polkit-1/actions" \
  "$STAGE/usr/share/doc/locktier-firewall" "$STAGE/usr/share/icons/hicolor" "$STAGE/usr/share/lintian/overrides" \
  "$STAGE/usr/share/man/man1"
cp -a "$APP/." "$PAYLOAD/"
if [[ -x "$ROOT/artifacts/publish/companions/locktier-neurald" ]]; then
  install -m 0755 "$ROOT/artifacts/publish/companions/locktier-neurald" "$PAYLOAD/locktier-neurald"
  for ort_so in "$ROOT/artifacts/publish/companions"/libonnxruntime*.so*; do
    [[ -f "$ort_so" ]] && cp -a "$ort_so" "$PAYLOAD/"
  done
  log "bundled locktier-neurald into $PAYLOAD"
fi
printf '1\n' > "$PAYLOAD/locktier-unix-agent-setup"
# Shared by prerm/%preun: verified BPF pin cleanup (see the file's header). Executable because a
# maintainer script may run it directly; prerm sources it.
install -m 0755 "$PKG/bpf-pins.sh" "$PAYLOAD/bpf-pins.sh"
find "$PAYLOAD" -name '*.pdb' -delete
# The policy/desktop files are installed to their system locations below; the copies the desktop
# publish carries for reference are not needed in the payload.
rm -rf "$PAYLOAD/packaging"
# LTTng trace provider of the runtime: optional, needs liblttng-ust (not a dependency we want).
find "$PAYLOAD" -name 'libcoreclrtraceptprovider.so' -delete
# The app-grid launcher uses the stable /usr/bin name; the real tree stays in /usr/lib.
ln -s ../lib/locktier-firewall/LockTier "$STAGE/usr/bin/locktier-firewall"
install -m 0644 "$PKG/com.locktier.firewall.desktop" "$STAGE/usr/share/applications/"
# polkitd drops a malformed action file without a word (pkaction then lists nothing): check it.
if command -v python3 >/dev/null 2>&1; then
  python3 -I -c 'import sys, xml.dom.minidom; xml.dom.minidom.parse(sys.argv[1])' "$PKG/com.locktier.firewall.policy" \
    || die "$PKG/com.locktier.firewall.policy is not well-formed XML"
fi
if command -v desktop-file-validate >/dev/null 2>&1; then
  desktop-file-validate "$PKG/com.locktier.firewall.desktop" || die "desktop entry is invalid"
fi
install -m 0644 "$PKG/com.locktier.firewall.policy" "$STAGE/usr/share/polkit-1/actions/"
cp -a "$PKG/icons/hicolor/." "$STAGE/usr/share/icons/hicolor/"
install -m 0644 "$PKG/debian/copyright" "$STAGE/usr/share/doc/locktier-firewall/copyright"
install -m 0644 "$ROOT/README.md" "$STAGE/usr/share/doc/locktier-firewall/README.md"
[[ -f "$ROOT/docs/LINUX_PACKAGING.md" ]] && install -m 0644 "$ROOT/docs/LINUX_PACKAGING.md" "$STAGE/usr/share/doc/locktier-firewall/"
# Changelog entry in the package metadata.
CHANGELOG_NOTE="Upstream Linux release."
if [[ $SNAPSHOT -eq 1 || -n "$LOCAL" ]]; then
  CHANGELOG_NOTE="Local Linux build; not an upstream release."
fi
printf 'locktier-firewall (%s) unstable; urgency=medium\n\n  * %s\n\n -- The LockTier contributors <51213010+a-51-50@users.noreply.github.com>  %s\n' \
  "$VERSION" "$CHANGELOG_NOTE" "$(LC_ALL=C date -R)" | gzip -9n >"$STAGE/usr/share/doc/locktier-firewall/changelog.gz"
install -m 0644 "$PKG/debian/lintian-overrides" "$STAGE/usr/share/lintian/overrides/locktier-firewall"
gzip -9n <"$PKG/man/locktier-firewall.1" >"$STAGE/usr/share/man/man1/locktier-firewall.1.gz"

# Modes: nothing group/world-writable, directories 0755, files 0644, executables 0755, shared
# libraries 0644 (Debian Policy 8.1). The daemon tree is audited again by --install-service after
# it is copied to /usr/libexec/locktier.
find "$STAGE" -type d -exec chmod 0755 {} +
find "$STAGE" -type f -exec chmod 0644 {} +
chmod 0755 "$PAYLOAD/LockTier" "$PAYLOAD/locktierd/locktierd" "$PAYLOAD/bpf-pins.sh"
[[ -f "$PAYLOAD/locktierd/bpf/locktier-bpf-events" ]] && chmod 0755 "$PAYLOAD/locktierd/bpf/locktier-bpf-events"
find "$PAYLOAD" -type f -name 'createdump' -exec chmod 0755 {} +
# The .NET publish ships these five with a symbol table lintian reports. --strip-unneeded keeps
# .dynsym, so P/Invoke, the libbpf helper and the SQLite shim still load. Never strip
# locktier_connect.bpf.o: that removes the BTF/CO-RE metadata the kernel needs.
if command -v strip >/dev/null 2>&1; then
  for elf in "$PAYLOAD/libe_sqlite3.so" "$PAYLOAD/locktierd/libe_sqlite3.so" \
             "$PAYLOAD/libHarfBuzzSharp.so" "$PAYLOAD/libSkiaSharp.so" \
             "$PAYLOAD/locktierd/bpf/locktier-bpf-events"; do
    [[ -f "$elf" ]] && strip --strip-unneeded "$elf"
  done
fi
# Policy self-checks that do not need lintian on the build host.
[[ ! -e "$STAGE/opt" ]] || die "payload is staged under /opt"
[[ -L "$STAGE/usr/bin/locktier-firewall" ]] || die "missing /usr/bin/locktier-firewall symlink"
[[ -x "$PAYLOAD/bpf-pins.sh" ]] || die "bpf-pins.sh is not executable"
if find "$PAYLOAD" -type f \( -name '*.so' -o -name '*.so.*' \) -perm /111 -print -quit | grep -q .; then
  die "a shared library carries an execute bit"
fi

# ---------------------------------------------------------------------------------------------
# 4. Dependencies: dpkg-shlibdeps for everything in NEEDED; libraries the runtime and Avalonia
#    dlopen at run time (ICU, OpenSSL, X11, fontconfig) are listed by hand.
# ---------------------------------------------------------------------------------------------
DLOPEN_DEPENDS='libicu76 | libicu74 | libicu72 | libicu70, libssl3t64 | libssl3, zlib1g, libx11-6, libxext6, libxrender1, libxi6, libxcursor1, libxrandr2, libice6, libsm6, libfontconfig1, libfreetype6'
SHLIBS_DEPENDS=""
if command -v dpkg-shlibdeps >/dev/null 2>&1; then
  SHLIBDEPS_DIR=$(mktemp -d "${TMPDIR:-/tmp}/locktier-shlibdeps.XXXXXX")
  mkdir -p "$SHLIBDEPS_DIR/debian"
  printf 'Source: locktier-firewall\n\nPackage: locktier-firewall\nArchitecture: %s\n' "$DEB_ARCH" >"$SHLIBDEPS_DIR/debian/control"
  # Every dynamic ELF object (the BPF object is ELF too but has no dynamic section).
  mapfile -t ELF_FILES < <(find "$PAYLOAD" -type f -not -name '*.bpf.o' -exec sh -c 'head -c 4 "$1" | grep -q "^.ELF" && echo "$1"' _ {} \;)
  SHLIBS_DEPENDS=$(cd "$SHLIBDEPS_DIR" && dpkg-shlibdeps -O --ignore-missing-info --warnings=0 \
      -l"$PAYLOAD" -l"$PAYLOAD/locktierd" "${ELF_FILES[@]}" 2>/dev/null | sed -n 's/^shlibs:Depends=//p') || true
  rm -rf "$SHLIBDEPS_DIR"
fi
if [[ -z "$SHLIBS_DEPENDS" ]]; then
  log "dpkg-shlibdeps unavailable or empty; using the static dependency list"
  SHLIBS_DEPENDS='libc6 (>= 2.34), libgcc-s1, libstdc++6'
fi
# Merge, drop duplicate package names (the versioned shlibdeps entry wins) and keep a stable order.
DEPENDS=$(printf '%s, %s' "$SHLIBS_DEPENDS" "$DLOPEN_DEPENDS" | tr ',' '\n' | sed 's/^ *//;s/ *$//' | awk 'NF && !seen[$1]++' | paste -sd ',' - | sed 's/,/, /g')
log "Depends (shared libraries): $DEPENDS"

# ---------------------------------------------------------------------------------------------
# 5. .deb
# ---------------------------------------------------------------------------------------------
build_deb() {
  log "assembling DEBIAN/ control, md5sums, maintainer scripts"
  mkdir -p "$STAGE/DEBIAN"
  local installed_size
  installed_size=$(du -sk --exclude=DEBIAN "$STAGE" | cut -f1)
  sed -e "s#@VERSION@#$VERSION#" -e "s#@ARCH@#$DEB_ARCH#" -e "s#@INSTALLED_SIZE@#$installed_size#" \
      -e "s#@SHLIBS_DEPENDS@#$DEPENDS#" "$PKG/debian/control.in" >"$STAGE/DEBIAN/control"
  for script in postinst prerm postrm; do
    bash -n "$PKG/debian/$script"
    install -m 0755 "$PKG/debian/$script" "$STAGE/DEBIAN/$script"
  done
  (cd "$STAGE" && find . -type f -not -path './DEBIAN/*' -printf '%P\n' | sort | xargs -d '\n' md5sum >DEBIAN/md5sums)
  chmod 0644 "$STAGE/DEBIAN/control" "$STAGE/DEBIAN/md5sums"
  chmod 0755 "$STAGE/DEBIAN"

  rm -f "$DEB"
  if command -v fakeroot >/dev/null 2>&1; then
    log "fakeroot dpkg-deb --build -> $DEB"
    fakeroot dpkg-deb --build -Zxz "$STAGE" "$DEB"
  else
    log "dpkg-deb --root-owner-group --build -> $DEB"
    dpkg-deb --root-owner-group --build -Zxz "$STAGE" "$DEB"
  fi
  if command -v lintian >/dev/null 2>&1; then
    log "lintian"
    lintian --no-tag-display-limit "$DEB" || true
  else
    log "lintian not installed; skipped"
  fi
}

# ---------------------------------------------------------------------------------------------
# 6. .rpm via nfpm (same root, RPM maintainer scripts under packaging/linux/rpm/)
# ---------------------------------------------------------------------------------------------
build_rpm() {
  if ! command -v nfpm >/dev/null 2>&1; then
    log "nfpm not on PATH: .rpm skipped (docs/LINUX_PACKAGING.md §7 has the control mapping)"
    return 0
  fi
  local cfg="$OUT/nfpm.yaml" bpf_line='s| *# @IF_BPF@$||'
  # The libbpf.so.1 requirement only exists when the BPF helper is shipped.
  [[ -f "$PAYLOAD/locktierd/bpf/locktier-bpf-events" ]] || bpf_line='/@IF_BPF@/d'
  sed -e "s|@VERSION@|${VERSION//\~/_}|" -e "s|@ARCH@|$DEB_ARCH|" -e "s|@STAGE@|$STAGE|" -e "s|@PKG@|$PKG|" \
      -e "$bpf_line" "$PKG/nfpm.yaml.in" >"$cfg"
  for script in postinstall preremove postremove; do bash -n "$PKG/rpm/$script"; done
  log "nfpm package -p rpm -> $OUT"
  nfpm package -f "$cfg" -p rpm -t "$OUT/"
}

case "$FORMATS" in
  deb) build_deb ;;
  rpm) build_rpm ;;
  all) build_deb; build_rpm ;;
esac

log "artifacts:"
ls -l "$OUT"/locktier-firewall_*.deb "$OUT"/locktier-firewall-*.rpm 2>/dev/null >&2 || true
[[ -f "$DEB" ]] && dpkg-deb -I "$DEB" >&2
exit 0
