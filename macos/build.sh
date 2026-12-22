#!/usr/bin/env bash
# Build the LockTier macOS filter system extension and its activation helper with the
# Xcode Command Line Tools only (swiftc + codesign + lipo; no Xcode project).
#
#   macos/build.sh            build the artifacts:
#                               macos/build/com.locktier.firewall.filter.systemextension
#                               macos/build/locktier-sysext            (activation helper CLI)
#                               macos/build/libLockTierSysext.dylib    (same, as P/Invoke entry points)
#   macos/build.sh testapp    also assemble a minimal host app, macos/build/LockTier.app
#                             (locktier-sysext as CFBundleExecutable) for development testing
#   macos/build.sh test       compile and run the filter unit tests (no signing)
#   macos/build.sh clean      remove macos/build
#
# Environment:
#   ARCH=x86_64|arm64|universal   target architecture(s) (default: this Mac's arch)
#   LOCKTIER_SIGN_IDENTITY           codesign identity (e.g. "Developer ID Application: Name (TEAMID)");
#                                 unset = ad hoc signature (needs SIP off + systemextensionsctl developer on)
#   LOCKTIER_TEAM_ID                 Apple team id; defaults to the "(TEAMID)" suffix of LOCKTIER_SIGN_IDENTITY.
#                                 Used for the app group "<TEAMID>.com.locktier.firewall"
#                                 (ad hoc builds use "group.com.locktier.firewall").
#   LOCKTIER_FILTER_PROFILE          provisioning profile embedded into the extension (Developer ID builds)
#   LOCKTIER_APP_PROFILE             provisioning profile embedded into the test app (Developer ID builds)
#   LOCKTIER_VERSION / LOCKTIER_BUILD   CFBundleShortVersionString / CFBundleVersion of the extension.
#                                 Release mode (LOCKTIER_SIGN_IDENTITY set): LOCKTIER_VERSION is REQUIRED
#                                 (the build fails without it); LOCKTIER_BUILD defaults to the git commit
#                                 count. Dev mode: LOCKTIER_VERSION defaults to 0.0.<commit count> and
#                                 LOCKTIER_BUILD to <commit count>.<build timestamp>, so every build
#                                 differs and `activate` replaces the installed extension.
#                                 The packaging script must pass the product version through
#                                 these two variables (see macos/README.md "Versioning").
#   LOCKTIER_TESTAPP_LAYOUT=helper   testapp variant whose main executable is a stub "LockTier" and
#                                 locktier-sysext is a secondary executable, like the real product
set -euo pipefail

cd "$(dirname "$0")"
MACOS_DIR=$(pwd)
OUT="$MACOS_DIR/build"
OBJ="$OUT/obj"

APP_ID=com.locktier.firewall
EXT_ID=com.locktier.firewall.filter
EXT_BUNDLE="$OUT/$EXT_ID.systemextension"
HELPER="$OUT/locktier-sysext"
LIBRARY="$OUT/libLockTierSysext.dylib"
MIN_OS=13.0
ARCH=${ARCH:-$(uname -m)}
IDENTITY=${LOCKTIER_SIGN_IDENTITY:-}

log() { printf '==> %s\n' "$*" >&2; }
die() { printf 'build.sh: %s\n' "$*" >&2; exit 1; }

# Version/build (review #5): a release build must carry the product version; a dev build gets a
# version and build number that change with every commit and every build.
GIT_COUNT=$(git rev-list --count HEAD 2>/dev/null || echo 0)
GIT_REV=$(git describe --always --dirty 2>/dev/null || echo unknown)
if [[ -n "$IDENTITY" ]]; then
  [[ -n "${LOCKTIER_VERSION:-}" ]] || die "LOCKTIER_VERSION must be set for a signed (release) build; pass the product version"
  VERSION=$LOCKTIER_VERSION
  BUILD=${LOCKTIER_BUILD:-$GIT_COUNT}
else
  VERSION=${LOCKTIER_VERSION:-0.0.$GIT_COUNT}
  BUILD=${LOCKTIER_BUILD:-$GIT_COUNT.$(date -u +%Y%m%d%H%M%S)}
fi
[[ "$VERSION" =~ ^[0-9]+(\.[0-9]+)*([-+][A-Za-z0-9.+-]*)?$ ]] || die "LOCKTIER_VERSION '$VERSION' is not a version string (e.g. 1.2.3)"
[[ "$BUILD" =~ ^[0-9]+(\.[0-9]+){0,2}$ ]] || die "LOCKTIER_BUILD '$BUILD' must be 1-3 dot-separated integers (CFBundleVersion)"

command -v swiftc >/dev/null || die "swiftc not found: install the Xcode Command Line Tools (xcode-select --install)"
SDK=$(xcrun --sdk macosx --show-sdk-path)

case "$ARCH" in
  x86_64|arm64) ARCHS=("$ARCH") ;;
  universal) ARCHS=(x86_64 arm64) ;;
  *) die "ARCH must be x86_64, arm64 or universal (got '$ARCH')" ;;
esac

if [[ -n "$IDENTITY" ]]; then
  TEAM_ID=${LOCKTIER_TEAM_ID:-$(sed -n 's/.*(\([A-Z0-9]\{10\}\)).*/\1/p' <<<"$IDENTITY")}
  [[ -n "$TEAM_ID" ]] || die "set LOCKTIER_TEAM_ID (could not derive it from LOCKTIER_SIGN_IDENTITY)"
  APP_GROUP="$TEAM_ID.$APP_ID"
  SIGN_ARGS=(--sign "$IDENTITY" --options runtime --timestamp)
else
  APP_GROUP="group.$APP_ID"
  SIGN_ARGS=(--sign - --options runtime)
fi

# substitute <template> <output>: fills @VERSION@ @BUILD@ @GIT@ @APP_GROUP@
substitute() {
  sed -e "s|@VERSION@|$VERSION|g" -e "s|@BUILD@|$BUILD|g" -e "s|@GIT@|$GIT_REV|g" -e "s|@APP_GROUP@|$APP_GROUP|g" "$1" > "$2"
}

# Warnings are errors: the macOS 13/14 code paths wrap deprecated APIs in helpers that are
# themselves marked deprecated, so a clean build has no deprecation warnings on the macOS 15 SDK.
SWIFT_FLAGS=(-O -whole-module-optimization -swift-version 5 -warnings-as-errors -sdk "$SDK")

# compile <module> <output> <sources...>: one slice per arch, lipo'd when universal
compile() {
  local module=$1 output=$2; shift 2
  local slices=()
  for arch in "${ARCHS[@]}"; do
    local slice="$OBJ/$module-$arch"
    log "swiftc $module ($arch)"
    swiftc "${SWIFT_FLAGS[@]}" -target "$arch-apple-macos$MIN_OS" -module-name "$module" -o "$slice" "$@"
    slices+=("$slice")
  done
  if (( ${#slices[@]} > 1 )); then
    lipo -create -output "$output" "${slices[@]}"
  else
    cp "${slices[0]}" "$output"
  fi
}

build_extension() {
  rm -rf "$EXT_BUNDLE"
  mkdir -p "$EXT_BUNDLE/Contents/MacOS"
  compile LockTierFilter "$EXT_BUNDLE/Contents/MacOS/$EXT_ID" \
    LockTierFilter/main.swift LockTierFilter/FilterDataProvider.swift LockTierFilter/RuleTable.swift \
    LockTierFilter/RuleStore.swift LockTierFilter/EventSink.swift LockTierFilter/FlowInspector.swift
  substitute LockTierFilter/Info.plist "$EXT_BUNDLE/Contents/Info.plist"
  plutil -lint -s "$EXT_BUNDLE/Contents/Info.plist"
  if [[ -n "${LOCKTIER_FILTER_PROFILE:-}" ]]; then
    cp "$LOCKTIER_FILTER_PROFILE" "$EXT_BUNDLE/Contents/embedded.provisionprofile"
  fi
  substitute LockTierFilter/LockTierFilter.entitlements "$OUT/LockTierFilter.entitlements"
  log "codesign $EXT_ID.systemextension"
  codesign --force "${SIGN_ARGS[@]}" --entitlements "$OUT/LockTierFilter.entitlements" "$EXT_BUNDLE"
}

build_helper() {
  compile LockTierSysext "$HELPER" LockTierSysext/main.swift LockTierSysext/SysextCore.swift
  substitute LockTierSysext/locktier-sysext.entitlements "$OUT/locktier-sysext.entitlements"
  log "codesign locktier-sysext"
  # Identifier = the app's bundle id: restricted entitlements of an executable inside
  # LockTier.app are validated against the app's provisioning profile (Developer ID builds).
  codesign --force "${SIGN_ARGS[@]}" --identifier "$APP_ID" \
    --entitlements "$OUT/locktier-sysext.entitlements" "$HELPER"
}

# Same operations as a dylib with C entry points (locktier_sysext_activate, ...) for the .NET host.
# No entitlements on the library: the calling executable (LockTier) must carry them.
build_library() {
  compile LockTierSysextLib "$LIBRARY" -emit-library \
    -Xlinker -install_name -Xlinker "@executable_path/libLockTierSysext.dylib" \
    LockTierSysext/SysextCore.swift LockTierSysextLib/Exports.swift
  log "codesign libLockTierSysext.dylib"
  codesign --force "${SIGN_ARGS[@]}" --identifier "$APP_ID.sysextlib" "$LIBRARY"
}

# Minimal host app for development: /Applications/LockTier.app with the helper and the extension.
build_testapp() {
  local app="$OUT/LockTier.app" layout=${LOCKTIER_TESTAPP_LAYOUT:-main} main_exe
  rm -rf "$app"
  mkdir -p "$app/Contents/MacOS" "$app/Contents/Library/SystemExtensions"
  cp -R "$EXT_BUNDLE" "$app/Contents/Library/SystemExtensions/"
  cp "$HELPER" "$app/Contents/MacOS/locktier-sysext"
  if [[ "$layout" == helper ]]; then
    # Product-like layout: a stub main executable; locktier-sysext is a secondary executable.
    main_exe=LockTier
    printf 'import Foundation\nprint("LockTier test host stub; use Contents/MacOS/locktier-sysext")\n' > "$OBJ/stub.swift"
    compile LockTierStub "$app/Contents/MacOS/LockTier" "$OBJ/stub.swift"
    # The helper keeps its own signature/entitlements (signed in build_helper).
  else
    main_exe=locktier-sysext
  fi
  cat > "$app/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>$APP_ID</string>
  <key>CFBundleExecutable</key><string>$main_exe</string>
  <key>CFBundleName</key><string>LockTier</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$BUILD</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>LSMinimumSystemVersion</key><string>$MIN_OS</string>
  <key>LSUIElement</key><true/>
</dict></plist>
EOF
  if [[ -n "${LOCKTIER_APP_PROFILE:-}" ]]; then
    cp "$LOCKTIER_APP_PROFILE" "$app/Contents/embedded.provisionprofile"
  fi
  log "codesign LockTier.app (layout: $layout)"
  # Signing the bundle signs its main executable with these entitlements and seals the
  # already-signed nested code (extension, helper).
  codesign --force "${SIGN_ARGS[@]}" --entitlements "$OUT/locktier-sysext.entitlements" "$app"
  codesign --verify --deep --strict "$app"
  log "test app: $app (copy to /Applications, then run /Applications/LockTier.app/Contents/MacOS/locktier-sysext activate)"
}

run_tests() {
  mkdir -p "$OBJ"
  log "swiftc filter unit tests"
  swiftc -swift-version 5 -warnings-as-errors -sdk "$SDK" -target "$(uname -m)-apple-macos$MIN_OS" \
    -module-name FilterTests -o "$OBJ/filter-tests" \
    LockTierFilter/RuleTable.swift LockTierFilter/RuleStore.swift LockTierFilter/EventSink.swift Tests/main.swift
  LOCKTIER_RULE_FIXTURES="$MACOS_DIR/Tests/fixtures/rules-cases.json" "$OBJ/filter-tests"
}

case "${1:-build}" in
  clean) rm -rf "$OUT"; exit 0 ;;
  test) run_tests; exit 0 ;;
  build|testapp) ;;
  *) die "usage: build.sh [build|testapp|test|clean]" ;;
esac

mkdir -p "$OBJ"
log "version $VERSION build $BUILD ($GIT_REV)"
build_extension
build_helper
build_library
codesign --verify --strict "$EXT_BUNDLE"
codesign --verify --strict "$HELPER"
codesign --verify --strict "$LIBRARY"
[[ "${1:-build}" == testapp ]] && build_testapp
log "built ($ARCH, ${IDENTITY:-ad hoc}, app group $APP_GROUP, version $VERSION build $BUILD):"
log "  $EXT_BUNDLE"
log "  $HELPER"
log "  $LIBRARY"
