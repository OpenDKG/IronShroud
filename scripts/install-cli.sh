#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail

REPO="${IRONSHROUD_REPO:-OpenDKG/IronShroud}"
VERSION="${IRONSHROUD_VERSION:-latest}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Linux)
    case "$ARCH" in
      x86_64|amd64) ASSET="ironshroud-cli-linux-x64.tar.gz" ;;
      *) echo "Unsupported Linux architecture: $ARCH (currently supported: x86_64)" >&2; exit 1 ;;
    esac
    ;;
  Darwin)
    case "$ARCH" in
      arm64|aarch64) ASSET="ironshroud-cli-osx-arm64.tar.gz" ;;
      x86_64) ASSET="ironshroud-cli-osx-x64.tar.gz" ;;
      *) echo "Unsupported macOS architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  *)
    echo "Unsupported OS: $OS (use scripts/install-cli.ps1 on Windows)" >&2
    exit 1
    ;;
esac

if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  TAG="$VERSION"
  [[ "$TAG" == v* ]] || TAG="v${TAG}"
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[Ironshroud CLI] Downloading ${ASSET} from ${REPO} (${VERSION})..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"

if curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt" 2>/dev/null; then
  EXPECTED="$(grep -E "[[:space:]]${ASSET}$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}' | head -n 1 || true)"
  if [ -n "$EXPECTED" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      ACTUAL="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
    else
      ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
    fi
    if [ "$ACTUAL" != "$EXPECTED" ]; then
      echo "SHA-256 mismatch for ${ASSET}: expected ${EXPECTED}, got ${ACTUAL}" >&2
      exit 1
    fi
    echo "[Ironshroud CLI] SHA-256 verified."
  fi
fi

tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}"
chmod +x "${TMP_DIR}/ironshroud"

INSTALL_DIR="${IRONSHROUD_CLI_DIR:-/usr/local/bin}"
if [ -w "$INSTALL_DIR" ]; then
  mv -f "${TMP_DIR}/ironshroud" "${INSTALL_DIR}/ironshroud"
elif command -v sudo >/dev/null 2>&1 && [ -t 0 ]; then
  sudo mkdir -p "$INSTALL_DIR"
  sudo mv -f "${TMP_DIR}/ironshroud" "${INSTALL_DIR}/ironshroud"
else
  INSTALL_DIR="${HOME}/.local/bin"
  mkdir -p "$INSTALL_DIR"
  mv -f "${TMP_DIR}/ironshroud" "${INSTALL_DIR}/ironshroud"
  echo "[Ironshroud CLI] Installed to ${INSTALL_DIR}/ironshroud (make sure ${INSTALL_DIR} is in your PATH)."
fi

echo "[Ironshroud CLI] Installed successfully:"
"${INSTALL_DIR}/ironshroud" version
echo "Run 'ironshroud --help' to get started."
