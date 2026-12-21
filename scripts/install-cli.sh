#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail

REPO="${IRONSHROUD_REPO:-OpenDKG/IronShroud}"
VERSION="${IRONSHROUD_VERSION:-latest}"
PROFILE="${IRONSHROUD_PROFILE:-standard}"

while [ $# -gt 0 ]; do
  case "$1" in
    --profile)
      shift
      PROFILE="${1:-standard}"
      ;;
    --profile=*)
      PROFILE="${1#*=}"
      ;;
  esac
  shift || true
done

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

echo "[Ironshroud CLI] Downloading ${ASSET} and SHA256SUMS.txt from ${REPO} (${VERSION})..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"

if ! curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"; then
  echo "ERROR: Failed to download SHA256SUMS.txt from ${BASE_URL}/SHA256SUMS.txt. Refusing unverified install." >&2
  exit 1
fi

EXPECTED="$(grep -E "[[:space:]]${ASSET}$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}' | head -n 1 || true)"
if [ -z "$EXPECTED" ]; then
  echo "ERROR: No SHA-256 checksum entry found for ${ASSET} in SHA256SUMS.txt. Refusing unverified install." >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
else
  echo "ERROR: Neither sha256sum nor shasum is available to verify ${ASSET}. Refusing unverified install." >&2
  exit 1
fi

if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "ERROR: SHA-256 mismatch for ${ASSET}: expected ${EXPECTED}, got ${ACTUAL}" >&2
  exit 1
fi
echo "[Ironshroud CLI] SHA-256 verified (${ACTUAL})."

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

echo "[Ironshroud CLI] Installed successfully (profile=${PROFILE}):"
"${INSTALL_DIR}/ironshroud" version
case "$PROFILE" in
  ai-only|ai-devsecops)
    echo "[Ironshroud AI DevSecOps] Zero-conflict AI-only profile ready (OS Firewall & DNS untouched)."
    echo "Next steps: ironshroud scan-org .  |  ironshroud vault list  |  ironshroud gateway --redact --pii-dlp"
    ;;
  web3|web3-shield)
    echo "[Ironshroud Web3 Shield] Endpoint & Vault CLI profile ready."
    echo "Next steps: ironshroud clipboard-check  |  ironshroud harden  |  ironshroud vault list"
    ;;
  *)
    echo "Run 'ironshroud --help' to get started."
    ;;
esac
