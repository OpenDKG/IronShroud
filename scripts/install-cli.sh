#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
umask 077

# Sanitize PATH so user-writable directories cannot shadow system curl/sha256sum/tar/mktemp.
export PATH="/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin"

REPO="${LOCKTIER_REPO:-OpenDKG/LockTier}"
if ! printf '%s' "$REPO" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'; then
  echo "ERROR: Invalid LOCKTIER_REPO format: ${REPO}" >&2
  exit 1
fi
VERSION="${LOCKTIER_VERSION:-latest}"
PROFILE="${LOCKTIER_PROFILE:-standard}"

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
      x86_64|amd64) ASSET="locktier-cli-linux-x64.tar.gz" ;;
      *) echo "Unsupported Linux architecture: $ARCH (currently supported: x86_64)" >&2; exit 1 ;;
    esac
    ;;
  Darwin)
    case "$ARCH" in
      arm64|aarch64) ASSET="locktier-cli-osx-arm64.tar.gz" ;;
      x86_64) ASSET="locktier-cli-osx-x64.tar.gz" ;;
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

echo "[LockTier CLI] Downloading ${ASSET} and SHA256SUMS.txt from ${REPO} (${VERSION})..."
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
echo "[LockTier CLI] SHA-256 verified (${ACTUAL})."

tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}"
chmod +x "${TMP_DIR}/locktier"

INSTALL_DIR="${LOCKTIER_CLI_DIR:-/usr/local/bin}"
if [ -w "$INSTALL_DIR" ]; then
  mv -f "${TMP_DIR}/locktier" "${INSTALL_DIR}/locktier"
elif command -v sudo >/dev/null 2>&1 && [ -t 0 ]; then
  sudo mkdir -p "$INSTALL_DIR"
  sudo mv -f "${TMP_DIR}/locktier" "${INSTALL_DIR}/locktier"
else
  INSTALL_DIR="${HOME}/.local/bin"
  mkdir -p "$INSTALL_DIR"
  mv -f "${TMP_DIR}/locktier" "${INSTALL_DIR}/locktier"
  echo "[LockTier CLI] Installed to ${INSTALL_DIR}/locktier (make sure ${INSTALL_DIR} is in your PATH)."
fi

echo "[LockTier CLI] Installed successfully (profile=${PROFILE}):"
"${INSTALL_DIR}/locktier" version
case "$PROFILE" in
  ai-only|ai-devsecops)
    echo "[LockTier AI DevSecOps] Zero-conflict AI-only profile ready (OS Firewall & DNS untouched)."
    echo "Next steps: locktier scan-org .  |  locktier vault list  |  locktier gateway --redact --pii-dlp"
    ;;
  web3|web3-shield)
    echo "[LockTier Web3 Shield] Endpoint & Vault CLI profile ready."
    echo "Next steps: locktier clipboard-check  |  locktier harden  |  locktier vault list"
    ;;
  *)
    echo "Run 'locktier --help' to get started."
    ;;
esac
