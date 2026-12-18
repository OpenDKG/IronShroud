#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Install a built Ironshroud .deb on a disposable Ubuntu host and smoke-test both entry points:
#
#   * the package installs through apt (postinst installs and starts ironshroudd.service)
#   * ironshroudd is active and its IPC socket exists, and `ironshroudd --doctor --json` runs
#   * the desktop starts under Xvfb and is still running after the settle window
#
# Usage: scripts/linux/smoke-install.sh <path/to/ironshroud-firewall_*.deb>
#
# Intended for CI (sudo, systemd). It installs the package on the current machine.
set -euo pipefail

DEB=${1:?usage: smoke-install.sh <path/to/ironshroud-firewall_*.deb>}
DEB=$(readlink -f "$DEB")
[[ -f "$DEB" ]] || { echo "smoke-install: $DEB not found" >&2; exit 1; }

OUT=${RUNNER_TEMP:-$(mktemp -d)}

log() { printf '==> %s\n' "$*" >&2; }
fail() { printf 'smoke-install: %s\n' "$*" >&2; exit 1; }

log "installing $DEB"
sudo apt-get update
sudo apt-get install -y xvfb
sudo apt-get install -y "$DEB"

log "waiting for ironshroudd.service"
active=0
for _ in $(seq 1 30); do
  if systemctl is-active --quiet ironshroudd; then active=1; break; fi
  sleep 1
done
if [[ $active -ne 1 ]]; then
  systemctl status ironshroudd --no-pager || true
  journalctl -u ironshroudd --no-pager | tail -n 100 || true
  fail "ironshroudd.service did not become active after install"
fi
systemctl is-enabled --quiet ironshroudd || fail "ironshroudd.service is not enabled"
[[ -S /run/ironshroud/ironshroud.sock ]] || fail "the ironshroudd IPC socket /run/ironshroud/ironshroud.sock is missing"

log "ironshroudd --doctor (informational)"
sudo /usr/lib/ironshroud-firewall/ironshroudd/ironshroudd --doctor --json >"$OUT/ironshroudd-doctor.json" || doctor_status=$?
grep -q '"checks"' "$OUT/ironshroudd-doctor.json" || fail "ironshroudd --doctor did not print JSON"
log "doctor exit status: ${doctor_status:-0}"

log "starting the desktop under Xvfb"
set +e
timeout --signal=TERM 25s xvfb-run -a --server-args="-screen 0 1360x900x24" \
  /usr/bin/ironshroud-firewall >"$OUT/ironshroud-desktop.log" 2>&1
status=$?
set -e
if [[ $status -ne 124 ]]; then
  cat "$OUT/ironshroud-desktop.log" >&2 || true
  fail "the desktop exited before the smoke window (status $status)"
fi

log "smoke checks passed"
