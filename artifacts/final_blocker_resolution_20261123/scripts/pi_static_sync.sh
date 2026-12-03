#!/usr/bin/env bash
# APPROVAL REQUIRED — sync merged dashboard static from a machine that has the
# canonical workspace. Run ON Pi with sudo, or with scp+sudo from laptop.
set -euo pipefail
SRC_DIR="${1:-}"
if [[ -z "$SRC_DIR" ]]; then
  echo "Usage: $0 /path/to/trustedge-phase2-integration" >&2
  exit 2
fi
TS=$(date -u +%Y%m%dT%H%M%SZ)
BK="/home/pi/trustedge-backups/static-$TS"
mkdir -p "$BK" /opt/trustedge-phase1-dashboard/trustedge/static
cp -a /opt/trustedge-phase1-dashboard/trustedge/static/phase1.html "$BK/" || true
cp -a /opt/trustedge-phase1-dashboard/trustedge/static/trust_timeline.js "$BK/" || true
cp -a "$SRC_DIR/trustedge/static/phase1.html" /opt/trustedge-phase1-dashboard/trustedge/static/phase1.html
cp -a "$SRC_DIR/trustedge/static/trust_timeline.js" /opt/trustedge-phase1-dashboard/trustedge/static/trust_timeline.js
sha256sum /opt/trustedge-phase1-dashboard/trustedge/static/phase1.html \
  /opt/trustedge-phase1-dashboard/trustedge/static/trust_timeline.js
echo "Backup: $BK"
echo "Expected: phase1=c56aadc1… timeline=7ee4225e…"
