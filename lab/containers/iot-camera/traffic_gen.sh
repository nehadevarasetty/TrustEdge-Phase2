#!/bin/bash
# Living room camera — one mid-band upload then ~48s idle.
set -euo pipefail
GW="${TRUSTEDGE_GATEWAY_IP:-172.20.0.2}"
SINK="${TRUSTEDGE_SINK_IP:-172.21.0.11}"
DEVICE_NAME="iot-camera"
# shellcheck source=/dev/null
source /ensure_gateway.sh
# shellcheck source=/dev/null
source /device_behavior.sh

echo "[iot-camera] Living room camera simulation (compact uploads)…"

fast_get() {
  local code
  code="$(curl -sk --connect-timeout 1 --max-time 2 -H 'Connection: close' \
    -o /dev/null -w '%{http_code}' "$1" 2>/dev/null)" || code="000"
  case "$code" in 2??|3??) return 0 ;; *) return 1 ;; esac
}

upload_bytes() {
  local nbytes="$1"
  python3 -c "import os; open('/tmp/payload.bin','wb').write(os.urandom(${nbytes}))"
  local code
  code="$(curl -sk --connect-timeout 2 --max-time 8 -H 'Connection: close' \
    -o /dev/null -w '%{http_code}' -X POST "http://${SINK}/upload" \
    -H "Content-Type: application/octet-stream" \
    --data-binary @/tmp/payload.bin 2>/dev/null)" || code="000"
  case "$code" in 2??|3??) return 0 ;; *) return 1 ;; esac
}

while true; do
  if [ -f /tmp/trustedge_pause ]; then sleep 1; continue; fi
  case "$BEHAVIOR_MODE" in
    trusted|cautious)
      # Single compact upload — ping+upload doubled across a 60s flush
      # (duration~48s, syn×2) scored 0.77–0.90; one 20–25KB POST scored 0.07.
      ok=1
      if ! upload_bytes $((20000 + RANDOM % 5000)); then ok=0; fi
      sleep 1.0
      observe_wan_result $((1 - ok))
      sleep_for_mode $((56 + RANDOM % 4))
      ;;
    quarantine)
      if upload_bytes 2048; then observe_wan_result 0; else observe_wan_result 1; fi
      sleep_for_mode 35
      ;;
  esac
done
