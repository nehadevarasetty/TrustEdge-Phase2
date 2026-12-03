#!/bin/bash
# Guest phone — one compact 3-GET burst then ~58s idle (one burst per 60s flush).
set -euo pipefail
GW="${TRUSTEDGE_GATEWAY_IP:-172.20.0.2}"
WEB="${TRUSTEDGE_WEBSERVER_IP:-172.21.0.10}"
DEVICE_NAME="phone"
# shellcheck source=/dev/null
source /ensure_gateway.sh
# shellcheck source=/dev/null
source /device_behavior.sh

echo "[phone] Guest phone simulation (compact bursts)…"

fast_get() {
  local code
  code="$(curl -sk --connect-timeout 1 --max-time 2 -H 'Connection: close' \
    -o /dev/null -w '%{http_code}' "$1" 2>/dev/null)" || code="000"
  case "$code" in 2??|3??) return 0 ;; *) return 1 ;; esac
}

phone_burst() {
  local ok=1 i
  # Baseline mean ~12 pkts / syn~2. Two GETs stay near envelope; four doubled → score~0.87.
  for i in 1 2; do
    if ! fast_get "http://${WEB}/"; then ok=0; fi
    sleep 0.3
  done
  sleep 1.0
  return $((1 - ok))
}

while true; do
  if [ -f /tmp/trustedge_pause ]; then sleep 1; continue; fi
  case "$BEHAVIOR_MODE" in
    trusted|cautious)
      if phone_burst; then observe_wan_result 0; else observe_wan_result 1; fi
      sleep_for_mode $((56 + RANDOM % 4))
      ;;
    quarantine)
      if fast_get "http://${WEB}/"; then observe_wan_result 0; else observe_wan_result 1; fi
      sleep_for_mode 35
      ;;
  esac
done
