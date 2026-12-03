#!/bin/bash
# Studio laptop — one compact burst then ~58s idle.
# Collector flush is start-relative 60s. Cycle≈60s → usually one burst/window.
# Cycle≈50s put two bursts in one window (duration~50s, syn×2) → mid/high scores.
# Connection: close reduces delayed FIN leftovers across the next flush.
set -euo pipefail
GW="${TRUSTEDGE_GATEWAY_IP:-172.20.0.2}"
WEB="${TRUSTEDGE_WEBSERVER_IP:-172.21.0.10}"
DEVICE_NAME="laptop"
# shellcheck source=/dev/null
source /ensure_gateway.sh
# shellcheck source=/dev/null
source /device_behavior.sh

echo "[laptop] Studio laptop simulation (compact browse burst)…"
PAGE="http://${WEB}/"

fast_get() {
  local code
  code="$(curl -sk --connect-timeout 1 --max-time 2 -H 'Connection: close' \
    -o /dev/null -w '%{http_code}' "$1" 2>/dev/null)" || code="000"
  case "$code" in 2??|3??) return 0 ;; *) return 1 ;; esac
}

laptop_burst() {
  local ok=1 i
  # Baseline mean ~8 pkts / syn~1.2. Two GETs ≈12–18 pkts; four doubled → 60/score~0.7.
  for i in 1 2; do
    if ! fast_get "$PAGE"; then ok=0; fi
    sleep 0.3
  done
  sleep 1.0
  return $((1 - ok))
}

while true; do
  if [ -f /tmp/trustedge_pause ]; then sleep 1; continue; fi
  case "$BEHAVIOR_MODE" in
    trusted|cautious)
      if laptop_burst; then observe_wan_result 0; else observe_wan_result 1; fi
      sleep_for_mode $((56 + RANDOM % 4))
      ;;
    quarantine)
      if fast_get "$PAGE"; then observe_wan_result 0; else observe_wan_result 1; fi
      sleep_for_mode 35
      ;;
  esac
done
