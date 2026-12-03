#!/bin/bash
# Office printer — continuous tiny GETs at ~1.1s (target ~50–55 SYN / window).
# 0.40s produced ~150 SYN / ~1000 pkts → score 1.0 vs baseline ~43 SYN / ~236 pkts.
set -euo pipefail
GW="${TRUSTEDGE_GATEWAY_IP:-172.20.0.2}"
SINK="${TRUSTEDGE_SINK_IP:-172.21.0.11}"
WEB="${TRUSTEDGE_WEBSERVER_IP:-172.21.0.10}"
DEVICE_NAME="printer"
# shellcheck source=/dev/null
source /ensure_gateway.sh
# shellcheck source=/dev/null
source /device_behavior.sh

echo "[printer] Office printer simulation (continuous tiny GETs)…"

fast_get() {
  local url="$1"
  local code
  code="$(curl -sk --connect-timeout 0.8 --max-time 1.2 -H 'Connection: close' \
    -o /dev/null -w '%{http_code}' "$url" 2>/dev/null)" || code="000"
  case "$code" in 2??|3??) return 0 ;; *) return 1 ;; esac
}

_probe_i=0
while true; do
  if [ -f /tmp/trustedge_pause ]; then sleep 1; continue; fi
  case "$BEHAVIOR_MODE" in
    trusted|cautious)
      ok=1
      _probe_i=$((_probe_i + 1))
      if [ $((_probe_i % 2)) -eq 0 ]; then
        if ! fast_get "http://${SINK}/ping"; then ok=0; fi
      else
        if ! fast_get "http://${WEB}/"; then ok=0; fi
      fi
      if [ $((_probe_i % 12)) -eq 0 ]; then
        observe_wan_result $((1 - ok))
      fi
      sleep 1.10
      ;;
    quarantine)
      if fast_get "http://${SINK}/ping"; then observe_wan_result 0; else observe_wan_result 1; fi
      sleep_for_mode 15
      ;;
  esac
done
