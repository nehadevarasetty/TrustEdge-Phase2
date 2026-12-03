#!/bin/bash
# Hallway thermostat — match densified model envelope:
#   mean ~8.4 pkts, ~797 B, duration ~5.6s, syn ~1.3
# Two readings + two pings produced 22 pkts / 1996 B → mid-band (~0.52).
# One reading + one ping spaced ~2.5s keeps features near the scaler mean.
set -euo pipefail
GW="${TRUSTEDGE_GATEWAY_IP:-172.20.0.2}"
SINK="${TRUSTEDGE_SINK_IP:-172.21.0.11}"
DEVICE_NAME="iot-thermostat"
# shellcheck source=/dev/null
source /ensure_gateway.sh
# shellcheck source=/dev/null
source /device_behavior.sh

echo "[iot-thermostat] Hallway thermostat simulation (calibrated telemetry)…"

fast_get() {
  local code
  code="$(curl -sk --connect-timeout 1 --max-time 2 -H 'Connection: close' \
    -o /dev/null -w '%{http_code}' "$1" 2>/dev/null)" || code="000"
  case "$code" in 2??|3??) return 0 ;; *) return 1 ;; esac
}

send_reading() {
  local temp=$((RANDOM % 8 + 20)) humidity=$((RANDOM % 15 + 40)) code
  code="$(curl -sk --connect-timeout 1 --max-time 3 -H 'Connection: close' \
    -o /dev/null -w '%{http_code}' -X POST "http://${SINK}/telemetry" \
    -H "Content-Type: application/json" \
    -d "{\"temp\": ${temp}, \"humidity\": ${humidity}, \"device\": \"thermostat-01\"}" \
    2>/dev/null)" || code="000"
  case "$code" in 2??|3??) return 0 ;; *) return 1 ;; esac
}

while true; do
  if [ -f /tmp/trustedge_pause ]; then sleep 1; continue; fi
  case "$BEHAVIOR_MODE" in
    trusted|cautious)
      # Baseline mean ~11 pkts / ~1.1KB. One POST (~8–12 pkts) stays in envelope;
      # POST+ping (~15 pkts) scored 0.44; two cycles in one flush (35 pkts) scored 0.80.
      ok=1
      if ! send_reading; then ok=0; fi
      sleep 1.5
      observe_wan_result $((1 - ok))
      sleep_for_mode $((56 + RANDOM % 4))
      ;;
    quarantine)
      if send_reading; then observe_wan_result 0; else observe_wan_result 1; fi
      sleep_for_mode 35
      ;;
  esac
done
