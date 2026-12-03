#!/bin/bash
# Shared lab-device behavior helper.
# Infers TRUSTED / CAUTIOUS / QUARANTINE posture from WAN reachability
# (nft enforcement blocks WAN HTTP when quarantined) and drives
# device-specific traffic personalities in traffic_gen.sh.
#
# shellcheck shell=bash

DEVICE_NAME="${DEVICE_NAME:-device}"
BEHAVIOR_MODE="${BEHAVIOR_MODE:-trusted}"
_fail_streak=0
_ok_streak=0

behavior_log() {
  echo "[${DEVICE_NAME}] mode=${BEHAVIOR_MODE} $*"
}

# Safe HTTP status from curl. Never concatenates "000" onto curl's own "000"
# (the old `|| echo 000` pattern produced "000000" and broke posture recovery).
# Default 2s timeout: a 4s hang consumed an entire TRUSTEDGE_WINDOW_SECONDS=5
# capture and left sparse/high-score windows that reset normal_streak.
http_code() {
  local url="$1"
  local timeout="${2:-2}"
  local code
  code="$(curl -sk --max-time "$timeout" -o /dev/null -w '%{http_code}' "$url" 2>/dev/null)" || code="000"
  case "$code" in
    [12345][0-9][0-9]) printf '%s\n' "$code" ;;
    *) printf '000\n' ;;
  esac
}

# Returns 0 when the URL is reachable over the TrustEdge path.
wan_ok() {
  local url="$1"
  local code
  code="$(http_code "$url" 4)"
  case "$code" in
    2??|3??) return 0 ;;
    *) return 1 ;;
  esac
}

dns_keepalive() {
  local dns="${TRUSTEDGE_DNS_IP:-172.21.0.12}"
  # DNS often still works in quarantine (policy allows resolver).
  # Query ONLY the lab resolver by IP — never getent/search domains
  # (Tailscale/search suffixes produce external DNS that scores hot).
  if command -v nslookup >/dev/null 2>&1; then
    nslookup webserver "$dns" >/dev/null 2>&1 || true
  elif command -v dig >/dev/null 2>&1; then
    dig @"$dns" +time=1 +tries=1 webserver A >/dev/null 2>&1 || true
  else
    # Busybox/alpine fallback: ICMP to lab DNS only (not public resolvers).
    ping -c1 -W1 "$dns" >/dev/null 2>&1 || true
  fi
}

# Update BEHAVIOR_MODE from the last WAN attempt (0=ok, 1=fail).
observe_wan_result() {
  local failed="$1"
  local prev="$BEHAVIOR_MODE"
  if [ "$failed" -eq 0 ]; then
    _ok_streak=$((_ok_streak + 1))
    _fail_streak=0
    # Critical: after nft quarantine lift, WAN succeeds again. Snap back to
    # trusted cadence on the first success so live windows match the denser
    # baseline used during learning. Lingering quarantine/cautious sleep left
    # devices emitting SYN-only / 1–4 packet windows that either score hot or
    # hit insufficient_packets and reset normal_streak (blocking TRUSTED).
    BEHAVIOR_MODE=trusted
  else
    _fail_streak=$((_fail_streak + 1))
    _ok_streak=0
    # Do not auto-enter quarantine cadence from curl flaps: those long sleeps
    # empty 5s windows and prevent post-lift recovery. Stay at cautious and
    # keep probing; snap back to trusted on the first WAN success.
    if [ "$_fail_streak" -ge 3 ]; then
      BEHAVIOR_MODE=cautious
    fi
  fi

  if [ "$prev" != "$BEHAVIOR_MODE" ]; then
    behavior_log "posture ${prev} → ${BEHAVIOR_MODE} (ok=${_ok_streak} fail=${_fail_streak})"
  fi
}

# Sleep scaled by posture so cautious/quarantine look visibly different.
# Cautious backoff must stay short under TRUSTEDGE_WINDOW_SECONDS=5: long
# sleeps create 1–4 packet boundary windows; the backend resets normal_streak
# on insufficient_packets and blocks CAUTIOUS→TRUSTED recovery.
sleep_for_mode() {
  local base="$1"
  case "$BEHAVIOR_MODE" in
    trusted)
      sleep "$base"
      ;;
    cautious)
      # At most +1s vs trusted — visible slowdown without emptying 5s windows.
      sleep $((base + RANDOM % 2))
      ;;
    quarantine)
      dns_keepalive
      sleep $((base * 2 + 4 + RANDOM % 4))
      ;;
    *)
      sleep "$base"
      ;;
  esac
}
