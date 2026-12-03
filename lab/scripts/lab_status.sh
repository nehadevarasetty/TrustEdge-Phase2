#!/usr/bin/env bash
# Read-only Docker lab status for operators. Does not start/stop containers,
# mutate nftables, wipe volumes, or change TrustEdge policy.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
LAB="$ROOT/lab"
cd "$LAB"

BASE="${TRUSTEDGE_LAB_URL:-http://127.0.0.1:8080}"
PHASE1="${TRUSTEDGE_PHASE1_URL:-http://127.0.0.1:5001}"

ok=0
warn=0
fail=0

pass() { echo "  PASS  $*"; ok=$((ok + 1)); }
note() { echo "  WARN  $*"; warn=$((warn + 1)); }
bad()  { echo "  FAIL  $*"; fail=$((fail + 1)); }

echo "=== TrustEdge Docker lab status ==="
echo "cwd: $LAB"
echo "time: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo

if ! command -v docker >/dev/null 2>&1; then
  bad "docker CLI not found — install Docker Desktop / Engine first"
  echo "RESULT: FAIL"
  exit 2
fi

if ! docker info >/dev/null 2>&1; then
  bad "docker daemon not reachable — start Docker Desktop / dockerd"
  echo "RESULT: FAIL"
  exit 2
fi
pass "docker daemon reachable"

echo
echo "--- containers ---"
expected=(
  trustedge-lab-firewall
  trustedge-lab-postgres
  trustedge-lab-laptop
  trustedge-lab-iot-camera
  trustedge-lab-iot-thermostat
  trustedge-lab-phone
  trustedge-lab-printer
  trustedge-lab-webserver
  trustedge-lab-wan-sink
  trustedge-lab-dns
)
for c in "${expected[@]}"; do
  if ! docker inspect "$c" >/dev/null 2>&1; then
    bad "$c missing (run: docker compose up -d)"
    continue
  fi
  st=$(docker inspect -f '{{.State.Status}}' "$c" 2>/dev/null || echo unknown)
  health=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}n/a{{end}}' "$c" 2>/dev/null || echo n/a)
  if [[ "$st" != "running" ]]; then
    bad "$c status=$st health=$health"
  elif [[ "$health" == "unhealthy" ]]; then
    bad "$c status=$st health=$health"
  elif [[ "$health" == "starting" ]]; then
    note "$c status=$st health=$health (wait and re-run)"
  else
    pass "$c status=$st health=$health"
  fi
done

if docker inspect trustedge-lab-mailhog >/dev/null 2>&1; then
  st=$(docker inspect -f '{{.State.Status}}' trustedge-lab-mailhog)
  health=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}n/a{{end}}' trustedge-lab-mailhog)
  pass "mailhog present status=$st health=$health (optional overlay)"
else
  note "mailhog container absent (optional; use docker-compose.mailhog.yml on Pi/lab overlays)"
fi

echo
echo "--- HTTP ---"
code=$(curl -sS -m 4 -o /tmp/te_lab_status.json -w '%{http_code}' "$BASE/status" 2>/dev/null || echo 000)
if [[ "$code" == "200" ]]; then
  pass "GET $BASE/status → 200"
  python3 - "$BASE" <<'PY' 2>/dev/null || true
import json,sys
from pathlib import Path
raw=Path('/tmp/te_lab_status.json').read_text()
try:
    d=json.loads(raw)
except Exception as e:
    print('  WARN  status JSON parse failed:', e)
    raise SystemExit
data=d.get('data') if isinstance(d.get('data'), dict) else d
keys=('ready','api_available','capture_ok','firewall_ready','mode')
print('  INFO ', {k: data.get(k) for k in keys if k in data or True})
devs=data.get('devices') or d.get('devices') or []
if isinstance(devs, list) and devs:
    print('  INFO  enrolled_devices', len(devs))
PY
elif [[ "$code" == "401" ]]; then
  note "GET $BASE/status → 401 (API up; needs TRUSTEDGE_API_TOKEN for authenticated checks)"
else
  bad "GET $BASE/status → HTTP $code (is firewall healthy? ports 8080/5001 free?)"
fi

code=$(curl -sS -m 4 -o /dev/null -w '%{http_code}' "$PHASE1/phase1" 2>/dev/null || echo 000)
if [[ "$code" == "200" ]]; then
  pass "GET $PHASE1/phase1 → 200"
else
  note "GET $PHASE1/phase1 → HTTP $code (Phase 1 UI alias; may be 000 if port not published)"
fi

echo
echo "--- isolation reminder ---"
echo "  INFO  Docker simulation uses 172.20.0.0/24 (LAN) and 172.21.0.0/24 (WAN)."
echo "  INFO  Physical IoT LAN on the Pi is 192.168.10.0/24 — do not mix enrollments."
echo "  INFO  Detection thresholds / trust tiers are frozen; this script never changes them."

echo
echo "RESULT: pass=$ok warn=$warn fail=$fail"
if (( fail > 0 )); then
  echo "Next: cd lab && docker compose ps && docker compose logs --tail 80 firewall"
  exit 1
fi
exit 0
