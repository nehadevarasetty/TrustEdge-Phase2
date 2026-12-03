#!/usr/bin/env bash
# PREPARED — NOT EXECUTED (observation helper only; does not generate traffic)
# Fresh physical baseline + window watch for Windows laptop experiments.
#
# Uses SQLite Online Backup API (read-only open of live DB files) into /tmp —
# never writes to the live physical SQLite. No service/container restarts,
# no lift, no trust/enforcement changes. Does not print credentials or tokens.
set -euo pipefail

MAC="${MAC:-84:2a:fd:92:ae:91}"
IP="${IP:-192.168.10.79}"
WATCH_SECS="${WATCH_SECS:-180}"
TMP_PREFIX="/tmp/te_phys_$$"
STATE_COPY="${TMP_PREFIX}_state.json"
SNAP_DB="${TMP_PREFIX}_snap.sqlite"
START_ID_FILE="${TMP_PREFIX}_start_id.txt"

cleanup() {
  rm -f "${TMP_PREFIX}"_state.json \
        "${TMP_PREFIX}"_snap.sqlite \
        "${TMP_PREFIX}"_snap.sqlite-wal \
        "${TMP_PREFIX}"_snap.sqlite-shm \
        "${TMP_PREFIX}"_start_id.txt \
        2>/dev/null || true
}
trap cleanup EXIT

snapshot_sqlite() {
  # Consistent snapshot via sqlite3.Connection.backup() against RO-mounted live files.
  # WAL/SHM are mounted read-only alongside so SQLite can open the live DB safely;
  # the backup target is only under /tmp (never the live path).
  local name="${1:-$(basename "$SNAP_DB")}"
  docker run --rm \
    -e "SNAP_NAME=${name}" \
    -v /var/lib/trustedge/physical-phase1.sqlite:/db.sqlite:ro \
    -v /var/lib/trustedge/physical-phase1.sqlite-wal:/db.sqlite-wal:ro \
    -v /var/lib/trustedge/physical-phase1.sqlite-shm:/db.sqlite-shm:ro \
    -v /tmp:/out \
    python:3.11-slim \
    python - <<'PY'
import os, sqlite3
out = "/out/%s" % os.environ.get("SNAP_NAME", "te_phys_snap.sqlite")
for p in (out, out + "-wal", out + "-shm"):
    try:
        os.remove(p)
    except FileNotFoundError:
        pass
src = sqlite3.connect("file:/db.sqlite?mode=ro", uri=True)
try:
    dst = sqlite3.connect(out)
    try:
        src.backup(dst)
        dst.commit()
    finally:
        dst.close()
finally:
    src.close()
os.chmod(out, 0o644)
print("snapshot_ok", out)
PY
}

echo "=== PREFLIGHT $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
echo "MAC=$MAC (identity key) IP_hint=$IP"

if ! ping -c 2 -W 1 "$IP" | tail -3; then
  echo "WARN: ping to $IP failed (connectivity may be down)"
fi
ip neigh show "$IP" || true

LIVE_ENV="$(docker exec trustedge-lab-firewall printenv TRUSTEDGE_LIVE 2>/dev/null || echo ABSENT)"
echo "LIVE_ENV=$LIVE_ENV"
if [[ "$LIVE_ENV" != "ABSENT" && "$LIVE_ENV" != "0" && -n "$LIVE_ENV" ]]; then
  echo "PREFLIGHT_FAIL: TRUSTEDGE_LIVE is set ($LIVE_ENV). Refuse to monitor for attack tests while LIVE may be enabled."
  exit 2
fi

docker run --rm \
  -v /var/lib/trustedge/physical-phase1-state.json:/s:ro \
  -v /tmp:/out \
  alpine sh -c "cp /s /out/$(basename "$STATE_COPY") && chmod 644 /out/$(basename "$STATE_COPY")"

if ! snapshot_sqlite "$(basename "$SNAP_DB")"; then
  echo "PREFLIGHT_FAIL: could not create consistent SQLite snapshot"
  exit 2
fi

python3 - <<PY
import json, sqlite3, subprocess, sys, urllib.request

MAC = "${MAC}".lower()
IP_HINT = "${IP}"
STATE_PATH = "${STATE_COPY}"
SNAP = "${SNAP_DB}"
START_ID_FILE = "${START_ID_FILE}"

def fail(msg):
    print("PREFLIGHT_FAIL:", msg)
    sys.exit(2)

# --- state JSON ---
try:
    st = json.load(open(STATE_PATH))
except Exception as exc:
    fail(f"cannot read state JSON: {exc}")

print("evaluator_status", st.get("evaluator_status"))
print("flag_fidelity", st.get("flag_fidelity"))
print("enforcement_live", st.get("enforcement_live"), "enforcement_mode", st.get("enforcement_mode"))
print("ipc_failure_counters", st.get("ipc_failure_counters"))
print("loss_channel_health", st.get("loss_channel_health"))
print("fatal_reason", st.get("fatal_reason"))

state_dev = None
for x in st.get("devices") or []:
    if str(x.get("mac") or "").lower() == MAC:
        state_dev = x
        break
if state_dev is None:
    fail(f"MAC {MAC} not found in physical state JSON")

print("STATE_DEV", {k: state_dev.get(k) for k in (
    "mac", "last_seen_ip", "desired_tier", "trust", "stale",
    "normal_windows", "bad_windows", "normal_streak", "anomaly_streak",
    "last_window_reason", "lifecycle", "model_ready")})

if st.get("enforcement_live") is True:
    fail("enforcement_live is True — refuse attack-test monitoring")

# --- SQLite snapshot ---
try:
    c = sqlite3.connect(f"file:{SNAP}?mode=ro", uri=True)
    c.row_factory = sqlite3.Row
except Exception as exc:
    fail(f"cannot open SQLite snapshot: {exc}")

row = c.execute(
    "select mac,last_ip,trust,desired_tier,normal_streak,anomaly_streak,stale,"
    "last_window_reason,lifecycle,last_seen,incomplete_windows,model_ready "
    "from devices where mac=?",
    (MAC,),
).fetchone()
if row is None:
    fail(f"MAC {MAC} not found in SQLite snapshot")
sql = dict(row)
print("SQLITE", sql)

mx = c.execute(
    "select max(id), max(window_end), max(window_start) from windows where mac=?",
    (MAC,),
).fetchone()
max_id, max_end, max_start = mx[0], mx[1], mx[2]
print("max_window_id", max_id, "max_window_end", max_end, "max_window_start", max_start)
open(START_ID_FILE, "w").write(str(max_id or 0))

# --- API (token never printed) ---
try:
    admin = subprocess.check_output(
        ["docker", "exec", "trustedge-lab-firewall", "printenv", "TRUSTEDGE_ADMIN_PASSWORD"],
        text=True,
    ).strip()
    if not admin:
        fail("admin password env empty")
    req = urllib.request.Request(
        "http://127.0.0.1:5001/p1/auth/login",
        data=json.dumps({"username": "admin", "password": admin}).encode(),
        headers={"Content-Type": "application/json"},
    )
    tok = json.load(urllib.request.urlopen(req, timeout=15))["data"]["token"]
    # Drop password from scope
    del admin
    req2 = urllib.request.Request(
        "http://127.0.0.1:5001/p1/devices",
        headers={"Authorization": "Bearer " + tok},
    )
    del tok
    payload = json.load(urllib.request.urlopen(req2, timeout=15))
except Exception as exc:
    fail(f"API unavailable: {exc}")

devs = payload.get("data", payload)
if isinstance(devs, dict):
    devs = devs.get("devices", [])
api = None
for x in devs:
    if (x.get("mac") or "").lower() == MAC:
        api = x
        break
if api is None:
    fail(f"MAC {MAC} not found in API device list")

print("API", {k: api.get(k) for k in (
    "ip", "mac", "tier", "desired_tier", "trust_score", "trust",
    "normal_windows", "bad_windows", "normal_streak", "anomaly_streak",
    "stale", "observation_status", "observation_context", "lifecycle")})

# --- consistency ---
api_ip = api.get("ip") or api.get("last_seen_ip")
sql_ip = sql.get("last_ip")
if api_ip and sql_ip and api_ip != sql_ip:
    fail(f"IP mismatch API={api_ip} SQLite={sql_ip}")
if IP_HINT and api_ip and api_ip != IP_HINT:
    print("WARN: API IP", api_ip, "differs from IP_hint", IP_HINT, "(MAC remains authoritative)")

api_tier = api.get("desired_tier") or api.get("tier")
sql_tier = sql.get("desired_tier")
if api_tier and sql_tier and str(api_tier) != str(sql_tier):
    fail(f"tier mismatch API={api_tier} SQLite={sql_tier}")

def fnum(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None

at = fnum(api.get("trust_score") if api.get("trust_score") is not None else api.get("trust"))
stt = fnum(sql.get("trust"))
if at is not None and stt is not None and abs(at - stt) > 0.02:
    fail(f"trust mismatch API={at} SQLite={stt}")

if (api.get("mac") or "").lower() != MAC:
    fail("API mac does not match filter MAC")

ctx = api.get("observation_context")
if ctx and ctx != "physical_observation":
    fail(f"unexpected observation_context={ctx}")

# IDLE vs STALE vs CURRENT vs UNKNOWN
stale_flag = bool(sql.get("stale")) or bool(api.get("stale"))
obs = (api.get("observation_status") or "").strip().lower()
if stale_flag or obs == "stale":
    liveness = "STALE"
elif obs == "current":
    liveness = "CURRENT"
elif obs:
    liveness = "UNKNOWN"
else:
    liveness = "UNKNOWN"
print("observation_liveness", liveness,
      "(STALE=disconnected/stale flag; CURRENT=fresh observation; IDLE not separately signaled by API — use CURRENT+no new windows during watch as idle proxy)")

# Isolation
docker_ips = [x.get("ip") for x in devs if str(x.get("ip") or "").startswith("172.20")]
phys = [(x.get("ip"), (x.get("mac") or "").lower()) for x in devs
        if x.get("observation_context") == "physical_observation"]
print("docker_ips", docker_ips)
print("phys_devices", phys)
if any((m or "") == MAC for _, m in phys) is False:
    fail("laptop MAC missing from physical_observation set")
if any(str(ip).startswith("172.20") for ip, _ in phys):
    fail("docker IP leaked into physical_observation set")
if MAC in [(x.get("mac") or "").lower() for x in devs
           if str(x.get("ip") or "").startswith("172.20")]:
    fail("laptop MAC appeared under docker IP space")

print("PREFLIGHT_OK")
PY

echo "=== WATCH ${WATCH_SECS}s (new windows id > $(cat "$START_ID_FILE")) ==="
echo "Approve Windows script start only after PREFLIGHT_OK. This watcher is read-only."
END=$((SECONDS + WATCH_SECS))
START_ID="$(cat "$START_ID_FILE")"
while (( SECONDS < END )); do
  sleep 30
  snapshot_sqlite "$(basename "$SNAP_DB")" >/dev/null
  python3 - <<PY
import sqlite3, time, sys
MAC = "${MAC}".lower()
START = int("${START_ID}")
SNAP = "${SNAP_DB}"
c = sqlite3.connect(f"file:{SNAP}?mode=ro", uri=True)
c.row_factory = sqlite3.Row
dev = c.execute(
    "select trust,desired_tier,normal_streak,anomaly_streak,stale,last_ip from devices where mac=?",
    (MAC,),
).fetchone()
if dev is None:
    print("WATCH_FAIL: MAC missing from snapshot")
    sys.exit(2)
rows = list(c.execute(
    "select id,state,reason,packet_count,score,window_end from windows where mac=? and id>? order by id",
    (MAC, START),
))
stale = bool(dev["stale"])
if stale:
    live = "STALE"
elif len(rows) == 0:
    live = "IDLE_OR_WAITING"  # not stale, but no new windows since watch start
else:
    live = "CURRENT"
print(
    time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "tier", dev["desired_tier"],
    "trust", dev["trust"],
    "ns", dev["normal_streak"],
    "as", dev["anomaly_streak"],
    "liveness", live,
    "new_windows", len(rows),
)
for r in rows[-5:]:
    print(" ", tuple(r))
PY
done
echo "=== WATCH DONE — compare SQLite/API/dashboard; do not auto-lift ==="
echo "No services restarted. No LIVE/enforcement changes. No DB writes to live path."
