#!/usr/bin/env bash
# PREPARED — NOT EXECUTED (observation helper only; does not generate traffic)
# Fresh physical baseline + window watch for Windows laptop experiments.
#
# Uses SQLite Online Backup API (read-only open of live DB files) into /tmp —
# never writes to the live physical SQLite. No service/container restarts,
# no lift, no trust/enforcement changes. Does not print credentials or tokens.
#
# Docker images are pinned by digest from trusted local metadata and always
# invoked with --pull=never. Missing images abort; never pull.
#
# nft inspection: --network host + --cap-add NET_ADMIN only (no full host privilege escalation).
# Verified on Pi Docker 26.1.5 that list-set works with NET_ADMIN alone.
set -euo pipefail

MAC="${MAC:-84:2a:fd:92:ae:91}"
IP="${IP:-192.168.10.79}"
WATCH_SECS="${WATCH_SECS:-180}"
TMP_PREFIX="/tmp/te_phys_$$"
STATE_COPY="${TMP_PREFIX}_state.json"
SNAP_DB="${TMP_PREFIX}_snap.sqlite"
START_ID_FILE="${TMP_PREFIX}_start_id.txt"
ENFORCEMENT_MARKER="/var/lib/trustedge/physical-enforcement.live"
LIVE_DB="/var/lib/trustedge/physical-phase1.sqlite"
LIVE_WAL="${LIVE_DB}-wal"
LIVE_SHM="${LIVE_DB}-shm"
LIVE_STATE="/var/lib/trustedge/physical-phase1-state.json"

# Digests from Pi `docker image inspect` (alpine:latest, python:3.11-slim, nicolaka/netshoot).
ALPINE_IMAGE="alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
PYTHON_IMAGE="python@sha256:673719e071ecf27434fd2635bbd8d00f49f4fdd81f243143438a42ced8bedf60"
NETSHOOT_IMAGE="nicolaka/netshoot@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70"

# Source allowlist (EvaluatorHealth.status): starting|running|degraded|unavailable
HEALTHY_EVALUATOR_STATUSES="running"

# Validate WATCH_SECS (integer 30..3600)
if ! [[ "$WATCH_SECS" =~ ^[0-9]+$ ]] || (( WATCH_SECS < 30 || WATCH_SECS > 3600 )); then
  echo "PREFLIGHT_FAIL: WATCH_SECS must be integer 30..3600 (got ${WATCH_SECS})"
  exit 2
fi
# MAC format (authoritative identity)
if ! [[ "$MAC" =~ ^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$ ]]; then
  echo "PREFLIGHT_FAIL: MAC must be aa:bb:cc:dd:ee:ff (got ${MAC})"
  exit 2
fi

cleanup() {
  # Only remove this run's TMP_PREFIX files — never unrelated /tmp paths.
  rm -f "${TMP_PREFIX}"_state.json \
        "${TMP_PREFIX}"_snap.sqlite \
        "${TMP_PREFIX}"_snap.sqlite-wal \
        "${TMP_PREFIX}"_snap.sqlite-shm \
        "${TMP_PREFIX}"_start_id.txt \
        "${TMP_PREFIX}"_nft_set.json \
        "${TMP_PREFIX}"_nft_table.txt \
        "${TMP_PREFIX}"_nft_err.txt \
        "${TMP_PREFIX}"_watch_state.json \
        2>/dev/null || true
}
trap cleanup EXIT

require_image() {
  local ref="$1"
  if ! docker image inspect "$ref" >/dev/null 2>&1; then
    echo "PREFLIGHT_FAIL: required image missing locally: $ref"
    echo "PREFLIGHT_FAIL: refusing to pull (--pull=never policy). Aborting."
    exit 2
  fi
}

require_regular_file() {
  local path="$1"
  local label="$2"
  if [[ ! -e "$path" ]]; then
    echo "PREFLIGHT_FAIL: $label missing at $path"
    exit 2
  fi
  if [[ -d "$path" ]]; then
    echo "PREFLIGHT_FAIL: $label is a directory (Docker must not create dirs at SQLite paths): $path"
    exit 2
  fi
  if [[ ! -f "$path" ]]; then
    echo "PREFLIGHT_FAIL: $label is not a regular file: $path"
    exit 2
  fi
}

nft_readonly() {
  # Minimum caps for host nft list: network host + NET_ADMIN only.
  # Never add/flush/delete elements.
  docker run --rm --pull=never --network host --cap-add NET_ADMIN \
    "${NETSHOOT_IMAGE}" "$@"
}

snapshot_sqlite() {
  local name="${1:-$(basename "$SNAP_DB")}"
  docker run --rm --pull=never \
    -e "SNAP_NAME=${name}" \
    -v "${LIVE_DB}:/db.sqlite:ro" \
    -v "${LIVE_WAL}:/db.sqlite-wal:ro" \
    -v "${LIVE_SHM}:/db.sqlite-shm:ro" \
    -v /tmp:/out \
    "${PYTHON_IMAGE}" \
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

copy_state_json() {
  local dest_name="$1"
  docker run --rm --pull=never \
    -v "${LIVE_STATE}:/s:ro" \
    -v /tmp:/out \
    "${ALPINE_IMAGE}" \
    sh -c "cp /s /out/${dest_name} && chmod 644 /out/${dest_name}"
}

check_enforcement_readonly() {
  if [[ -e "$ENFORCEMENT_MARKER" ]]; then
    echo "PREFLIGHT_FAIL: physical enforcement marker exists: $ENFORCEMENT_MARKER"
    exit 2
  fi
  echo "enforcement_marker_absent OK"

  local set_json="${TMP_PREFIX}_nft_set.json"
  local table_txt="${TMP_PREFIX}_nft_table.txt"
  local errf="${TMP_PREFIX}_nft_err.txt"
  if ! nft_readonly nft -j list set inet trustedge quarantine_mac >"$set_json" 2>"$errf"; then
    echo "PREFLIGHT_FAIL: cannot verify nftables set inet trustedge quarantine_mac (fail closed)"
    cat "$errf" 2>/dev/null || true
    exit 2
  fi
  if ! nft_readonly nft list table inet trustedge >"$table_txt" 2>"$errf"; then
    echo "PREFLIGHT_FAIL: cannot list nftables table inet trustedge (fail closed)"
    cat "$errf" 2>/dev/null || true
    exit 2
  fi
  # Refuse if any mutation verbs appear in our invocation log (defense in depth).
  if grep -Eiq 'add element|delete element|flush set|flush table|add rule|delete rule' "$errf" 2>/dev/null; then
    echo "PREFLIGHT_FAIL: unexpected nft mutation language in error stream"
    exit 2
  fi

  python3 - "$set_json" "$table_txt" <<'PY'
import json, sys
set_path, table_path = sys.argv[1], sys.argv[2]
try:
    data = json.load(open(set_path))
except Exception as exc:
    print("PREFLIGHT_FAIL: cannot parse nft set JSON:", exc)
    sys.exit(2)

elems = []
for item in data.get("nftables") or []:
    if not isinstance(item, dict):
        continue
    s = item.get("set")
    if not isinstance(s, dict):
        continue
    if s.get("name") != "quarantine_mac" or s.get("table") != "trustedge":
        continue
    raw = s.get("elem")
    if raw is None:
        continue
    if isinstance(raw, list):
        elems.extend(raw)
    else:
        elems.append(raw)

def elem_mac(e):
    if isinstance(e, str):
        return e
    if isinstance(e, dict):
        if "elem" in e and isinstance(e["elem"], dict) and "val" in e["elem"]:
            return str(e["elem"]["val"])
        if "val" in e:
            return str(e["val"])
    return str(e)

macs = [elem_mac(e) for e in elems]
if macs:
    print("PREFLIGHT_FAIL: quarantine_mac set is non-empty:", macs)
    sys.exit(2)
print("nft_quarantine_mac_empty OK")

table_txt = open(table_path).read()
needle = 'iifname "eth1" ether saddr @quarantine_mac'
if needle not in table_txt:
    print("PREFLIGHT_FAIL: relevant enforcement rule missing:", needle)
    sys.exit(2)
rule_ok = any(needle in line and "drop" in line for line in table_txt.splitlines())
if not rule_ok:
    print("PREFLIGHT_FAIL: quarantine_mac eth1 rule present but drop action not verified")
    sys.exit(2)
print("nft_enforcement_rule_present OK (eth1 ether saddr @quarantine_mac ... drop)")
print("nft_readonly_ok (list only; NET_ADMIN; no privilege escalation flag; no add/flush/delete)")
PY
}

check_live_env() {
  local live_env
  live_env="$(docker exec trustedge-lab-firewall printenv TRUSTEDGE_LIVE 2>/dev/null || echo ABSENT)"
  echo "LIVE_ENV=$live_env"
  if [[ "$live_env" != "ABSENT" && "$live_env" != "0" && -n "$live_env" ]]; then
    echo "PREFLIGHT_FAIL: TRUSTEDGE_LIVE is set ($live_env). Refuse while LIVE may be enabled."
    exit 2
  fi
}

# --- watch-time health (fail closed; never print healthy if degraded) ---
watch_health_check() {
  local state_path="$1"
  python3 - "$state_path" "$ENFORCEMENT_MARKER" <<'PY'
import json, os, sys
path, marker = sys.argv[1], sys.argv[2]
HEALTHY = {"running"}
try:
    st = json.load(open(path))
except Exception as exc:
    print("WATCH_FAIL: cannot read state:", exc)
    sys.exit(2)
if os.path.exists(marker):
    print("WATCH_FAIL: enforcement marker appeared:", marker)
    sys.exit(2)
ev = st.get("evaluator_status")
if ev not in HEALTHY:
    print("WATCH_FAIL: evaluator_status=%r not healthy" % (ev,))
    sys.exit(2)
fatal = st.get("fatal_reason")
if fatal is not None and str(fatal).strip() and str(fatal).strip().lower() not in ("none", "null"):
    print("WATCH_FAIL: fatal_reason=%r" % (fatal,))
    sys.exit(2)
lch = st.get("loss_channel_health")
if lch is not True:
    print("WATCH_FAIL: loss_channel_health=%r" % (lch,))
    sys.exit(2)
if st.get("enforcement_live") is True:
    print("WATCH_FAIL: enforcement_live became True")
    sys.exit(2)
mode = str(st.get("enforcement_mode") or "").lower()
if mode == "live":
    print("WATCH_FAIL: enforcement_mode=live")
    sys.exit(2)
ipc = st.get("ipc_failure_counters")
if not isinstance(ipc, dict) or "ipc_failures" not in ipc:
    print("WATCH_FAIL: ipc_failure_counters missing")
    sys.exit(2)
print("watch_health_ok", "evaluator_status", ev)
PY
}

echo "=== PREFLIGHT $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
echo "MAC=$MAC (identity key) IP_hint=$IP WATCH_SECS=$WATCH_SECS"

require_image "$ALPINE_IMAGE"
require_image "$PYTHON_IMAGE"
require_image "$NETSHOOT_IMAGE"
echo "images_ok alpine+python+netshoot digests present (--pull=never)"

# Deployed Phase 1 uses WAL journal_mode — DB+WAL+SHM must be regular files.
require_regular_file "$LIVE_DB" "live SQLite database"
require_regular_file "$LIVE_WAL" "live SQLite WAL"
require_regular_file "$LIVE_SHM" "live SQLite SHM"
require_regular_file "$LIVE_STATE" "physical state JSON"
echo "sqlite_paths_ok regular files (no dir placeholders); WAL deployment requires WAL+SHM"

check_enforcement_readonly
check_live_env

if ! ping -c 2 -W 1 "$IP" | tail -3; then
  echo "WARN: ping to $IP failed (connectivity may be down)"
fi
ip neigh show "$IP" || true

copy_state_json "$(basename "$STATE_COPY")"

if ! snapshot_sqlite "$(basename "$SNAP_DB")"; then
  echo "PREFLIGHT_FAIL: could not create consistent SQLite snapshot"
  exit 2
fi

# Confirm live path still a regular file, and live journal_mode is WAL (Pi deployment).
# Note: Online Backup API destinations are often delete-mode copies — do NOT require
# the /tmp snapshot itself to report journal_mode=wal.
if [[ ! -f "$LIVE_DB" || -d "$LIVE_DB" ]]; then
  echo "PREFLIGHT_FAIL: live DB is not a regular file after snapshot attempt"
  exit 2
fi
docker run --rm --pull=never \
  -v "${LIVE_DB}:/db.sqlite:ro" \
  -v "${LIVE_WAL}:/db.sqlite-wal:ro" \
  -v "${LIVE_SHM}:/db.sqlite-shm:ro" \
  "${PYTHON_IMAGE}" \
  python -c "import sqlite3,sys; c=sqlite3.connect('file:/db.sqlite?mode=ro',uri=True); jm=c.execute('PRAGMA journal_mode').fetchone()[0]; print('live_journal_mode', jm); sys.exit(0 if str(jm).lower()=='wal' else 2)" \
  || { echo "PREFLIGHT_FAIL: live physical DB journal_mode is not wal (WAL+SHM required)"; exit 2; }

python3 - <<PY
import json, sqlite3, subprocess, sys, urllib.request

MAC = "${MAC}".lower()
IP_HINT = "${IP}"
STATE_PATH = "${STATE_COPY}"
SNAP = "${SNAP_DB}"
START_ID_FILE = "${START_ID_FILE}"
HEALTHY = set("${HEALTHY_EVALUATOR_STATUSES}".split())

def fail(msg):
    print("PREFLIGHT_FAIL:", msg)
    sys.exit(2)

try:
    st = json.load(open(STATE_PATH))
except Exception as exc:
    fail(f"cannot read state JSON: {exc}")

ev_status = st.get("evaluator_status")
print("evaluator_status", ev_status)
print("flag_fidelity", st.get("flag_fidelity"))
print("enforcement_live", st.get("enforcement_live"), "enforcement_mode", st.get("enforcement_mode"))
print("ipc_failure_counters", st.get("ipc_failure_counters"))
print("loss_channel_health", st.get("loss_channel_health"))
print("fatal_reason", st.get("fatal_reason"))

if ev_status not in HEALTHY:
    fail(
        f"evaluator_status={ev_status!r} not in healthy allowlist {sorted(HEALTHY)} "
        "(degraded/failed/stopped/unknown/starting/unavailable all fail closed)"
    )

fatal = st.get("fatal_reason")
if fatal is not None and str(fatal).strip() != "" and str(fatal).strip().lower() not in ("none", "null"):
    fail(f"fatal_reason is non-empty: {fatal!r}")

ipc = st.get("ipc_failure_counters")
if not isinstance(ipc, dict) or "ipc_failures" not in ipc:
    fail(f"required ipc_failure_counters.ipc_failures missing or malformed: {ipc!r}")
try:
    ipc_n = int(ipc.get("ipc_failures"))
except (TypeError, ValueError):
    fail(f"ipc_failures not an int: {ipc.get('ipc_failures')!r}")
print("ipc_failures_count", ipc_n)

lch = st.get("loss_channel_health")
if lch is None:
    fail("loss_channel_health missing")
if lch is not True:
    fail(f"loss_channel_health unhealthy: {lch!r}")

if st.get("enforcement_live") is True:
    fail("enforcement_live is True — refuse attack-test monitoring")
emode = str(st.get("enforcement_mode") or "").lower()
if emode == "live":
    fail("enforcement_mode=live — refuse attack-test monitoring")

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
# observation_context is API/dashboard field — not published on physical state devices.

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

def req_field(label, value):
    if value is None or (isinstance(value, str) and value.strip() == ""):
        fail(f"required field missing: {label}")
    return value

api_mac = req_field("API.mac", (api.get("mac") or "")).lower()
sql_mac = req_field("SQLite.mac", (sql.get("mac") or "")).lower()
st_mac = req_field("STATE.mac", (state_dev.get("mac") or "")).lower()
if api_mac != MAC or sql_mac != MAC or st_mac != MAC:
    fail(f"MAC mismatch API={api_mac} SQLite={sql_mac} STATE={st_mac} expected={MAC}")

api_ip = api.get("ip") or api.get("last_seen_ip")
sql_ip = sql.get("last_ip")
st_ip = state_dev.get("last_seen_ip") or state_dev.get("ip")
req_field("API.ip", api_ip)
req_field("SQLite.last_ip", sql_ip)
req_field("STATE.last_seen_ip", st_ip)
if api_ip != sql_ip or api_ip != st_ip:
    fail(f"IP mismatch API={api_ip} SQLite={sql_ip} STATE={st_ip}")
if IP_HINT and api_ip != IP_HINT:
    print("WARN: API IP", api_ip, "differs from IP_hint", IP_HINT, "(MAC remains authoritative)")

api_tier = api.get("desired_tier") or api.get("tier")
sql_tier = sql.get("desired_tier")
st_tier = state_dev.get("desired_tier") or state_dev.get("tier")
req_field("API.tier", api_tier)
req_field("SQLite.desired_tier", sql_tier)
req_field("STATE.desired_tier", st_tier)
if str(api_tier) != str(sql_tier) or str(api_tier) != str(st_tier):
    fail(f"tier mismatch API={api_tier} SQLite={sql_tier} STATE={st_tier}")

def fnum(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None

at = fnum(api.get("trust_score") if api.get("trust_score") is not None else api.get("trust"))
stt = fnum(sql.get("trust"))
st_trust = fnum(state_dev.get("trust"))
if at is None:
    fail("required field missing: API.trust_score")
if stt is None:
    fail("required field missing: SQLite.trust")
if st_trust is None:
    fail("required field missing: STATE.trust")
if abs(at - stt) > 0.02 or abs(at - st_trust) > 0.02:
    fail(f"trust mismatch API={at} SQLite={stt} STATE={st_trust}")

def inum(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None

for label, av, sv, tv in (
    ("normal_streak", api.get("normal_streak"), sql.get("normal_streak"), state_dev.get("normal_streak")),
    ("anomaly_streak", api.get("anomaly_streak"), sql.get("anomaly_streak"), state_dev.get("anomaly_streak")),
):
    ai, si, ti = inum(av), inum(sv), inum(tv)
    if ai is None or si is None or ti is None:
        fail(f"required streak field missing/invalid: {label} API={av} SQLite={sv} STATE={tv}")
    if ai != si or ai != ti:
        fail(f"{label} mismatch API={ai} SQLite={si} STATE={ti}")

for label in ("normal_windows", "bad_windows"):
    av, tv = api.get(label), state_dev.get(label)
    ai, ti = inum(av), inum(tv)
    if ai is None or ti is None:
        fail(f"required counter missing/invalid: {label} API={av} STATE={tv}")
    if ai != ti:
        fail(f"{label} mismatch API={ai} STATE={ti}")

ctx = api.get("observation_context")
req_field("API.observation_context", ctx)
if ctx != "physical_observation":
    fail(f"unexpected observation_context={ctx}")
obs = (api.get("observation_status") or "").strip().lower()
if obs not in ("current", "stale"):
    # Missing/unknown observation status is not healthy.
    fail(f"observation_status missing or not current/stale: {obs!r}")

stale_flag = bool(sql.get("stale")) or bool(api.get("stale"))
if stale_flag or obs == "stale":
    liveness = "STALE"
elif obs == "current":
    liveness = "CURRENT"
else:
    liveness = "UNKNOWN"
    fail(f"observation liveness unresolved: {liveness}")
print("observation_liveness", liveness)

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
WATCH_STATE="${TMP_PREFIX}_watch_state.json"
while (( SECONDS < END )); do
  sleep 30
  check_live_env
  if [[ -e "$ENFORCEMENT_MARKER" ]]; then
    echo "WATCH_FAIL: enforcement marker appeared during watch"
    exit 2
  fi
  copy_state_json "$(basename "$WATCH_STATE")"
  watch_health_check "$WATCH_STATE"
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
    live = "IDLE_OR_WAITING"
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
