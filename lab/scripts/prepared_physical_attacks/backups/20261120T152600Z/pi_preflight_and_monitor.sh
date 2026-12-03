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

# Digests established from trusted local `docker image inspect` on the Pi
# (alpine:latest, python:3.11-slim, nicolaka/netshoot). Do not invent digests.
ALPINE_IMAGE="alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
PYTHON_IMAGE="python@sha256:673719e071ecf27434fd2635bbd8d00f49f4fdd81f243143438a42ced8bedf60"
NETSHOOT_IMAGE="nicolaka/netshoot@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70"

# Source allowlist (EvaluatorHealth.status): starting|running|degraded|unavailable
# Healthy for attack-test monitoring: running only.
HEALTHY_EVALUATOR_STATUSES="running"

cleanup() {
  rm -f "${TMP_PREFIX}"_state.json \
        "${TMP_PREFIX}"_snap.sqlite \
        "${TMP_PREFIX}"_snap.sqlite-wal \
        "${TMP_PREFIX}"_snap.sqlite-shm \
        "${TMP_PREFIX}"_start_id.txt \
        "${TMP_PREFIX}"_nft_set.json \
        "${TMP_PREFIX}"_nft_table.txt \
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

snapshot_sqlite() {
  # Consistent snapshot via sqlite3.Connection.backup() against RO-mounted live files.
  # WAL/SHM are mounted read-only alongside so SQLite can open the live DB safely;
  # the backup target is only under /tmp (never the live path).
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

echo "=== PREFLIGHT $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
echo "MAC=$MAC (identity key) IP_hint=$IP"

require_image "$ALPINE_IMAGE"
require_image "$PYTHON_IMAGE"
require_image "$NETSHOOT_IMAGE"
echo "images_ok alpine+python+netshoot digests present (--pull=never)"

require_regular_file "$LIVE_DB" "live SQLite database"
require_regular_file "$LIVE_WAL" "live SQLite WAL"
require_regular_file "$LIVE_SHM" "live SQLite SHM"
require_regular_file "$LIVE_STATE" "physical state JSON"
echo "sqlite_paths_ok regular files (no dir placeholders)"

if [[ -e "$ENFORCEMENT_MARKER" ]]; then
  echo "PREFLIGHT_FAIL: physical enforcement marker exists: $ENFORCEMENT_MARKER"
  echo "PREFLIGHT_FAIL: physical enforcement must remain disabled for attack-test monitoring"
  exit 2
fi
echo "enforcement_marker_absent OK ($ENFORCEMENT_MARKER)"

# Read-only host nftables inspection via pinned local netshoot (no nft mutations).
NFT_SET_JSON="${TMP_PREFIX}_nft_set.json"
NFT_TABLE_TXT="${TMP_PREFIX}_nft_table.txt"
if ! docker run --rm --pull=never --network host --privileged --cap-add NET_ADMIN \
    "${NETSHOOT_IMAGE}" \
    nft -j list set inet trustedge quarantine_mac >"$NFT_SET_JSON" 2>/tmp/te_phys_nft_err_$$; then
  echo "PREFLIGHT_FAIL: cannot verify nftables set inet trustedge quarantine_mac (fail closed)"
  cat /tmp/te_phys_nft_err_$$ 2>/dev/null || true
  rm -f /tmp/te_phys_nft_err_$$
  exit 2
fi
rm -f /tmp/te_phys_nft_err_$$
if ! docker run --rm --pull=never --network host --privileged --cap-add NET_ADMIN \
    "${NETSHOOT_IMAGE}" \
    nft list table inet trustedge >"$NFT_TABLE_TXT" 2>/tmp/te_phys_nft_err_$$; then
  echo "PREFLIGHT_FAIL: cannot list nftables table inet trustedge (fail closed)"
  cat /tmp/te_phys_nft_err_$$ 2>/dev/null || true
  rm -f /tmp/te_phys_nft_err_$$
  exit 2
fi
rm -f /tmp/te_phys_nft_err_$$

python3 - "$NFT_SET_JSON" "$NFT_TABLE_TXT" <<'PY'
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
    print("PREFLIGHT_FAIL: physical enforcement quarantine must be empty for attack tests")
    sys.exit(2)
print("nft_quarantine_mac_empty OK")

table_txt = open(table_path).read()
# Relevant enforcement rule (forward path): ether saddr @quarantine_mac ... drop on eth1
needle = 'iifname "eth1" ether saddr @quarantine_mac'
if needle not in table_txt:
    print("PREFLIGHT_FAIL: relevant enforcement rule missing from inet trustedge forward:", needle)
    sys.exit(2)
# Confirm drop semantics on that rule line
rule_ok = False
for line in table_txt.splitlines():
    if needle in line and "drop" in line:
        rule_ok = True
        break
if not rule_ok:
    print("PREFLIGHT_FAIL: quarantine_mac eth1 rule present but drop action not verified")
    sys.exit(2)
print("nft_enforcement_rule_present OK (eth1 ether saddr @quarantine_mac ... drop)")
print("nft_readonly_ok (list only; no add/flush/delete)")
PY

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

docker run --rm --pull=never \
  -v "${LIVE_STATE}:/s:ro" \
  -v /tmp:/out \
  "${ALPINE_IMAGE}" \
  sh -c "cp /s /out/$(basename "$STATE_COPY") && chmod 644 /out/$(basename "$STATE_COPY")"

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
HEALTHY = set("${HEALTHY_EVALUATOR_STATUSES}".split())

def fail(msg):
    print("PREFLIGHT_FAIL:", msg)
    sys.exit(2)

# --- state JSON ---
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

# Fail closed: only explicit healthy allowlist (source: starting|running|degraded|unavailable).
if ev_status not in HEALTHY:
    fail(
        f"evaluator_status={ev_status!r} not in healthy allowlist {sorted(HEALTHY)} "
        "(degraded/failed/stopped/unknown/starting/unavailable all fail closed)"
    )

fatal = st.get("fatal_reason")
if fatal is not None and str(fatal).strip() != "" and str(fatal).strip().lower() not in ("none", "null"):
    fail(f"fatal_reason is non-empty: {fatal!r}")

# Required IPC / loss-channel health data (must be present; loss channel must be healthy).
# ipc_failures is a cumulative counter in source — absence/malformed fails; status!=running
# already covers active IPC degradation.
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

# --- cross-source consistency (fail on missing required / material mismatch) ---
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
    fail("required field missing: API.trust")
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

# Normal/Bad counters: present on API + state JSON (not a devices-table column).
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
st_ctx = state_dev.get("observation_context")
if st_ctx is not None and st_ctx != "physical_observation":
    fail(f"STATE observation_context mismatch: {st_ctx}")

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
