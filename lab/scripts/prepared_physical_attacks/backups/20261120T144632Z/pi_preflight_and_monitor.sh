#!/usr/bin/env bash
# PREPARED — NOT EXECUTED (observation helper only; does not generate traffic)
# Fresh physical baseline + window watch for Windows laptop experiments.
set -euo pipefail

MAC="${MAC:-84:2a:fd:92:ae:91}"
IP="${IP:-192.168.10.79}"
WATCH_SECS="${WATCH_SECS:-180}"

echo "=== PREFLIGHT $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
ping -c 2 -W 1 "$IP" | tail -3
ip neigh show "$IP" || true
echo "LIVE_ENV=$(docker exec trustedge-lab-firewall printenv TRUSTEDGE_LIVE 2>/dev/null || echo ABSENT)"

docker run --rm -v /var/lib/trustedge/physical-phase1-state.json:/s:ro -v /tmp:/out \
  alpine sh -c 'cp /s /out/te_state.json && chmod 644 /out/te_state.json'
python3 - <<PY
import json
st=json.load(open("/tmp/te_state.json"))
print("enforcement_live", st.get("enforcement_live"), "mode", st.get("enforcement_mode"))
print("evaluator_status", st.get("evaluator_status"), "flag_fidelity", st.get("flag_fidelity"))
for x in st.get("devices") or []:
    if str(x.get("mac","")).lower()=="${MAC}".lower():
        print("STATE", {k:x.get(k) for k in (
            "last_seen_ip","desired_tier","trust","stale",
            "normal_windows","bad_windows","normal_streak","anomaly_streak",
            "last_window_reason","lifecycle")})
PY

docker run --rm -v /var/lib/trustedge:/v:ro -v /tmp:/out alpine sh -c \
  'cp /v/physical-phase1.sqlite /out/te.sqlite; cp /v/physical-phase1.sqlite-wal /out/te.sqlite-wal 2>/dev/null||true; cp /v/physical-phase1.sqlite-shm /out/te.sqlite-shm 2>/dev/null||true; chmod 644 /out/te.sqlite* 2>/dev/null||true'

python3 - <<PY
import json, sqlite3, urllib.request, subprocess
MAC="${MAC}"
c=sqlite3.connect("/tmp/te.sqlite"); c.row_factory=sqlite3.Row
row=c.execute("select mac,last_ip,trust,desired_tier,normal_streak,anomaly_streak,stale,last_window_reason from devices where mac=?",(MAC,)).fetchone()
print("SQLITE", dict(row) if row else None)
mx=c.execute("select max(id), max(window_end) from windows where mac=?",(MAC,)).fetchone()
print("max_window_id", mx[0], "max_window_end", mx[1])
open("/tmp/te_watch_start_id.txt","w").write(str(mx[0] or 0))
admin=subprocess.check_output(["docker","exec","trustedge-lab-firewall","printenv","TRUSTEDGE_ADMIN_PASSWORD"],text=True).strip()
tok=json.load(urllib.request.urlopen(urllib.request.Request(
    "http://127.0.0.1:5001/p1/auth/login",
    data=json.dumps({"username":"admin","password":admin}).encode(),
    headers={"Content-Type":"application/json"})))["data"]["token"]
devs=json.load(urllib.request.urlopen(urllib.request.Request(
    "http://127.0.0.1:5001/p1/devices",
    headers={"Authorization":"Bearer "+tok}))).get("data",[])
if isinstance(devs, dict):
    devs=devs.get("devices",[])
for x in devs:
    if (x.get("mac") or "").lower()==MAC.lower() or x.get("ip")=="${IP}":
        print("API", {k:x.get(k) for k in (
            "ip","mac","tier","trust_score","normal_windows","bad_windows",
            "normal_streak","anomaly_streak","stale","observation_context")})
    if str(x.get("ip","")).startswith("172.20"):
        pass
print("docker_ips", [x.get("ip") for x in devs if str(x.get("ip","")).startswith("172.20")])
print("phys_ips", [x.get("ip") for x in devs if x.get("observation_context")=="physical_observation"])
PY

echo "=== WATCH ${WATCH_SECS}s (new windows id > $(cat /tmp/te_watch_start_id.txt)) ==="
echo "Approve Windows script start only after this preflight looks correct."
END=$((SECONDS + WATCH_SECS))
START_ID=$(cat /tmp/te_watch_start_id.txt)
while (( SECONDS < END )); do
  sleep 30
  docker run --rm -v /var/lib/trustedge:/v:ro -v /tmp:/out alpine sh -c \
    'cp /v/physical-phase1.sqlite /out/te.sqlite; cp /v/physical-phase1.sqlite-wal /out/te.sqlite-wal 2>/dev/null||true; cp /v/physical-phase1.sqlite-shm /out/te.sqlite-shm 2>/dev/null||true; chmod 644 /out/te.sqlite* 2>/dev/null||true' >/dev/null
  python3 - <<PY
import sqlite3, time
MAC="${MAC}"; START=int("${START_ID}")
c=sqlite3.connect("/tmp/te.sqlite"); c.row_factory=sqlite3.Row
dev=dict(c.execute("select trust,desired_tier,normal_streak,anomaly_streak from devices where mac=?",(MAC,)).fetchone())
rows=list(c.execute(
    "select id,state,reason,packet_count,score from windows where mac=? and id>? order by id",(MAC,START)))
print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tier", dev["desired_tier"],
      "trust", dev["trust"], "ns", dev["normal_streak"], "as", dev["anomaly_streak"],
      "new_windows", len(rows))
for r in rows[-5:]:
    print(" ", tuple(r))
PY
done
echo "=== WATCH DONE — compare SQLite/API/dashboard; do not auto-lift ==="
