#!/usr/bin/env bash
# Read-only Pi observer for physical scan experiment.
# No LIVE/nft/marker changes. No DB writes.
set -euo pipefail
MAC='84:2a:fd:92:ae:91'
echo "=== SAFETY ==="
systemctl show trustedge-phase1-evaluator -p Environment --no-pager | tr ' ' '\n' | grep LIVE || true
test ! -f /var/lib/trustedge/physical-enforcement.live && echo MARKER_ABSENT || echo MARKER_PRESENT
docker run --rm --privileged --pid host --network host \
  -v /usr/sbin/nft:/usr/sbin/nft:ro -v /lib:/lib:ro -v /usr/lib:/usr/lib:ro \
  alpine:3.20 /usr/sbin/nft -j list set inet trustedge quarantine_mac 2>/dev/null |
  python3 -c "import json,sys;d=json.load(sys.stdin);e=[];
[e.extend((i.get('set') or {}).get('elem') or []) for i in d.get('nftables') or []];
print('quarantine_elems', len(e)); raise SystemExit(1 if e else 0)" || {
  echo "ABORT: quarantine_mac not empty"; exit 2
}
echo "=== DEVICE / WINDOWS / HISTORY ==="
docker run --rm -v /var/lib/trustedge:/data:ro python:3.11-slim python - <<'PY'
import sqlite3, json
MAC='84:2a:fd:92:ae:91'
st=json.load(open('/data/physical-phase1-state.json'))
for d in st.get('devices') or []:
    if str(d.get('mac','')).lower()==MAC:
        print('STATE', {k:d.get(k) for k in (
            'mac','last_seen_ip','desired_tier','trust','anomaly_streak','normal_streak',
            'last_window_reason','last_score','enforcement_available','enforcement_status')})
con=sqlite3.connect('file:/data/physical-phase1.sqlite?mode=ro', uri=True)
con.row_factory=sqlite3.Row
print('SQL', dict(con.execute(
    "select mac,last_ip,trust,desired_tier,anomaly_streak,normal_streak,last_window_reason,enforcement_available from devices where mac=?",
    (MAC,)).fetchone() or {}))
print('WINDOWS')
for r in con.execute(
    "select id,window_start,window_end,state,reason,packet_count,score from windows where mac=? order by id desc limit 10",
    (MAC,)):
    print(dict(r))
print('TRUST_HISTORY')
for r in con.execute(
    "select id,ts,trust,tier,anomaly_score,reason,source from trust_history where mac=? order by id desc limit 10",
    (MAC,)):
    print(dict(r))
PY
