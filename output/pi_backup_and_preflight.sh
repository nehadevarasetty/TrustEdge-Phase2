#!/bin/bash
set -euo pipefail
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
BACKUP_ROOT="/home/pi/trustedge-backups/recovery-${STAMP}"
mkdir -p "$BACKUP_ROOT/models" "$BACKUP_ROOT/devices"
echo "BACKUP_ROOT=$BACKUP_ROOT"
echo "$BACKUP_ROOT" > /tmp/te-backup-root.path

docker run --rm -v lab_lab-db:/data -v "$BACKUP_ROOT":/bak --entrypoint python3 trustedge-lab-firewall:local -c '
import os, sqlite3, json, hashlib
bak="/bak"
src="/data/lab.sqlite"
dst=os.path.join(bak,"lab.sqlite")
src_con=sqlite3.connect(src)
dst_con=sqlite3.connect(dst)
with dst_con:
    src_con.backup(dst_con)
src_con.close(); dst_con.close()
con=sqlite3.connect(dst)
for ip, state in con.execute("select ip, state from devices order by ip"):
    open(os.path.join(bak,"devices",ip+".json"),"w").write(json.dumps(json.loads(state), indent=2, sort_keys=True))
for ip, payload in con.execute("select ip, payload from models order by ip"):
    path=os.path.join(bak,"models",ip+".pkl")
    open(path,"wb").write(payload)
    h=hashlib.sha256(payload).hexdigest()
    open(os.path.join(bak,"models",ip+".sha256"),"w").write(h+"\n")
    print("exported", ip, "bytes", len(payload), "sha256", h)
c2=sqlite3.connect(dst)
print("integrity devices", c2.execute("select count(*) from devices").fetchone()[0])
print("integrity models", c2.execute("select count(*) from models").fetchone()[0])
print("integrity windows", c2.execute("select count(*) from windows").fetchone()[0])
print("integrity events", c2.execute("select count(*) from events").fetchone()[0])
print("backup_sqlite_sha256", hashlib.sha256(open(dst,"rb").read()).hexdigest())
open(os.path.join(bak,"ROLLBACK.txt"),"w").write(
"Rollback (containers STOPPED):\n"
"1) docker run --rm -v lab_lab-db:/data -v THIS_DIR:/bak alpine:3.20 "
"sh -c '\''cp -a /bak/lab.sqlite /data/lab.sqlite; rm -f /data/lab.sqlite-wal /data/lab.sqlite-shm'\''\n"
"2) Or restore one model from /bak/models/IP.pkl\n"
"3) docker start existing containers — do NOT down -v\n"
)
print("BACKUP_OK", bak)
'

echo "=== PREFLIGHT ==="
docker run --rm \
  -v lab_lab-db:/data:ro \
  -v /tmp/pi_preflight_recovery.py:/probe.py:ro \
  --entrypoint python3 trustedge-lab-firewall:local /probe.py
echo PREFLIGHT_EXIT=$?

python3 - <<'PY'
from pathlib import Path
p=Path("/opt/trustedge-p1-stage/trustedge/detection.py").read_text()
print("stage_has_periodic_refit", "detection_windows % 100" in p)
print("stage_has_freeze_comment", "refit on rolling traffic is disabled" in p or "Periodic Isolation" in p)
html=Path("/opt/trustedge-p1-stage/trustedge/static/phase1.html").read_text()
print("stage_liftInFlight", "_liftInFlight" in html)
print("stage_auth_session", "/auth/session" in html)
PY

ls -la "$BACKUP_ROOT"
echo "BACKUP_ROOT=$BACKUP_ROOT"
