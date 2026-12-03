#!/bin/bash
# Deploy densify recovery fix to Pi lab and re-apply laptop IF recovery.
set -euo pipefail

STAGE=/opt/trustedge-p1-stage
FW=trustedge-lab-firewall
LAB="$STAGE/lab"
TS=$(date -u +%Y%m%dT%H%M%SZ)
BACKUP_ROOT="/home/pi/trustedge-backups/recovery-${TS}"
PREV_BACKUP=/home/pi/trustedge-backups/recovery-20261108T132113Z

echo "=== PRECHECK ==="
docker ps --format '{{.Names}} {{.Status}}' | sort
test -d "$STAGE/trustedge"
test -f "$LAB/docker-compose.yml"
echo "prev_backup_exists=$(test -d "$PREV_BACKUP" && echo yes || echo no)"

echo "=== FRESH BACKUP $BACKUP_ROOT ==="
mkdir -p "$BACKUP_ROOT/models" "$BACKUP_ROOT/devices"
# Consistent sqlite backup via online backup API inside a helper container.
docker run --rm \
  -v lab_lab-db:/data \
  -v "$BACKUP_ROOT":/bak \
  --entrypoint python3 "$FW:local" -c '
import sqlite3, os, json, hashlib
src=sqlite3.connect("/data/lab.sqlite")
dst=sqlite3.connect("/bak/lab.sqlite")
with dst:
    src.backup(dst)
dst.close(); src.close()
con=sqlite3.connect("/bak/lab.sqlite")
for ip, state in con.execute("select ip, state from devices"):
    open(f"/bak/devices/{ip}.json","w").write(state)
    row=con.execute("select payload from models where ip=?", (ip,)).fetchone()
    if row:
        open(f"/bak/models/{ip}.pkl","wb").write(row[0])
        open(f"/bak/models/{ip}.sha256","w").write(hashlib.sha256(row[0]).hexdigest()+"\n")
print("backup_ok", os.path.getsize("/bak/lab.sqlite"))
'
sha256sum "$BACKUP_ROOT/lab.sqlite" | tee "$BACKUP_ROOT/lab.sqlite.sha256"
sha256sum "$BACKUP_ROOT/models/"*.pkl | tee "$BACKUP_ROOT/models.sha256"
cat > "$BACKUP_ROOT/ROLLBACK.txt" <<EOF
Rollback (stop firewall first):
1) docker stop $FW
2) docker run --rm -v lab_lab-db:/data -v $BACKUP_ROOT:/bak alpine:3.20 sh -c 'cp -a /bak/lab.sqlite /data/lab.sqlite; rm -f /data/lab.sqlite-wal /data/lab.sqlite-shm'
3) docker start $FW
Do NOT docker compose down -v. Preserve $PREV_BACKUP as well.
EOF
echo "$BACKUP_ROOT" > /tmp/te-backup-root.path
echo "BACKUP_ROOT=$BACKUP_ROOT"

echo "=== STAGE SOURCE FILES ==="
# Files are scp'd to stage by the operator machine before this script runs.
for f in detection.py recover_baseline_if.py; do
  test -f "$STAGE/trustedge/$f"
  cp -a "$STAGE/trustedge/$f" "$BACKUP_ROOT/staged_$f"
done

echo "=== STOP FIREWALL FOR SAFE MODEL WRITE ==="
docker stop "$FW"

echo "=== APPLY DENSIFIED LAPTOP IF RECOVERY ==="
docker run --rm \
  -v lab_lab-db:/data \
  -v "$STAGE/trustedge":/opt/trustedge/trustedge:ro \
  -e PYTHONPATH=/opt/trustedge \
  --entrypoint python3 "$FW:local" \
  -m trustedge.recover_baseline_if \
  --database /data/lab.sqlite --mode live --ip 172.20.0.10 \
  --apply --i-understand-this-mutates-models-table \
  | tee "$BACKUP_ROOT/recover_apply.txt"

echo "=== VERIFY OTHER MODELS UNCHANGED VS FRESH BACKUP ==="
docker run --rm \
  -v lab_lab-db:/data:ro \
  -v "$BACKUP_ROOT":/bak:ro \
  --entrypoint python3 "$FW:local" -c '
import hashlib, sqlite3
con=sqlite3.connect("/data/lab.sqlite")
for ip in ["172.20.0.11","172.20.0.12","172.20.0.13","172.20.0.14"]:
  live=con.execute("select payload from models where ip=?", (ip,)).fetchone()[0]
  bak=open(f"/bak/models/{ip}.pkl","rb").read()
  print(ip, "unchanged", live==bak, hashlib.sha256(live).hexdigest())
live=con.execute("select payload from models where ip=?", ("172.20.0.10",)).fetchone()[0]
print("laptop_new", hashlib.sha256(live).hexdigest(), "bytes", len(live))
import pickle
b=pickle.loads(live)
print("laptop_has_ae", "ae_model" in b, "densified", b.get("calibration",{}).get("densified"), "identity", b.get("identity"))
'

echo "=== START FIREWALL WITH NEW CODE ==="
# Ensure staged code is what the named container uses after start via docker cp + restart.
docker start "$FW"
# Wait until running
for i in $(seq 1 30); do
  if docker inspect -f '{{.State.Running}}' "$FW" 2>/dev/null | grep -q true; then
    break
  fi
  sleep 1
done
# Overlay source into the running container filesystem (image layers stay stale).
docker cp "$STAGE/trustedge/detection.py" "$FW:/opt/trustedge/trustedge/detection.py"
docker cp "$STAGE/trustedge/recover_baseline_if.py" "$FW:/opt/trustedge/trustedge/recover_baseline_if.py"
# Restart so Python re-imports modules.
docker restart "$FW"

echo "=== WAIT HEALTHY ==="
for i in $(seq 1 40); do
  st=$(docker inspect -f '{{.State.Health.Status}}' "$FW" 2>/dev/null || echo starting)
  echo "health=$st"
  if [ "$st" = healthy ]; then break; fi
  sleep 3
done

echo "=== VERIFY RUNNING CODE ==="
docker exec "$FW" python3 -c '
from pathlib import Path
import trustedge.detection as d
t=Path(d.__file__).read_text()
print("detection_file", d.__file__)
print("has_densify_fn", "densify_baseline_vectors" in t)
print("has_freeze", "refit on rolling traffic is disabled" in t)
print("no_pct100", "% 100" not in t)
print("train_if_signature_densify", "densify_volume_tail" in t)
'
echo DONE
