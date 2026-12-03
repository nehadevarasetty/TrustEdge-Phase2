#!/bin/bash
set -euo pipefail
FW=trustedge-lab-firewall
STAGE=/opt/trustedge-p1-stage
BACKUP=$(cat /tmp/te-backup-root.path)

echo "=== VERIFY MODELS (firewall may be stopped) ==="
docker run --rm -v lab_lab-db:/data -v "$BACKUP":/bak --entrypoint python3 "$FW:local" -c '
import hashlib, pickle, sqlite3
con=sqlite3.connect("/data/lab.sqlite")
for ip in ["172.20.0.11","172.20.0.12","172.20.0.13","172.20.0.14"]:
  live=con.execute("select payload from models where ip=?", (ip,)).fetchone()[0]
  bak=open(f"/bak/models/{ip}.pkl","rb").read()
  print(ip, "unchanged", live==bak, hashlib.sha256(live).hexdigest())
live=con.execute("select payload from models where ip=?", ("172.20.0.10",)).fetchone()[0]
b=pickle.loads(live)
print("laptop_new", hashlib.sha256(live).hexdigest(), "bytes", len(live))
print("has_ae", "ae_model" in b, "densified", b.get("calibration",{}).get("densified"), "identity", b.get("identity"))
'

echo "=== START / OVERLAY / RESTART ==="
docker start "$FW" || true
sleep 4
docker cp "$STAGE/trustedge/detection.py" "$FW:/opt/trustedge/trustedge/detection.py"
docker cp "$STAGE/trustedge/recover_baseline_if.py" "$FW:/opt/trustedge/trustedge/recover_baseline_if.py"
docker restart "$FW"
for i in $(seq 1 40); do
  st=$(docker inspect -f '{{.State.Health.Status}}' "$FW" 2>/dev/null || echo starting)
  echo "health=$st"
  if [ "$st" = healthy ]; then break; fi
  sleep 3
done

echo "=== RUNNING CODE ==="
docker exec "$FW" python3 -c '
from pathlib import Path
import trustedge.detection as d
t=Path(d.__file__).read_text()
print("detection_file", d.__file__)
print("has_densify_fn", "densify_baseline_vectors" in t)
print("has_freeze", "refit on rolling traffic is disabled" in t)
print("no_pct100", "% 100" not in t)
print("train_if_densify_param", "densify_volume_tail" in t)
'
docker ps --format '{{.Names}} {{.Status}}' | sort
echo DONE
