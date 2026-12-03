#!/bin/bash
# Recover one device IF with densify; preserve others. Usage: ip
set -euo pipefail
IP=${1:?ip}
FW=trustedge-lab-firewall
STAGE=/opt/trustedge-p1-stage
BACKUP=$(cat /tmp/te-backup-root.path)

echo "=== Overlay latest detection/recover into stage already done by scp ==="
docker stop "$FW"
docker run --rm \
  -v lab_lab-db:/data \
  -v "$STAGE/trustedge":/opt/trustedge/trustedge:ro \
  -e PYTHONPATH=/opt/trustedge \
  --entrypoint python3 "$FW:local" \
  -m trustedge.recover_baseline_if \
  --database /data/lab.sqlite --mode live --ip "$IP" \
  --apply --i-understand-this-mutates-models-table \
  | tee "/tmp/recover_${IP}.txt"

docker run --rm -v lab_lab-db:/data:ro -v "$BACKUP":/bak:ro --entrypoint python3 "$FW:local" -c "
import hashlib, pickle, sqlite3
con=sqlite3.connect('/data/lab.sqlite')
keep=['172.20.0.10','172.20.0.11','172.20.0.12','172.20.0.13','172.20.0.14']
keep.remove('$IP')
for ip in keep:
  # compare to post-laptop-backup where possible; laptop may differ intentionally
  live=con.execute('select payload from models where ip=?', (ip,)).fetchone()[0]
  print(ip, 'sha', hashlib.sha256(live).hexdigest()[:16], 'bytes', len(live))
live=con.execute('select payload from models where ip=?', ('$IP',)).fetchone()[0]
b=pickle.loads(live)
print('target', '$IP', hashlib.sha256(live).hexdigest(), 'densified', b.get('calibration',{}).get('densified'), 'has_ae', 'ae_model' in b, 'identity', b.get('identity'))
"

docker start "$FW"
sleep 4
docker cp "$STAGE/trustedge/detection.py" "$FW:/opt/trustedge/trustedge/detection.py"
docker cp "$STAGE/trustedge/recover_baseline_if.py" "$FW:/opt/trustedge/trustedge/recover_baseline_if.py"
docker restart "$FW"
for i in $(seq 1 40); do
  st=$(docker inspect -f '{{.State.Health.Status}}' "$FW" 2>/dev/null || echo starting)
  echo health=$st
  [ "$st" = healthy ] && break
  sleep 3
done
echo DONE "$IP"
