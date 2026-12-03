#!/bin/bash
set -euo pipefail
FW=trustedge-lab-firewall
STAGE=/opt/trustedge-p1-stage
for IP in 172.20.0.12 172.20.0.13 172.20.0.14; do
  echo "===== RECOVER $IP ====="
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
done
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
echo ALL_DONE
