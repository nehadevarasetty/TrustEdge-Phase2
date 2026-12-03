#!/usr/bin/env bash
# APPROVAL REQUIRED — MailHog-only recreate AFTER new docker-compose.mailhog.yml
# is installed and notify dir exists. Does NOT recreate firewall.
set -euo pipefail
cd /opt/trustedge-p1-stage/lab
mkdir -p /var/lib/trustedge/notify
# Record evaluator PID before
systemctl show trustedge-phase1-evaluator.service -p MainPID,ActiveEnterTimestamp | tee /tmp/eval-before.txt
docker compose \
  -f docker-compose.yml \
  -f docker-compose.physical-phase1.yml \
  -f docker-compose.mailhog.yml \
  config >/tmp/mh-config-proof.yml
grep -E 'MH_STORAGE|mailhog-maildir|NOTIFY_WATERMARK' /tmp/mh-config-proof.yml
docker compose \
  -f docker-compose.yml \
  -f docker-compose.physical-phase1.yml \
  -f docker-compose.mailhog.yml \
  up -d --no-deps mailhog
docker inspect trustedge-lab-mailhog --format '{{json .Mounts}}'
docker volume ls | grep mailhog || true
systemctl show trustedge-phase1-evaluator.service -p MainPID,ActiveEnterTimestamp | tee /tmp/eval-after.txt
diff /tmp/eval-before.txt /tmp/eval-after.txt && echo "EVALUATOR_PID_UNCHANGED_OK"
