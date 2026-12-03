#!/usr/bin/env bash
# STOP — DO NOT RUN without EXPLICIT user approval in chat.
# Recreates firewall only (SMTP + notify mounts). Brief API blip expected.
echo "REFUSING: firewall recreate requires explicit approval." >&2
echo "When approved, operator should run:" >&2
cat >&2 <<'EOF'
cd /opt/trustedge-p1-stage/lab
systemctl show trustedge-phase1-evaluator.service -p MainPID,ActiveEnterTimestamp
docker compose \
  -f docker-compose.yml \
  -f docker-compose.physical-phase1.yml \
  -f docker-compose.mailhog.yml \
  up -d --no-deps --force-recreate firewall
docker exec trustedge-lab-firewall printenv | grep -E 'SMTP|NOTIFY_WATERMARK'
ls -la /var/lib/trustedge/notify/
systemctl show trustedge-phase1-evaluator.service -p MainPID,ActiveEnterTimestamp
EOF
exit 99
