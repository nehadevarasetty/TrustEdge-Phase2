# Rollback Guide
Restore from `/tmp/te-backup-20261123T1048/` on Pi into `/opt/trustedge-phase1-dashboard/trustedge/`, then:
`docker compose -f docker-compose.yml -f docker-compose.physical-phase1.yml -f docker-compose.mailhog.yml up -d --no-deps --force-recreate firewall`
Never `down -v`. Never restart evaluator only to clear degraded.
