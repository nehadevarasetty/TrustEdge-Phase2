# Approval required — firewall container recreate

## Why

1. Load fixed Python modules (`pg_storage`, `phase1_compat`, `phase1_auth`, `collection`, `engine`).
2. Remount RO binds (host `phase1.html` inode was replaced; running container still serves stale static).
3. Restart Docker capture worker (`capture.running` is currently **false**).
4. Apply pool env `TRUSTEDGE_DB_POOL_SIZE=5` / `MAX_OVERFLOW=5`.

## Scope

| Item | Action |
|------|--------|
| Container | `trustedge-lab-firewall` only |
| Command | `up -d --no-deps --force-recreate firewall` |
| Overlays | `docker-compose.yml` + `physical-phase1.yml` + `mailhog.yml` |
| PostgreSQL | **Not** restarted |
| MailHog | **Not** recreated |
| Physical evaluator PID 1302 | **Not** restarted |
| Volumes | **No** `-v` / no `down` |

## Expected interruption

- Dashboard HTTP on `:5001` unavailable ~15–45 seconds.
- Docker Simulation windows pause briefly; resume after healthy.
- Physical observation continues on host evaluator (unaffected).

## Exact commands (on Pi)

```bash
cd /opt/trustedge-p1-stage/lab
docker compose -f docker-compose.yml \
  -f docker-compose.physical-phase1.yml \
  -f docker-compose.mailhog.yml \
  up -d --no-deps --force-recreate firewall
```

## Rollback

```bash
# Restore previous compose + modules from .bak-* then recreate again
cd /opt/trustedge-p1-stage/lab
cp -a docker-compose.physical-phase1.yml.bak-api-rel docker-compose.physical-phase1.yml
# Restore module backups under /opt/trustedge-phase1-dashboard/trustedge/*.bak-*
docker compose -f docker-compose.yml \
  -f docker-compose.physical-phase1.yml \
  -f docker-compose.mailhog.yml \
  up -d --no-deps --force-recreate firewall
```

## Reply to approve

> I approve recreating `trustedge-lab-firewall` with `--no-deps --force-recreate` using the three compose overlays. Do not restart PostgreSQL, MailHog, or the physical evaluator.
