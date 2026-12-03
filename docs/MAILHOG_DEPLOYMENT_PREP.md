# MailHog lab notification — deployment prep (source ready; live activation needs approval)

## What changed (source)

| Path | Role |
|------|------|
| `trustedge/notifications.py` | Env-based SMTP client, dedupe, observation-context labels |
| `trustedge/physical_notify_watch.py` | Polls physical state/events; host-persisted anomaly watermark |
| `trustedge/storage.py` / `trustedge/db/pg_storage.py` | Hook `event()` → `notify_event` (never raises) |
| `trustedge/__main__.py` | Starts physical mail watcher daemon thread |
| `lab/docker-compose.mailhog.yml` | Overlay: MailHog maildir volume + firewall SMTP env/mounts |
| `deployment/raspberry-pi/trustedge-lab.service.example` | Unit always includes `-f docker-compose.mailhog.yml` |
| `deploy/trustedge-lab.service.example` | Same unit example under `deploy/` |
| `tests/test_notifications_mail.py` | Isolated SMTP delivery / dedupe / disable tests |

## Network & ports

| Service | Network | Address | Host publish |
|---------|---------|---------|--------------|
| MailHog SMTP | Compose `db` (internal) | `mailhog:1025` / `172.22.0.25:1025` | **none** |
| MailHog UI | `db` + `mailui` | container `:8025` | `127.0.0.1:8025` only |
| Firewall | already on `lan`+`wan`+`db` | reaches MailHog via `db` | unchanged |

Image (keep digest): `rijoanul/mailhog@sha256:515a967524d07f7d07e0816f65ff7417935686f7fda3ad5ca7de5dfeb0db2135`

### Persistence backend

Upstream MailHog v1.0.1 supports `MH_STORAGE=maildir` + `MH_MAILDIR_PATH` ([CONFIG.md](https://github.com/mailhog/MailHog/blob/master/docs/CONFIG.md)).

| Setting | Value |
|---------|-------|
| `MH_STORAGE` | `maildir` |
| `MH_MAILDIR_PATH` | `/maildir` |
| Volume | named `mailhog-maildir` → `/maildir` |
| User | `0:0` (lab-only; named volumes are root-owned) |

**Do not** `docker volume rm` / `compose down -v` the `mailhog-maildir` volume.

## Firewall env (overlay)

- `TRUSTEDGE_SMTP_HOST=mailhog`
- `TRUSTEDGE_SMTP_PORT=1025`
- `TRUSTEDGE_SMTP_FROM=trustedge@lab.local`
- `TRUSTEDGE_SMTP_TO=operator@lab.local`
- `TRUSTEDGE_MAIL_ENABLED=1`
- `TRUSTEDGE_PHYSICAL_NOTIFY_WATERMARK=/var/lib/trustedge/notify/physical-notify-watermark.json`
- Absent `TRUSTEDGE_SMTP_HOST` → mail disabled (safe no-op)
- SMTP failures are swallowed; capture / evaluator paths never block

## Watermark (no historical email flood)

| Item | Value |
|------|-------|
| Host directory | `/var/lib/trustedge/notify/` (create before activate; writable by container) |
| Host file | `/var/lib/trustedge/notify/physical-notify-watermark.json` |
| Container path | same (directory bind-mount) |
| Priming | First start with no file → set watermark to current max window id, send **0** historical mails |

```bash
sudo mkdir -p /var/lib/trustedge/notify
sudo chmod 755 /var/lib/trustedge/notify
# Container runs as root for lab firewall; ensure the dir is writable:
sudo chown root:root /var/lib/trustedge/notify
```

## Notify triggers (not per-packet / not poll spam)

- `tier_changed`, `enforcement_failed`, `detection_failed`, `attack_simulation_started` via storage `event()`
- `evaluator_health` (transition into degraded/unavailable) via physical state watcher
- `physical_tier_transition` when MAC `desired_tier` changes in state JSON
- Physical anomalies above persisted watermark only
- 5-minute dedupe key on action+identity+tiers+reason

## Systemd (always include MailHog overlay)

Live unit today (defect): only `docker-compose.yml` + `docker-compose.physical-phase1.yml`.

Required `ExecStart` / `ExecStop` compose files:

```text
-f docker-compose.yml -f docker-compose.physical-phase1.yml -f docker-compose.mailhog.yml
```

WorkingDirectory: `/opt/trustedge-p1-stage/lab`

See `deployment/raspberry-pi/trustedge-lab.service.example`.

## Local compose validation (safe)

```bash
cd lab
docker compose \
  -f docker-compose.yml \
  -f docker-compose.physical-phase1.yml \
  -f docker-compose.mailhog.yml \
  config >/tmp/trustedge-mailhog-merged.yml
# Confirm mailhog env/volume and firewall SMTP + notify mounts:
grep -E 'MH_STORAGE|MH_MAILDIR|mailhog-maildir|TRUSTEDGE_SMTP|physical_notify|notify/physical' /tmp/trustedge-mailhog-merged.yml
```

## Expected impact of approved deploy

1. Ensure dashboard tree has notify modules; create `/var/lib/trustedge/notify`.
2. Update live unit (with backup) to include mailhog overlay; `daemon-reload`.
3. Recreate **MailHog** (new volume empty → inbox starts empty once; later recreates keep maildir).
4. Recreate **firewall only** so SMTP env + code mounts load (brief API blip).
5. Lab device containers stay up; physical SQLite untouched; no LIVE/enforcement changes.

## Not done until approved

- Editing live `/etc/systemd/system/trustedge-lab.service`
- Recreating Pi MailHog / firewall containers
- External SMTP
