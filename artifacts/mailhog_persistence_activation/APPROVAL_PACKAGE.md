# MailHog persistence + notify wiring — LIVE ACTIVATION APPROVAL PACKAGE

**Status:** Source/config ready in worktree `trustedge-agent2-mailhog-persistence` (branch `agent2-mailhog-persistence`).  
**Do not apply on Pi until lead approves.** No evaluator restart, no enforcement, no DB wipe, no volume delete.

---

## 1. Exact unit diff (`/etc/systemd/system/trustedge-lab.service`)

### Current (defect)

```ini
WorkingDirectory=/opt/trustedge-p1-stage/lab
ExecStart=... docker compose -f docker-compose.yml -f docker-compose.physical-phase1.yml up -d
# ExecStop similarly omits mailhog overlay (if present)
```

### Required

```diff
 WorkingDirectory=/opt/trustedge-p1-stage/lab
-ExecStart=/usr/bin/docker compose -f docker-compose.yml -f docker-compose.physical-phase1.yml up -d
-ExecStop=/usr/bin/docker compose -f docker-compose.yml -f docker-compose.physical-phase1.yml stop
+ExecStart=/usr/bin/docker compose \
+  -f docker-compose.yml \
+  -f docker-compose.physical-phase1.yml \
+  -f docker-compose.mailhog.yml \
+  up -d
+ExecStop=/usr/bin/docker compose \
+  -f docker-compose.yml \
+  -f docker-compose.physical-phase1.yml \
+  -f docker-compose.mailhog.yml \
+  stop
```

Repo example (copy source): `deployment/raspberry-pi/trustedge-lab.service.example`

### Backup (mandatory before edit)

```bash
sudo cp -a /etc/systemd/system/trustedge-lab.service \
  /etc/systemd/system/trustedge-lab.service.bak-$(date -u +%Y%m%dT%H%M%SZ)
sudo cp -a /etc/systemd/system/trustedge-lab.service \
  /home/pi/trustedge-backups/trustedge-lab.service.pre-mailhog-$(date -u +%Y%m%dT%H%M%SZ)
```

After unit file replace:

```bash
sudo systemctl daemon-reload
# Prefer scoped compose recreate below — avoid full `systemctl restart trustedge-lab`
# unless lead explicitly wants a full stack reconcile.
```

---

## 2. Host prep (watermark dir)

```bash
sudo mkdir -p /var/lib/trustedge/notify
sudo chown root:root /var/lib/trustedge/notify
sudo chmod 755 /var/lib/trustedge/notify
# Do NOT seed a watermark with max_window_id=0 (would flood).
# Absence → first poll primes to current max and sends 0 historical mails.
```

Ensure dashboard bind-mount sources exist:

```bash
ls -l /opt/trustedge-phase1-dashboard/trustedge/{notifications.py,physical_notify_watch.py,__main__.py,storage.py}
ls -l /opt/trustedge-phase1-dashboard/trustedge/db/pg_storage.py
# Deploy updated physical_notify_watch.py (new default watermark path) into that tree before firewall recreate.
```

Sync compose overlay into stage tree:

```bash
sudo cp -a /opt/trustedge-p1-stage/lab/docker-compose.mailhog.yml \
  /opt/trustedge-p1-stage/lab/docker-compose.mailhog.yml.bak-$(date -u +%Y%m%dT%H%M%SZ)
# install worktree lab/docker-compose.mailhog.yml → /opt/trustedge-p1-stage/lab/
```

---

## 3. Compose validation (on Pi, no recreate)

```bash
cd /opt/trustedge-p1-stage/lab
docker compose \
  -f docker-compose.yml \
  -f docker-compose.physical-phase1.yml \
  -f docker-compose.mailhog.yml \
  config >/tmp/trustedge-mailhog-merged.yml

grep -E 'MH_STORAGE|MH_MAILDIR_PATH|mailhog-maildir|TRUSTEDGE_SMTP_HOST|physical_notify_watch|notify/physical-notify' \
  /tmp/trustedge-mailhog-merged.yml

# Expect: MH_STORAGE=maildir, volume mailhog-maildir, SMTP env, notify mounts, watermark path
```

---

## 4. Required recreation scope

| Target | Recreate? | Why |
|--------|-----------|-----|
| **MailHog** | **Yes** | Enable maildir env + named volume |
| **firewall** | **Yes** | SMTP env + notify module mounts + watermark bind |
| postgres / devices / evaluator | **No** | Out of scope |
| Physical SQLite / PG data | **No wipe** | Untouched |
| `mailhog-maildir` volume | **Never delete** | First create is empty (inbox starts empty once) |

### Preferred activation commands (after approval)

```bash
cd /opt/trustedge-p1-stage/lab

# 1) MailHog only — creates volume if missing; does not destroy existing volumes
docker compose \
  -f docker-compose.yml \
  -f docker-compose.physical-phase1.yml \
  -f docker-compose.mailhog.yml \
  up -d --no-deps mailhog

# 2) Firewall only — loads SMTP + mounts (brief API blip)
docker compose \
  -f docker-compose.yml \
  -f docker-compose.physical-phase1.yml \
  -f docker-compose.mailhog.yml \
  up -d --no-deps --force-recreate firewall
```

**Forbidden:** `docker compose down -v`, `docker volume rm mailhog-maildir` (or any lab volume), evaluator unit restart, LIVE/enforcement toggles.

---

## 5. Post-activation checks

```bash
docker inspect trustedge-lab-mailhog --format '{{json .Config.Env}}' | tr ',' '\n' | grep MH_
docker volume ls | grep mailhog-maildir
curl -s http://127.0.0.1:8025/api/v2/messages | head -c 200; echo
docker exec trustedge-lab-firewall printenv | grep TRUSTEDGE_SMTP
docker exec trustedge-lab-firewall ls -l /opt/trustedge/trustedge/notifications.py /opt/trustedge/trustedge/physical_notify_watch.py
docker exec trustedge-lab-firewall ls -la /var/lib/trustedge/notify/ || true
# After watcher primes: host file should appear
ls -la /var/lib/trustedge/notify/physical-notify-watermark.json
# SMTP still internal
ss -lntp | grep 1025 || echo 'OK: 1025 not on host'
ss -lntp | grep 8025
```

Controlled SMTP probe (optional, after approval): send one message firewall→mailhog:1025; confirm inbox total increments and survives `docker compose ... up -d --force-recreate --no-deps mailhog`.

---

## 6. Remaining risks

1. **First MailHog recreate with new volume** — current in-memory inbox (if any) is not migrated; expected empty once. Later recreates keep maildir.
2. **Dashboard tree must receive updated `physical_notify_watch.py`** before firewall recreate, or mount still points at old default path (compose env override still wins if overlay applied).
3. **Full `systemctl restart trustedge-lab`** recreates/reconciles the whole stack — prefer scoped `--no-deps` recreates.
4. **Named volume permissions** — mitigated with MailHog `user: "0:0"` in overlay; do not drop to uid 1000 without chown of volume.
5. **Watermark host path changed** to `notify/` subdirectory (directory bind for atomic replace). Operators looking for `/var/lib/trustedge/physical-notify-watermark.json` (old) will not find it — use `/var/lib/trustedge/notify/physical-notify-watermark.json`.
