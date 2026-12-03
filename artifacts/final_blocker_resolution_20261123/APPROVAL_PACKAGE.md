# TRUSTEDGE — Live activation APPROVAL PACKAGE (STOP before recreate)

**Status:** Source merged into main workspace `trustedge-phase2-integration` (branch `phase-a-software-release`, **uncommitted**).  
**Do not apply on Pi until operator explicitly approves.** No evaluator restart, no enforcement, no DB wipe, no volume delete, no commit/push by this lead pass.

**When:** 2026-11-23 (lead merge)  
**Consolidates:** Agent2 MailHog persistence package + dashboard static sync required for Agents 1+3.

---

## A. Dashboard file sync (required before / with firewall recreate)

Static + notify modules must land under `/opt/trustedge-phase1-dashboard/` so the firewall bind-mounts and the phase1 static server serve the merged UI.

| Local (main workspace) | Deploy target | SHA-256 |
|------------------------|---------------|---------|
| `trustedge/static/phase1.html` | `/opt/trustedge-phase1-dashboard/trustedge/static/phase1.html` | `c56aadc10b9d94859ec0a8688b71b361e318036193e8b27ebea7d3bed5386168` |
| `trustedge/static/trust_timeline.js` | `/opt/trustedge-phase1-dashboard/trustedge/static/trust_timeline.js` | `7ee4225e4243740a52dd8d576ccd048f97b8f30bd69ab4cc06417eb7d83c96d3` |
| `trustedge/physical_notify_watch.py` | `/opt/trustedge-phase1-dashboard/trustedge/physical_notify_watch.py` | `30946d22b80ecea618164e8c3dfd32fc5ef64eed0c793be4a5f32cae6cfe4ea4` |

Also sync compose overlay into stage tree:

| Local | Deploy target | SHA-256 |
|-------|---------------|---------|
| `lab/docker-compose.mailhog.yml` | `/opt/trustedge-p1-stage/lab/docker-compose.mailhog.yml` | `dcf50b4bd91d4ed0b34104826a1fe14b2ed4c4db7ec41666058ac837f98c0150` |

Suggested (after approval only):

```bash
# Backup then sync dashboard static + notify
sudo mkdir -p /opt/trustedge-phase1-dashboard/trustedge/static
sudo cp -a /opt/trustedge-phase1-dashboard/trustedge/static/phase1.html \
  /opt/trustedge-phase1-dashboard/trustedge/static/phase1.html.bak-$(date -u +%Y%m%dT%H%M%SZ)
sudo cp -a /opt/trustedge-phase1-dashboard/trustedge/static/trust_timeline.js \
  /opt/trustedge-phase1-dashboard/trustedge/static/trust_timeline.js.bak-$(date -u +%Y%m%dT%H%M%SZ) 2>/dev/null || true
sudo cp -a /opt/trustedge-phase1-dashboard/trustedge/physical_notify_watch.py \
  /opt/trustedge-phase1-dashboard/trustedge/physical_notify_watch.py.bak-$(date -u +%Y%m%dT%H%M%SZ) 2>/dev/null || true

# Copy from the machine that holds the merged workspace (scp/rsync as usual)
# phase1.html, trust_timeline.js, physical_notify_watch.py → paths above

shasum -a 256 /opt/trustedge-phase1-dashboard/trustedge/static/phase1.html \
  /opt/trustedge-phase1-dashboard/trustedge/static/trust_timeline.js \
  /opt/trustedge-phase1-dashboard/trustedge/physical_notify_watch.py
```

UI-only static sync does **not** require container recreate; MailHog persistence + notify mounts **do**.

---

## B. Exact unit diff (`/etc/systemd/system/trustedge-lab.service`)

### Current (defect)

```ini
WorkingDirectory=/opt/trustedge-p1-stage/lab
ExecStart=... docker compose -f docker-compose.yml -f docker-compose.physical-phase1.yml up -d
# ExecStop similarly omits mailhog overlay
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

Repo example: `deployment/raspberry-pi/trustedge-lab.service.example`  
SHA-256: `cddda13a5daf362d5e7e6c854c3272f8ae622ca4db9fc75c7d9196499773e669`

### Backup (mandatory before edit)

```bash
sudo cp -a /etc/systemd/system/trustedge-lab.service \
  /etc/systemd/system/trustedge-lab.service.bak-$(date -u +%Y%m%dT%H%M%SZ)
sudo cp -a /etc/systemd/system/trustedge-lab.service \
  /home/pi/trustedge-backups/trustedge-lab.service.pre-mailhog-$(date -u +%Y%m%dT%H%M%SZ)
```

After unit replace: `sudo systemctl daemon-reload` — prefer scoped compose recreate below; avoid full `systemctl restart trustedge-lab` unless explicitly requested.

---

## C. Host prep (watermark dir)

```bash
sudo mkdir -p /var/lib/trustedge/notify
sudo chown root:root /var/lib/trustedge/notify
sudo chmod 755 /var/lib/trustedge/notify
# Do NOT seed watermark with max_window_id=0 (would flood).
# Absence → first poll primes to current max and sends 0 historical mails.
```

Path after activation: `/var/lib/trustedge/notify/physical-notify-watermark.json`  
(Old path `/var/lib/trustedge/physical-notify-watermark.json` is obsolete.)

---

## D. Exact recreate scope (MailHog + firewall ONLY)

| Target | Recreate? | Why |
|--------|-----------|-----|
| **MailHog** | **Yes** | Enable maildir env + named volume `mailhog-maildir` |
| **firewall** | **Yes** | SMTP env + notify module mounts + watermark bind |
| **evaluator** | **No** | Untouched — PID must remain unchanged |
| postgres / devices / other lab services | **No** | Out of scope |
| Physical SQLite / PG data | **No wipe** | Untouched |
| `mailhog-maildir` volume | **Never delete** | First create empty OK; later recreates keep mail |

### Preferred activation (after approval)

```bash
cd /opt/trustedge-p1-stage/lab

# 1) MailHog only
docker compose \
  -f docker-compose.yml \
  -f docker-compose.physical-phase1.yml \
  -f docker-compose.mailhog.yml \
  up -d --no-deps mailhog

# 2) Firewall only (brief API blip)
docker compose \
  -f docker-compose.yml \
  -f docker-compose.physical-phase1.yml \
  -f docker-compose.mailhog.yml \
  up -d --no-deps --force-recreate firewall
```

**Forbidden:** `docker compose down -v`, `docker volume rm mailhog-maildir` (or any lab volume), evaluator unit restart, `TRUSTEDGE_LIVE` / enforcement toggles, quarantine mutations.

---

## E. Evaluator safety reminders (must hold before/after)

- Evaluator **PID unchanged** across this activation (do not restart evaluator unit or recreate evaluator container).
- `TRUSTEDGE_LIVE` **absent** / not enabling live apply.
- Quarantine **empty** / unchanged by this workstream.
- Enforcement remains plan-only.

---

## F. Post-activation checks

```bash
# MailHog persistence
docker inspect trustedge-lab-mailhog --format '{{json .Config.Env}}' | tr ',' '\n' | grep MH_
docker volume ls | grep mailhog-maildir
curl -s http://127.0.0.1:8025/api/v2/messages | head -c 200; echo

# Firewall notify + SMTP
docker exec trustedge-lab-firewall printenv | grep TRUSTEDGE_SMTP
docker exec trustedge-lab-firewall ls -l /opt/trustedge/trustedge/physical_notify_watch.py
ls -la /var/lib/trustedge/notify/ || true

# Ports
ss -lntp | grep 1025 || echo 'OK: 1025 not on host'
ss -lntp | grep 8025

# Evaluator untouched
# (record PID before/after — must match)

# Dashboard UI (browser)
# 1) Anomaly Events: mode switch Docker↔Physical must not stick on Loading…
# 2) Trust Timeline: cold first paint must fill wrap (not 300×150 blank)
```

Controlled SMTP probe (optional): one message firewall→mailhog:1025; confirm inbox increments and survives MailHog `--force-recreate --no-deps`.

---

## G. What still needs live approval

1. Sync dashboard files (§A) + stage `docker-compose.mailhog.yml`.
2. Edit systemd unit to include mailhog overlay (§B) + daemon-reload.
3. Host watermark dir (§C).
4. Scoped recreate: **MailHog + firewall only** (§D).
5. Browser proof: Anomaly Events lifecycle + Timeline first paint.
6. MailHog persistence proof: inbox survives recreate.

**Lead STOP:** no live recreate performed in this pass.

---

## H. References

- Agent2 package: `artifacts/mailhog_persistence_activation/` (copied under this dir as `agent2_mailhog/`)
- Agent3 merge notes: `artifacts/AGENT3_PHASE1_MERGE.md`
- Full SHA inventory: `artifacts/final_blocker_resolution_20261123/SHA256SUMS.txt`
- Resolution report: `artifacts/final_blocker_resolution_20261123/RELEASE_BLOCKER_RESOLUTION.md`
