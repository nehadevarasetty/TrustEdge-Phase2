# TrustEdge — Release Readiness & Rollback (Pre-Pi Dashboard Deploy)

**Audit date (UTC):** 2026-11-11  
**Branch:** `phase-a-software-release`  
**HEAD:** `05b6b41fc5e8dc0904bdcdbf83a062249c89018f`  
**Scope:** Controlled application (dashboard + audit-redaction) packaging and Pi deploy to the existing lab stack.  
**Not in scope:** Physical IoT commissioning, database restore over PostgreSQL, GitHub publish.

Updated after the 2026-11-11 controlled Pi deployment (see §Deployment executed).

---

## 1. What to back up before any application deploy

On the Pi (operator-run; not performed by this audit):

1. **Application tree snapshot** (preserve previous runnable tree):
   - `sudo cp -a /opt/trustedge-p1-stage /opt/trustedge-p1-stage.prev-$(date -u +%Y%m%dT%H%M%SZ)`
   - Or, if using the native `/opt/trustedge` layout: `sudo cp -a /opt/trustedge /opt/trustedge.prev` (see `deployment/raspberry-pi/scripts/rollback.sh`).
2. **Firewall image tag** (if Docker lab image will be rebuilt):
   - `docker tag trustedge-lab-firewall:local trustedge-lab-firewall:pre-dashboard-$(date -u +%Y%m%dT%H%M%SZ)`
3. **Compose / env file copies** (names only — never commit values):
   - Copy `lab/docker-compose.yml`, overlays, and `lab/.env` into the same dated backup directory with mode `0600` on env files.
4. **Confirm existing cutover backup remains untouched** (do not delete, move, or overwrite):
   - Path: `/home/pi/trustedge-backups/pg-cutover-20261111T074433Z/lab.sqlite`
   - Documented SHA-256: `5512d9d585eb085b7e39d361cc7c61dd092db44d1866024f3311af9d2b1e9731`
   - This audit did **not** re-hash the file on the Pi.

Also retain any host network / nft backups already created under `/home/pi/trustedge-backups/` and Stage-2 host backups referenced by `deployment/raspberry-pi/scripts/backup_host_network.sh`.

---

## 2. Application rollback (restore previous app version)

**Goal:** Restore prior application code/image without touching PostgreSQL data.

### Lab Compose path (`/opt/trustedge-p1-stage`)

1. Stop only the firewall/gateway container (do **not** run `docker compose down -v`):
   - Prefer `docker compose stop firewall` or recreate from the previous image tag.
2. Restore the previous tree:
   - `sudo rm -rf /opt/trustedge-p1-stage.bak` (only if a disposable bak exists)
   - `sudo mv /opt/trustedge-p1-stage /opt/trustedge-p1-stage.bak-failed`
   - `sudo mv /opt/trustedge-p1-stage.prev-<timestamp> /opt/trustedge-p1-stage`
3. Re-tag / run previous firewall image if a new image was built:
   - `docker tag trustedge-lab-firewall:pre-dashboard-<timestamp> trustedge-lab-firewall:local`
   - `cd lab && docker compose up -d --no-deps --force-recreate firewall`
4. Do **not** recreate Postgres with volume wipe. Do **not** re-run SQLite→PG migration unless a separate DB incident procedure is approved.

### Native systemd path (`/opt/trustedge`)

Use `deployment/raspberry-pi/scripts/rollback.sh /opt/trustedge.prev` as documented:

- Stops `trustedge.service`
- Swaps trees
- Restarts service
- Leaves host nft / Docker volumes alone

---

## 3. Verify PostgreSQL service and data remain intact

After application rollback or dashboard deploy:

1. Confirm Postgres container is healthy (`docker inspect` health = `healthy`).
2. Confirm Postgres has **no published host ports** (private `db` network only).
3. Authenticated admin overview / diagnostics should report `database.backend == postgresql` and expected device counts (previously 5 in cutover evidence).
4. Public `GET /p1/status` must **not** expose database credentials or connection URLs.
5. Confirm Docker volume for Postgres still exists; **never** `docker compose down -v`, **never** `docker volume rm` for the PG volume.

**Do not** restore `/home/pi/trustedge-backups/pg-cutover-20261111T074433Z/lab.sqlite` on top of the live PostgreSQL database as an “app rollback.” That SQLite file is a **cutover safety copy**, not a substitute for PG rollback.

---

## 4. Verify firewall and dashboard health after rollback

1. Firewall container healthy; `GET /p1/status` → ready / API reachable.
2. Dashboard HTML loads (`/phase1`); static `/trust_timeline.js` and `/vendor/chart.umd.min.js` return 200 if those assets were part of the rolled-back tree.
3. Login + `GET /p1/devices` authorized; unauthenticated devices → 401.
4. Spot-check nft ownership remains `inet trustedge` (no full ruleset flush).
5. Tailscale / host inet filter for admin access remains as commissioned; do not open 8080 on LAN eth0 as a “fix.”

---

## 5. What must never be deleted

| Asset | Why |
|-------|-----|
| Docker PostgreSQL volume | Live durable state after cutover |
| `/home/pi/trustedge-backups/pg-cutover-20261111T074433Z/` including `lab.sqlite` | Immutable cutover evidence + recovery input |
| Prior Stage-2 / durable-image network backups | Host nft / routing recovery |
| Tagged `trustedge-lab-firewall:pre-*` images | App rollback without rebuild |
| `lab/.env` on Pi (values) | Runtime secrets — never copy into git or release tarballs |

Forbidden operations during this deploy window: `docker compose down -v`, volume prune of PG data, force-push, or wholesale `nft flush ruleset`.

---

## 6. Application rollback vs database rollback

| | Application rollback | Database rollback |
|--|----------------------|-------------------|
| **Restores** | Python/JS/HTML/image bits | PostgreSQL contents |
| **Typical action** | Swap `/opt/...` tree or previous image tag | Point-in-time PG restore / dump restore (separate procedure) |
| **Affects ML models / windows / users in PG?** | No | Yes |
| **Uses SQLite cutover file?** | No | Only as last-resort migration source under an approved DB incident plan |
| **This readiness package** | In scope | **Out of scope — do not perform** |

If only the dashboard/redaction files are wrong, prefer file- or image-level application rollback. Leave Postgres running.

---

## 7. Packaging exclusions (never ship)

Do **not** include in any deploy archive:

- `lab/.env`, `lab/.env.token`, `/etc/trustedge.env` values
- `.venv/`
- Local SQLite demos under `/tmp/` or developer `*.sqlite`
- `output/pi_*`, acceptance screenshots, Chrome profile dirs
- Private keys, JWT material, Tailscale auth keys
- Browser canary passwords used only in unit tests

---

## 8. Related existing docs

- `deployment/raspberry-pi/README.md` — install sketch, ports, ARM64 target
- `deployment/raspberry-pi/COMMISSIONING.md` — physical steps (still pending)
- `deployment/raspberry-pi/scripts/rollback.sh` — native tree swap
- `docs/PHASE_A_SOFTWARE_RELEASE.md` — frozen ML hashes + Phase A limits
- `docs/RELEASE_MANIFEST.md` — this audit’s release inventory and verdict

---

## 9. Physical commissioning limitation

Software cold-start / PG cutover checks on the Pi were previously completed by the operator. **Physical IoT commissioning (DHCP/dnsmasq on eth1, real-device quarantine on copper, end-to-end isolation) remains pending** and is **not** claimed by this document.

---

## Deployment executed (2026-11-11)

Controlled dashboard/security delta **was deployed** to `/opt/trustedge-p1-stage` (firewall image rebuild + recreate only).

- Backup: `/home/pi/trustedge-backups/dashboard-deploy-20261111T103657Z`
- Previous image tag: `trustedge-lab-firewall:pre-dashboard-20261111T103657Z` (`sha256:72246fc0…038301`)
- New image: `sha256:c921708a…f298e3`
- Rollback **not** required
- Full host reboot **not** completed this session (polkit/sudo interactive auth). Operator should run an authorized reboot later and re-check `/phase1`, `/trust_timeline.js`, `/p1/status`, and PG counts.

### Application rollback (this deploy)

```sh
# On Pi — restore previous firewall image without touching PG volume
cd /opt/trustedge-p1-stage/lab
docker tag trustedge-lab-firewall:pre-dashboard-20261111T103657Z trustedge-lab-firewall:local
# Optionally restore tree files from backup app-tree, then:
docker compose up -d --no-deps --force-recreate firewall
# Never: docker compose down -v
# Never: restore cutover SQLite over PostgreSQL
```

---

## Physical commissioning checklist (separate gate)

Do **not** mark complete without hardware evidence.

1. WAN through Pi `eth0`
2. IoT router uplink through Pi `eth1`
3. Real device DHCP + connectivity on IoT LAN (`192.168.10.0/24` plan)
4. Device enrollment + baseline learning
5. TRUSTED under normal traffic (requested → applied → verified)
6. CAUTIOUS under suspicious traffic (requested → applied → verified)
7. QUARANTINE under sustained suspicious traffic (requested → applied → verified)
8. nftables enforcement + read-back verification
9. Quarantined devices cannot reach WAN
10. Recovery/release of quarantined devices
11. Unaffected devices remain connected
12. Reboot persistence of physical network + enforcement

Distinguish **requested**, **applied**, and **verified** enforcement states in the demonstration log.
