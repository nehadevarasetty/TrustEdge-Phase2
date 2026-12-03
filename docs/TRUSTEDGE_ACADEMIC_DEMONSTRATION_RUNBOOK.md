# TRUSTEDGE — ACADEMIC DEMONSTRATION RUNBOOK

**Date (IST):** 2026-11-15  
**Overlay applied (IST):** 2026-11-15 ~12:33  
**Dashboard corrections (IST):** 2026-11-15 ~13:05–13:21  
**Final browser repair (IST):** 2026-11-16 ~20:11–20:23  
**Docker tier + auth investigation (IST):** 2026-11-16 ~20:33–20:40  
**Status:** Physical dashboard **PASS** + Docker tiers **explained (genuine QUARANTINE)** + auth session UX **PASS**  
**Git commits/pushes:** NONE

---

## Verdict

# **PASS — PHYSICAL LAPTOP VISIBLE; DOCKER TIERS GENUINE; AUTH UX FIXED**

Physical Device Observation remains correct. All five Docker Simulation devices are genuinely **QUARANTINE** (trust &lt; 0.40) under frozen Phase 1 logic — not a dashboard mapping bug. JWT expiry (1 hour) is expected; a frontend defect (`doLogin` → nonexistent `initDashboard`) blocked clean re-login resume and is now fixed.

---

## 1. Overlay application result

### Backup

| Item | Path |
|------|------|
| Backup dir | `/home/pi/trustedge-backups/physical-overlay-20261115T070252Z/` |
| Contents | `docker-compose.yml`, `docker-compose.physical-phase1.yml`, `docker-compose.postgres.yml`, `devices.json`, `physical-phase1.sqlite`, `physical-phase1-state.json`, `phase2-dashboard-state.json`, pre-service/firewall notes |

Pre-apply SQLite SHA-256: `699da6b40dbb65a3c15a5b628880aa5f2735a1dddc0085d523e43e1c4d820c3e`  
Post-apply SQLite SHA-256: **identical** (no DB reset).

### Overlay contents (inspected)

`/opt/trustedge-p1-stage/lab/docker-compose.physical-phase1.yml` only:

- **Read-only volume mounts** of host phase2 snapshot, physical-phase1 state JSON, `devices.json`, and dashboard Python/HTML overlays under `/opt/trustedge-phase1-dashboard/…`
- **Environment** pointers: `TRUSTEDGE_PHYSICAL_SNAPSHOT_PATH`, `TRUSTEDGE_PHYSICAL_PHASE1_STATE`, `TRUSTEDGE_PHYSICAL_DEVICES_PATH`

Confirmed **not** present in overlay:

- No physical nftables enforcement enablement  
- No CapEff / `CAP_NET_ADMIN` for the physical evaluator  
- No SQLite/state replace or wipe  
- No model retrain/replace  
- No frozen Phase 1 algorithm changes  
- No removal of Docker Simulation services/devices  

### Apply command (executed)

```bash
cd /opt/trustedge-p1-stage/lab
docker compose -f docker-compose.yml -f docker-compose.physical-phase1.yml up -d --no-deps firewall
```

### Lab firewall recovery

| Check | Result |
|-------|--------|
| Recreate | Yes (brief) |
| Started | 2026-11-15T07:03:14Z |
| Health | **healthy** by ~4s wait loop |
| New container id | `98fa8a66e420…` |
| Sim stack | All other `trustedge-lab-*` containers remained **Up** |

### Post mounts (verified)

- `/var/lib/trustedge/phase2-dashboard-state.json` → `/var/lib/trustedge-host/…` **ro**  
- `/var/lib/trustedge/physical-phase1-state.json` → `/var/lib/trustedge-host/…` **ro**  
- `/etc/trustedge/devices.json` → `/etc/trustedge-host/devices.json` **ro**  
- Dashboard module/HTML overlays **ro**

---

## 2. Dashboard URL and login

| Item | Value |
|------|-------|
| UI | `http://192.168.31.19:8080/phase1` |
| Alternate port | `http://192.168.31.19:5001/phase1` |
| Tailscale | `http://100.85.116.8:8080/phase1` |
| HTML | HTTP **200**; contains **Physical Device Observation** and **Docker Simulation** |

### Login (legitimate JWT — do not bypass)

1. Open `/phase1`.  
2. Username: **`admin`**  
3. Password: live lab admin password (`TRUSTEDGE_ADMIN_PASSWORD` in running firewall / lab `.env`).  
4. Sign in → UI uses `Authorization: Bearer <JWT>` for `/p1/*`.

CLI shape (password not recorded here):

```bash
curl -sS -X POST http://192.168.31.19:8080/p1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"YOUR_ADMIN_PASSWORD"}'
```

Verified after overlay: login **OK**, role **admin**, `/p1/devices` **200**.

**Auth note:** Unauthenticated `/api/state` still **401** by design. Prefer `/phase1` + JWT `/p1/*`.

---

## 3. Physical Device Observation availability

Authenticated `GET /p1/devices` after overlay:

| Plane | Count | Evidence |
|-------|-------|----------|
| Docker Simulation | **5** | `172.20.0.10–14` (Studio laptop, camera, thermostat, phone, printer); `physical_phase1_observation=false` |
| Physical observation | **3** | `192.168.10.*` with `physical_phase1_observation=true`, `observation_context=physical_observation` |

### Laptop identity

| Field | API / registry | Physical SQLite/state |
|-------|----------------|------------------------|
| Name | Windows test laptop | — |
| MAC | **`84:2a:fd:92:ae:91`** | same |
| IP | **`192.168.10.79`** | same |
| Tier | QUARANTINE | QUARANTINE |
| Baseline | (overlay top-level may omit) | **50** / model blob present / `model_ready` |
| `model_ready` / version (API) | **True** / **1.9.0** | model row present |
| `enforcement_available` | **false** | **false** |

Physical devices are **not** mixed into Docker subnet rows; sim devices lack `physical_phase1_observation`.

Inside container, mounted state shows laptop trust/tier/baseline matching host physical JSON.

---

## 4. Runtime and evaluator health

| Service | Active | MainPID | NRestarts |
|---------|--------|---------|-----------|
| `trustedge-runtime` | active | **1319** (unchanged) | **0** |
| `trustedge-phase1-evaluator` | active | **1318** (unchanged) | **0** |
| `trustedge.service` | active | — | — |

No unexpected restarts of physical capture/evaluator during overlay apply.

---

## 5. Safety recheck (post-overlay)

| Check | Result |
|-------|--------|
| Evaluator CapEff | **0** |
| `enforcement_available` (physical state) | **false** |
| `quarantine_mac` set | **Empty** |
| Quarantine drop rule | **packets 0 bytes 0** |
| Registry | **Unchanged** (SHA match backup) |
| Physical SQLite | **Unchanged** hash vs pre-backup |
| Device enrollment | **Not performed** |

---

## 6. Remaining additional-device limitation

Live eth1 still has no second **eligible** IoT client to enroll:

- Laptop `84:2a:fd:92:ae:91` — already enrolled  
- `b0:95:75:88:dd:2d` — excluded prior host (not additional IoT)  
- `e8:03:12:06:19:dd` — Pi eth1 gateway  

**Do not enroll** until a new real device appears and is confirmed.

---

## 7. 5–7 minute script (overlay-ready)

1. Architecture: Phase 2 capture on eth1; Phase 1 physical evaluator observation-only.  
2. Show `eth1` gateway `192.168.10.1`.  
3. Login to dashboard → switch **Physical Device Observation** vs **Docker Simulation**.  
4. Show laptop `84:2a:fd:92:ae:91` / `.79` and physical flags (`physical_phase1_observation`).  
5. Show SQLite/state baseline 50 + scoring; explain QUARANTINE sticky (no forced TRUSTED).  
6. Safety: CapEff=0, enforcement false, empty quarantine, zero drops.  
7. Honest limit: additional IoT enrollment still pending hardware on the LAN.

---

## 8. Exact live verification commands

```bash
ssh rpi 'systemctl is-active trustedge-runtime.service trustedge-phase1-evaluator.service'
ssh rpi 'systemctl show trustedge-runtime.service trustedge-phase1-evaluator.service -p NRestarts -p MainPID'
ssh rpi 'docker inspect trustedge-lab-firewall --format "{{.State.Health.Status}}"'
ssh rpi 'docker inspect trustedge-lab-firewall --format "{{range .Mounts}}{{.Source}} -> {{.Destination}}{{println}}{{end}}" | grep trustedge-host'
# CapEff + empty quarantine via privileged nsenter helper (as used in audits)
```

---

## 9. Screenshots

Not captured in this pass (no display automation). UI markers confirmed via HTML (**Physical Device Observation**, **Docker Simulation**, network-load **N/A** copy) and authenticated API device list.

---

## 10. Dashboard population corrections (2026-11-15 ~13:05–13:21 IST)

### Problem

Physical Device Observation showed zeros / stale scores because:

1. **File bind-mounts** of `physical-phase1-state.json` went stale after atomic `os.replace()` (new inode).
2. **`learning_status()`** listed only Lab Postgres devices → Physical mode baseline **0/0**.
3. Hero **network load** summed `current_packets || 0` → fabricated **0** when counts are null.

### Backup

| Item | Path |
|------|------|
| Backup dir | `/home/pi/trustedge-backups/physical-dashboard-fix-20261115T073517Z/` |
| Contents | prior compose overlay, `phase1_compat.py`, `phase1.html`, `devices.json`, state JSON copies, SHA256SUMS, mount rationale |

Registry SHA-256 unchanged vs backup: `c8ba9af533bf36328b1806a7ad35aaf49fb28bafa5499fe506ccda72276e5a81`.

### Files changed

| Location | Change |
|----------|--------|
| `lab/docker-compose.physical-phase1.yml` (repo + `/opt/trustedge-p1-stage/lab/`) | Directory mount `/var/lib/trustedge` → `/var/lib/trustedge-host:ro`; mask credential/DB paths |
| `/opt/trustedge-phase1-dashboard/trustedge/phase1_compat.py` (+ repo `trustedge/phase1_compat.py`) | `learning_status()` appends physical rows from `physical_devices_for_dashboard()` |
| `/opt/trustedge-phase1-dashboard/trustedge/static/phase1.html` (+ repo) | Physical network load shows **N/A** / **Not available** when packet counts missing |

### Mount strategy (secrets)

`/var/lib/trustedge` contains `cloud-bridge.env` (`TRUSTEDGE_SNAPSHOT_TOKEN`) and Phase 2 artifacts. A full-tree directory mount is required for live atomic state updates (overlayfs whiteout views went stale on lower-layer `os.replace`). Mitigations inside the firewall container:

| Path | Mask |
|------|------|
| `cloud-bridge.env` | `/dev/null` (credential **masked**) |
| `physical-phase1.sqlite` (+ shm/wal), `trustedge.db` | `/dev/null` |
| `phase2-operator.json`, `phase2-audit.json` | `/dev/null` |
| `adaptation-b2-v1/`, reset-backup dirs | tmpfs |

**Residual:** `phase2-dashboard-state.json` (needed) and `phase2-runtime-state.json` (atomically replaced; file-mask goes stale) remain visible inside the container. Runtime state is non-credential operational JSON; dashboard code does not read it. Narrower overlayfs was attempted and rejected because it froze trust scores.

### Firewall recreate

```bash
cd /opt/trustedge-p1-stage/lab
docker compose -f docker-compose.yml -f docker-compose.physical-phase1.yml up -d --no-deps --force-recreate firewall
```

| Check | Result |
|-------|--------|
| Final container | `e4ea3d2b20f9…` started `2026-11-15T07:50:14Z`, **healthy** |
| Runtime / evaluator | **active**, **NRestarts=0** (not restarted) |

### Validation evidence (post-fix)

| Check | Result |
|-------|--------|
| JWT login | **OK** |
| Laptop in `/p1/devices` | `Windows test laptop` / `84:2a:fd:92:ae:91` / `192.168.10.79` |
| Live trust sync | Host/API/SQLite matched through publish (**0.46 → 0.676**, tier **QUARANTINE**, baseline **50**) |
| `/p1/learning-status` physical | Laptop **50/50 complete**; lab still **5/5**, `attacks_ready=true` |
| Physical vs sim counts | **3** physical / **5** Docker Simulation |
| Network load HTML | **N/A** / `Not available · physical IoT LAN` when `current_packets` null |
| CapEff | **0** |
| `enforcement_available` | **false** |
| Quarantine drops | **packets 0 bytes 0** |
| Enrollment / retrain / enforcement | **None** |

---

## 11. Final browser repair (2026-11-16 ~20:11–20:23 IST)

### Exact root cause

Docker daemon restarted (~20:09 IST). Enabled unit `/etc/systemd/system/trustedge-lab.service` ran:

```bash
docker compose up -d
```

**without** `-f docker-compose.physical-phase1.yml`.

Pre-fix firewall evidence:

| Check | Result |
|-------|--------|
| `/var/lib/trustedge-host` inside container | **missing** |
| `/etc/trustedge-host` inside container | **missing** |
| Authenticated `GET /p1/devices` | HTTP **200**, **5** Docker only, **0** physical |
| Authenticated `GET /p1/learning-status` | lab **5/5** only; no physical rows |
| Browser Physical mode | zeros / “Waiting for physical IoT devices” |

JS filtering was correct; the API simply had no physical entries because state/registry mounts were absent. Not a schema mismatch, not stale HTML, not hardcoded zeros.

### Backup path

`/home/pi/trustedge-backups/physical-dashboard-repair-20261116T144414Z/`

Contents include: pre mounts/inspect, pre `/p1/devices` + `/p1/learning-status`, prior `trustedge-lab.service`, compose overlay copy, `phase1_compat.py` / `phase1.html`, registry, physical state JSON, SHA256SUMS, `ROOT_CAUSE.txt`, post safety notes.

### Files changed

| File | Change |
|------|--------|
| `/etc/systemd/system/trustedge-lab.service` | `ExecStart`/`ExecStop` now use `-f docker-compose.yml -f docker-compose.physical-phase1.yml` so reboot/docker restart keeps physical mounts |
| Firewall container only | Recreated with physical overlay (directory mount + credential masks) |

**Not changed:** Phase 1 ML, trust/tier logic, SQLite/state/model files, device registry, Phase 2 capture, enforcement config, dashboard HTML/JS (already correct from prior pass).

Pre-unit SHA-256: `3628f5d0756811b2d0ed9801b1cf943e53712e3e92fb0eeb9065ffce9c315bd8`  
Post-unit SHA-256: `d1fafb8daf26d5da431daf748501532c79e029447b24f259267a40d5bd332455`

### Deployment action

```bash
cd /opt/trustedge-p1-stage/lab
docker compose -f docker-compose.yml -f docker-compose.physical-phase1.yml up -d --no-deps --force-recreate firewall
# then daemon-reload after unit edit
```

Runtime / evaluator **not** restarted (MainPID **1416** / **1415**, NRestarts **0**).

### API verification (post-fix, JWT admin)

| Endpoint | HTTP | Result |
|----------|------|--------|
| `GET /p1/devices` | **200** | **3** physical + **5** Docker |
| Laptop row | — | `Windows test laptop` · MAC `84:2a:fd:92:ae:91` · IP `192.168.10.79` · tier **QUARANTINE** · trust **0.958** · baseline **50** · `enforcement_available=false` · `current_packets=null` |
| `GET /p1/learning-status` | **200** | lab **5/5**; **3** physical rows all **50/50 complete** |

Host state JSON laptop trust **0.958** / tier **QUARANTINE** / baseline **50** matched API.

### Actual browser verification

URL: `http://192.168.31.19:8080/phase1` (verified via authenticated browser session).

Screenshots:

| File | Content |
|------|---------|
| `evidence/dashboard-repair-20261116/physical-mode-overview.png` | Physical mode hero: Protected **2**, Threats contained **1**, Network load **N/A**; baseline **3/3** |
| `evidence/dashboard-repair-20261116/physical-mode-devices.png` | Device list with Windows laptop MAC/IP; **3 devices**; no empty-state message |
| `evidence/dashboard-repair-20261116/docker-simulation-overview.png` | Docker mode: **5/5** lab devices preserved |

#### Physical mode (browser DOM)

- Device count: **3**
- Windows test laptop · `192.168.10.79` · `84:2a:fd:92:ae:91` · trust ~96% · **QUARANTINE**
- Baseline overall: **3/3 physical IoT devices complete** (50/50 DONE)
- Network load: **N/A** / Not available · physical IoT LAN
- Empty state “Waiting for physical IoT devices”: **absent**
- Docker devices: **hidden**

#### Docker Simulation (browser)

- Device count: **5** (`172.20.0.10`–`14`)
- Physical devices: **hidden**
- Baseline: **5/5 lab devices**

### Safety checks (post-repair)

| Check | Result |
|-------|--------|
| `trustedge-runtime` / `trustedge-phase1-evaluator` | **active**, NRestarts **0**, PIDs unchanged |
| Evaluator CapEff | **0** |
| `enforcement_available` | **false** |
| `quarantine_mac` set | **empty** |
| eth1 quarantine drops | **packets 0 bytes 0** |
| Registry SHA-256 | unchanged `c8ba9af5…72276e5a81` |
| SQLite SHA-256 | unchanged `e43a4d2c…67bc1bfc` |
| Baseline vectors laptop | **50** |
| Model | present, sklearn **1.9.0** |
| Enrollment / retrain / enforcement enable / synthetic traffic | **None** |
| Credential mask `cloud-bridge.env` | still `/dev/null` |

---

## 12. Docker tiers + JWT session investigation (2026-11-16)

### Issue 1 — Docker Simulation “all CAUTIOUS?”

**Finding:** Live API/Postgres show all five lab devices as **QUARANTINE**, not CAUTIOUS. `previous_tier` is CAUTIOUS. This is genuine frozen Phase 1 behaviour — **no trust-code change applied**.

| IP | Name | Trust | Tier | Prev | normal/anomaly streak | Windows | Model | Last tier reason |
|----|------|-------|------|------|----------------------|---------|-------|------------------|
| 172.20.0.10 | Studio laptop | 0.2937 | QUARANTINE | CAUTIOUS | 0 / 0 | 410 | ready | `policy_reconcile` (2026-11-13) |
| 172.20.0.11 | Living room camera | 0.3487 | QUARANTINE | CAUTIOUS | 0 / 0 | 1102 | ready | `policy_reconcile` |
| 172.20.0.12 | Hallway thermostat | 0.2735 | QUARANTINE | CAUTIOUS | 0 / 0 | 1267 | ready | `policy_reconcile` |
| 172.20.0.13 | Guest phone | 0.3516 | QUARANTINE | CAUTIOUS | 0 / 0 | 818 | ready | `policy_reconcile` |
| 172.20.0.14 | Office printer | 0.2816 | QUARANTINE | CAUTIOUS | 0 / 0 | 465 | ready | `policy_reconcile` |

Evidence sources: authenticated `GET /p1/devices`, Postgres `devices` + `trust_history`, per-device history (reason `quarantined`).

Frozen logic (`trustedge/trust.py`, `trustedge/detection.py`):

- `target_tier`: trust &lt; 0.40 → **QUARANTINE**; &lt; 0.75 → CAUTIOUS; else TRUSTED.
- While `desired_tier == QUARANTINE`, detection returns `quarantined` and **does not ML-score** windows → trust freezes.
- **QUARANTINE never auto-upgrades** via normal windows (operator lift only). After lift → CAUTIOUS at trust 0.55; TRUSTED needs `UPGRADE_WINDOWS=10` clean windows.

Dashboard hero “Threats contained = 5 / Protected = 0” matches five quarantined sim devices. Not a shared init/persistence/mapping defect.

**Not done (by design):** force TRUSTED, change thresholds, reset history, retrain, inject traffic, alter physical state.

### Issue 2 — Dashboard JWT expiry

**Expected security:** `TRUSTEDGE_JWT_EXPIRY` default **3600s**; login/refresh mint jti-backed sessions; refresh requires a still-valid Bearer token.

| Mechanism | Location | Behaviour |
|-----------|----------|-----------|
| Lifetime | `phase1_auth.jwt_expiry_seconds()` | 3600s (env override) |
| Login / refresh | `POST /p1/auth/login`, `POST /p1/auth/refresh` | Issue new JWT + `authentication_sessions` row |
| Frontend storage | `sessionStorage` `te_jwt` / `te_user` / `te_role` | Mode key `te_dashboard_mode` separate |
| Keep-alive | `refreshSessionToken` every **5 min** + on visibility | Extends session while token still valid |
| 401 path | `apiFetch` → refresh once → `_handleAuthFailure` | Clears JWT, shows login overlay |

**Defect found:** `doLogin()` called **`initDashboard()`**, which **does not exist** on the served HTML. After expiry + successful password re-entry, overlay closed but poll/WebSocket resume was unreliable; empty device arrays could look like “0 devices / Waiting for physical…”.

### Auth correction applied

| Item | Value |
|------|-------|
| Backup | `/home/pi/trustedge-backups/dashboard-auth-tier-invest-20261116T150617Z/` |
| File | `/opt/trustedge-phase1-dashboard/trustedge/static/phase1.html` (+ repo `trustedge/static/phase1.html`) |
| SHA-256 (post) | `732c89f2b2e48eef73c2bda2b31b3187e0f6510529d966a7f14323f39cd1b073` |
| Deploy | Firewall recreate with physical overlay (file bind-mount inode refresh); runtime/evaluator **not** restarted |

Changes (dashboard HTML only):

1. Replace `initDashboard()` with `resumeAuthenticatedSession()` → `pollAll` + `connectWS` + mode sync.
2. On auth failure: clear in-memory `devices`, show **“Session expired — sign in to load devices”** (not physical empty-state).
3. `renderOverview` / `renderSummaryHero` gate on `!_jwt` so zeros are not mistaken for inventory.

JWT lifetime **unchanged**. No permanent tokens. Passwords/tokens not logged in this report.

### Acceptance (post-fix)

| Check | Result |
|-------|--------|
| Docker Simulation | **5** devices; tiers/scores match API (all QUARANTINE) |
| Physical | **3** devices; laptop `84:2a:fd:92:ae:91` / `192.168.10.79`; baseline **50/50**; trust **0.958** matches state JSON; `enforcement_available=false` |
| Login + refresh | HTTP 200; refresh returns new token |
| Bad/expired token | HTTP **401** + clear re-login UX; mode preserved in `sessionStorage` |
| Re-auth resume | Devices reload; polling resumes; overlay gone |
| CapEff / quarantine drops | **0** / packets **0** bytes **0** |
| Registry | unchanged `c8ba9af5…` |

---

## Finish summary

| Question | Answer |
|----------|--------|
| Overlay / physical browser | **PASS** |
| Docker “all CAUTIOUS” | **Explained** — actually all **QUARANTINE** (trust &lt; 0.40); frozen logic; no code change |
| Auth expiry | **Expected 1h JWT** + keep-alive; **frontend re-login resume fixed** |
| Dashboard URL | `http://192.168.31.19:8080/phase1` |
| Physical / Docker counts | **3** / **5** |
| Git commits/pushes | **NONE** |
