# TrustEdge — Complete Mac Development and Deployment Guide

**Document date:** 2026-12-02 10:58 UTC  
**Audience:** Developers operating primarily from macOS, with Raspberry Pi for physical deployment  
**Companion:** Master Technical Documentation Parts 21 / 15 / 16  
**Source of truth:** `README.md`, `START_HERE.md`, `lab/README.md`, `docs/FINAL_EXECUTION_RUNBOOK.md`, `pyproject.toml`

---

## A. Mac environment preparation

### Verified requirements

| Item | Requirement | Evidence |
|------|-------------|----------|
| macOS version | **Not pinned** in repo (UNVERIFIED specific OS release) | No `MACOSX_DEPLOYMENT_TARGET` / OS matrix in CI |
| Python | **3.11 preferred**; project supports **≥3.10,<3.14** | `START_HERE.md`, `pyproject.toml` `requires-python` |
| Node.js / npm | **Not required** — Phase 1/2 UI is static HTML/JS with vendored Chart.js | No `package.json` in repo |
| Package managers | Homebrew useful for Python/Docker; `pip` inside venv | README / common Mac practice |
| Git | Required to clone | Standard |
| Docker Desktop | Required for `lab/` Compose demos | `lab/README.md` |
| Docker Compose | Via Docker Desktop (`docker compose`) | `lab/README.md` |
| Virtualenv | `.venv` via `python3.11 -m venv` | README |
| Dependencies | `pip install -e .` (+ optional `.[dev]` for pytest) | `pyproject.toml` |
| Environment variables | See `.env.example` and `lab/.env` (gitignored) | `.env.example` |
| Permissions | AF_UNIX sockets for some tests; Docker Desktop running for lab | Observed IPC tests need bind permission |
| Network | Internet for first pip install / image pull; lab subnets `172.20/21/22` free | lab README |

### Architecture note (Apple Silicon vs Intel)

- Prefer native arm64 Python 3.11 on Apple Silicon.
- MailHog overlay pins `platform: linux/arm64` with multi-arch notes (`lab/docker-compose.mailhog.yml`).
- Do **not** copy Mac `.venv` to the Pi — recreate on device (README).

### Git setup (Mac terminal)

```sh
git --version
# Configure identity locally if needed (do not change global config unless you intend to):
# git config user.name "Your Name"
# git config user.email "you@example.com"
```

### Docker Desktop

1. Install Docker Desktop for Mac.
2. Start Docker Desktop and wait until the engine is running.
3. Verify:

```sh
docker version
docker compose version
```

---

## B. Initial setup from a fresh Mac

Run these **on the Mac terminal**, in order. Commands are from the repository docs — do not invent alternatives.

### 1. Clone the repository

Use your actual remote URL (GitHub/Cursor Origin). Example pattern:

```sh
git clone <YOUR_TRUSTEDGE_REMOTE_URL> trustedge-phase2-integration
```

If the folder already exists on disk, skip clone.

### 2. Enter the project directory

```sh
cd trustedge-phase2-integration
```

### 3. Checking dependencies

```sh
python3.11 --version
docker version
git status
ls README.md START_HERE.md lab/README.md
```

### 4. Creating the Python virtual environment

```sh
python3.11 -m venv .venv
```

### 5. Installing Python dependencies

```sh
.venv/bin/python -m pip install -e .
# Optional for pytest:
.venv/bin/python -m pip install -e '.[dev]'
```

### 6. Installing frontend dependencies

**Not applicable.** There is no npm/Node frontend toolchain. UI assets ship under `trustedge/static/`.

### 7. Configuring environment variables

```sh
cp .env.example .env
# Edit .env locally — never commit real secrets.
# For Docker lab, also create lab/.env (gitignored) as described in lab/README.md:
```

Lab first-time example from `lab/README.md`:

```sh
cd lab
export TRUSTEDGE_API_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
export TRUSTEDGE_ADMIN_PASSWORD='lab-admin-password'   # lab-only documented example
echo "$TRUSTEDGE_API_TOKEN" > .env.token   # local only; gitignored
# Prefer writing a proper lab/.env rather than exporting forever
cd ..
```

> Redact and rotate any real passwords. The string above is the **documented lab example**, not a production secret.

### 8. Preparing databases

- **Local simulation dashboard:** creates `dashboard-local.sqlite` automatically on first launch.
- **Docker lab Postgres:** created by Compose volume `lab-pg-data` when lab starts.
- **Physical SQLite:** lives on the Pi at `/var/lib/trustedge/physical-phase1.sqlite` — not created by Mac setup.

Optional local Postgres admin path: see `docs/POSTGRESQL_ADMIN.md` (Alembic). Do not cut over Pi DB without approval.

### 9. Starting Docker containers

```sh
cd lab
bash scripts/prepare_mac_demo.sh   # preferred: preserves volumes
# or first-time:
# docker compose up --build -d
bash scripts/lab_status.sh
```

Wait until firewall health is healthy (`lab/README.md`).

### 10. Starting backend services

**Docker lab backend** is the `firewall` container (started by Compose).

**Local simulation backend/API** (no Docker, no host firewall changes):

```sh
cd /path/to/trustedge-phase2-integration
.venv/bin/python -m trustedge.dashboard
# or with free port:
.venv/bin/python -m trustedge.dashboard --port 8081
```

Alternatively double-click `Dashboard.command` on macOS.

### 11. Starting the frontend

Frontend is served by the same Python process / lab firewall — **no separate `npm start`**.

### 12. Opening the dashboard

| Mode | URL |
|------|-----|
| Local simulation | printed by launcher / typically `http://127.0.0.1:8080/` |
| Lab Phase 2 console | `http://127.0.0.1:8080/` |
| Lab Phase 1 UI | `http://127.0.0.1:5001/phase1` |
| Pi physical (from Mac browser) | `http://192.168.31.19:5001/phase1` |

### 13. Verifying the complete system

```sh
# Mac unit tests (safe)
.venv/bin/python -m compileall -q trustedge physical_phase1 host_capture tests
.venv/bin/python -m unittest discover -s tests -v

# Lab status (Mac, from lab/)
bash scripts/lab_status.sh
curl -sS -m 5 http://127.0.0.1:5001/p1/status | head
curl -sS -m 5 -o /dev/null -w '%{http_code}\n' http://127.0.0.1:5001/phase1
```

---

## C. Normal project startup and shutdown

### Startup order (Docker lab)

1. Start **Docker Desktop**.
2. `cd lab && bash scripts/prepare_mac_demo.sh` (or `docker compose up -d`).
3. Wait for **postgres** then **firewall** healthy.
4. Export matching `TRUSTEDGE_API_TOKEN` and run `bash scripts/enroll_lab_devices.sh` if devices missing.
5. Open dashboard URLs.
6. Optional: `bash scripts/comm_smoke_test.sh`, `bash scripts/prove_firewall_path.sh`.

### Startup order (local simulation only)

1. Activate/use `.venv`.
2. `.venv/bin/python -m trustedge.dashboard`.
3. Browser opens / use printed URL.

### Useful commands (Mac / `lab/`)

```sh
docker compose ps
docker compose logs --tail 100 firewall postgres
docker compose restart firewall          # safe restart single service
docker compose down                      # stop, KEEP volumes
# NEVER casually: docker compose down -v
bash scripts/lab_status.sh
```

### Health checks

| Check | Command |
|-------|---------|
| Containers | `docker compose ps` / `lab_status.sh` |
| API | `curl http://127.0.0.1:5001/p1/status` |
| Frontend | `curl -o /dev/null -w '%{http_code}\n' http://127.0.0.1:5001/phase1` |
| DB (lab) | `docker compose logs postgres` / enroll success |
| Network | `bash scripts/prove_firewall_path.sh` |

### Local backend without Docker

```sh
.venv/bin/python -m trustedge --mode simulation --database simulation.sqlite
# Requires TRUSTEDGE_API_TOKEN in env for non-dashboard API clients (README)
```

---

## D. Mac ↔ Raspberry Pi workflow

### Command environments (never mix)

| Environment | Prompt cue | Examples |
|-------------|------------|----------|
| **Mac terminal** | local zsh | `cd lab`, `curl 192.168.31.19`, `ssh rpi '…'` |
| **Pi SSH terminal** | after `ssh rpi` | `systemctl`, `journalctl`, `ip neigh`, sqlite RO |
| **Windows PowerShell** | Windows host on IoT LAN | prepared `*.ps1` only |
| **Docker container** | `docker exec -it …` | rare debug inside firewall |

### SSH into the Pi (Mac)

Documented alias pattern (`docs/FINAL_EXECUTION_RUNBOOK.md`):

```sh
# ~/.ssh/config
# Host rpi
#   HostName 192.168.31.19
#   IdentityFile ~/.ssh/id_ed25519

ssh -o BatchMode=yes -o ConnectTimeout=8 rpi 'hostname; date -u; uptime'
```

### Connectivity / dashboard / services (Mac + Pi)

```sh
# Mac
curl -sS -m 5 -o /dev/null -w 'phase1=%{http_code}\n' http://192.168.31.19:5001/phase1
curl -sS -m 5 http://192.168.31.19:5001/p1/status
open http://192.168.31.19:5001/phase1   # browser on Mac

# Pi via SSH from Mac
ssh rpi 'systemctl is-active trustedge-phase1-evaluator.service trustedge-runtime.service trustedge-lab.service trustedge.service'
ssh rpi 'test -e /var/lib/trustedge/physical-enforcement.live && echo MARKER=present || echo MARKER=absent'
ssh rpi 'journalctl -u trustedge-runtime.service --since today --no-pager | tail -40'
ssh rpi 'ip neigh show dev eth1'
```

### Transfer approved scripts (Mac → Pi)

Prefer `scp`/`rsync` of **already-reviewed** files only:

```sh
scp lab/scripts/prepared_physical_attacks/windows_preflight_validate.ps1 rpi:/tmp/
# Do not deploy unreviewed patches; do not enable LIVE
```

### Compare Docker vs physical

- Mac lab dashboard: Docker Simulation mode / `127.0.0.1:5001`.
- Pi physical: Physical Device Observation mode / `192.168.31.19:5001`.
- Different DBs (Postgres vs SQLite). Never enrol `192.168.10.*` into lab Postgres.

### Work safely without modifying physical environment

- Prefer read-only SSH commands.
- Do not create LIVE marker; keep `TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE=0`.
- Do not `docker compose down -v` on Pi lab without approval.
- Do not SQL-edit tiers.
- Do not run Windows attack scripts without separate explicit approval.

---

## E. Mac-specific troubleshooting

| Issue | Symptom | Root cause | Diagnose | Safe fix | Verify |
|-------|---------|------------|----------|----------|--------|
| Python mismatch | import/sklearn errors | wrong Python | `python3.11 --version` | recreate `.venv` with 3.11 | `sys.version` |
| Missing packages | ModuleNotFoundError | venv incomplete | `pip show scikit-learn` | `pip install -e .` | import sklearn |
| pip errors | SSL/network | offline/proxy | pip -v | retry with network / wheelhouse | install succeeds |
| Broken venv | weird paths | copied from Pi/Mac | `which python` | delete `.venv`, recreate | tests run |
| Port in use | dashboard bind fail | 8080 busy | `lsof -i :8080` | `--port 8081` | page loads |
| Docker daemon | compose fail | Desktop stopped | `docker info` | start Docker Desktop | `docker ps` |
| Compose errors | YAML/project | wrong cwd | `pwd` | `cd lab` | `compose config` |
| Container fail | unhealthy firewall | DB/token | `compose logs firewall` | restart firewall; check `.env` | healthy |
| Frontend npm | N/A | expecting Node | — | use static UI | `/phase1` 200 |
| Node mismatch | N/A | — | — | ignore Node | — |
| DB connection | lab API errors | postgres down | logs postgres | `compose up -d postgres` | enroll works |
| SQLite perms | physical on Pi | ownership | `ls -l` on Pi | fix on Pi as root carefully | RO query |
| Env vars | 401 enroll | token mismatch | compare lab env | export same token | enroll 200 |
| API errors | connection refused | wrong host/port | curl | use 127.0.0.1 lab or Pi IP | status JSON |
| CORS | browser blocks | rare local | DevTools | same-origin via served UI | UI works |
| SSH fail | timeout | Pi off/Wi-Fi | `ping 192.168.31.19` | check LAN/Tailscale | `ssh rpi hostname` |
| Pi unreachable | no route | wrong network | `ip route` Mac | join mgmt LAN | ping |
| Apple Silicon images | exec format | amd64-only image | compose logs | use multi-arch / arm64 pins (MailHog note) | container runs |
| File perms | EACCES | sandbox/ACL | `ls -le` | fix ownership | write ok |
| Git conflicts | merge issues | divergent branches | `git status` | resolve carefully; no force | tests pass |

### Decision tree (Mac)

1. Is Docker needed? If yes → is Desktop running? If no → start it.  
2. Is problem local simulation or lab? Check correct URL/mode.  
3. 401? Fix token/`data.token` nesting — do not weaken auth.  
4. Tests failing on AF_UNIX? Ensure not running in a restricted sandbox; re-run on normal Terminal.  
5. Pi issues? Confirm management LAN before changing anything on Pi.  
6. Never “fix” mild physical demos by opening nft :8080.

---

## Links

- Master doc Parts 1–26  
- `docs/TrustEdge_Testing_and_QA_Report.md`  
- `docs/TrustEdge_Security_and_Data_Leakage_Audit.md`  
- `docs/TrustEdge_Failure_Mode_and_Recovery_Manual.md`
