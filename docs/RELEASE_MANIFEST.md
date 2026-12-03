# TrustEdge — Release Manifest (Pre-Pi Controlled Deploy)

**Audit date:** 2026-11-11 (local / UTC day)  
**Working directory:** `/Users/nihaarikapv/cursor/trustedge-phase2-integration`  
**Git root:** `/Users/nihaarikapv/cursor/trustedge-phase2-integration`  
**Branch:** `phase-a-software-release` (**expected release branch:** yes)  
**HEAD:** `05b6b41fc5e8dc0904bdcdbf83a062249c89018f`  
**Uncommitted changes:** **yes** (dashboard + security + tests; see inventory)  
**Verdict:** **CONDITIONALLY COMPLETE** (dashboard delta deployed to Pi; reboot persistence not re-verified this session — see §Deployment record)

Physical IoT commissioning remains **pending**. Do not claim physical quarantine or end-to-end IoT isolation.

---

## 1. Git status summary (`git status --short`)

### Tracked modified (vs HEAD)

| Path | Classification |
|------|----------------|
| `trustedge/api.py` | Required dashboard work (static route `/trust_timeline.js`) |
| `trustedge/phase1_compat.py` | Required backend/security work (recursive `redact_audit_value`, audit row builder) |
| `trustedge/static/phase1.html` | Required dashboard work |

### Untracked (relevant)

| Path | Classification |
|------|----------------|
| `trustedge/static/trust_timeline.js` | Required dashboard work |
| `tests/test_trust_timeline_js.py` | Tests |
| `tests/test_audit_log_details.py` | Tests |
| `tests/test_audit_redaction.py` | Tests |
| `docs/RELEASE_READINESS_AND_ROLLBACK.md` | Documentation (this audit) |
| `docs/RELEASE_MANIFEST.md` | Documentation (this audit) |

### Untracked (unrelated / do not deploy)

All `output/pi_*`, `output/pg_acceptance_audit*` — operator/debug probes and generated reports (**unrelated / generated**).

### Ignored (must never enter deploy archive)

| Path | Notes |
|------|-------|
| `.venv/` | Local virtualenv |
| `lab/.env` | Secrets / runtime config **values** |
| `lab/.env.token` | Secrets |

No files were staged, committed, reset, cleaned, or discarded during this audit.

---

## 2. Frozen-component SHA-256 verification

| File | Worktree SHA-256 | Accepted baseline | Match? |
|------|------------------|-------------------|--------|
| `trustedge/detection.py` | `01fa5d2fb926d16445ff970af44bf8ddb84c883e85cd566f8e0a26a25edee720` | `docs/PHASE_A_SOFTWARE_RELEASE.md` same | **YES** |
| `trustedge/simulation.py` | `41c82572add8d79e3ea2479891b2c190a1a9f375e81c9e90ed151851525b8fc4` | `docs/PHASE_A_SOFTWARE_RELEASE.md` same | **YES** |
| `trustedge/trust.py` | `dce7ee464a4725c108578e82ff40e55db109000fc39ef2151e6c5edccb75bbfa` | **No accepted SHA recorded** in Phase A release table | Baseline **unavailable**; file **unchanged vs HEAD** |

### Adjacent production-critical paths (this audit)

| Path | vs HEAD | Worktree SHA-256 (informational) |
|------|---------|----------------------------------|
| `trustedge/policy.py` | unchanged | `37cd7e7d71976a729ba4cb1cdf224c6811f52aff82c072b9b45be6c1e8073d70` |
| `trustedge/service.py` | unchanged | `8849b0115491bf4d79b6057133ca1e0f975c5e3064980e14d1b1d64e3660277c` |
| `trustedge/features.py` | unchanged | `4a7a030f7b0d587a41bc5a3df0d3f8355c4364c5df3fa55020418ea59d7f8845` |
| `trustedge/db/**` | unchanged | — |
| Alembic migrations | unchanged | — |
| Lab Docker networking / compose (vs HEAD) | unchanged in this worktree diff | — |

**Conclusion:** Dashboard/security edits did **not** modify ML / trust / enforcement / policy / features / DB migration paths.

---

## 3. Three consecutive full-suite runs

**Command (each run):**

```bash
env -u TRUSTEDGE_ADMIN_PASSWORD -u TRUSTEDGE_OPERATOR_PASSWORD -u TRUSTEDGE_VIEWER_PASSWORD -u TRUSTEDGE_JWT_SECRET \
  .venv/bin/python -m unittest discover -s tests -p 'test_*.py'
```

| Run | Start (UTC) | End (UTC) | Ran | Passed | Failed | Skipped | Auth failure? | Failing tests |
|-----|-------------|-----------|-----|--------|--------|---------|---------------|---------------|
| 1 | 2026-11-11T10:06:04Z | 2026-11-11T10:06:54Z | 158 | 155 | 1 | 2 | **No** | `test_gateway.PolicyTests.test_ordering_and_destination_constraints_and_atomic_batch` |
| 2 | 2026-11-11T10:06:54Z | 2026-11-11T10:07:44Z | 158 | 155 | 1 | 2 | **No** | same |
| 3 | 2026-11-11T10:07:44Z | 2026-11-11T10:08:34Z | 158 | 155 | 1 | 2 | **No** | same |

**Shared failure assertion (all three):**

`AssertionError: 'ct state established,related accept' unexpectedly found in …`  
at `tests/test_gateway.py` line asserting `assertNotIn('ct state established,related accept', script)`.

**Test verdict:** **Functionally green with documented pre-existing failures**  
(not fully green; not classified unstable/flaky in this audit — results identical across three runs).

---

## 4. Authentication flake investigation

**Exact isolation command:**

```bash
.venv/bin/python -m unittest tests.test_backend_hardening.AuthAndApiHardeningTests.test_login_refresh_and_unauthorized
```

| When | Result |
|------|--------|
| Before three full runs | **OK** (~0.56s) |
| Inside each of three full discovers | **Passed** (no FAIL/ERROR for this test) |
| After three full runs | **OK** (~0.56s) |

**Prior report** (blocker-repair acceptance): failed once under full discover; passed in isolation.

**Evidence this audit:**

- Flake **did not reproduce** across three consecutive full runs.
- `AuthAndApiHardeningTests.setUp` writes `os.environ['TRUSTEDGE_ADMIN_PASSWORD']` and does **not** restore it in `tearDown` — demonstrable **shared environment mutation** risk across later tests, but **not proven** as the cause of the historical single failure.
- Each auth test uses a private temp SQLite + ephemeral `LocalServer` port `0` — temporary DB reuse and fixed-port conflicts are **unlikely** for this test’s own fixtures.
- Insufficient evidence in this audit to attribute the historical failure to timing, concurrency, ordering, or cleanup. **Do not speculate beyond the above.**

---

## 5. Known policy / import test issues

### Gateway policy expectation

- Implementation at HEAD intentionally includes `ct state established,related accept` in `NftPolicy.render` (commit `05b6b41`, comment: Gateway↔PostgreSQL return traffic).
- Test still expects the string to be **absent** (assertion originates from early Phase 2 commit `df88d2d`).
- **Classification:** **stale test expectation**, not a new implementation defect introduced by dashboard work. Policy code was **not** modified in this worktree and must **not** be weakened to silence the test.

### `tests.test_phase1_policy` import path

- Module does `from test_phase1_ml import reference` (sibling import).
- `python -m unittest tests.test_phase1_policy` from repo root → `ModuleNotFoundError: No module named 'test_phase1_ml'`.
- Supported invocations that work:
  - `unittest discover -s tests -p 'test_*.py'` (adds `tests/` to import path; 9 phase1_policy cases included in the 158)
  - `cd tests && python -m unittest test_phase1_policy`
- **Pre-existing packaging quirk**; not changed in this audit.

---

## 6. Timeline & audit security verification

### Trust Timeline (`trustedge/static/trust_timeline.js`)

- Chart.js 4.x legend filter uses `(item, chartData)` via `legendFilter` / `legendDatasets` (accepts chartData **or** Chart-like).
- Unit suite `tests.test_trust_timeline_js`: legend filter, in-place controller update / single instance, no fabricated points, gap nulls, transitions — **all OK**.
- Headless Chrome **1440×900** against local `.venv/bin/python -m trustedge.dashboard --port 8082` (ephemeral `/tmp` SQLite):
  - `/phase1` 200, `/trust_timeline.js` 200
  - Chart **mounted** (`hasCanvas`, Chart instance present)
  - `API LIVE` from public readiness
  - Cloud nav absent; `cloudNet` resource list empty
  - Users + Administration present
- Prior blocker-repair acceptance (same worktree lineage) recorded `sameInstance=true`, threshold/transition datasets, empty `ERRS`, screenshot evidence.
- Cursor IDE browser could not reach `127.0.0.1` in this session (chrome-error); verification used OS Chrome headless + unit tests instead.

### Audit redaction (`redact_audit_value`)

- Recursive dict/list/tuple walk; secret keys omitted; PEM / Bearer / URI / embedded `Password=` scrubbing.
- Canary suite `tests.test_audit_redaction` + `tests.test_audit_log_details`: **OK**
  - No canaries in API serialization / dashboard-facing rows
  - Stored DB event payloads retain original canaries (history not rewritten) — confirmed by tests
  - Viewer audit → **HTTP 403**
  - Device IP preserved (not gateway IP)

### Dashboard regression contracts (static + tests + headless)

| Requirement | Evidence |
|-------------|----------|
| API LIVE/DEGRADED/OFFLINE from backend health, not auth | HTML comments + `test_html_separates_api_live_from_session`; headless showed `API LIVE` |
| Expired session separate message | Contract in `phase1.html` (`session-status`); prior acceptance |
| No Cloud Telemetry UI / `/cloud/*` polling | Headless `navCloud=false`, `cloudNet=[]`; HTML has no Cloud Telemetry section |
| Users + Administration present | Headless + HTML nav |
| Traffic Silent indicator | Still rendered for stale devices in `phase1.html` |
| Audit expand device IP | Canary/API tests |

---

## 7. Deployment package contents (dashboard delta)

**Minimum files required to deploy the accepted dashboard/security fixes onto an existing Pi tree that already runs HEAD `05b6b41`:**

1. `trustedge/static/trust_timeline.js` (**new**)
2. `trustedge/static/phase1.html` (modified)
3. `trustedge/api.py` (static asset map for `/trust_timeline.js`)
4. `trustedge/phase1_compat.py` (recursive redaction + audit rows)
5. Already on target (verify present): `trustedge/static/vendor/chart.umd.min.js`
6. Optional but recommended: `tests/test_trust_timeline_js.py`, `tests/test_audit_redaction.py`, `tests/test_audit_log_details.py`, this manifest + rollback doc

**Not required for this delta:** ML/trust/policy/features/db/alembic changes (none in worktree).

**Build/runtime notes:**

- Target arch for Pi images: **linux/arm64** (`deployment/raspberry-pi/README.md`).
- Current Pi lab path historically used Docker firewall image rebuild when Python package is COPY’d; a **file-level sync + image rebuild** (or native tree sync) must follow existing operator practice in `deployment/raspberry-pi/` — this audit does **not** invent new deploy commands beyond documented sketches.
- **Exclude** secrets, `output/*` probes, `.venv`, local screenshots, `/tmp` SQLite demos.

### Environment configuration **names** (values never recorded here)

From `deployment/raspberry-pi/.env.example` and lab runtime usage:

- `TRUSTEDGE_API_TOKEN`
- `TRUSTEDGE_ADMIN_PASSWORD`
- `TRUSTEDGE_OPERATOR_PASSWORD`
- `TRUSTEDGE_VIEWER_PASSWORD`
- `TRUSTEDGE_JWT_SECRET`
- `TRUSTEDGE_LAN_IF`, `TRUSTEDGE_WAN_IF`, `TRUSTEDGE_LAN_ADDR`, `TRUSTEDGE_LAN_SUBNET`, `TRUSTEDGE_DNS_UPSTREAM`
- `TRUSTEDGE_BIND`, `TRUSTEDGE_API_PORT`, `TRUSTEDGE_DATABASE`
- Plus Pi/lab PG names used at cutover: `TRUSTEDGE_DATABASE_URL`, `TRUSTEDGE_PG_USER`, `TRUSTEDGE_PG_PASSWORD`, `TRUSTEDGE_PG_DB` (values omitted)

---

## 8. Backup & rollback references

- Procedure: `docs/RELEASE_READINESS_AND_ROLLBACK.md`
- Script: `deployment/raspberry-pi/scripts/rollback.sh`
- Preserve SQLite cutover backup: `/home/pi/trustedge-backups/pg-cutover-20261111T074433Z/lab.sqlite`  
  SHA-256 (documented, not re-verified on Pi this audit): `5512d9d585eb085b7e39d361cc7c61dd092db44d1866024f3311af9d2b1e9731`
- Never delete Docker PostgreSQL volume; never `compose down -v`
- Application rollback ≠ database rollback

---

## 9. Physical commissioning limitations

- Pi software cold-start / PG cutover previously operator-verified.
- **Pending:** physical IoT DHCP/dnsmasq on `eth1`, copper datapath quarantine proof, end-to-end isolation with real devices.
- See `docs/PHASE_A_SOFTWARE_RELEASE.md` and `deployment/raspberry-pi/COMMISSIONING.md`.

---

## 10. Final decision

### CONDITIONALLY READY

**Conditions before / during controlled Pi packaging:**

1. Package **only** the classified dashboard/security/test/docs files; exclude `lab/.env*`, `.venv`, and all `output/pi_*` probes.
2. Pre-deploy: snapshot app tree + tag current firewall image; leave PG volume and cutover SQLite backup untouched.
3. Treat `test_gateway…established,related` failure as **known stale expectation** — do not “fix” by editing `policy.py`.
4. Re-run canary + timeline unit tests on the build host after copy; smoke `/phase1`, `/trust_timeline.js`, `/p1/status` on Pi after recreate.
5. Historical auth discover flake: monitor; not reproduced in this audit’s three runs.
6. Record `trust.py` accepted baseline SHA in Phase A docs in a future docs-only change (hash above); file unchanged vs HEAD.
7. Physical IoT commissioning remains a **separate** gate — not claimed by this release.

### Exact blockers before calling the suite “fully green” or claiming physical readiness

- Stale gateway policy unit assertion (test-only).
- Package-style `tests.test_phase1_policy` import (invocation quirk).
- Physical IoT commissioning incomplete.
- Uncommitted worktree must be consciously packaged (not assumed identical to a pushed tag).

**No critical dashboard/security regression detected in this audit. Frozen detection/simulation hashes match Phase A. Rollback doc written. Secrets excluded from package guidance.**

---

## Deployment record (2026-11-11)

**Pi host:** `rpi` aarch64 via Tailscale `100.85.116.8`  
**Deploy root:** `/opt/trustedge-p1-stage`  
**Compose dir:** `/opt/trustedge-p1-stage/lab`  
**Unit:** `trustedge-lab.service` (enabled/active)  
**Backup dir:** `/home/pi/trustedge-backups/dashboard-deploy-20261111T103657Z`  
**SQLite cutover SHA verified:** `5512d9d585eb085b7e39d361cc7c61dd092db44d1866024f3311af9d2b1e9731` (match)

### Images

| Role | ID |
|------|-----|
| Previous (`trustedge-lab-firewall:pre-dashboard-20261111T103657Z`) | `sha256:72246fc01d440ace6021efb63de9011e712440cb682150faffb529635e038301` |
| New (`trustedge-lab-firewall:local` / `:dashboard-20261111T103657Z`) | `sha256:c921708a673b0d8de3ae9d0c78d5b3d4f3830eeddf5ca5fa454b46c073f298e3` |

Digest fields unavailable locally (`digest=<none>`).

### Files transferred (SHA-256)

| File | SHA-256 |
|------|---------|
| `trustedge/api.py` | `f5d033de27e9f2a422eec208b0567c9c3441a3de9b22b807578b2ea76b85305f` |
| `trustedge/phase1_compat.py` | `403bc8a9487ce97556485df21fb06af8e8b38e3d78fc9f46215c9c601ea87a14` |
| `trustedge/static/phase1.html` | `767c8274286238923a10a4b3ce414c140f37b1c68a0e8dbeebfdbb7d7dfce225` |
| `trustedge/static/trust_timeline.js` | `d01b6a34e06e6729311bd40b5ec1fece3f944015b160267845d6508417c64cef` |

Vendored Chart.js already present (`d2af8974…31c681e`). `.env` not overwritten. No migrations run.

### PostgreSQL counts

| Table | Before | After |
|-------|--------|-------|
| devices | 5 | 5 |
| device_models | 5 | 5 |
| feature_windows | 1500 | 1500 |
| detection_events | 10000 | 10000 (cap; prune retained ceiling) |
| enforcement_events | 66 | 76 |
| trust_history | 19 | 19 |
| administrators | 3 | 3 |
| system_health | 8 | 9 |
| login_attempts | 6 | 16 |
| security_alerts | 2 | 2 |

Count deltas explained by firewall recreate/reconcile + verification logins + one committed canary `device_updated` event (raw canary retained in DB; redacted in API). Volume `lab_lab-pg-data` untouched. Postgres not published on host `:5432`.

### Post-deploy verification summary

- Static `/phase1`, `/trust_timeline.js`, `/vendor/chart.umd.min.js` → 200
- `/p1/status`: ready, auth enabled, users configured, cloud disabled, firewall_ready
- Admin login OK; invalid login 401; logout revokes; bad token 401; viewer audit 403
- Admin overview backend `postgresql`; 5 devices
- Audit canary: API leaks `[]`; stored raw canary present; device_ip `172.20.0.10`
- Browser (Tailscale, 1440×900): API LIVE; TrustTimeline present; legend filter OK; forced history render → score + threshold bands; `sameInstance=true`; no `/cloud/*` polling; Users/Admin present
- Firewall healthy; `ct state established,related accept` present in `inet trustedge`
- **Reboot:** `systemctl reboot` failed (`Interactive authentication required`). Not forced. Prior cold-start remains last reboot evidence.

### Rollback status

**Not required.** Restore available via `pre-dashboard-20261111T103657Z` image tag + `$BDIR/app-tree`.

### Physical IoT commissioning

**Still pending** (separate gate). Checklist in `docs/RELEASE_READINESS_AND_ROLLBACK.md` §Physical commissioning checklist.

---

## Dashboard modes deploy (2026-11-13)

**Feature:** Single-dashboard mode selector — `Docker Simulation` / `Physical Device Observation`.

### Files changed
- `trustedge/static/phase1.html` — top-right mode switch, mode filtering, timeline race fix, physical empty state
- `trustedge/phase1_compat.py` — `observation_context_for_ip()` + `observation_context` / `simulated` on `device_view`
- `tests/test_dashboard_modes.py` — new
- Prior accepted delta still included: `trustedge/api.py`, `trustedge/static/trust_timeline.js`

### Pi deployment
- Host: `rpi` via LAN `192.168.31.19` (Tailscale SSH timed out during this window)
- Backup: `/home/pi/trustedge-backups/dashboard-modes-20261113T105201Z`
- Previous image: `trustedge-lab-firewall:pre-modes-20261113T105201Z` (`sha256:c921708a…f298e3`)
- New image: `sha256:28cb1e187e9f1b0b2be5c9c4e29e4fec0edd1be9b4b1acc51d3ad731d7ccefaa` (`:modes-20261113T105201Z`)
- Firewall recreated only; PostgreSQL volume preserved
- PG counts unchanged: devices=5, device_models=5, feature_windows=1500, detection_events=10000, trust_history=19, administrators=3
- Pi API: 5× `docker_simulation`, 0× `physical_observation`
- Host reboot: not performed (requires interactive sudo). Operator command: `sudo systemctl reboot`

### Tests
- Full suite: 163 ran, 1 failed (pre-existing policy `established,related` expectation), 2 skipped
- Mode unit tests: OK
- Local browser 1440×900: both modes verified; session preserved; screenshots under `docs/assets/`

### Physical commissioning
**PENDING** — no `192.168.10.0/24` devices enrolled on the Pi yet.
