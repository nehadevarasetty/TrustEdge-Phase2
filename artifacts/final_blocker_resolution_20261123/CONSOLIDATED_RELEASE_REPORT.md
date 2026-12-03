# TRUSTEDGE — Consolidated Release Report (Lead Integration)

**Verdict: PARTIAL**  
**When:** 2026-11-23  
**Workspace:** `/Users/nihaarikapv/cursor/trustedge-phase2-integration` (branch `phase-a-software-release`; uncommitted tree preserved; **no commit/push**)  
**Package:** `artifacts/final_blocker_resolution_20261123/` (+ mirror under agent1 worktree `artifacts/final_release_blocker_resolution_20261123/`)

---

## Executive summary

Agents 1–4 source deliverables are **merged and reviewed in canonical**. Core agent regression suites **pass**. Live Pi still serves **pre-merge** `phase1.html` / `trust_timeline.js` (root-owned RO bind mounts; sudo password required) and an **old** MailHog overlay (no maildir volume; systemd omits `-f docker-compose.mailhog.yml`). Browser scenarios **1–3 FAIL on live Pi** with direct evidence of the bugs the merge fixes. MailHog recreate / firewall recreate / systemd edit were **not performed** — approval required (see `APPROVAL_PACKAGE.md`). Evaluator PID/health baseline **holds**.

---

## 1. Root causes fixed (in canonical source)

| Blocker | Root cause | Fix |
|---------|------------|-----|
| Anomaly Events stuck “Loading…” | Superseded `fetchAnomalyEvents()` early-return without generation-gated `finally` | Agent 1: try/catch/`finally` clears `_anomalyLoading` only for active gen |
| Trust Timeline blank first paint | Chart.js init at 0-size / default 300×150; bare double-rAF + `forceResize` | Agent 3: measurable-host deferral in `trust_timeline.js`; lead call-sites `runAfterTimelineReady` / `renderWhenReady` / `notifyHostVisible` |
| MailHog inbox wiped on recreate | No maildir volume; overlay often omitted from systemd | Agent 2: `MH_STORAGE=maildir` + `mailhog-maildir`; unit examples always include overlay |
| Notify watermark lost / inert | Missing host dir/bind; wrong path | Agent 2: `/var/lib/trustedge/notify/` bind + env |
| nftables safety test false-positive | Substring match on comment “never mutates nftables here” | Agent 4: AST helpers + rewritten `SafetyTests` |

---

## 2. Per-agent review outcome

| Agent | Worktree / ID | Diff reviewed? | Tests reviewed? | Outcome |
|-------|---------------|----------------|-----------------|---------|
| **A1** Anomaly lifecycle | `trustedge-agent1-anomaly-lifecycle` / `5c12bbbb-…` | **Yes** — `phase1.html` anomaly `finally` identical to canonical; A1 timeline call-sites would **revert** A3 (not applied) | **Yes** — `test_anomaly_events_lifecycle.py` **10/10** | **Complete** (source in canonical) |
| **A2** MailHog persistence | `trustedge-agent2-mailhog-persistence` / `fd550725-…` | **Yes** — compose/systemd/notify files **SHA-identical** to canonical | Compose config merge validated locally | **Complete** (source); **live Pi not activated** |
| **A3** Trust Timeline | `trustedge-agent3-trust-timeline` / `33fb9679-…` | **Yes** — `trust_timeline.js` + tests **SHA-identical**; call-site patches already on canonical `phase1.html` | **Yes** — `test_trust_timeline_js.py` **16/16** | **Complete** (source in canonical) |
| **A4** Test/security | No worktree; wrote in-place / `52a325e4-…` | **Yes** — `tests/helpers/ast_imports.py` + `SafetyTests` | **Yes** — `test_physical_evaluator.py` **17/17** incl. AST safety | **Complete** |

**Conflict resolution:** Canonical `phase1.html` = Agent 1 anomaly lifecycle **plus** Agent 3 call-sites (`c56aadc1…`). Blind copy of A1 `phase1.html` (`f5efe84e…`) was **rejected** (would undo timeline helpers).

---

## 3. Modified files + SHA-256 (canonical)

| File | SHA-256 |
|------|---------|
| `trustedge/static/phase1.html` | `c56aadc10b9d94859ec0a8688b71b361e318036193e8b27ebea7d3bed5386168` |
| `trustedge/static/trust_timeline.js` | `7ee4225e4243740a52dd8d576ccd048f97b8f30bd69ab4cc06417eb7d83c96d3` |
| `tests/test_anomaly_events_lifecycle.py` | `9c0b96064b3035d668df91741a380a5c0c9e5a526dc9a071bdc85f270610b84e` |
| `tests/test_trust_timeline_js.py` | `627072be7d313935512ace292195113c866ad28caa72f4f73bf1a47566f26305` |
| `tests/test_physical_evaluator.py` | `ae38fb38d19f1b8f33e9292c4e14787e7f4a9b27cc1fd98c30d4dd8bb50a1844` |
| `tests/helpers/ast_imports.py` | `1f8918710676133a165672bc61ceab704702461f54a98cf15ab9dd2afaf640f3` |
| `tests/helpers/__init__.py` | `3965461dbced2db210a6debabea03fd77b62ba7dd7861058ca478675bf5b26d9` |
| `lab/docker-compose.mailhog.yml` | `dcf50b4bd91d4ed0b34104826a1fe14b2ed4c4db7ec41666058ac837f98c0150` |
| `lab/docker-compose.physical-phase1.yml` | `f887e071a520a279798ed6e40dec57601b2478dfcb13d2a37b2da8df9c53dad7` |
| `deploy/trustedge-lab.service.example` | `4092c6356753e3aaaf71b685b072bb80dd86ff937919ff8b1683a829effd8ad5` |
| `deployment/raspberry-pi/trustedge-lab.service.example` | `cddda13a5daf362d5e7e6c854c3272f8ae622ca4db9fc75c7d9196499773e669` |
| `docs/MAILHOG_DEPLOYMENT_PREP.md` | `28af979d030f69722099947d22c1fe93a169e9ad8aaee54d92f2e46adca7e87c` |
| `trustedge/notifications.py` | `8e8755a5878aa0400a176b537f47aee053317e4aff9cb281361697f9773e8fb1` |
| `trustedge/physical_notify_watch.py` | `30946d22b80ecea618164e8c3dfd32fc5ef64eed0c793be4a5f32cae6cfe4ea4` |

Also: `artifacts/final_blocker_resolution_20261123/SHA256SUMS.txt`

---

## 4. Regression test results

### Agent core suite (this lead pass) — **57 passed / 0 failed**

| Suite | Result |
|-------|--------|
| `tests/test_anomaly_events_lifecycle.py` | 10 passed (incl. generation-gated finally contract + Node races) |
| `tests/test_trust_timeline_js.py` | 16 passed (first-paint helpers, no duplicate Chart, anomaly≠trust) |
| `tests/test_physical_evaluator.py` | 17 passed (**AST nftables safety PASS**) |
| `tests/test_notifications_mail.py` | 9 passed |
| `tests/test_dashboard_modes.py` | 5 passed |

### Full `tests/` (venv)

| Result | Count | Notes |
|--------|-------|-------|
| Passed | **334** | Sandbox run 329 + 5 IPC rechecks outside sandbox |
| Failed | **1** | `tests/test_gateway.py::PolicyTests::test_ordering_and_destination_constraints_and_atomic_batch` — pre-existing nft `ct state established,related` expectation; **out of ownership** |
| Skipped | **3** | |

Evidence: `pytest_core.txt`, `pytest_full.txt`, `pytest_rerun_failures.txt` in this package.

---

## 5. Browser evidence (live Pi `http://192.168.31.19:5001/phase1`)

**Deploy gate:** Pi static hashes ≠ canonical. Host files root-owned; container bind mounts `RW=false`; sudo password required — **UI fixes not on Pi**.

| Asset | Pi SHA-256 | Canonical |
|-------|------------|-----------|
| `phase1.html` | `dc3a20af…` | `c56aadc1…` |
| `trust_timeline.js` | `8b2ae51d…` (A1-era) | `7ee4225e…` (A3) |

### Live JS probe (pre-deploy)

- `fetchAnomalyEvents.toString()` **lacks `finally`**
- `TrustTimeline.runAfterTimelineReady` **absent**
- `_anomalyLoading === true` already stuck before/during tests

### Scenario results (must use real dashboard — recorded)

| # | Scenario | Result | Evidence |
|---|----------|--------|----------|
| **1** | Rapid Physical→Docker→Physical with anomaly fetches | **FAIL** | UI text `Loading anomaly events...`; `_anomalyLoading=true` after switches (gen 41→45) |
| **2** | Trust Timeline first open both modes | **FAIL** | Canvas bitmap **300×150** while client **589×422**; `Chart.getChart` **null**; blank timeline panel screenshot |
| **3** | Navigate away/back repeatedly | **FAIL / inconclusive paint** | Still 300×150, no chart; instance count stayed 1 (no duplicate Chart) but **no successful first paint** |
| **8** | Physical/Docker isolation | **PARTIAL / blocked by #1** | Mode banner correctly shows Physical (`192.168.10.0/24`, enforcement unavailable). Anomaly table stuck Loading — cannot confirm CSV/rows isolation on UI until static deploy |

Screenshot reference: Trust Timeline blank under Physical mode (browser capture ~14:29 IST).

**After static sync + hard refresh, re-run 1–3,8 — expected PASS per unit tests.**

---

## 6. MailHog persistence / systemd / watermark

### Live Pi **before** activation

| Check | Status |
|-------|--------|
| `trustedge-lab.service` includes `docker-compose.mailhog.yml`? | **NO** — only `docker-compose.yml` + `docker-compose.physical-phase1.yml` |
| Pi `docker-compose.mailhog.yml` SHA | `a8ac263b…` (**≠** canonical `dcf50b4b…`) |
| `MH_STORAGE=maildir` / volume `mailhog-maildir` | **Absent** on Pi overlay / running container mounts `[]` |
| `/var/lib/trustedge/notify/` | **Missing** |
| Watermark file | **Absent** (old path also absent) |
| MailHog container | Running (healthy); created historically with 3-file compose label, but **systemd reconcile would omit overlay** |
| Firewall SMTP/notify env | **Not applied** on running firewall (no `TRUSTEDGE_SMTP_*` / watermark env) |

### Canonical compose merge proof (local)

`docker compose -f docker-compose.yml -f docker-compose.physical-phase1.yml -f docker-compose.mailhog.yml config` → **OK**, includes:

- `MH_STORAGE: maildir`, `MH_MAILDIR_PATH: /maildir`
- volume `lab_mailhog-maildir`
- `TRUSTEDGE_PHYSICAL_NOTIFY_WATERMARK: /var/lib/trustedge/notify/physical-notify-watermark.json`
- bind `/var/lib/trustedge/notify`
- `TRUSTEDGE_SMTP_HOST: mailhog`, port 1025 (not published)

### MailHog before/after persistence

**Not executed.** Approval gate: sync new overlay → create notify dir → **MailHog-only** recreate retaining volume → prove messages survive → **firewall recreate only after explicit approval**. Exact commands: `APPROVAL_PACKAGE.md` §§C–F.

---

## 7. Evaluator health / PID (item 10)

| Check | Observed | Baseline | Status |
|-------|----------|----------|--------|
| MainPID | **1302** | 1302 | **PASS** |
| ActiveEnterTimestamp | **Fri 2026-11-20 22:54:17 IST** | same | **PASS** |
| ActiveState | active | — | **PASS** |
| `live_enabled` | **False** | — | **PASS** |
| `enforcement_available` | **False** | — | **PASS** |
| `desired_quarantine_macs` | **[]** | empty | **PASS** |
| TRUSTEDGE_LIVE | Not observed enabling live apply; plan mode `armed` | absent | **PASS** |
| Artificial health change | None | — | **PASS** |

No evaluator restart performed.

---

## 8. Deployment actions taken vs pending approval

### Taken (this lead pass)

- Reviewed A1–A4 diffs/transcripts; confirmed canonical merge (A1+A3 three-way on `phase1.html`).
- Ran core + full regression; AST safety confirmed.
- Read-only Pi inspection (unit, compose, mounts, evaluator, plan JSON).
- Browser login + scenarios 1–3,8 against **current** Pi UI (pre-deploy FAIL evidence).
- Canonical compose merge proof for new MailHog overlay.
- Attempted static deploy: **blocked** (RO bind + sudo password). Backup of current Pi static taken to `/tmp/trustedge-static-backup-20261123_142738/` (pre-change hashes only).

### Pending explicit approval (+ sudo on Pi)

1. Sync canonical `phase1.html`, `trust_timeline.js`, `physical_notify_watch.py`, `docker-compose.mailhog.yml` to Pi paths in `APPROVAL_PACKAGE.md` §A.
2. Backup + edit `/etc/systemd/system/trustedge-lab.service` to add `-f docker-compose.mailhog.yml`; `daemon-reload`.
3. `mkdir -p /var/lib/trustedge/notify`.
4. MailHog-only recreate (retain volume).
5. Firewall recreate (**separate explicit approval**).
6. Re-run browser scenarios 1–3,8; MailHog persistence proof.

---

## 9. Unresolved blockers

1. **Pi static not updated** — sudo required; RO mounts; browser FAIL until sync.
2. **MailHog persistence not live** — old overlay + no volume + systemd omit.
3. **Notify watermark path not provisioned** on host.
4. **Firewall recreate** gated on explicit user approval (not granted in this chat).
5. Pre-existing gateway PolicyTests failure (unrelated).

---

## 10. Verdict

| Scope | Result |
|-------|--------|
| Source integration Agents 1–4 | **PASS** |
| Combined unit/regression (agent-owned) | **PASS** (57/57 core; 334/338 full with 1 unrelated fail) |
| Live Pi UI scenarios 1–3 | **FAIL** (pre-deploy assets) |
| Live MailHog persistence / systemd | **NOT DONE** (approval) |
| Evaluator safety baseline | **PASS** |
| **Overall** | **PARTIAL** |

**Next operator action:** Approve `APPROVAL_PACKAGE.md` (static sync at minimum to unblock browser re-proof; MailHog+firewall recreates as separate gates).
