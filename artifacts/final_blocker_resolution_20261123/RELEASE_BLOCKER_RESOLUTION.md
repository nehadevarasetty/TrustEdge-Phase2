# TRUSTEDGE — Release blocker resolution (lead merge)

**Verdict:** Source integration **COMPLETE** in main workspace. Live Pi recreate **NOT performed** — awaiting approval.  
**When:** 2026-11-23  
**Workspace:** `/Users/nihaarikapv/cursor/trustedge-phase2-integration` (branch `phase-a-software-release`, dirty/uncommitted preserved; file copies only — no commit/push).

---

## 1. Root causes fixed (in source)

| Blocker | Root cause | Fix landed |
|---------|------------|------------|
| Anomaly Events stuck on “Loading…” | Superseded fetch early-return left `_anomalyLoading` true; mode-switch races | Agent1: generation + `finally` clears loading only for current gen; mode switch resets rows/hint |
| Trust Timeline blank first paint | Chart.js init while `#page-timeline` unmeasurable / double-rAF + `forceResize` | Agent3: measurable-container deferral in `trust_timeline.js`; lead applied call-site `runAfterTimelineReady` / `renderWhenReady` / `notifyHostVisible` on Agent1 `phase1.html` |
| MailHog inbox wiped on recreate | No maildir volume; overlay omitted from systemd | Agent2: `docker-compose.mailhog.yml` MH_STORAGE=maildir + volume; unit examples include `-f docker-compose.mailhog.yml` |
| Notify watermark / mounts inert | Wrong/missing host path; modules not mounted | Agent2: watermark under `/var/lib/trustedge/notify/`; compose mounts + docs |
| nftables safety test false-positive | Substring match on comment “never mutates nftables here” | Agent4: AST import/call helpers; test rewritten |

---

## 2. Merge order executed

1. **Agent4** — already present in main (agent wrote in-place; no `trustedge-agent4-*` worktree). Kept `tests/helpers/*` + `test_physical_evaluator.py`.
2. **Agent2** — copied mailhog compose, `physical_notify_watch.py`, systemd examples, docs, activation artifacts.
3. **Agent3** — copied `trust_timeline.js`, `test_trust_timeline_js.py`, `AGENT3_PHASE1_MERGE.md`.
4. **Agent1** — copied `phase1.html`, `test_anomaly_events_lifecycle.py` (ignored Agent1 untracked reference copies of dashboard/timeline files).
5. **Lead patch** — applied `AGENT3_PHASE1_MERGE.md` Patches A+B+C onto Agent1 `phase1.html`.

### Conflicts resolved

- `phase1.html`: Agent1 content base; Agent3 call-sites applied after copy (no concurrent edit). Anomaly gen/`finally` gating preserved; timeline paths no longer use bare double-rAF/`forceResize`.
- `trust_timeline.js` / mailhog / notify: non-overlapping ownership — direct overwrite from agent worktrees.
- Agent4: no separate worktree; verified SHAs match agent report.

---

## 3. Modified files + SHA-256

See also `artifacts/final_blocker_resolution_20261123/SHA256SUMS.txt`.

| File | SHA-256 |
|------|---------|
| `trustedge/static/phase1.html` | `c56aadc10b9d94859ec0a8688b71b361e318036193e8b27ebea7d3bed5386168` |
| `trustedge/static/trust_timeline.js` | `7ee4225e4243740a52dd8d576ccd048f97b8f30bd69ab4cc06417eb7d83c96d3` |
| `trustedge/physical_notify_watch.py` | `30946d22b80ecea618164e8c3dfd32fc5ef64eed0c793be4a5f32cae6cfe4ea4` |
| `lab/docker-compose.mailhog.yml` | `dcf50b4bd91d4ed0b34104826a1fe14b2ed4c4db7ec41666058ac837f98c0150` |
| `deployment/raspberry-pi/trustedge-lab.service.example` | `cddda13a5daf362d5e7e6c854c3272f8ae622ca4db9fc75c7d9196499773e669` |
| `deploy/trustedge-lab.service.example` | `4092c6356753e3aaaf71b685b072bb80dd86ff937919ff8b1683a829effd8ad5` |
| `docs/MAILHOG_DEPLOYMENT_PREP.md` | `28af979d030f69722099947d22c1fe93a169e9ad8aaee54d92f2e46adca7e87c` |
| `tests/test_anomaly_events_lifecycle.py` | `9c0b96064b3035d668df91741a380a5c0c9e5a526dc9a071bdc85f270610b84e` |
| `tests/test_trust_timeline_js.py` | `627072be7d313935512ace292195113c866ad28caa72f4f73bf1a47566f26305` |
| `tests/test_physical_evaluator.py` | `ae38fb38d19f1b8f33e9292c4e14787e7f4a9b27cc1fd98c30d4dd8bb50a1844` |
| `tests/helpers/__init__.py` | `3965461dbced2db210a6debabea03fd77b62ba7dd7861058ca478675bf5b26d9` |
| `tests/helpers/ast_imports.py` | `1f8918710676133a165672bc61ceab704702461f54a98cf15ab9dd2afaf640f3` |

Notes:
- Agent1 alone SHA for `phase1.html` was `f5efe84e…`; post–Agent3 call-site merge SHA is `c56aadc1…`.
- Artifacts also refreshed under `artifacts/mailhog_persistence_activation/` and `artifacts/AGENT3_PHASE1_MERGE.md`.

---

## 4. Regression tests

### Required core suite — **57 passed / 0 failed**

| File | Result |
|------|--------|
| `tests/test_anomaly_events_lifecycle.py` | 10 passed |
| `tests/test_trust_timeline_js.py` | 16 passed |
| `tests/test_physical_evaluator.py` | 17 passed |
| `tests/test_notifications_mail.py` | 9 passed |
| `tests/test_dashboard_modes.py` | 5 passed |

Log: `artifacts/final_blocker_resolution_20261123/pytest_core.txt`

### Full `tests/` (venv; IPC rechecked outside sandbox)

| Result | Count |
|--------|-------|
| **Passed** | **334** |
| **Failed** | **1** (pre-existing, out of ownership) |
| **Skipped** | **3** |

Sole remaining failure: `tests/test_gateway.py::PolicyTests::test_ordering_and_destination_constraints_and_atomic_batch` — nft ruleset expectation vs `ct state established,related accept` (same as Agent4 noted; unrelated to this merge).

Sandbox initially reported 6 failures; 5 were `PermissionError` on IPC and cleared when re-run with full permissions (`pytest_rerun_failures.txt`).

---

## 5. What still needs live approval

**STOP — do not recreate until approved.** Package:  
`artifacts/final_blocker_resolution_20261123/APPROVAL_PACKAGE.md`

1. Sync to Pi dashboard tree:
   - `phase1.html`, `trust_timeline.js` → `/opt/trustedge-phase1-dashboard/trustedge/static/`
   - `physical_notify_watch.py` → `/opt/trustedge-phase1-dashboard/trustedge/`
   - `lab/docker-compose.mailhog.yml` → `/opt/trustedge-p1-stage/lab/`
2. Systemd: add `-f docker-compose.mailhog.yml` to ExecStart/Stop; daemon-reload.
3. Host: `mkdir -p /var/lib/trustedge/notify`.
4. Scoped recreate: **MailHog + firewall only** (evaluator untouched).
5. Browser proof: Anomaly Events mode-switch + Timeline cold first paint.
6. MailHog persistence proof: inbox survives MailHog recreate.

---

## 6. Evaluator safety reminders

- **PID unchanged** — do not restart evaluator unit or recreate evaluator container.
- **`TRUSTEDGE_LIVE` absent** — no live apply / enforcement enablement in this activation.
- **Quarantine empty** — this workstream must not mutate quarantine state.
- Enforcement remains **plan-only**.

---

## 7. Remaining blockers (pending live)

| Item | Status |
|------|--------|
| Browser proof — Anomaly Events no longer sticks after mode switch | Pending live (source fixed + unit tests green) |
| Browser proof — Trust Timeline first paint measurable | Pending live (source fixed + JS tests green) |
| MailHog maildir persistence across recreate | Pending live recreate + proof |
| Notify watermark file appears and advances; zero historical flood on firewall restart | Pending live |
| SMTP 1025 remains unpublished on host | Verify post-recreate |
| Gateway nft policy unit test | Pre-existing fail; not a release-blocker for dashboard/mailhog |

---

## 8. Paths for operators

| Artifact | Path |
|----------|------|
| This report | `artifacts/final_blocker_resolution_20261123/RELEASE_BLOCKER_RESOLUTION.md` |
| Approval package | `artifacts/final_blocker_resolution_20261123/APPROVAL_PACKAGE.md` |
| SHA-256 inventory | `artifacts/final_blocker_resolution_20261123/SHA256SUMS.txt` |
| Agent2 originals | `artifacts/final_blocker_resolution_20261123/agent2_mailhog/` + `artifacts/mailhog_persistence_activation/` |
| Agent3 merge notes | `artifacts/AGENT3_PHASE1_MERGE.md` |
| Agent4 security summary | `artifacts/final_blocker_resolution_20261123/agent4_security/SECURITY_REVIEW_SUMMARY.md` |
