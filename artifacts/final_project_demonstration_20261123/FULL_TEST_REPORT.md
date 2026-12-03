# TrustEdge Phase 2 — Full Automated Test Report
**Verified run:** 2026-11-23T09:49:06Z → 09:50:31Z  
**Log:** `logs/pytest_full_20261123T094906Z.txt`  
**Command:**
```bash
cd /Users/nihaarikapv/cursor/trustedge-phase2-integration
export PYTHONPATH="$PWD${PYTHONPATH:+:$PYTHONPATH}"   # also covered by tests/conftest.py now
.venv/bin/pytest tests/ -q --tb=line
```
**Environment:** Python 3.11.18 · `.venv` · macOS · outside Cursor sandbox (`required_permissions: all`)

## Exact totals (this run)

| Result | Count |
|--------|------:|
| **Passed** | **336** |
| **Failed** | **0** |
| **Skipped** | **2** |
| Warnings | 1 (sklearn ConvergenceWarning in densify test) |
| Duration | 84.43s |

Discovery: 338 tests collected (336 run + 2 skipped).

## Count reconciliation

| Prior claim | What it actually was |
|-------------|----------------------|
| 290 passed / 19 failed | System Python 3.14 without deps / wrong interpreter; many import failures |
| 334 passed / 1 failed | Earlier mixed environment; not the canonical `.venv` suite |
| 329 passed / 6 failed | Correct `.venv` **inside Cursor sandbox** — 5 IPC/lifecycle failures were AF_UNIX `PermissionError` on macOS temp sockets; 1 gateway assertion was stale |
| **336 passed / 0 failed** | Correct `.venv` **outside sandbox** after gateway test assertion fix |

## Fixes applied (tests only — no frozen algorithms changed)

1. **`tests/test_gateway.py`** — INPUT vs FORWARD split for `ct state established,related accept` (production INPUT rule is intentional; FORWARD must not carry the broad `related` form).
2. **`tests/conftest.py`** (this session) — inserts repo root on `sys.path` so `host_capture` / `physical_phase1` import without a manual `PYTHONPATH`.

## Investigation targets

| Target | Outcome |
|--------|---------|
| Gateway integration | Assertion corrected; passes |
| IPC tests | Pass outside sandbox; sandbox AF_UNIX bind blocked |
| Stage 5 integration | Same IPC root cause; pass outside sandbox |
| `test_no_nftables_in_physical_evaluator_imports` | PASS (AST import check, not substring) |

## Skipped (2)

Platform / live-interface skips already marked in-suite (raw-socket scenarios). Unchanged.

## Security confirmation

No changes to frozen Phase 1 scoring, features, hard rules, or tier transition logic were made to green the suite.
