# Stage 6.2 — Integration verification report

**Timestamp (UTC):** 2026-11-14T08:15:19Z  
**Scope:** Local synthetic verification of Phase 2 → Phase 1 export integration.  
**Pi access:** NONE

## Summary

| Area | Result |
|------|--------|
| B1 Packet delivery / ordering | **PASS** (13/13 Stage 6.2 unit tests; put_nowait-first proven) |
| B2 Failure isolation | **PASS** (evaluator unavailable, queue full, IPC fail, malformed meta, epoch restart) |
| B3 Evaluator lifecycle | **PASS** (start/stop/restart/duplicate prevention; export OFF) |
| B4 Regression / parity | **PASS** for Phase 1 pin + related suites; full suite **2 pre-existing FAIL** |
| Live eth1 / Pi | **NOT VERIFIED** |

## Commands

```bash
cd /Users/nihaarikapv/cursor/trustedge-phase2-integration
PYTHONPATH="/Users/nihaarikapv/cursor/trustedge-phase2-nihaarika/src:$PWD" \
  .venv/bin/python -m pytest tests/test_stage62_host_runtime_integration.py -v --tb=short
# → 13 passed in 3.18s

PYTHONPATH="…" .venv/bin/python -m pytest \
  tests/test_stage62_host_runtime_integration.py \
  tests/test_stage53_lifecycle_and_put_nowait.py \
  tests/test_stage52_host_runtime_wire.py \
  tests/test_stage5_final_e2e.py \
  tests/test_host_capture_ipc.py \
  tests/test_host_capture_tee.py \
  tests/test_physical_evaluator.py \
  tests/test_physical_storage_state.py \
  tests/test_physical_dashboard_phase1.py \
  tests/test_physical_adapter.py -q
# → 80 passed in 27.42s

PYTHONPATH="…" .venv/bin/python -m pytest -q --tb=line
# → 2 failed, 273 passed, 2 skipped in 152.07s
```

## Pre-existing failures (unchanged)

1. `test_login_refresh_and_unauthorized` — 401 ≠ 200  
2. `test_ordering_and_destination_constraints_and_atomic_batch` — nft ordering  

Unrelated to Phase 1 export path (present since Stage 5.1 evidence).

## Skipped

- Live AF_PACKET / eth1 — not authorized  
- Pi SSH / systemd install — not authorized  
- Full subprocess orphan under systemd KillMode — local in-process + unit tests only  

## Verdict

**Stage 6.2 integration verification: PASSED** for local synthetic scope.  
Separate authorization still required for Pi Phase A–C.
