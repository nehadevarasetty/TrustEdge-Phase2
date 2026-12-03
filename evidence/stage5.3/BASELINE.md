# Stage 5.3 Baseline (pre-implementation)

**Date:** 2026-11-14

## Repositories

| Repo | Path | Branch | Notes |
|------|------|--------|-------|
| Integration | `/Users/nihaarikapv/cursor/trustedge-phase2-integration` | `phase-a-software-release` | Stage 5.1/5.2 components; dirty WT (pre-existing) |
| Host runtime | `/Users/nihaarikapv/cursor/trustedge-phase2-nihaarika` | `trustedge/final-integration-2026` | `pi_service.py` modified; `phase1_export.py` untracked |

## Frozen pin hashes

All 8 required hashes **MATCH** (see pin verification command output in session).

## Architecture gaps identified (pre-5.3)

1. **Phase 2 delivery order:** Current tee uses `phase2_queue.put()` (blocking) after draining a source queue. Stage 5.3 requires **Phase 2 `put_nowait` first** with original Full=drop semantics, then Phase 1 only on success.
2. **Evaluator lifecycle:** No formal DISABLED/STARTING/RUNNING/… states; `__main__` exists but no managed lifecycle from host runtime; no subprocess supervisor.
3. **IPC:** Production transport prefers SEQPACKET/STREAM; adversarial framing tests exist but need re-confirm outside sandbox.
4. **Pi evaluator launch:** Pending / not authorized.

## Historical Stage 5.2 results (not re-assumed)

- 13 Stage 5.2 tests passed; 79 related; full suite 246 pass / 2 fail / 2 skip.
- Failures: login refresh 401; nft ordering.

Baseline related re-run recorded in `BASELINE_RELATED.txt` (sandbox may fail AF_UNIX binds).
