# TRUSTEDGE STAGE 5.3 — EVALUATOR LIFECYCLE, IPC AND RUNTIME RELIABILITY

**Date:** 2026-11-14  
**Pi deployment:** NO  
**Live AF_PACKET:** NO  
**Physical enforcement:** INTENTIONALLY DISABLED

## Verdict

**STAGE 5.3 LOCALLY COMPLETE** — Phase 2 `put_nowait`-first delivery implemented and tested; evaluator lifecycle defined; IPC framing adversarial tests pass; kill-switch unchanged (default OFF).

## Baseline gaps closed

| Gap | Resolution |
|-----|------------|
| Tee used blocking `phase2.put` after source drain | Replaced enabled path with `Phase2PrimaryExportQueue`: Phase 2 `put_nowait` first; Phase 1 only after accept |
| No formal evaluator lifecycle | `physical_phase1/lifecycle.py` — states DISABLED…FAILED; in-process + subprocess managers |
| IPC framing edge cases | Partial multi-frame decode + oversized rejection tests |

## Implementation

### Phase 2 primary delivery (`host_capture/phase2_primary.py`)

```
capture.put_nowait(pkt)
  → phase2.put_nowait(pkt)   # Full propagates → capture drop
  → on success: seq++, phase1 put_nowait / loss
```

`wire_capture_queues()` (enabled) returns this capture queue + inner phase2 queue for `SlidingFeatureEngine`.

### Evaluator lifecycle (`physical_phase1/lifecycle.py`)

States: DISABLED, STARTING, RUNNING, DEGRADED, STOPPING, STOPPED, FAILED.  
`InProcessEvaluatorLifecycle` for local tests; `SubprocessEvaluatorLifecycle` for `python -m physical_phase1`.  
Export OFF → DISABLED (no launch). Duplicate start refused. Bounded stop. `enforcement_available=false`.

Independent entry point remains `python -m physical_phase1`.

### Host runtime

Canonical `phase1_export` / `pi_service` continue to call `wire_capture_queues()` — automatically pick up put_nowait-first behavior. No duplicate sibling sync.

## Tests

| Suite | Result |
|-------|--------|
| Stage 5.3 + wire/IPC/adversarial | **49 passed** (`STAGE53_RELATED.txt`) |
| Physical + dashboard + 5.1–5.3 | See `PHYSICAL_PLUS_53.txt` |

## Kill-switch

`TRUSTEDGE_PHASE1_EXPORT` default OFF; invalid → fail-closed. Unchanged.

## Enforcement

No nftables in lifecycle/phase2_primary. Observation-only.

## Remaining (not Stage 5.3 blockers)

- Live Pi evaluator systemd commissioning → Stage 6 docs / future auth
- Full suite pre-existing auth/nft failures (reconfirmed in Stage 5 final)

Evidence: `evidence/stage5.3/`
