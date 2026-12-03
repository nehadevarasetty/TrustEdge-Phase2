# Phase 2 parity evidence (Stage 6.2)

## Export OFF == legacy single queue

- `wire_capture_queues(TRUSTEDGE_PHASE1_EXPORT=0)` → `capture is phase2`  
- Host `wire_phase1_export(... export=0)` → same  
- `put_nowait` Full semantics unchanged when Phase 2 queue bounded  

## Export ON

- Phase 2 still receives via primary `put_nowait` before Phase 1  
- Feature engine consumes `phase2_queue` only  
- Capture collector API unchanged (`output.put_nowait`)  

## Unchanged by design (pin / policy)

- Frozen Phase 1 algorithms loaded only from `artifacts/phase1-release-pin` (`PIN_VERIFY.json` ok)  
- No physical nftables imports  
- Dashboard physical views force `enforcement_available=false`  
- Baseline requirement remains 50 complete windows  

## Live Phase 2 on Pi

**NOT VERIFIED** — no Pi access this stage.
