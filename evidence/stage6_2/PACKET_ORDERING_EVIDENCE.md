# Packet ordering evidence (Stage 6.2)

## Proof points

| Test | Assertion |
|------|-----------|
| `test_put_nowait_phase2_before_phase1` | Order list `['phase2','phase1']`; Phase 2 qsize==1 before Phase 1 callback |
| `test_metadata_integrity_and_ordering` | 10 packets identical object order on Phase 2 queue; seq==10 |
| `test_put_nowait_full_semantics_unchanged` | Third put raises `queue.Full`; Phase 1 considered==2 |
| `test_phase1_exception_does_not_block_or_drop_phase2` | Phase 1 raises; Phase 2 still holds packet |

## Implementation anchor

`host_capture/phase2_primary.py` `Phase2PrimaryExportQueue.put_nowait`:

1. `self._phase2.put_nowait(item)`  
2. `try: self._on_accepted(item) except Exception: pass`

## Output

See `STAGE62_UNIT_TESTS.txt` — all related tests PASSED.
