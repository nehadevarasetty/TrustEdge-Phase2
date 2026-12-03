# Failure-isolation test results (Stage 6.2)

| Scenario | Test | Phase 2 continues? | Result |
|----------|------|--------------------|--------|
| Evaluator unavailable (no IPC listener) | `test_evaluator_unavailable_phase2_continues` | Yes — 5/5 delivered ordered | PASS |
| Phase 1 export queue full | `test_phase1_queue_full_phase2_intact` | Yes — 5 on Phase 2; loss counted | PASS |
| Export / epoch restart | `test_exporter_disconnect_and_restart_epoch` | Yes — epoch increments; packets retained | PASS |
| IPC send failure | `test_ipc_send_failure_does_not_block_phase2` | Yes | PASS |
| Malformed metadata | `test_malformed_metadata_skipped_for_phase1_only` | Yes — junk on Phase 2; Phase 1 skips | PASS |
| Phase 1 exception | `test_phase1_exception_does_not_block_or_drop_phase2` | Yes | PASS |

Evaluator process crash under live systemd: **NOT VERIFIED** (no Pi).
