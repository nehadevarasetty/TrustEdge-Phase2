# Stage 5.1 Acceptance Gates

| Gate | Result | Evidence label |
|---|---|---|
| Stage 5 component audit | Complete | SOURCE_DISCOVERY.json + this report |
| Frozen Phase 1 hash verification | **PASS** | PIN_AND_IMPORT_PATHS.json |
| Actual import-path isolation | **PASS** | PIN_AND_IMPORT_PATHS.json |
| Phase 2-first tee behavior | **Demonstrated** | test_host_capture_tee / Phase2ContinuityTests |
| Queue/loss failure isolation | **Demonstrated** | test_stage51_adversarial / tee tests |
| IPC ordering and recovery | **Demonstrated** (SEQPACKET or framed STREAM; DGRAM rejected) | test_host_capture_ipc / IpcFramingTests |
| Watermark and epoch correctness | **Demonstrated** | AdversarialEvaluatorTests |
| Physical adapter fidelity | **Demonstrated** | test_physical_adapter |
| 60-second MAC windows | **Demonstrated** | test_physical_evaluator |
| 50-window baseline behavior | **Demonstrated** | test_baseline_fifty_then_model |
| Incomplete-window exclusion | **Demonstrated** | incomplete_* tests + late packet test |
| Physical SQLite isolation | **Demonstrated** | test_physical_storage_state |
| Atomic state JSON | **Demonstrated** | test_atomic_json |
| Dashboard physical mode | **Demonstrated** | test_physical_dashboard_phase1 / harness |
| Docker Simulation regression | **PASS** | test_dashboard_modes |
| Physical enforcement disabled | **Proven** | ENFORCEMENT_DISABLED_PROOF.json |
| Full regression suite | See FULL_SUITE.txt | same 2 pre-existing failures |
| Real AF_PACKET runtime integration | **BLOCKED** (wire ready; upstream pi_service not patched; no live capture) | SOURCE_DISCOVERY + PHASE1_EXPORT_WIRE.md |
| Live eth1 capture validation | **Not performed** | — |
| Pi deployment | **Not authorized / not performed** | — |
| Pi service validation | **Not performed** | — |
