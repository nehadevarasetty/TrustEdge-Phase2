# Evaluator lifecycle test results (Stage 6.2)

| Check | Test | Result |
|-------|------|--------|
| Startup / shutdown / restart | `test_startup_shutdown_restart_duplicate_prevention` | PASS |
| Duplicate start while RUNNING | same | PASS (returns RUNNING; no second bind) |
| Repeated start/stop vs Phase 2 | `test_repeated_start_stop_phase2_unaffected` | PASS |
| Export disabled | `test_export_disabled_no_lifecycle` | PASS |
| Host `wire_phase1_export` disabled parity | `test_host_phase1_export_module_disabled_parity` | PASS |

## systemd behaviour (documented, not live-tested)

See corrected `deployment/raspberry-pi/trustedge-phase1-evaluator.service.example`:

- `WorkingDirectory` + `PYTHONPATH` set  
- `TimeoutStopSec=10`, `KillMode=mixed`  
- `StartLimitBurst=5` / `StartLimitIntervalSec=60`  
- Live unit install: **NOT VERIFIED**
