# Test Report
**Status:** Tested

## Full suite (final)

```
341 passed, 2 skipped, 0 failed
log: logs/pytest_full_completion_20261123.txt
```

Skipped: PowerShell parser unavailable on Mac host (expected); plus prior suite skips as applicable.

## Focused

- `tests/test_api_health_separation.py` — pass (incl. ephemeral helpers)
- `tests/test_physical_anomaly_events.py` — pass after total_eligible scan fix
- IPC lifecycle tests — pass outside sandbox (`all` permissions)

## Pi load

- 120/120 scoped endpoint polls HTTP 200 after stabilize
