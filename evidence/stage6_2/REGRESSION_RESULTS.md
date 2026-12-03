# Regression results (Stage 6.2)

## Related suite

```
80 passed in 27.42s
```

Files: Stage 6.2, 5.3, 5.2, 5 final E2E, host_capture IPC/tee, physical evaluator/storage/dashboard/adapter.

## Full suite

```
2 failed, 273 passed, 2 skipped, 1 warning in 152.07s
```

(Was 260 passed before Stage 6.2 tests; +13 Stage 6.2 = 273.)

## Failures (pre-existing)

```
FAILED tests/test_backend_hardening.py::AuthAndApiHardeningTests::test_login_refresh_and_unauthorized
FAILED tests/test_gateway.py::PolicyTests::test_ordering_and_destination_constraints_and_atomic_batch
```

## Skipped

2 skipped (suite baseline; not Stage 6.2-specific). Live Pi tests not present / not run.
