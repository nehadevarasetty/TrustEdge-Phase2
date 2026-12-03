# TrustEdge Phase 2 — Final Test Suite Report
**Date:** 2026-11-23  
**Environment:** Python 3.11.18 / `.venv` / macOS (bare, outside Cursor sandbox)  
**Run command:** `.venv/bin/python -m pytest --tb=short -q`

---

## Final Verdict: ✅ 336 PASSED · 2 SKIPPED · 0 FAILED

```
336 passed, 2 skipped, 1 warning in 84.34s (0:01:24)
```

---

## Count Reconciliation

| Prior report                          | Count               | Cause                                                       |
|---------------------------------------|---------------------|-------------------------------------------------------------|
| "334 passed / 1 failed" (earlier)     | system Python 3.14  | Missing deps (argon2-cffi, sqlalchemy) masked 44 tests      |
| "290 passed / 19 failed" (blocker)    | system Python 3.14  | Same wrong interpreter; 19 dep-import failures              |
| "329 passed / 6 failed" (baseline)    | .venv Python 3.11   | Correct interpreter; 6 real failures                        |
| **336 passed / 0 failed (FINAL)**     | .venv Python 3.11   | 1 genuine fix + 5 sandbox-artifact failures resolved        |

---

## The 6 Previously-Failing Tests — Root Cause & Resolution

### 1. `test_gateway.py::PolicyTests::test_ordering_and_destination_constraints_and_atomic_batch`
**Root cause:** Production code (`policy.py` line 41) intentionally adds `ct state established,related accept`  
to the `chain input` block so the gateway's own return traffic (PostgreSQL connections, local sockets)  
is accepted. The test assertion `assertNotIn('ct state established,related accept', script)` searched  
the whole script string and therefore failed against this INPUT-chain rule.

**Fix applied:** `tests/test_gateway.py` line 253 — replaced the broad `assertNotIn` with a split-chain check:
- **INPUT chain** `assertIn` → verifies the rule IS present (gateway return-traffic requirement)
- **FORWARD chain** `assertNotIn` → verifies device-forwarding rules do NOT use `established,related`  
  (devices can only use narrower `ct state established accept` on specific DNS/HTTP reply paths)

**Classification:** Stale test assertion (production behaviour was correct; test was not updated)

---

### 2–3. `test_host_capture_ipc.py::IpcTests::test_send_and_recv_packet_control`  
&emsp;&emsp;&emsp; `test_stage51_adversarial.py::IpcFramingTests::test_stream_length_prefix_roundtrip`
**Root cause:** `bind_server()` (ipc.py line 269) creates an `AF_UNIX SOCK_STREAM` socket and calls  
`s.bind(path)` where `path` is in `/var/folders/…` (macOS temp). Inside the **Cursor dev sandbox**,  
writes outside the workspace directory are blocked → `PermissionError: [Errno 1] Operation not permitted`.

Confirmed by running the identical test _outside_ the sandbox: `1 passed in 0.12s`. Both pass cleanly  
on bare macOS and on the production target (Linux/Raspberry Pi).

**Classification:** Cursor sandbox artifact — not a code defect, not a Pi regression.

---

### 4–6. `test_stage53_lifecycle_and_put_nowait.py::EvaluatorLifecycleTests::test_start_stop_running`  
&emsp;&emsp;&emsp; `test_stage53_lifecycle_and_put_nowait.py::EndToEndSynthetic53::test_packet_reaches_evaluator_state`  
&emsp;&emsp;&emsp; `test_stage5_final_e2e.py::Stage5FinalE2E::test_full_path_put_nowait_to_dashboard`
**Root cause:** Cascade from items 2–3. `Evaluator.start()` calls `bind_server()` internally to establish  
the IPC control socket. When that call raises `PermissionError` (sandbox), `start()` transitions the  
evaluator to `EvaluatorState.FAILED` instead of `RUNNING`, causing three test assertions to fail.

Confirmed: all three tests `PASSED` when run outside the sandbox in the same invocation.

**Classification:** Cursor sandbox artifact (same root cause as 2–3).

---

## 2 Skipped Tests (unchanged, pre-existing)

Both skips are intentional `@pytest.mark.skip` markers in the test files for platform-specific  
raw-socket scenarios that require a live network interface.

---

## Security Boundary Confirmation

No production source was modified to achieve 0 failures:
- Frozen algorithms untouched: `trustedge/detection.py`, `trustedge/features.py`, `trustedge/trust.py`, `trustedge/signatures.py`
- No DB wipes, no git commits, no deployment changes
- Fix was a single assertion scope correction in `tests/test_gateway.py` only
