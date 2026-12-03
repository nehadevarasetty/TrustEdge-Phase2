# Quarantine Traffic Rate Limiting — Implementation Report

**Date:** 2026-12-03  
**Scope:** Local repository only  
**Pi / LIVE / nft host mutation:** **Not performed**

## Summary

QUARANTINE now plans a **per-MAC nftables token-bucket rate limit** (default) instead of relying exclusively on hard drop. Excess packets are dropped; in-budget packets continue so the device stays observable. LIVE apply remains gated and default-off.

## Exact rate-limiting implementation

| Item | Value |
|------|--------|
| Mechanism | nftables `meter { ether saddr limit rate over N/second burst M packets } counter drop` |
| Default action | `TRUSTEDGE_PHYSICAL_QUARANTINE_ACTION=rate_limit` (optional `block` for legacy hard drop) |
| Default rate | `TRUSTEDGE_PHYSICAL_QUARANTINE_RATE_PPS=20` |
| Default burst | `TRUSTEDGE_PHYSICAL_QUARANTINE_BURST=40` |
| Interface | `eth1` only (`iifname eth1`) |
| Membership | MAC still added to `inet trustedge quarantine_mac` |
| Per-device | Meter keyed by `ether saddr` — **not** a shared global bucket |
| Chains | `input_physical` + `forward_physical` (a packet hits one hook; no double-limit on the same path) |
| Simulation | Pure-Python `TokenBucketLimiter` / `PerDeviceRateRegistry` (no kernel) |

Kernel-verified “applied” still means: MAC present in `quarantine_mac` after gated reconcile. Dashboard never treats a plan alone as active.

## Files modified / created

**Created**
- `physical_phase1/rate_limit.py`
- `trustedge/quarantine_rate_demo.py`
- `tests/test_quarantine_rate_limit.py`
- `docs/TRUSTEDGE_QUARANTINE_RATE_LIMIT_REPORT.md`

**Modified**
- `physical_phase1/enforcement.py` — rate-limit rule templates, structure, counters, restriction fields
- `physical_phase1/evaluator.py` — publish restriction fields
- `trustedge/physical_phase1_views.py` — dashboard restriction fields
- `trustedge/phase1_compat.py` — `/demo/quarantine-rate` APIs
- `trustedge/static/phase1.html` — Quarantine Traffic Restriction panel + Docker demo card

## Test results

```
tests/test_quarantine_rate_limit.py
tests/test_physical_enforcement_executor.py
tests/test_physical_dashboard_phase1.py
tests/test_physical_evaluator.py
tests/test_soft_anomaly_demo.py
```

(Re-run in this session — expect all green; Docker nft integration remains skip without daemon.)

Covered: per-device buckets, burst, excess drop, multi-device independence, allowlist/protected refusal, idempotent structure, lift/rollback status, planned vs applied_verified, simulation isolation from physical MAC/IP.

## Simulation results

Docker-only demo device `172.20.0.98` / `02:00:00:00:00:98`:
1. Registers via Gateway + SimulationPolicy (`:memory:`)
2. Hard `VOLUME_ANOMALY` → logical QUARANTINE
3. Applies simulated per-MAC rate limiter
4. Offers within-burst / excess / post-refill batches with real allow/drop counters
5. Lift → restriction clear; post-lift drops = 0

API: `GET/POST /demo/quarantine-rate`, `POST /demo/quarantine-rate/reset` (requires `observation_context=docker_simulation`).

## Remaining deployment requirements

1. Pi reachable again; promote code with **LIVE=0**
2. Optional: set rate/burst env on evaluator unit
3. LIVE enable still needs activation file + CapEff + allowlist — **out of scope here**
4. On-Pi proof of meter counters for `84:2a:fd:92:ae:91` after LIVE (manual)

## Limitations

- Per-MAC **allowed** packet counters are not always exposed by nft JSON; dropped aggregate is best-effort from rule counters. Simulation exposes both.
- Without LIVE, physical panel shows **planned** restriction only.
- Host/Docker nft integration test skipped when Docker daemon is down.
- No Pi deploy, no SSH/HTTP polling, no commit/push in this work.
