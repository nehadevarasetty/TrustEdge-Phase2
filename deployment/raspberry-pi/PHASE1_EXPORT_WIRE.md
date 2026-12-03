# Phase 1 export — host runtime wire (Stage 5.2)

**Do not apply on the live Raspberry Pi until separately authorized.**

## Canonical host runtime

**Selected:** `/Users/nihaarikapv/cursor/trustedge-phase2-nihaarika`  
**Branch:** `trustedge/final-integration-2026`  
**Evidence:** See `evidence/stage5.2/SOURCE_SELECTION.json`

| Copy | `pi_service.py` SHA256 | Capture stack | Notes |
|------|------------------------|---------------|-------|
| trustedge-phase2-nihaarika | `b5900f26…15720707` (pre-wire) | newest collector/backends | **Canonical** — git branch + remote |
| trustedge-pi-metadata-retention | same `pi_service` | older collector | no `.git` |
| trustedge-deploy | same `pi_service` | older collector | detached HEAD |

Only the canonical copy was modified. Other copies were **not** synchronized.

## Capture flow (verified by source inspection)

```
AF_PACKET SOCK_RAW (LanCollector._run)
  → recvfrom / parse_ethernet_frame → PacketMetadata
  → output.put_nowait (drop on Full → dropped_packets++)
  → [optional tee when TRUSTEDGE_PHASE1_EXPORT=1]
       → Phase 2 queue → SlidingFeatureEngine._run get()
       → Phase 1 queue → IPC exporter (async threads)
  → [when export off] same queue object shared by capture + engine
```

One AF_PACKET reader. No second reader. Physical enforcement unchanged / unavailable.

## Modified files (canonical host runtime)

- `src/runtime/phase1_export.py` — import resolution + kill-switch wire
- `src/runtime/pi_service.py` — `build_pi_runtime` / `serve` lifecycle

Stage 5.1 integration repo: `host_capture/config.py` (explicit falsy docs), tests, evidence.

## Kill-switch

| `TRUSTEDGE_PHASE1_EXPORT` | Behavior |
|---------------------------|----------|
| unset / `0` / `false` / `no` / `off` / invalid | **Disabled** (default) — single Phase 2 queue |
| `1` / `true` / `yes` / `on` | Enabled — tee + exporter |

Also set `TRUSTEDGE_PHASE1_INTEGRATION_ROOT` to the Stage 5 integration repo if `host_capture` is not on `PYTHONPATH`.

Optional: `TRUSTEDGE_PHASE1_PACKET_SOCK`, `TRUSTEDGE_PHASE1_CONTROL_SOCK`, queue size envs.

## Lifecycle

1. `build_pi_runtime` creates queues via `wire_phase1_export` (export not started).
2. `serve` starts export workers **before** `runtime.start()` when enabled; start failure → Phase 2 continues.
3. On shutdown: `export.stop()` then `runtime.stop()`.

Evaluator remains a **separate** process (`python -m physical_phase1`). Not started by `pi_service`.

## Enforcement

Export enablement **cannot** enable physical enforcement.  
`enforcement_available=false` always for Phase 1 observation. Phase 2 `NftablesAdapter` path is untouched.

## Rollback (local / future authorized deploy)

1. Set `TRUSTEDGE_PHASE1_EXPORT=0` (or unset) and restart host runtime **only when authorized**.
2. Or remove additive calls in `pi_service.py` / delete `phase1_export.py` import usage.
3. Preserve physical SQLite, state JSON, logs.
4. Leave Phase 2 and Docker Simulation untouched.

## Status labels

| Claim | Label |
|-------|-------|
| Host runtime source wired locally | IMPLEMENTED AND TESTED |
| Synthetic PacketMetadata through wire | TESTED WITH SYNTHETIC FIXTURES ONLY |
| Live eth1 / Pi | REQUIRES LIVE PI VALIDATION / NOT PERFORMED |
| Physical enforcement | INTENTIONALLY DISABLED |
