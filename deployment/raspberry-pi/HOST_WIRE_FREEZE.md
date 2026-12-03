# Host-runtime Phase 1 export wire — Stage 6.1 freeze record

**Status:** Interface frozen for local commissioning packaging. **Not committed / not pushed** (operator action).  
**Date (UTC):** 2026-11-14

## Repositories

| Repo | Path | Branch | Commit |
|------|------|--------|--------|
| Host runtime | `/Users/nihaarikapv/cursor/trustedge-phase2-nihaarika` | `trustedge/final-integration-2026` | `9bf08779e3315db33bf28f45d48d25ca014a9f69` |
| Integration | `/Users/nihaarikapv/cursor/trustedge-phase2-integration` | `phase-a-software-release` | `05b6b41fc5e8dc0904bdcdbf83a062249c89018f` |

## Frozen files (SHA-256 after Stage 6.1 docstring alignment)

| File | SHA-256 |
|------|---------|
| `src/runtime/phase1_export.py` | `1bd83c52596243c160cb4e5e4f021d2330149cde41b28eb48493aadd0e388cdb` |
| `src/runtime/pi_service.py` | `c8f1d7918d63249e0aebff4f2dc253a2b0ae99bc303f3f7270af93057e85db89` |

Pre-docfix hashes (audit baseline):  
`phase1_export.py` `45185f03…e13d`, `pi_service.py` `e3af508b…bf26`.  
Docstring-only clarification (Phase2-primary, not “tee”); **no behavioral interface change**.

## Public interface

### `runtime.phase1_export`

| Symbol | Contract |
|--------|----------|
| `phase1_export_enabled(environ=None) -> bool` | Fail-closed. True only for `1/true/yes/on` (case-insensitive). |
| `ensure_host_capture_importable(environ=None) -> Path \| None` | Adds integration root to `sys.path` if needed. |
| `wire_phase1_export(*, packet_queue_size, environ=None, packet_sock=None, control_sock=None, on_fatal=None) -> (capture_queue, phase2_queue, handle)` | Disabled: same queue object, `handle.enabled=False`. Enabled: delegates to `host_capture.runtime_wire.wire_capture_queues` (`auto_start=False`). |

### `runtime.pi_service` integration points

- `build_pi_runtime` calls `wire_phase1_export` before constructing capture + `SlidingFeatureEngine`.
- Capture factory receives **capture_queue**; feature engine receives **phase2_queue**.
- `serve()` starts export handle only if `enabled`; export start failure never blocks `runtime.start()`.
- Default `TRUSTEDGE_PHASE1_EXPORT` unset → OFF.

## Packet metadata contract

Host capture emits frozen `capture.collector.PacketMetadata` fields. Integration duck-types via `host_capture.metadata.is_packet_metadata`:

Required: `timestamp`, `source_mac`, `source_ip`, `destination_ip`, `protocol`, `source_port`, `destination_port`, `length`, `tcp_syn`.  
Optional: `dns_label`, `dns_response`, `dns_nxdomain`.

Delivery order: **Phase 2 `put_nowait` first**, then best-effort Phase 1 (`Phase2PrimaryExportQueue`). Phase 1 exceptions never raise into capture.

## Compatibility

- Export OFF → identical single-queue Phase 2 path (no `host_capture` import required).
- Export ON → requires `TRUSTEDGE_PHASE1_INTEGRATION_ROOT` or sibling `trustedge-phase2-integration` with `host_capture/`.
- Physical enforcement: never enabled by this wire.
