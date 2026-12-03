# Physical Phase 1 — Rollback (evidence-preserving)

**Do not execute on the Raspberry Pi unless separately authorized.**

## Disable physical export (future host runtime)

1. Set `TRUSTEDGE_PHASE1_EXPORT=0` (or unset) and restart the host Phase 2 service **only when authorized**.
2. Verify export disabled:
   - `wire_capture_queues()` returns the same object for capture and Phase 2 queues.
   - No Phase 1 exporter threads / no connections to `phase1-packets.sock`.
3. Phase 2 packet path must be unchanged (single queue topology).

## Stop physical evaluator (future authorized deploy)

1. Stop the evaluator process (`python -m physical_phase1` or unit).
2. Do **not** delete:
   - `/var/lib/trustedge/physical-phase1.sqlite`
   - `/var/lib/trustedge/physical-phase1-state.json`
   - export counters / logs / loss evidence
3. Leave Docker Simulation, lab PostgreSQL, and host Phase 2 models untouched.

## Verify physical enforcement remains disabled

- Evaluator state JSON: `enforcement_available=false`
- No nftables imports in `physical_phase1/*`
- Dashboard Physical mode banner states enforcement unavailable

## Dashboard

Unset `TRUSTEDGE_PHYSICAL_PHASE1_STATE` to stop preferring evaluator JSON (falls back to host overlay bridge if configured).

## Deletion

Deletion of physical evidence requires **separate explicit authorization**. Default rollback preserves all physical SQLite, JSON, and logs.
