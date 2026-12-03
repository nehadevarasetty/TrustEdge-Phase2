# Stage 6 — Restore verification procedure

**Not authorized for Pi execution from this document alone.**

## Goal

Restore the previous known-good Phase 2 host state after a failed additive Phase 1 observation deploy attempt, **without** reversing unrelated networking and **without** deleting Docker volumes.

## Steps (future authorized session)

1. Set `TRUSTEDGE_PHASE1_EXPORT=0` (or remove from env) on host runtime.
2. `systemctl stop trustedge-phase1-evaluator` (if installed).
3. Restore backed-up `pi_service.py` / remove `phase1_export.py` if rolled back.
4. Restore prior systemd units from backup; `daemon-reload` only when authorized.
5. Restart **only** host Phase 2 runtime if authorized; confirm capture/dashboard health vs pre-change baseline.
6. Leave `/var/lib/trustedge/physical-phase1.*` in place unless separate deletion auth is granted.
7. Confirm `nft` ruleset unchanged vs Phase B snapshot (read-only compare).
8. Confirm Docker Simulation data paths untouched.

## Pass criteria

- Phase 2 packet path healthy with export OFF.
- No new evaluator process.
- No firewall/network drift vs backup snapshot.
- Physical evidence preserved unless deletion explicitly authorized.

## Fail / stop

Any unexpected interface, routing, or nftables drift → stop, preserve evidence, escalate.
