# Stage 6 — Commissioning prerequisites and rollback

## Prerequisites (local package complete)

| Gate | Status after Stage 6.1 |
|------|------------------------|
| Frozen pin hashes | PASS (see `PIN_VERIFY.json`) |
| Host wire freeze record | PASS (`HOST_WIRE_FREEZE.md` + hashes) |
| systemd WorkingDirectory + PYTHONPATH | PASS (corrected `.service.example`) |
| Export default OFF | PASS |
| Enforcement disabled | PASS |
| Deploy / backup / restore docs | PASS (this evidence set) |
| Live Pi ARM64 / AF_PACKET | NOT VERIFIED — requires separate auth |
| Git commit of host wire | NOT DONE (explicitly not committed) |

## Rollback summary

1. Export OFF → restart host runtime (authorized only).
2. Stop evaluator unit.
3. Restore prior host files from backup.
4. Preserve physical SQLite/JSON.
5. Never `docker compose down -v` as part of Phase 1 rollback.

## Pi Phase A–C

Still requires **separate explicit authorization**. This package does not grant it.
