# Phase B — Backup manifest (plan only; not executed)

**Authorization required before any Pi backup command.**  
This document does not authorize execution. Never use `docker compose down -v`.

## Destination and naming

| Item | Value |
|------|-------|
| Destination root | `/var/backups/trustedge-phase-b/` |
| Naming | `trustedge-phase-b-YYYYMMDDTHHMMSSZ/` |
| Manifest | `$BACKUP_DIR/MANIFEST.sha256` |
| Disk safety | Abort if `df` available on `/var/backups` **< 2 GiB** free |

## Must back up

| Path / object | Notes |
|---------------|-------|
| `/opt/trustedge/` (runtime tree) | Source + `.venv` metadata; exclude huge caches if needed but record what was skipped |
| `/etc/systemd/system/trustedge-runtime.service` | Unit |
| `/etc/systemd/system/trustedge-runtime.service.d/` | All drop-ins |
| `/etc/trustedge/devices.json` | Device registry (mode 0640) |
| Other `/etc/trustedge/*` configs | **Secrets:** copy with `0600`/`0640`; do not print contents |
| `/var/lib/trustedge/phase2-*.json` | Runtime/dashboard/operator/audit state |
| `/var/lib/trustedge/*.db` / SQLite if present | Phase 2 local DBs |
| `nft list ruleset` → file | Read-only snapshot for compare; **do not apply** |
| Lab compose/env only if required for rollback of lab plane | Prefer backing up paths, not echoing secrets |

Record for each file: path, owner, group, mode, size, sha256.

## Must not touch

| Item | Reason |
|------|--------|
| Live interfaces / routes / DHCP / DNS | Networking out of scope |
| nftables live ruleset (except read snapshot) | No mutation |
| Docker named volumes via `down -v` | Data loss |
| `/var/lib/trustedge/physical-phase1.*` deletion | Preserve if present |
| Running processes | No restart in Phase B backup |

## Secrets — protected handling

| Secret | Handling |
|--------|----------|
| `TRUSTEDGE_PG_PASSWORD` / DB URLs | Copy env files with restricted mode; **never** log values; never put on argv |
| API tokens | Same |
| `cloud-bridge.env` if present | Treat as secret |

## Integrity verification (after authorized backup)

```text
# Pseudocode — execute only with Phase B-C authorization
cd "$BACKUP_DIR"
find . -type f ! -name MANIFEST.sha256 -print0 | sort -z | xargs -0 sha256sum > MANIFEST.sha256
sha256sum -c MANIFEST.sha256
```

## Restore verification (authorized rollback only)

1. Diff unit files and critical configs against backup.  
2. Confirm Phase 2 paths restored without starting services unless separately authorized.  
3. Compare nft snapshot read-only.  
4. Confirm Docker volumes still present (not deleted).

## Failure / stop conditions

- Free space below threshold  
- Hash verify failure  
- Unexpected permission denied on critical paths  
- Any command that would mutate network/firewall  
→ **STOP**, preserve partial backup, escalate

## Rollback procedure (summary)

See `docs/PHYSICAL_PHASE1_ROLLBACK.md`. Export OFF; stop evaluator if installed; restore prior host files from backup; preserve physical evidence; never `docker compose down -v`.
