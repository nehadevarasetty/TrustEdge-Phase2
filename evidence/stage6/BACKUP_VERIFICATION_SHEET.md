# Stage 6 — Backup verification sheet

**Execute on Pi only after separate authorization.** Local rehearsal only below.

## Items to back up (Phase B)

| # | Item | Example command effect | Verify |
|---|------|------------------------|--------|
| 1 | Host runtime tree | `tar` copy of Pi runtime checkout | `sha256sum` of tarball recorded |
| 2 | systemd units under `/etc/systemd/system/trustedge*` | copy to backup dir | `diff` against originals |
| 3 | `/etc/trustedge/` (devices.json, env, configs) | copy | file count + hashes |
| 4 | `/var/lib/trustedge/*.json` and Phase 2 DBs | copy **without delete** | sizes + hashes |
| 5 | Docker compose / lab configs if present | copy | **do not** `docker compose down -v` |
| 6 | Current `nftables-save` snapshot (read-only) | `nft list ruleset > backup/nft.rules` | compare later; **no apply** |

## Local (non-Pi) checklist rehearsal

- [x] Backup procedure documented (this sheet + `docs/PHYSICAL_PHASE1_ROLLBACK.md`)
- [x] Rollback does not delete Docker volumes
- [x] Networking changes excluded from Stage 6 package
- [ ] Live Pi backup executed — **NOT AUTHORIZED / NOT VERIFIED**

## Verification formula

```text
# After authorized backup on Pi (example — do not run without auth):
find "$BACKUP_DIR" -type f -print0 | sort -z | xargs -0 sha256sum > "$BACKUP_DIR/MANIFEST.sha256"
sha256sum -c "$BACKUP_DIR/MANIFEST.sha256"
```
