# Phase B — Exact command plan (DO NOT EXECUTE without section authorization)

Each section requires its own explicit authorization. Phase B backup authorization does **not** authorize D–F.

Initial deploy config when later authorized: `TRUSTEDGE_PHASE1_EXPORT=0`. Physical enforcement unavailable.

---

## A. Read-only pre-backup inspection

**Authorization:** Phase A style read-only (or reaffirm).  
**Effect:** None (inspect only).

```bash
ssh rpi 'hostnamectl; uname -a; df -h /var/backups /opt /var/lib/trustedge'
ssh rpi 'systemctl is-active trustedge-runtime.service; systemctl is-enabled trustedge-runtime.service'
ssh rpi 'test -d /opt/trustedge && ls -ld /opt/trustedge /etc/trustedge /var/lib/trustedge'
ssh rpi 'df -B1 --output=avail /var/backups | tail -1'   # abort if < 2GiB
```

---

## B. Authorized backup creation

**Authorization:** Explicit Phase B backup only.  
**Effect:** Creates files under `/var/backups/` only; no service/network changes.

```bash
# EXAMPLE — run only when authorized; adjust BACKUP_DIR timestamp
BACKUP_DIR=/var/backups/trustedge-phase-b/trustedge-phase-b-$(date -u +%Y%m%dT%H%M%SZ)
sudo mkdir -p "$BACKUP_DIR"
# copy units, /opt/trustedge, /etc/trustedge, selected /var/lib/trustedge state
# (operator expands per PHASE_B_BACKUP_MANIFEST.md; preserve modes)
sudo nft list ruleset > "$BACKUP_DIR/nft-ruleset.read-only.nft"
```

**Forbidden in B:** `systemctl` mutate, `docker compose down -v`, apt, export enable, evaluator start.

---

## C. Backup integrity verification

**Authorization:** Included with Phase B backup or separate verify auth.  
**Effect:** Read + write `MANIFEST.sha256` only inside backup dir.

```bash
cd "$BACKUP_DIR"
sudo find . -type f ! -name MANIFEST.sha256 -print0 | sort -z | sudo xargs -0 sha256sum | sudo tee MANIFEST.sha256
sudo sha256sum -c MANIFEST.sha256
```

---

## D. Deployment preparation

**Authorization:** Separate from B.  
**Effect:** Stage files; still no service enable of export.

- Keep `TRUSTEDGE_PHASE1_EXPORT=0`
- Do not install evaluator unit as enabled without further auth
- Do not copy secrets to world-readable paths

---

## E. Service modification and installation

**Authorization:** Separate explicit install auth.  
**Effect:** systemd unit install, possible restart of **host runtime only** if authorized — prefer export still OFF.

---

## F. Physical export activation

**Authorization:** Separate Phase D-style auth.  
**Effect:** May set `TRUSTEDGE_PHASE1_EXPORT=1` and start evaluator.  
**Requires:** sklearn compatibility decision closed; fail-closed gate deployed; backup verified.

Physical enforcement remains unavailable.
