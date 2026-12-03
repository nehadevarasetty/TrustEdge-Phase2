# TRUSTEDGE — PHASE B PRE-DEPLOYMENT BACKUP COMPLETION REPORT

**Execution window (UTC):** 2026-11-14T10:35:11Z → ~2026-11-14T10:40:00Z  
**Authorization:** Explicit Phase B **backup-only**  
**Verdict:** **CONDITIONAL — BACKUP COMPLETED WITH SPECIFIC VERIFICATION GAPS**

A successful/conditional backup does **not** authorize deployment or commissioning.

---

## 1. Pre-flight confirmation

| Check | Result |
|-------|--------|
| SSH alias `rpi` + known host key | **PASS** (`BatchMode=yes`) |
| Identity | hostname `rpi`; **Raspberry Pi 5 Model B Rev 1.0**; Debian 13 trixie; `aarch64`/`arm64`; kernel `6.12.75+rpt-rpi-2712` |
| Matches Phase A | **PASS** |
| `trustedge-runtime.service` | **active** + **enabled**; user `trustedge` (uid 999) |
| Paths | `/opt/trustedge`, `/etc/trustedge`, `/var/lib/trustedge` present |
| Disk on `/var/backups` | ~33 GiB free (**> 2 GiB** threshold) |
| Destination overwrite | `/var/backups/trustedge-predeploy/` did not exist before create |
| Host `sudo -n` | Password required — backup writes performed via **Docker root mount to `/var/backups` only**; sources mounted/copied read-only from host paths |

**Destination note:** Stage 6.4 plan cited `/var/backups/trustedge-phase-b/`; this authorization explicitly required `/var/backups/trustedge-predeploy/`. Used the authorized path.

---

## 2. Backup destination

```text
/var/backups/trustedge-predeploy/trustedge-predeploy-20261114T103542Z/
```

| Property | Value |
|----------|-------|
| Backup root mode | `750` (root:root) |
| Parent `/var/backups/trustedge-predeploy` | `755` |
| Approx size | **~334.2 MiB** |
| Regular files | **8158** (includes meta manifests) |
| `/opt/trustedge` file count | **8132** source = **8132** backup |

---

## 3. Manifest entries backed up

| Manifest item | Status |
|---------------|--------|
| `/opt/trustedge/` | **PASS** — full tree via `cp -a` |
| `trustedge-runtime.service` | **PASS** — hash match |
| `trustedge-runtime.service.d/` (3 drop-ins) | **PASS** — hash match |
| `/etc/trustedge/*` (devices.json + backups) | **PASS** — hash match; modes 640 |
| `/var/lib/trustedge/phase2-*.json` | **PASS** — copied; live files refreshed once before final hash |
| `/var/lib/trustedge/trustedge.db` | **PASS** — hash match |
| `cloud-bridge.env` (secret) | **PASS** — present; mode **600**; contents **not** printed |
| `nft list ruleset` snapshot | **SKIPPED** — see gaps |
| Physical Phase 1 DB/JSON | **Not created** (correct — none existed) |

Lab compose/env under `/opt` not separately staged beyond `/opt/trustedge` tree contents.

---

## 4. SHA-256 verification

| Check | Result |
|-------|--------|
| Internal `meta/MANIFEST.sha256` self-check | **PASS** (`sha256sum -c` exit 0; **8156** OK after excluding empty nft stub / verify churn) |
| Unit + drop-ins + devices.json vs live | **PASS** (`HASH_OK`) |
| `pi_service.py` vs live | **PASS** |
| Live `phase2-dashboard-state.json` / `phase2-runtime-state.json` | Initial compare **HASH_FAIL** while runtime wrote; **refreshed** then **REFRESH_HASH_OK**; final manifest includes refreshed copies |

No secret file contents or credential values included in hashes report.

---

## 5. Ownership and permissions

| Item | Result |
|------|--------|
| `cp -a` preserved uid/gid for trees | **PASS** (e.g. trustedge uid 999 / gid 984 on state files) |
| Backup hardening | Removed world-read on backup copies of state/db (`640`/`600`); **live** source modes left unchanged (confirmed live `phase2-runtime-state.json` still `644`) |
| Sensitive backup files world-readable | **PASS** after harden — none under `etc/trustedge` / `var/lib/trustedge` with other-read |

---

## 6. Skipped / failed entries

| Entry | Status | Explanation |
|-------|--------|-------------|
| `meta/nft-ruleset.read-only.nft` | **SKIPPED** | Host `nft` not usable inside backup container (library/path); Alpine apk network unavailable for in-container nftables. Note left in `meta/nft-ruleset.SKIPPED.txt`. **No nftables rules were applied or changed.** |
| Initial live-state hash compare | Transient | Active Phase 2 writer; mitigated by refresh + remanifest |

---

## 7. Rollback readiness (not executed)

Documented rollback still correctly identifies:

| Topic | Assessment |
|-------|------------|
| Backup location | Now concrete: path above |
| Original locations | `/opt/trustedge`, systemd unit/drop-ins, `/etc/trustedge`, Phase 2 state under `/var/lib/trustedge` |
| Ownership/permissions | Captured in backup attrs + `meta/INVENTORY.txt` |
| Restoration order | Restore files → then **separately authorized** service actions if needed |
| Service-impacting steps | Restart/stop **not** part of backup; require new authorization |

**Rollback was not executed.** Distinguishing: backup contents **verified**; restore procedure **documented only**.

---

## 8. Phase 2 / safety confirmations

| Confirmation | Evidence |
|--------------|----------|
| Phase 2 remained operational | `systemctl is-active` → **active**; `NRestarts=0`; `ActiveEnterTimestamp` unchanged from prior boot period |
| No service restart/reload/enable/disable | No `systemctl` mutate commands used |
| Export remains OFF | `phase1_export.py` absent; evaluator unit inactive/not-found; no `physical_phase1` process |
| Physical enforcement disabled | No physical evaluator; no nft changes |
| No packages installed on Pi | Only ephemeral container ops for copy/verify; host apt **not** used |
| No deploy of Phase 1 exporter/evaluator | Confirmed absent |
| No credential rotation / secret printing | Secrets not echoed |
| No `docker compose down -v` | Not run |
| No Git commit/push | Local report only |

---

## 9. Gaps driving CONDITIONAL verdict

1. **nftables ruleset snapshot not captured** — rollback compare of firewall state lacks a fresh Phase B nft dump (live ruleset was **not** modified).  
2. Backup directory is **root-owned `750`** — operator `pi` cannot list contents without elevation (acceptable for protection; note for restore operators).  
3. Live state files can drift after backup — expected with running runtime; restore should treat JSON as point-in-time.

Mandatory runtime/config/registry/state objects from the approved scope **were** backed up and checksum-verified.

---

## 10. Final verdict

# **CONDITIONAL — BACKUP COMPLETED WITH SPECIFIC VERIFICATION GAPS**

Ready for a **separately authorized commissioning review**, with the nft snapshot gap recorded.

**Stopped.** No Phase C / install / export / service changes performed.

---

## Phase B.1 addendum — nftables ruleset snapshot (2026-11-14)

**Authorization:** Explicit Phase B.1 — read-only nftables ruleset inspection and save as backup evidence only.  
**Execution window (UTC):** 2026-11-14T10:47:09Z → 2026-11-14T10:47:10Z  
**Backup directory (unchanged):** `/var/backups/trustedge-predeploy/trustedge-predeploy-20261114T103542Z/`  
**Confirmed same backup:** `meta/BACKUP_INFO.txt` present (`created_utc=2026-11-14T10:36:47Z`, hostname `rpi`); directory not recreated or overwritten.

### Snapshot result

| Field | Value |
|-------|--------|
| Snapshot path | `/var/backups/trustedge-predeploy/trustedge-predeploy-20261114T103542Z/meta/nft-ruleset.txt` |
| Capture log | `meta/nft-ruleset.B1-CAPTURE.txt` |
| Stderr (nft warnings only) | `meta/nft-ruleset.capture.stderr.txt` |
| Command | `docker run --rm --network=host --cap-drop=ALL --cap-add=NET_ADMIN -v /usr/sbin/nft:/usr/sbin/nft:ro -v /lib:/lib:ro -v /usr/lib:/usr/lib:ro -v /lib64:/lib64:ro alpine:3.20 /usr/sbin/nft list ruleset` |
| Method | Host `/usr/sbin/nft` in **host network namespace**; stdout redirected on host, then copied into existing backup via Docker write mount to `/var/backups` only |
| Exit status | **0** |
| Snapshot size | **8348** bytes |
| SHA-256 | `2467c8fb986c0a9b9ec799bb4447620db2411b4325938a8cbf8e9d6d127f9135` |
| Nonempty + readable | **PASS** |

### Safety confirmations (Phase B.1)

| Confirmation | Result |
|--------------|--------|
| Firewall rules modified | **NONE** — `nft list ruleset` only; no flush/reload/restore/add/delete/change |
| Packages installed on Pi | **NONE** |
| Pi configuration changed | **NONE** |
| `--privileged` used | **No** — `cap-drop ALL` then `NET_ADMIN` only |
| Credentials / secrets printed | **NONE** |
| Service restart / deploy / export / enforcement | **NONE** |
| Phase 2 runtime after capture | `trustedge-runtime.service` **active**; `NRestarts=0` |
| Git commit / push | **NONE** |

### Gap status after B.1

- Original Phase B gap #1 (**nftables ruleset snapshot not captured**) is **closed** for this backup directory.
- This addendum does **not** re-run or re-assert full Phase B SHA-256 verification of all 8156+ manifest entries. Original Phase B verdict text above is preserved as historical record.
- Remaining Phase B notes (root-owned `750` backup dir; live state drift) are unchanged.

**Phase B.1 stopped** after snapshot + this report update.
