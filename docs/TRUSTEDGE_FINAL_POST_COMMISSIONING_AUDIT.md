# TRUSTEDGE — FINAL POST-COMMISSIONING SAFETY AND EVIDENCE AUDIT

**Audit type:** Strictly READ-ONLY (no source, service, DB, queue, registry, firewall, or config mutations)  
**Initial audit attempt (IST):** 2026-11-14 ~19:17 — Pi unreachable  
**Class A attempt (IST):** 2026-11-15 ~10:30 — Pi unreachable  
**Class A successful re-verification (IST):** 2026-11-15 ~10:37–10:45  
**Git commit/push:** NONE  

**Device under audit**

| Field | Claimed | Fresh Class A (2026-11-15) |
|-------|---------|----------------------------|
| MAC | `84:2a:fd:92:ae:91` | Confirmed in SQLite + state |
| IP | `192.168.10.79` | `last_ip` / `last_seen_ip` = `192.168.10.79` |
| Model | Trained / persisted | `models` row present; compat OK |
| Runtime | Python 3.13.5 / sklearn 1.9.0 | **Confirmed** on Pi venv |
| Trust | ≈0.97 | **0.9557** (persisted) |
| Tier | CAUTIOUS | **CAUTIOUS** (`normal_streak=3` / 10) |

---

## Verdict

# **PASS — PHYSICAL OBSERVATION VERIFIED AND PHASE 2 ISOLATION PRESERVED**

Fresh Class A live probes on **2026-11-15 ~10:37–10:45 IST** (after Pi returned to the LAN) confirm:

- Exactly **50** accepted COMPLETE baseline windows for `84:2a:fd:92:ae:91` (60s, non-overlapping, ≥5 packets, joined `windows` all `COMPLETE/complete`).
- Prior four unverified `b0:95:75:88:dd:2d` windows **excluded** (`in_laptop_bv=0`).
- Model artifact persisted with sklearn **1.9.0**; exact-version compatibility validation **succeeds**.
- Real post-training scored windows exist; physical trust/tier match SQLite↔JSON.
- Evaluator `CapEff=0`; `enforcement_available=false`; Phase 2 capture healthy with export ON.
- Phase 2 quarantine nft infrastructure exists but **`quarantine_mac` set is empty** and drop counter is **0** (no active physical quarantine enforcement observed).

Earlier CONDITIONAL results (Pi offline) are superseded by this successful Class A pass.

---

## Evidence classes

| Class | Status |
|-------|--------|
| **A — Live Pi 2026-11-15 ~10:37–10:45 IST** | **SUCCESS** — used for all current-state claims below |
| A₀ — 2026-11-15 ~10:30 IST | FAILED (Pi offline) — historical attempt only |
| A′ — 2026-11-14 ~19:17 IST | FAILED (Pi offline) — historical attempt only |
| B — Commissioning live captures 2026-11-14 ~17:30–19:10 | Historical context only |
| C/D — Local code review + Stage 6.2 isolation tests (2026-11-14) | Supporting design/test proof (Phase2-primary) |

---

## 1. Connectivity and runtime (Class A fresh)

| Check | Result |
|-------|--------|
| SSH `rpi` → `192.168.31.19` | **OK** (after return; ARP `d8:3a:dd:c9:a2:8d`) |
| Hostname / OS | `rpi` / Debian 13 (trixie), Linux 6.12.75+rpt aarch64 |
| Uptime at probe | ~1–2 minutes (fresh boot ~10:37 IST) |
| `eth0` | UP, `192.168.31.19/24`, MAC `d8:3a:dd:c9:a2:8d` |
| `eth1` | UP, `192.168.10.1/24`, MAC `e8:03:12:06:19:dd` |
| `trustedge-runtime.service` | **active** / running; `NRestarts=0` |
| `trustedge-phase1-evaluator.service` | **active** / running; `NRestarts=0` |
| Restart loops | **None** observed (`NRestarts=0`) |
| Phase 2 capture | Journal: `capturing on lan_interface=eth1`; `phase1_export=on`; `enforcement_available=false` |
| Evaluator boot | `physical evaluator running; transport=5`; DB/state paths correct |
| Export env | `TRUSTEDGE_PHASE1_EXPORT=1`; queues 65536 |

---

## 2. Baseline and model (Class A fresh — SQLite RO)

**DB:** `/var/lib/trustedge/physical-phase1.sqlite` (mode=ro)

### 2.1 Fifty baseline windows — `84:2a:fd:92:ae:91`

| Check | Result |
|-------|--------|
| `baseline_vectors` count | **50** |
| Overlaps (`window_start` < prior `window_end`) | **0** |
| Duration | **60.0s** for all |
| Export epoch | **1** for all |
| Join to `windows` | **50/50 matched**; unmatched=0 |
| Joined state/reason | **`COMPLETE/complete` × 50** |
| `packet_count` < 5 | **0** |
| Non-COMPLETE joined rows | **0** |
| Time span | FIRST `2026-11-14 17:39:00` → LAST `2026-11-14 18:52:00` IST |

### 2.2 Prior four unverified windows excluded

| Window (local) | MAC | Packets | In laptop `baseline_vectors`? |
|----------------|-----|---------|-------------------------------|
| 17:18:00 | `b0:95:75:88:dd:2d` | 10 | **0** |
| 17:19:00 | `b0:95:75:88:dd:2d` | 53 | **0** |
| 17:20:00 | `b0:95:75:88:dd:2d` | 54 | **0** |
| 17:21:00 | `b0:95:75:88:dd:2d` | 54 | **0** |

### 2.3 Model + compatibility

| Check | Result |
|-------|--------|
| Model row MAC | `84:2a:fd:92:ae:91` |
| Metadata `sklearn_version` | **1.9.0** |
| Blob size | 470647 bytes |
| Runtime sklearn | **1.9.0** (Python **3.13.5**) |
| `load_validated_physical_bundle(...)` | **COMPAT_OK True** |
| Bundle | `sklearn_version=1.9.0`, `origin=local_training`, keys include `model`, `scaler`, `calibration`, `ae_model`, `ae_scaler`, `schema` |

### 2.4 Post-training scoring

| Check | Result |
|-------|--------|
| Scored windows with non-null score after `models.updated_at` | **4+** counted (`SCORED_AFTER_TRAIN 4`) |
| Recent scored samples | e.g. 19:09 score `0.0` (78 pkts); 19:10 `0.9194`; 19:11 `0.282`; 19:12 `0.0667`; 19:13 `0.0324` |

---

## 3. Trust and tier (Class A fresh)

| Source | trust | desired_tier | normal_streak | anomaly_streak | learning | model_ready |
|--------|-------|--------------|---------------|----------------|----------|-------------|
| SQLite `devices` | **0.9557** | **CAUTIOUS** | **3** | 0 | 0 | 1 |
| State JSON | **0.9557** | **CAUTIOUS** | **3** | 0 | false | true |

**Why ~0.96 trust remains CAUTIOUS (not TRUSTED):**  
Frozen `trust.target_tier`: trust ≥0.75 targets **TRUSTED**, but `evaluate()` upgrades only after `normal_streak >= UPGRADE_WINDOWS` (**10**). Fresh `normal_streak=3` ⇒ still **CAUTIOUS**. No tier transition was forced.

Trust moved slightly from the earlier ~0.97 claim to **0.9557** after later scored windows — consistent with EWMA updates under frozen Phase 1 scoring.

---

## 4. Security (Class A fresh)

| Check | Result |
|-------|--------|
| Evaluator `CapEff` | **`0000000000000000`** |
| Runtime `CapEff` | `0000000000003000` (`CAP_NET_ADMIN`\|`CAP_NET_RAW` — capture path) |
| `enforcement_available` (global + device) | **false** / **0** |
| Export | **ON** (`TRUSTEDGE_PHASE1_EXPORT=1`; journal confirms) |
| Phase 2 health | Capturing on `eth1`; no restart storm |
| Docker Simulation | Separate bridges/volumes; physical DB under `/var/lib/trustedge/physical-phase1.*` |
| nft `inet trustedge` / `quarantine_mac` | Set **empty**; drop rule counter **packets 0 bytes 0** |
| Physical evaluator driving nft | **No** (CapEff=0; enforcement_available=false) |

**Note:** Phase 2’s historical `quarantine_mac` nft infrastructure remains present but idle. This is **not** active physical Phase 1 enforcement. LAN accept counters on eth1→eth0 show normal forwarding (`packets 58` at probe time).

---

## 5. Dashboard / state consistency (Class A fresh)

| Comparison | Result |
|------------|--------|
| SQLite ↔ `physical-phase1-state.json` (MAC, IP, baseline 50, model_ready, trust, tier, streaks, enforcement) | **All MATCH** |
| Phase 2 `phase2-dashboard-state.json` | **No** `physical*` / `phase1*` top-level keys; dual-plane Phase 2 events/audit for same MAC are **not** physical Phase 1 scores |
| Registry `/etc/trustedge/devices.json` | `windows-laptop-01` → `84:2a:fd:92:ae:91` / `192.168.10.79` |

Physical source of truth = physical SQLite + `physical-phase1-state.json` (verified equal). Phase 2 dashboard must not be conflated with physical observation scores.

Evaluator state after reboot: `evaluator_status=running`, `phase1_queue_full=0`, `ipc_failures=0`, seq watermark healthy (low seq after fresh export epoch).

---

## 6. Phase 2 isolation (supporting Class C/D — unchanged)

Design/tests from 2026-11-14 remain valid:

- `Phase2PrimaryExportQueue.put_nowait`: Phase 2 accept **first**; Phase 1 best-effort after; exceptions swallowed.
- Stage 6.2 isolation filter: **5 passed** (`put_nowait` / queue-full / ordering).
- Live journal on 2026-11-15: Phase 2 capturing with export enabled; physical enforcement false.

---

## 7. Limitations (non-blocking)

1. ICMP to Pi may fail while SSH works (observed); does not affect service verification.  
2. Phase 2 nft `quarantine_mac` table exists empty — operational Phase 2 legacy, not physical evaluator enforcement.  
3. Physical UI overlay widgets inside the lab firewall container were not separately HTTP-scraped; SQLite↔JSON match is the authoritative physical dashboard evidence.  
4. `normal_streak=3` — TRUSTED upgrade not yet earned (expected).  
5. System had just rebooted (~1–2 min uptime); post-boot scoring continuity not yet re-accumulated beyond persisted history.

---

## 8. Safety confirmation

Read-only throughout. No deploys, restarts initiated by auditor, config/DB/nft/registry writes, or Git commit/push.

**Final verdict: PASS — PHYSICAL OBSERVATION VERIFIED AND PHASE 2 ISOLATION PRESERVED**
