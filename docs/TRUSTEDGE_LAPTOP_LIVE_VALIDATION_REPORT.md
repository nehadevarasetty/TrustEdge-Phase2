# TRUSTEDGE — LAPTOP LIVE VALIDATION REPORT

**Execution window (IST):** 2026-11-14 17:30 → 19:10 (approx)  
**Pi:** `rpi` (Raspberry Pi 5, Debian 13 / trixie, aarch64)  
**Plane:** Physical observation only (`eth1` / `192.168.10.0/24`)  
**Git commit/push:** NONE  
**Physical enforcement:** DISABLED (`enforcement_available=false`; evaluator `CapEff=0`)

---

## Verdict

# **LAPTOP VERIFIED — MODEL TRAINED AND SCORING**

Live packet evidence on `eth1` identified the real Windows laptop as **`84:2a:fd:92:ae:91` @ `192.168.10.79`** (not the previously reported MAC). That MAC completed a clean **50-window** physical baseline, trained an on-Pi **scikit-learn 1.9.0** IsolationForest bundle, and is **live-scoring** subsequent COMPLETE windows with trust/tier updates persisted.

---

## 1. Running system (preserved)

| Check | Result |
|-------|--------|
| Hostname / OS | `rpi` / Debian 13 (trixie) |
| `eth1` | UP, `192.168.10.1/24`, MAC `e8:03:12:06:19:dd` |
| `trustedge-runtime.service` | **active** (Phase 2 primary AF_PACKET on `eth1`) |
| `trustedge-phase1-evaluator.service` | **active** |
| Export | `TRUSTEDGE_PHASE1_EXPORT=1` |
| Physical DB / state | `/var/lib/trustedge/physical-phase1.sqlite` + `physical-phase1-state.json` (**preserved**) |
| IPC | `/run/trustedge/phase1-packets.sock`, `phase1-control.sock` (SEQPACKET) |
| Python / sklearn | **3.13.5** / **1.9.0** (`/opt/trustedge/.venv`) |
| Evaluator caps | `CapEff=0` (no `CAP_NET_ADMIN`) |
| Enforcement flag | `enforcement_available=false` |

Existing baseline vectors, windows, and models were **not deleted**.

---

## 2. Verified laptop identity (live)

| Signal | Evidence |
|--------|----------|
| Ethernet / ARP | `192.168.10.79 lladdr 84:2a:fd:92:ae:91` on `eth1` |
| Source IP | `192.168.10.79` |
| TTL fingerprint | **TTL 128** on egress (Windows) |
| Live traffic | HTTP GET / media fetch through Pi gateway captured on `eth1` (40+ packets in 8s sample) |
| Interface | `eth1` only (Phase 2 capture) |
| Registry | `windows-laptop-01` → MAC `84:2a:fd:92:ae:91`, IP `192.168.10.79` |

### Expected MAC from prior report — rejected for laptop role

| MAC | IP | Finding |
|-----|----|---------|
| `b0:95:75:88:dd:2d` | `192.168.10.120` | Still present on LAN; **not** the Windows laptop identity for this validation. Kept as registry id `unverified-prior-eth1-host`. |

Prior report MAC `b0:95:75:88:dd:2d` must **not** be treated as verified laptop traffic.

---

## 3. Fresh physical path evidence

| Hop | Result |
|-----|--------|
| Laptop → Pi gateway | Confirmed (ARP + tcpdump on `eth1`) |
| Phase 2 accept | Runtime journal: `capturing on lan_interface=eth1`; `phase1_export=on` |
| Phase 1 observer | Evaluator receives packets; seq/watermark advancing (multi-million seq after sustained traffic) |
| Attribution | Windows attributed to `84:2a:fd:92:ae:91` in `windows` / `baseline_vectors` / state JSON |
| Fresh vs historical | New COMPLETE/`learning`/`scored` rows after reconnect; prior `b0:95…` baselines retained separately |

---

## 4. Previous 4/50 windows — provenance

The earlier commissioning sample (**4/50 LEARNING** on `b0:95:75:88:dd:2d`) is **UNVERIFIED for the Windows laptop**.

| Window start (local) | MAC | Packets | Verdict for laptop |
|----------------------|-----|---------|-------------------|
| 2026-11-14 17:18:00 | `b0:95:75:88:dd:2d` | 10 | **UNVERIFIED** (wrong host) |
| 2026-11-14 17:19:00 | `b0:95:75:88:dd:2d` | 53 | **UNVERIFIED** |
| 2026-11-14 17:20:00 | `b0:95:75:88:dd:2d` | 54 | **UNVERIFIED** |
| 2026-11-14 17:21:00 | `b0:95:75:88:dd:2d` | 54 | **UNVERIFIED** |

**Separation method:** MAC-keyed SQLite tables (`baseline_vectors.mac`, `windows.mac`, `models.mac`). No destructive migration required. Unverified `b0:95…` vectors were **not** counted toward the laptop’s 50-window baseline. Laptop MAC started at **0** verified vectors and built a clean sequence.

---

## 5. Baseline learning (laptop MAC)

Contract observed:

- 60s non-overlapping windows  
- ≥5 packets  
- 50 complete valid windows for training  
- Correct MAC `84:2a:fd:92:ae:91`  
- Incomplete / overflow / hard-rule volume windows excluded from training count  

| Metric | Value |
|--------|-------|
| Valid baseline vectors (`84:2a…`) | **50** |
| Lifecycle at train | LEARNING → SCORED / TRUST_EVALUATED |
| High-volume windows | Frozen `VOLUME_ANOMALY` when packet count >5000 — recorded, **not** used as baseline |
| Burst incompletes | Some `phase1_queue_overflow` / historical `socket_send_failed` — not counted |

**IPC hardening applied (additive, not frozen Phase 1 algorithms):** larger AF_UNIX buffers, export-thread blocking sends (Phase 2 path remains `put_nowait`), tight evaluator drain loop, queue sizes 65536, baseline reload on evaluator restart, hard-rule-during-learning no longer falsely sets `model_ready`.

---

## 6. Model training and scoring

| Item | Result |
|------|--------|
| Train runtime | Pi `/opt/trustedge/.venv` Python **3.13.5**, sklearn **1.9.0** |
| Model row | `models.mac=84:2a:fd:92:ae:91`, `sklearn_version=1.9.0`, blob length ≈434534 |
| Bundle metadata | `sklearn_version=1.9.0`; keys include `model`, `scaler`, `calibration`, `schema`, `origin` |
| Compatibility gate | Exact-version path used; **not weakened** |
| Post-train windows | COMPLETE + `reason=scored` with non-null ML scores (e.g. 0.0–0.72 range on sampled windows) |
| Trust / tier (physical state) | **trust ≈ 0.96**, **desired_tier=CAUTIOUS**, `model_ready=true`, `learning=false` |
| History | Window rows + device row persisted in SQLite; state JSON updated |

---

## 7. Dashboard evidence

| Plane | Laptop view |
|-------|-------------|
| **Physical Phase 1** (`physical-phase1-state.json`) | MAC `84:2a…`, baseline 50/50, model_ready true, trust ~0.96, tier CAUTIOUS, enforcement false |
| **Phase 2 adaptation dashboard** (`phase2-dashboard-state.json`) | Separate plane; registry name “Windows test laptop” bound to `84:2a…`; enforcement `not_requested` |

Physical observation values above match the physical DB device/model rows. Phase 2 dashboard trust numbers are **not** the physical Phase 1 scores and must not be conflated.

---

## 8. Safety

| Control | Status |
|---------|--------|
| Physical enforcement | Disabled |
| Evaluator capabilities | `CapEff=0` |
| nft / routing changes by this validation | None intentional (observation-only) |
| Frozen Phase 1 pin algorithms | Unmodified |
| Shared venv package installs | None |
| Data deletion | None |
| Git commit/push | None |
| System left running | **Yes** (runtime + evaluator active) |

---

## 9. Remaining blockers / notes

1. Evaluator `evaluator_status` may still show **`degraded`** from earlier IPC disconnect counters (`ipc_failures=2`) even while scoring — cosmetic/health flag; learning and scoring proceeded.  
2. Under heavy laptop downloads, `phase1_queue_full` can still mark some windows incomplete; moderate traffic windows completed the 50-window contract.  
3. Host `b0:95:75:88:dd:2d` also reached its own 50-window model — **do not treat as laptop**.  
4. Dual-env 1.6.1↔1.9.0 prediction parity remains out of scope (Strategy C).  
5. Phase 2 vs Phase 1 trust numbers differ by design (dual plane).

---

## Summary table

| Field | Value |
|-------|-------|
| Verified laptop MAC | `84:2a:fd:92:ae:91` |
| Verified laptop IP | `192.168.10.79` |
| Prior MAC (UNVERIFIED for laptop) | `b0:95:75:88:dd:2d` |
| Valid laptop baseline | **50 / 50** |
| Model | Persisted, sklearn **1.9.0**, compat OK |
| Live scoring | **Yes** (post-train COMPLETE windows) |
| Physical trust / tier | ~0.96 / CAUTIOUS |
| Enforcement | Off |
