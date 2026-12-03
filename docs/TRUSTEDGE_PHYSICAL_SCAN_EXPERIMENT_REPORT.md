# TrustEdge — Real Physical Scan Experiment Report

**Date (UTC):** 2026-12-03 ≈ 12:13–12:16  
**Mode:** Physical observation only (no simulation fixtures)  
**Enforcement:** LIVE=0 · marker absent · CapEff=0 · `quarantine_mac` empty · no nft edits  
**Commit/push:** none  

## Verdict

| Transition goal | Achieved in this experiment? |
|-----------------|------------------------------|
| TRUSTED → CAUTIOUS (real soft) | **NOT TESTED** — laptop offline; baseline was already **CAUTIOUS** |
| CAUTIOUS → QUARANTINE (real soft) | **NOT OBSERVED** — no scan traffic generated |
| TRUSTED → QUARANTINE (real hard) | **NOT OBSERVED** — no scan traffic generated |

**Overall:** Experiment **did not execute** on-wire scans. Windows host `192.168.10.79` was **unreachable** from the Pi for the entire attempt window; this agent has **no remote execution path** (SSH/WinRM closed; Tailscale stopped; Windows not controllable from the Mac session). TrustEdge therefore received **no new scan packets** attributable to MAC `84:2a:fd:92:ae:91` during the test window.

Prepared controlled Stage 1–3 commands and Angry IP single-host settings are under  
`artifacts/physical_scan_experiment_20261203/` for when the laptop is back online.

---

## 1. Pre-inspection (pipeline)

### Attribution / capture

| Check | Result |
|-------|--------|
| Identity key | Evaluator windows by **`source_mac`** (`physical_phase1/evaluator.py`) |
| Laptop MAC / IP | `84:2a:fd:92:ae:91` / `192.168.10.79` in registry + state |
| Capture iface | `TRUSTEDGE_CAPTURE_INTERFACE=eth1` UP, `192.168.10.1/24` |
| Phase1 export | `/etc/trustedge/phase1-export.env` → `TRUSTEDGE_PHASE1_EXPORT=1` |
| Sockets | `/run/trustedge/phase1-packets.sock` present; evaluator **running** |
| IPC / queue | `ipc_failures=0`, `phase1_queue_full=0` |
| Window duration | **60 s** COMPLETE windows persisted |

### Thresholds (unchanged — not modified)

| Rule / gate | Threshold |
|-------------|-----------|
| Soft anomaly | IF score ≥ **0.70** |
| Soft clean | score &lt; **0.50** |
| Soft downgrade streak | **3** windows / one tier step |
| Soft upgrade streak | **10** clean windows |
| Hard `PORT_SCAN` | `destination_port_entropy` &gt; **3.5** |
| Hard `SYN_FLOOD` | `syn_count` &gt; **100** and almost no non-SYN TCP |
| Hard `VOLUME_ANOMALY` | `total_packets` &gt; **5000** |

### Safety snapshot (before/after polling)

```
TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE=0
MARKER_ABSENT
CapEff=0000000000000000
quarantine_elems 0
```

### Baseline device state (before intended scans)

| Field | Value |
|-------|--------|
| `desired_tier` | **CAUTIOUS** |
| `trust` | **0.9733** |
| `anomaly_streak` | 0 |
| `normal_streak` | 4 |
| `last_window_reason` | scored |
| `enforcement_available` | false / clear |
| Last COMPLETE window | end **2026-12-03T11:57:00Z**, 176 pkts, score **0.2191** |

Dashboard/DB were consistent (state JSON + SQLite `devices` / `windows` / `trust_history`).

### Recent physical windows (evidence capture works — not from this experiment’s scans)

| window_end (UTC) | packets | score | reason |
|------------------|--------:|------:|--------|
| 11:57 | 176 | 0.2191 | scored |
| 11:56 | 64 | 0.1034 | scored |
| 11:55 | 169 | 0.2492 | scored |
| 11:54 | 521 | 0.2671 | scored |
| 11:53 | 1579 | **0.7411** | isolation_forest |
| … earlier | 4495 | **0.934** | isolation_forest |

Interpretation: the physical pipeline **can** emit soft IF scores ≥ 0.70 on this MAC under real traffic. A single ≥0.70 window is **not** enough for a soft tier step (needs streak of 3). No recent `PORT_SCAN` / `SYN_FLOOD` / `VOLUME_ANOMALY` hard reasons were present in the sampled history. Tier remained **CAUTIOUS** (already below TRUSTED band for display purposes while trust itself was high).

---

## 2. Attempted experiment — why scans did not run

| Step | Result |
|------|--------|
| Ping/ARP `192.168.10.79` from Pi | **FAILED** (neigh FAILED, 100% loss) |
| Poll ~60s + extended ~60s | Still down |
| SSH/WinRM to Windows from Mac | ports closed |
| Tailscale | stopped |
| Computer Use | no Windows session; Mac apps only |

Without the laptop on eth1, Nmap/Angry IP **cannot** produce source-MAC `84:2a:fd:92:ae:91` packets for TrustEdge to score. Running Nmap from the Pi or Mac would attribute the **wrong** MAC and would **invalidate** the experiment.

**Concurrent scans executed:** **0**  
**Angry IP Scanner runs:** **0**  
**Nmap commands actually run on Windows:** **none**

---

## 3. Commands / settings prepared (not executed)

### Nmap (Windows PowerShell) — authorized target only

Script: `artifacts/physical_scan_experiment_20261203/stage_controlled_scans.ps1`

```powershell
# Stage 1 — single bounded SYN scan
.\stage_controlled_scans.ps1 -Stage stage1
# Equivalent:
nmap -sS -Pn -T2 --max-retries 0 --host-timeout 45s -p 20-69 192.168.10.1

# Stage 2 — two sequential passes
.\stage_controlled_scans.ps1 -Stage stage2

# Stage 3 — three concurrent jobs, same target/ports
.\stage_controlled_scans.ps1 -Stage stage3
```

Guards: identity `192.168.10.79`/`84:2a:fd:92:ae:91`, route via that adapter, ports **20–69** only (≤50 ports → can hit `PORT_SCAN` entropy without crossing `SYN_FLOOD`’s syn&gt;100 if pure SYN), no `-A`, no subnet sweep.

### Angry IP Scanner

See `artifacts/physical_scan_experiment_20261203/ANGRY_IP_SCANNER_SETTINGS.md` — start=end=`192.168.10.1`, ports `20-69`, threads ≤20.

### Pi RO observer

`artifacts/physical_scan_experiment_20261203/observe_pi_ro.sh` (LIVE/marker/set check + device/windows/history dump).

---

## 4. Observed detection / transitions (this session)

| Metric | Observed |
|--------|----------|
| Source MAC / IP during test | **No new packets** from laptop |
| Dest IP / ports from scanners | n/a |
| Packets / SYN / entropy in new windows | n/a (no new COMPLETE window after 11:57Z) |
| IF score / hard rule | n/a for this experiment |
| Trust before → after | **0.9733 → unchanged** (no new scored window) |
| Tier before → after | **CAUTIOUS → CAUTIOUS** |
| Dashboard / DB new scan events | **None** |

### Transition checklist

1. TRUSTED → CAUTIOUS (soft): **Not achieved** — not starting from TRUSTED; no new soft streak.  
2. CAUTIOUS → QUARANTINE (soft): **Not achieved**.  
3. TRUSTED → QUARANTINE (hard): **Not achieved**.

---

## 5. Recovery

| Step | Status |
|------|--------|
| Stop scanners | N/A (none started) |
| Traffic return to normal | Laptop still offline |
| Operator lift | **Not performed** (not in QUARANTINE; physical lift would touch physical control plane — unnecessary) |
| Clean-window recovery | Not applicable |

---

## 6. Enforcement confirmation

Throughout: LIVE=0, marker absent, CapEff=0, quarantine set empty, no nft modifications, no packet blocking claimed or applied.

---

## 7. Limitations / next run when laptop is up

1. Bring Windows laptop online on `192.168.10.0/24` with MAC `84:2a:fd:92:ae:91`.  
2. On Pi: `bash artifacts/.../observe_pi_ro.sh` (or equivalent RO dump) — record baseline.  
3. On Windows: Stage 1 only → wait ≥1–2 minutes → re-observe windows (`packet_count`, `score`, `reason`).  
4. Only if Stage 1 is captured cleanly, proceed Stage 2 → Stage 3 → Angry IP (single IP).  
5. Optional: short `tcpdump -i eth1 ether src 84:2a:fd:92:ae:91` during the window to reconstruct SYN/entropy offline (windows table stores count/score/reason, not full feature vectors).  
6. Stop if management/SSH/DNS/IoT impact appears.  
7. Do not enable LIVE or alter thresholds to force a result.

---

## 8. Bottom line

TrustEdge physical capture/scoring for this MAC was **healthy before** the laptop dropped off (~11:57Z). This session **could not** generate or verify real concurrent scan detection because the **Windows endpoint was offline** and unreachable for operator-driven Nmap/Angry IP. No tier transition success is claimed.
