# TrustEdge — Final-Year Project Demonstration Runbook

**Project:** TrustEdge: Edge Firewall for IoT Networks  
**Audience:** Final-year CSE viva / evaluation  
**Document purpose:** Exact presentation sequence, talking points, viva Q&A, and evidence checklist  
**Safety posture for this demo:** Physical LIVE enforcement **disabled**; no attack traffic; ML soft/hard transitions shown via **isolated simulation tests** only  

---

## 0. How to use this document

| Layer | What it is | What you may claim |
|-------|------------|-------------------|
| **Act A — Physical** | Live Raspberry Pi eth1 observation of the Windows laptop | Real capture, real identity, real trust/tier/windows |
| **Act B — ML pipeline (simulation)** | In-memory `Gateway.window` + synthetic packets | Same production detector + trust code paths; **not** the laptop’s packets |
| **Act C — Hard-rule quarantine (simulation)** | Same test, hard-rule fixture | Immediate QUARANTINE policy; **not** a live physical quarantine in this session |

**Never** present Act B or Act C as if they happened on the physical Windows laptop.

---

## 1. Demonstration objectives

### A. Real physical device observation

Show:

- Raspberry Pi as IoT edge gateway (management `192.168.31.19`, IoT LAN gateway `192.168.10.1` on **eth1**)
- Windows laptop `192.168.10.79` / MAC `84:2a:fd:92:ae:91`
- Dashboard mode **Physical Device Observation**
- Trust score, trust tier, recent COMPLETE windows, evaluator health
- Physical enforcement **off** (marker absent, LIVE=0, empty logical blocking for this demo)

### B. ML detection pipeline — simulation

Use the verified isolated test:

```text
tests/test_phase1_pipeline_parity.py::Phase1PipelineParityTests::test_if_ae_ewma_three_window_hard_rule_and_persistence
```

Explain: synthetic packets → feature extraction → Isolation Forest → Autoencoder → trust evaluation → three soft anomalies → **TRUSTED → CAUTIOUS**.

### C. Hard-rule quarantine — simulation

In the **same** test: hard-rule window → trust **0.1** → **QUARANTINE** immediately; contrast with soft one-tier downgrade; note hard rules from TRUSTED **skip CAUTIOUS**.

---

## 2. Verified evidence (re-checked)

### 2.1 Live physical snapshot (read-only)

**Collected:** 2026-12-03T07:38:19Z (UTC) — refresh again immediately before the viva.

| Field | Live value at snapshot |
|-------|-------------------------|
| MAC | `84:2a:fd:92:ae:91` |
| IP | `192.168.10.79` |
| Neigh on eth1 | `REACHABLE` |
| **desired_tier** | **TRUSTED** |
| **trust** | **0.9999** |
| normal_streak | 22 |
| anomaly_streak | 0 |
| learning / stale | 0 / 0 |
| model_ready | 1 |
| enforcement_available | 0 / false |
| Evaluator | `running`, ipc_failures **0**, fatal **None** |
| enforcement_live | **False** |
| LIVE marker | **absent** |
| Services | runtime + evaluator **active** |
| Dashboard | `http://192.168.31.19:5001/phase1` → HTTP **200** |

**Recent COMPLETE windows (at snapshot):**

| ID | Start (local) | reason | pkts | score |
|----|---------------|--------|------|-------|
| 8469 | 13:07 | scored | 98 | 0.0 |
| 8465 | 13:06 | scored | 82 | 0.0 |
| 8461 | 13:05 | scored | 125 | 0.0 |
| 8459 | 13:04 | scored | 146 | 0.0 |
| 8453 | 13:03 | scored | 257 | 0.0 |

> Earlier session notes (e.g. trust **0.9931**) are **historical**. Always read the values on screen / re-query SQLite before speaking numbers.

### 2.2 Passing tests (already verified; do not invent new results)

| Test | Role | Prior result |
|------|------|--------------|
| `test_non_hard_ml_downgrade_is_one_tier_per_streak` | Minimal policy unit (`evaluate` only) | **PASSED** |
| `test_if_ae_ewma_three_window_hard_rule_and_persistence` | Full Gateway ML + hard path | **PASSED** (~0.65s) |

Storage for pipeline test: `Storage(':memory:', 'simulation')` + `SimulationPolicy()` — **no Pi DB**.

---

## 3. Exact demonstration sequence

**Prep (5 min before):** Laptop on IoT LAN; Mac can SSH/`curl` Pi; browser ready; terminal in repo root with `.venv`.

### Act A — Physical observation (≈8–10 min)

| Step | Action | Say |
|------|--------|-----|
| A1 | Open `http://192.168.31.19:5001/phase1` | “This is the TrustEdge Phase 1 dashboard on the Raspberry Pi.” |
| A2 | Log in (admin/operator) | “Mutating APIs are authenticated; we only observe.” |
| A3 | Click **Physical Device Observation** | “This mode shows eth1 / 192.168.10.0/24 devices — not Docker Simulation.” |
| A4 | Select device **192.168.10.79** | “Windows test laptop, MAC 84:2a:fd:92:ae:91.” |
| A5 | Point to **TRUSTED**, trust ≈ live value, Normal/Bad streaks | “Trust is an EWMA of anomaly scores; tier is sticky policy on top.” |
| A6 | Open history / recent windows | “60-second COMPLETE windows with packet counts and scores.” |
| A7 | Optional terminal (read-only) — see commands below | “SQLite and state JSON match the UI.” |
| A8 | Confirm enforcement off | “LIVE marker absent; enforcement_live false; we demonstrate **logical** trust, not live nft quarantine.” |

**Optional read-only commands (Mac):**

```bash
ssh -o BatchMode=yes pi@192.168.31.19 \
  'ip neigh show dev eth1 | grep -i 84:2a:fd:92:ae:91; \
   systemctl is-active trustedge-runtime.service trustedge-phase1-evaluator.service; \
   test ! -e /var/lib/trustedge/physical-enforcement.live && echo MARKER=absent'

ssh -o BatchMode=yes pi@192.168.31.19 \
  "sqlite3 -header -column /var/lib/trustedge/physical-phase1.sqlite \
   \"SELECT mac,last_ip,trust,desired_tier,normal_streak,anomaly_streak \
    FROM devices WHERE mac='84:2a:fd:92:ae:91'\""
```

**Transition script (say this clearly):**

> “Act A was **real packets** on eth1. Acts B and C use the **same production Python modules** on **synthetic in-memory packets**. They do **not** change the laptop’s tier on the Pi.”

---

### Act B — ML pipeline simulation (≈6–8 min)

| Step | Action | Say |
|------|--------|-----|
| B1 | On Mac: `cd` to repo | “Isolated pytest; `:memory:` SQLite; SimulationPolicy.” |
| B2 | Run the command below | “Gateway.window → extract → IF/AE → evaluate.” |
| B3 | Show **PASSED** | “Baseline trained; AE present; three soft windows ≥0.70; TRUSTED→CAUTIOUS.” |
| B4 | Point to source: `burst_anomaly`, `Gateway.window`, `detection.score`, `trust.evaluate` | “Soft path: one tier per three anomalous windows (`DOWNGRADE_WINDOWS=3`).” |

**Exact command:**

```bash
cd /Users/nihaarikapv/cursor/trustedge-phase2-integration
.venv/bin/python -m pytest \
  tests/test_phase1_pipeline_parity.py::Phase1PipelineParityTests::test_if_ae_ewma_three_window_hard_rule_and_persistence \
  -v --tb=short
```

**Expected output (shape):**

```text
... test_if_ae_ewma_three_window_hard_rule_and_persistence PASSED ...
============================== 1 passed in ~0.6s ===============================
```

(Optional: add `-s` to print `THREE_WINDOW_TABLE` if you want scores on screen.)

**What happens inside the test (talk track):**

1. 50× varied `fixture` → Isolation Forest baseline  
2. Clean fixtures → Autoencoder trains; climb to TRUSTED  
3. 3× `burst_anomaly` → IF score ≥ 0.70, `hard=False` → after 3rd: **CAUTIOUS**

---

### Act C — Hard-rule quarantine simulation (≈3–4 min)

Same test run continues (or refer to assertions already executed):

| Step | Say |
|------|-----|
| C1 | “Next window uses `fixture(ip, True)` → PORT_SCAN hard rule.” |
| C2 | “Hard path sets trust to 0.1 and **immediate QUARANTINE** — no three-window wait.” |
| C3 | “From TRUSTED, hard rules **skip CAUTIOUS** by design.” |
| C4 | “Sticky Q: clean windows cannot self-release; operator lift required (not shown live).” |

---

### Closing (1–2 min)

- Restate three capabilities: physical observation, soft ML policy via simulation, hard-rule policy via simulation.  
- Limitations (Section 7).  
- Safety: enforcement stayed disabled; no attack scripts; Pi DB not written by tests.

---

## 4. Viva explanations

*(Items marked **[general]** are standard networking/ML framing; all others map to this repo.)*

### Why a Raspberry Pi?

**[general + project]** Low-cost always-on edge host with dual NICs: management LAN + IoT LAN. TrustEdge runs capture, evaluation, and dashboard at the gateway where IoT traffic appears.

### Why edge computing for IoT security?

**[general]** Decisions stay local (low latency, works if cloud is down). TrustEdge scores 60s windows on-device and keeps physical LIVE blocking off unless explicitly armed.

### Why MAC/IP identity?

Physical devices are keyed by **MAC** in SQLite (`devices.mac`); dashboard shows **last_ip** / `last_seen_ip`. Neighbour table on eth1 corroborates `192.168.10.79` ↔ `84:2a:fd:92:ae:91`.

### What are 60-second windows?

Physical evaluator uses `WINDOW_SECONDS = 60` (`physical_phase1/windows.py`). Features are computed per COMPLETE window (≥5 packets). Soft/hard decisions apply per scored window.

### What features are extracted?

Schema `phase1-14-v1` (`trustedge/features.py`):  
`total_packets`, `total_bytes`, `duration`, `mean_iat`, `unique_dports`, `unique_destinations`, `syn_count`, `mean_size`, `std_size`, `tcp_fraction`, `udp_fraction`, `icmp_fraction`, `std_iat`, `destination_port_entropy`.

### How Isolation Forest works here

**[general]** IF scores how anomalous a point is vs the training distribution.  
**[repo]** After 50 baseline windows, `train_if` fits IF + scaler; `isolation_score` maps raw scores to `[0,1]` (`detection.py`). Soft anomaly threshold **`ANOMALY_THRESHOLD = 0.70`**.

### What the Autoencoder contributes

AE trains on rolling “normal” windows; if reconstruction error is low, IF hits may be **suppressed** to score `0.0` (unless diagnostic envelope fires) — reduces false alarms (`detection.score`).

### How scores affect trust

`next_trust` EWMA (`trust.py`): high scores pull trust down; clean scores (`<0.50`) raise it. Mid-band `0.50–0.70` freezes streaks.

### Why three consecutive soft anomalies?

`DOWNGRADE_WINDOWS = 3`: one-tier drop per validated streak (TRUSTED→CAUTIOUS or CAUTIOUS→QUARANTINE) — intentional vs jumping straight to target (`POLICY_CORRECTIONS.md` / `trust.evaluate`).

### Soft vs hard rules

| | Soft (ML) | Hard |
|--|-----------|------|
| Trigger | score ≥ 0.70 | SYN_FLOOD / VOLUME_ANOMALY / PORT_SCAN / VPN |
| Speed | 3 windows | Immediate |
| Trust | EWMA | Forced **0.1** |
| Tier | One step | Jump to **QUARANTINE** |

### CAUTIOUS vs QUARANTINE

`target_tier`: trust ≥0.75 TRUSTED; ≥0.40 CAUTIOUS; else QUARANTINE. Soft path steps one tier; hard path goes to QUARANTINE. **QUARANTINE does not auto-recover** via clean windows — operator lift only.

### Why enforcement is disabled

Demo safety: logical tiers visible without nft MAC quarantine. Marker `/var/lib/trustedge/physical-enforcement.live` absent; `TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE=0`.

### How false quarantine is reduced

Baseline learning (50 windows); AE suppression; mid-band freeze; three-window soft streak; hard rules only for extreme signatures; sticky Q requires human lift.

---

## 5. Likely viva questions (≥20)

1. **What is TrustEdge?** — Edge IoT trust gateway: capture → features → IF/AE + hard rules → trust/tiers → dashboard.  
2. **Why dual NICs?** — eth0 management/dashboard; eth1 IoT observation plane.  
3. **What is Physical vs Docker mode?** — UI filters `observation_context`; physical uses evaluator SQLite/state; Docker is lab simulation.  
4. **Window length?** — 60s physical (`WINDOW_SECONDS`).  
5. **Min packets?** — 5 for COMPLETE scoring.  
6. **Baseline size?** — `BASELINE_WINDOWS = 50`.  
7. **Soft threshold?** — 0.70.  
8. **Normal score?** — &lt; 0.50.  
9. **Upgrade to TRUSTED?** — trust ≥0.75 and 10 normal windows (`UPGRADE_WINDOWS`).  
10. **Why sticky quarantine?** — Security: no self-release from looking “healthy”.  
11. **Hard SYN_FLOOD condition?** — syn&gt;100 and nearly all TCP are SYN.  
12. **PORT_SCAN?** — destination_port_entropy &gt; 3.5.  
13. **VOLUME_ANOMALY?** — total_packets &gt; 5000.  
14. **Did your demo quarantine the laptop live?** — **No** (this runbook’s Acts B/C are simulation).  
15. **Did ML run on laptop packets in the pytest?** — **No** — synthetic `burst_anomaly` packets.  
16. **Where is production trust logic?** — `trustedge/trust.py` `evaluate`.  
17. **Where is detection?** — `trustedge/detection.py`; physical mirror in `physical_phase1/evaluator.py`.  
18. **What DB is physical?** — `/var/lib/trustedge/physical-phase1.sqlite`.  
19. **What if mild HTTP script fails?** — eth1 INPUT drops :8080 by design; do not open nft for the demo.  
20. **Is LIVE enforcement on?** — No — marker absent, LIVE=0.  
21. **How do you lift quarantine?** — Authenticated `POST .../lift-quarantine` (physical inbox → CAUTIOUS); not auto.  
22. **Future work?** — Safer soft physical demo target without weakening nft; richer telemetry; optional governed LIVE runbooks.  
23. **Sklearn concern?** — Models pinned/compat-checked; pipeline test notes version sensitivity.  
24. **What is EWMA here?** — `next_trust` blends old trust with score-derived update.  
25. **Why one-tier soft downgrade?** — Avoid ML score collapse jumping TRUSTED→QUARANTINE in one step.

---

## 6. Screenshot and evidence checklist

Capture **during** the viva (do not fabricate):

| # | Capture | Notes |
|---|---------|-------|
| 1 | Physical Device Observation banner/mode active | Mode pill = Physical |
| 2 | Laptop card: IP, MAC, TRUSTED, trust | Match live SQLite |
| 3 | Recent COMPLETE windows table | ids/scores visible |
| 4 | Evaluator health / status | running; enforcement off |
| 5 | Terminal: pytest PASSED line | pipeline parity test |
| 6 | (Optional `-s`) THREE_WINDOW_TABLE | Soft scores ≥0.70 |
| 7 | Source slide or IDE: hard-rule asserts | `desired_tier == QUARANTINE` |

Optional read-only SQLite screenshot of `devices` row for the MAC.

---

## 7. Technical limitations (must say)

1. Pipeline parity test uses **synthetic in-memory packets** (`Storage(':memory:')`).  
2. Those packets are **not** Windows laptop / eth1 traffic.  
3. `test_non_hard_ml_downgrade_is_one_tier_per_streak` **injects scores** into `evaluate` (no IF/AE). Prefer mentioning pipeline parity for ML.  
4. Physical **mild HTTP** to `192.168.10.1:8080` is **blocked** by host nft INPUT on eth1 — do not change nft for the demo.  
5. Physical enforcement remains **disabled**.  
6. This demonstration **does not claim** a live physical **TRUSTED → CAUTIOUS → QUARANTINE** sequence on the laptop.

---

## 8. Safety rules for the viva day

- Do **not** run mild/UDP/strong scripts unless separately approved.  
- Do **not** edit nftables, open ports, restart services, or enable LIVE.  
- Do **not** edit SQLite/state or force tiers.  
- Simulation tests only write **in-memory / temp** simulation storage.  
- If anything unexpected quarantines the laptop physically, **stop** and request recovery approval.

---

## 9. Quick reference — commands

```bash
# Physical identity (read-only)
ssh -o BatchMode=yes pi@192.168.31.19 'ip neigh show dev eth1 | grep 84:2a:fd:92:ae:91'

# Pipeline simulation (Act B+C)
cd /Users/nihaarikapv/cursor/trustedge-phase2-integration
.venv/bin/python -m pytest \
  tests/test_phase1_pipeline_parity.py::Phase1PipelineParityTests::test_if_ae_ewma_three_window_hard_rule_and_persistence \
  -v --tb=short

# Optional thin policy unit (if asked)
.venv/bin/python -m pytest \
  tests/test_phase1_policy.py::Phase1TierEnrollmentRecoveryTests::test_non_hard_ml_downgrade_is_one_tier_per_streak \
  -v --tb=short
```

**Dashboard:** `http://192.168.31.19:5001/phase1` → **Physical Device Observation** → `192.168.10.79`

---

## 10. Recommended presentation sequence (summary)

1. **Physical UI** — laptop TRUSTED on eth1; windows; health; enforcement off.  
2. **Verbal firewall** — “Now simulation only.”  
3. **Run pipeline parity pytest** — soft IF/AE three-window → CAUTIOUS.  
4. **Same test hard section** — immediate QUARANTINE; skip-CAUTIOUS explanation.  
5. **Limitations + Q&A.**

---

*End of runbook. Refresh live physical numbers immediately before presenting.*
