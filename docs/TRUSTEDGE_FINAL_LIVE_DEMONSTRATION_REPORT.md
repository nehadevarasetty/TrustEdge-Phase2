# TRUSTEDGE — FINAL LIVE DEMONSTRATION REPORT

**Mode:** Observation / evidence capture only  
**Mutations:** NONE (no code, config, DB, model, nft, service restart, or Git changes)  
**SSH:** `rpi` → `192.168.31.19`  
**Closure update (IST):** 2026-11-15 — final outcome locked after reconnect session  

**Sessions (IST):**
1. 2026-11-15 10:56–11:30 — laptop absent  
2. 2026-11-15 11:34 — reconnect check still absent  
3. **2026-11-15 11:36–11:56 — laptop present; 20-minute natural observe (authoritative)**

**Primary log:** `docs/assets/te_demo_observe_reconnect2.log`  
**Companion:** `docs/TRUSTEDGE_FINAL_SUBMISSION_REPORT.md`

---

## Verdict

# **CONDITIONAL — ACADEMIC DEMONSTRATION INCOMPLETE**

Laptop **`84:2a:fd:92:ae:91` / `192.168.10.79` was verified live on `eth1`**. The physical pipeline scored many new COMPLETE windows. **Natural trust recovery** from **0.1** to **≈0.95** occurred. **`normal_streak` naturally reached 10**. Tier remained **`QUARANTINE`** (never **`TRUSTED`**).

Physical observation, scoring, SQLite↔JSON consistency, Phase 2 isolation, and enforcement-off safety are **verified**. The complete academic demo is **CONDITIONAL** because:

1. Natural **TRUSTED** was not reached (frozen QUARANTINE non-recovery; no operator lift performed).  
2. Dashboard `/api/state` remains **401** (auth not bypassed).

This is **not** a failed implementation.

---

## 1. Presence and identity (11:36 IST)

| Check | Result |
|-------|--------|
| `ip neigh` | `192.168.10.79 dev eth1 lladdr 84:2a:fd:92:ae:91` (DELAY → REACHABLE) |
| Live packets | Present on `eth1` during observe polls |
| Registry | `windows-laptop-01` → same MAC/IP |
| Other MAC `b0:95…` | Still on LAN — **not** used as laptop |

---

## 2. Service / Phase 2 health

| Check | Start | End |
|-------|-------|-----|
| Runtime / evaluator | active | active |
| `NRestarts` | 0 | 0 |
| Capture / export | eth1 + EXPORT=1 | unchanged |
| Seq watermark | ~22k | ~57k (live traffic) |

---

## 3. Baseline

| Check | Result |
|-------|--------|
| `baseline_vectors` for laptop | **50** throughout |
| Model | Ready; scoring live |
| Unverified `b0:95…` | Not substituted |

---

## 4. Newly completed / scored windows (2026-11-15)

All rows below are from the reconnect2 end SQLite dump: `state=COMPLETE`, `reason=scored`.

| id | start (IST) | pkts | score |
|----|-------------|------|-------|
| 736 | 11:34 | 1449 | 1.0 |
| 742 | 11:35 | 3059 | 1.0 |
| 748 | 11:36 | 3045 | 1.0 |
| 754 | 11:37 | 5348 | 1.0 |
| 760 | 11:38 | 43 | 0.0 |
| 766 | 11:39 | 116 | 0.0 |
| 772 | 11:40 | 2256 | 0.0829 |
| 778 | 11:41 | 644 | 0.385 |
| 782 | 11:42 | 63 | 0.0 |
| 790 | 11:43 | 34 | 0.3608 |
| 796 | 11:44 | 54 | 0.1423 |
| 802 | 11:45 | 226 | 0.0566 |
| 808 | 11:46 | 32 | 0.1248 |
| 810 | 11:47 | 52 | 0.0 |
| 820 | 11:48 | 22 | 0.7245 |
| 826 | 11:49 | 48 | 0.0 |
| 832 | 11:50 | 52 | 0.0 |
| 838 | 11:51 | 57 | 0.0 |
| 844 | 11:52 | 13 | 1.0 |
| 850 | 11:53 | 64 | 0.1687 |
| 856 | 11:54 | 45 | 0.0 |
| 862 | 11:55 | 87 | 0.2115 |

**Hard-rule naming:** Stored window `reason` is **`scored`** for all rows above. Trust later hit **0.1** (SNAP 11:38:50), which matches frozen `HARD_RULE_TRUST`, but this log **does not record** an explicit hard-rule name (e.g. `VOLUME_ANOMALY`). No named hard-rule cause is asserted here.

---

## 5. Trust / tier / streak progression

| Time | trust | tier | normal | anomaly | Comment |
|------|-------|------|--------|---------|---------|
| 11:36 | 0.48 | CAUTIOUS | 0 | 2 | Post-burst scores |
| 11:37 | 0.384 | **QUARANTINE** | 0 | 0 | Downgrade |
| 11:38 | **0.1** | QUARANTINE | 0 | 0 | Trust floor observed |
| 11:39–11:47 | 0.46→0.9909 | QUARANTINE | 1→9 | 0 | **Natural trust recovery** |
| **11:48** | **0.9945** | **QUARANTINE** | **10** | 0 | Streak ≥10; **tier not lifted** |
| 11:49 | 0.8507 | QUARANTINE | 0 | 1 | score 0.7245 reset streak |
| 11:56 end | **0.9512** | **QUARANTINE** | **3** | 0 | Final demo state |

### Why TRUSTED did not occur

Frozen pin `artifacts/phase1-release-pin/trustedge/trust.py`:

- From **QUARANTINE**, upgrade via windows is blocked: *“QUARANTINE never recovers via windows (operator release only).”*
- `normal_streak` still increments, which is why streak hit **10** while `desired_tier` stayed **QUARANTINE**.
- No operator lift was performed.

---

## 6. SQLite ↔ state JSON (end)

| Field | SQLite | JSON | Match |
|-------|--------|------|-------|
| MAC / IP | `84:2a…` / `.79` | same | Yes |
| baseline | 50 | 50 | Yes |
| trust | 0.9512 | 0.9512 | Yes |
| tier | QUARANTINE | QUARANTINE | Yes |
| normal_streak | 3 | 3 | Yes |
| model_ready | 1 | true | Yes |
| enforcement | 0 | false | Yes |

**Dashboard:** UI HTML reported 200; `/api/state` remains **401**. Physical values above are from SQLite/JSON (same sources the physical views use). Auth was not bypassed.

---

## 7. Safety recheck (end)

| Check | Result |
|-------|--------|
| Evaluator CapEff | **0** |
| `enforcement_available` | **false** |
| `quarantine_mac` set | **Empty** |
| quarantine drop counter | **packets 0 bytes 0** |
| Phase 2 / evaluator | **active**, `NRestarts=0` |
| Baseline mutated? | **No** (still 50) |

Physical enforcement remained **deliberately disabled**.

---

## 8. Distinctions (final)

| Item | Result |
|------|--------|
| Physical observation and scoring | **Verified** |
| Natural trust recovery | **Observed** (0.1 → 0.9512) |
| Quarantine sticky under frozen logic | **Yes** |
| TRUSTED reached | **No** |
| Physical enforcement | **Disabled** |

---

## 9. Prior sessions (historical)

- 10:56–11:30 / 11:34: laptop **absent** — no new windows that session.

---

## 10. Limitations

1. Natural **TRUSTED** tier not observed.  
2. Explicit hard-rule name for the 0.1 floor not present in this observation dump.  
3. Dashboard API auth blocks unattended scrape.  
4. Incomplete-window path not the focus of this COMPLETE/scored session.

---

## Final verdict

**CONDITIONAL — ACADEMIC DEMONSTRATION INCOMPLETE**

Live laptop identity, capture→export→score, natural trust recovery, streak-10 under sticky QUARANTINE, SQLite/JSON consistency, Phase 2 isolation, and enforcement safety were demonstrated with fresh evidence. **TRUSTED** did not occur within 20 minutes under frozen quarantine non-recovery rules.

Deployment left unchanged.
