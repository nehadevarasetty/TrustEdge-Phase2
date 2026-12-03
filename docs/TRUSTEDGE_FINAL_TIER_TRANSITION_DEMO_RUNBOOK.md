# TrustEdge — Final Tier-Transition Demonstration Runbook

**Plane:** Docker / synthetic simulation only  
**Physical enforcement:** untouched (`LIVE=0`, no marker, no nft, no CapEff)  
**Nmap:** not used  

---

## Prerequisites

1. Repository checkout with Python venv (`.venv`) and dependencies installed.  
2. Phase 1 dashboard reachable in **Docker Simulation** mode (local lab or Mac dashboard against simulation gateway).  
3. Operator or admin credentials for the dashboard.  
4. Do **not** switch the dashboard to Physical mode for this demo.  
5. Do **not** enable `TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE`, create activation markers, or modify nftables.

### Startup (local simulation API + static UI)

From the repo root (adjust bind/port if your lab compose differs):

```bash
cd /Users/nihaarikapv/cursor/trustedge-phase2-integration
source .venv/bin/activate
# Typical local / lab entry — use your existing lab start script if preferred:
python -m trustedge --help
```

If the Docker lab stack is already running on the Pi or Mac:

- Dashboard URL: `http://127.0.0.1:5001/phase1` (local) or `http://192.168.31.19:5001/phase1` (Pi host)  
- Set mode toggle to **Docker Simulation**  
- Open nav **Tier Demo**

---

## What this demo proves

| Scenario | Transition | Mechanism |
|----------|------------|-----------|
| A | Device **TRUSTED** | Baseline + clean windows through real pipeline |
| B | TRUSTED → **CAUTIOUS** → **QUARANTINE** | Soft IF anomalies, streak **3** per step |
| C | TRUSTED → **QUARANTINE** | Hard fixtures: `PORT_SCAN`, `SYN_FLOOD`, `VOLUME_ANOMALY` |
| D | QUARANTINE → **CAUTIOUS** → **TRUSTED** | Operator lift (required) + **10** clean windows |

Simulated device: `172.20.0.97` / MAC `02:00:00:00:00:97` (never the Windows laptop).

**Displayed separately:** trust score · trust tier · enforcement state (always “not applied” here).

---

## Soft vs hard (talking points)

- **Soft:** Isolation Forest score ≥ **0.70**, no hard rule. Need **3** consecutive soft windows to drop **one** tier. CAUTIOUS→QUARANTINE needs trust band &lt; 0.4 plus another streak of 3.  
- **Hard:** One window matching `SYN_FLOOD` / `VOLUME_ANOMALY` / `PORT_SCAN` forces trust **0.1** and **QUARANTINE** immediately.  
- **QUARANTINE does not auto-recover.** Clean traffic while quarantined is ignored for scoring (`reason=quarantined`).  
- **Operator lift** → CAUTIOUS. Simulation `Gateway.release` sets trust to **0.55** (lab behaviour). Then **10** clean scores &lt; 0.50 upgrade to TRUSTED.

---

## Exact demonstration sequence (UI)

### One-click paths

1. **Reset**  
2. **Run Soft Path → Q** — Scenarios A+B through soft quarantine.  
3. **Operator Lift** then **Clean → TRUSTED** — or use **Soft + Lift + Recover**.  
4. **Reset**  
5. Select hard type (`PORT_SCAN` / `SYN_FLOOD` / `VOLUME_ANOMALY`) → **Run Hard Path → Q**.  
6. **Hard + Lift + Recover** for full hard recovery narrative.

### Step-by-step (presentation control)

1. **1. Prepare TRUSTED** — expect tier TRUSTED, high trust (~0.99), enforcement off.  
2. **2. Soft → CAUTIOUS** — three soft windows; transition TRUSTED→CAUTIOUS.  
3. **3. Soft → QUARANTINE** — continue soft streak; transition CAUTIOUS→QUARANTINE.  
4. Narrate: clean traffic alone will **not** leave quarantine (demo records `no_auto_recovery`).  
5. **4. Operator Lift** — QUARANTINE→CAUTIOUS.  
6. **5. Clean → TRUSTED** — ten clean windows; CAUTIOUS→TRUSTED.

### Expected scores / tiers (typical)

| Moment | Tier | Trust (approx) |
|--------|------|----------------|
| After prepare | TRUSTED | ~0.99 |
| After 3 soft | CAUTIOUS | ~0.50–0.55 |
| After +3 soft | QUARANTINE | ~0.25–0.30 |
| After hard rule | QUARANTINE | **0.10** |
| After sim lift | CAUTIOUS | **0.55** |
| After 10 clean | TRUSTED | ~0.99 |

---

## API sequence (optional)

Auth as operator/admin, then:

```bash
TOKEN='…'   # from /p1/auth/login
BASE='http://127.0.0.1:5001/p1'
CTX='docker_simulation'

# Soft path to quarantine
curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"scenario\":\"soft_path\",\"pace_sec\":0.15,\"observation_context\":\"$CTX\"}" \
  "$BASE/demo/tier-transition"

# Poll
curl -sS -H "Authorization: Bearer $TOKEN" "$BASE/demo/tier-transition"

# Lift + recover (after soft_path or hard_path completed)
curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"scenario\":\"lift\",\"observation_context\":\"$CTX\"}" \
  "$BASE/demo/tier-transition"
curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"scenario\":\"recover\",\"pace_sec\":0.15,\"observation_context\":\"$CTX\"}" \
  "$BASE/demo/tier-transition"

# Hard path
curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"scenario\":\"hard_path\",\"hard_type\":\"port_scan\",\"pace_sec\":0.15,\"observation_context\":\"$CTX\"}" \
  "$BASE/demo/tier-transition"

# Full soft + recovery in one shot
curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"scenario\":\"full_soft_recovery\",\"pace_sec\":0.15,\"observation_context\":\"$CTX\"}" \
  "$BASE/demo/tier-transition"

# Reset between runs
curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"observation_context\":\"$CTX\"}" \
  "$BASE/demo/tier-transition/reset"
```

`observation_context=physical_observation` is **rejected** (403).

---

## Reset and repeat

1. Click **Reset** (or POST `…/reset`) after each complete/failed run.  
2. Confirm status `phase=idle`, empty windows/transitions.  
3. Re-run any scenario. Fresh `:memory:` gateway is created for prepare/soft_path/hard_path/full_* scenarios.

---

## Simulation vs physical enforcement

| Item | This demo | Physical plane |
|------|-----------|----------------|
| Storage | `:memory:` simulation | `/var/lib/trustedge/physical-phase1.sqlite` |
| Device | `172.20.0.97` | e.g. `192.168.10.79` |
| Detection | Real IF / hard rules | Real IF / hard rules |
| Tier labels | Real `trust.evaluate` | Real evaluator |
| nft / LIVE | **Never touched** | Must stay LIVE=0 for safety |
| Lift | `Gateway.release` (sim trust→0.55) | Physical inbox lift (trust preserved) |

Do **not** claim packet blocking from this demonstration.

---

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| Buttons disabled | Switch dashboard to **Docker Simulation** |
| 403 physical_observation | Send `observation_context=docker_simulation` |
| 409 already running | Wait for complete/failed, or reset after finish |
| soft_to_* requires prepare | Run **Prepare TRUSTED** first |
| Failed: hard rule on soft path | Reset and re-run; soft fixture must stay below hard thresholds |
| Stale tier after refresh | Poll `/demo/tier-transition`; Reset clears prior run |
| Viewer cannot start | Login as operator/admin |

---

## Safety checklist (end of demo)

- [ ] Dashboard still Docker Simulation for this page  
- [ ] No LIVE enable / no activation marker  
- [ ] No nft changes  
- [ ] Physical laptop identity never used as demo device  
- [ ] Demo reset leaves idle state for the next presentation
