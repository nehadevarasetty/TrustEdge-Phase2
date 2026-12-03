# TrustEdge — Complete Technical Documentation

**Version:** Phase 2 integration (final documentation build)  
**Generated:** 2026-11-23 12:27 UTC  
**Repository:** `trustedge-phase2-integration` (branch `phase-a-software-release`)  
**Deployment target:** Raspberry Pi management address `192.168.31.19`  

**Status legend:** IMPLEMENTED · VERIFIED · PENDING · DISABLED · NOT RUN · UNKNOWN

---

## Table of contents

1. Project introduction  
2. Complete system architecture  
3. Hardware used  
4. Physical network architecture  
5. Dockerized simulation architecture  
6. Device-by-device role explanation  
7. Software architecture and source-code walkthrough  
8. Detection and trust model  
9. Physical packet capture limitations  
10. Databases and persistence  
11. Dashboard walkthrough  
12. MailHog and real email notifications  
13. Attack and demonstration procedures  
14. Windows PowerShell command reference  
15. Raspberry Pi command reference  
16. Technologies used  
17. Testing and validation  
18. Current limitations and future work  
19. Viva and project-review preparation  
20. Glossary and references  

---

## 1. Project introduction

### What TrustEdge is

TrustEdge is an **edge trust-evaluation system** for IoT / LAN traffic. It observes device behaviour over fixed **observation windows**, extracts features, applies **hard rules** and **machine-learning anomaly scoring**, updates a **trust score**, and maps that score onto tiers: **TRUSTED**, **CAUTIOUS**, and **QUARANTINE**.

It is **not** a conventional allow/deny packet firewall as its primary product surface. The Phase 1/2 lab demonstrates *detection and trust policy*, with optional future **physical enforcement** kept **DISABLED** unless an explicit LIVE activation marker and operator procedure are used.

### Problem

Consumer and lab IoT networks mix trusted and untrusted devices. Compromised or misbehaving endpoints can scan, flood, or tunnel without a clear *trust history*. Operators need:

- Continuous observation at the edge gateway  
- Explainable tier changes  
- Isolated simulation vs physical pipelines  
- Safe demonstration of attacks without wrecking production networks  

### Objectives and scope (this workspace)

| Area | Status |
|------|--------|
| Docker IoT LAN/WAN simulation + dashboard | IMPLEMENTED / VERIFIED on Pi |
| PostgreSQL store for Docker simulation | IMPLEMENTED / VERIFIED |
| Physical observation on Pi eth1 + SQLite | IMPLEMENTED / VERIFIED (evaluator currently **degraded** — see §17) |
| Dashboard dual-mode isolation | IMPLEMENTED / VERIFIED |
| MailHog lab email capture | IMPLEMENTED / VERIFIED |
| Configurable external SMTP backend | IMPLEMENTED (PENDING real recipient/credentials) |
| Live nftables physical enforcement | **DISABLED** (must remain so for this task) |
| Mild / strong Windows physical tests | Scripts VERIFIED; execution **NOT RUN** from macOS agent |
| External email delivery to a real inbox | **NOT RUN** (credentials/recipient required) |

### What makes this different from a conventional firewall

1. **Trust EWMA + streak gates** (`trustedge/trust.py`) rather than only ACL matches.  
2. **Sticky QUARANTINE** — cannot self-heal via good windows; requires operator lift.  
3. **Dual observation contexts** — Docker simulation (`172.20.0.0/24`) vs physical (`192.168.10.0/24`) with separate stores.  
4. **Lab attack surfaces** that are bounded and target-locked in prepared PowerShell scripts.

---

## 2. Complete system architecture

### High-level components

```
                    +---------------------------+
   Management LAN   |  Operator / Dashboard     |
   192.168.31.0/24  |  http://192.168.31.19:5001|
                    +-------------+-------------+
                                  |
                    +-------------v-------------+
                    | Raspberry Pi 5 (gateway)  |
                    | eth0: 192.168.31.19        |
                    | eth1: 192.168.10.1         |
                    +------+-------------+------+
                           |             |
              Docker lab   |             | Physical IoT LAN
           (compose)       |             | 192.168.10.0/24
                           |             |
        +------------------v--+   +------v------------------+
        | firewall container  |   | physical_phase1 eval    |
        | + capture + API     |   | PID (verified) 1302     |
        | + PostgreSQL        |   | SQLite + state JSON     |
        | + MailHog (SMTP)    |   | packet sock IPC         |
        +---------------------+   +-------------------------+
```

### Data flow (observation → decision → UI / mail)

1. Packets observed (Docker NFQUEUE/capture path **or** physical host capture → Unix sockets).  
2. Features aggregated per device per window.  
3. `detection.hard_rule_check` then IsolationForest / AE scoring (`trustedge/detection.py`).  
4. `trust.evaluate` updates trust + desired_tier (`trustedge/trust.py`).  
5. Persistence: PostgreSQL (`PgStorage`) for Docker; SQLite + state JSON for physical.  
6. Dashboard `/p1/*` (`phase1_compat.py`) serves mode-scoped views.  
7. `notifications.notify_event` queues SMTP (MailHog or external).

### Communication map (verified Compose names)

| Service | Container | Role |
|---------|-----------|------|
| firewall | `trustedge-lab-firewall` | Gateway, API :5001/:8080, capture |
| postgres | `trustedge-lab-postgres` | Docker simulation DB |
| mailhog | `trustedge-lab-mailhog` | Lab SMTP sink + UI :8025 |
| laptop/camera/thermostat/phone/printer | `trustedge-lab-*` | Simulated IoT LAN |
| webserver / wan-sink / dns | `trustedge-lab-*` | Simulated WAN |

---

## 3. Hardware used

| Component | Specification (verified) | Interface | Role | Why required | Sends / receives | TrustEdge consumer |
|-----------|--------------------------|-----------|------|--------------|------------------|--------------------|
| Raspberry Pi | **Pi 5 Model B Rev 1.0**, 4×CPU, **4.0 Gi RAM** | eth0, eth1 (USB), wlan0 down | Edge gateway + lab host | Runs Compose lab + physical evaluator | All lab + IoT traffic observation | Entire stack |
| USB Ethernet | **ASIX AX88772B** (lsusb `0b95:772b`) | Provides eth1 | Physical IoT LAN NIC | Separates management vs IoT | L2/L3 IoT frames | `physical_phase1` / host capture |
| Management LAN | Address **192.168.31.19/24** on eth0 | eth0 | SSH, dashboard access | Operator reachability without IoT mix | HTTPS/HTTP API, SSH | Operator |
| IoT LAN gateway | **192.168.10.1/24** on eth1 | eth1 | Default GW for physical devices | Forces traffic past observer | Gateway traffic | Physical pipeline |
| Windows laptop | MAC **84:2a:fd:92:ae:91**, IP **192.168.10.79** (REACHABLE at audit) | Physical Wi-Fi/Ethernet on IoT LAN | Physical test endpoint | Demonstrates real-device observation | HTTP/TCP probes to GW | Physical SQLite + dashboard |
| Upstream router / AP | MAC **b0:95:75:88:dd:2d** seen as 192.168.10.120 / also STALE 192.168.0.254 | Adjacent L2 | LAN infrastructure | Connectivity | ARP/IP | Observed as TRUSTED infrastructure-like device |
| Operator Mac | Cursor / SSH client | Via 192.168.31.19 | Development & docs | Build/test/docs | SSH, git | N/A |

Laptop CPU/RAM model and router brand/model: **UNKNOWN** (not queried from Windows/router management in this audit).

---

## 4. Physical network architecture

### Interfaces (verified `ip -br addr` on Pi)

| IF | State | Address | Role |
|----|-------|---------|------|
| eth0 | UP | 192.168.31.19/24 | Management / upstream |
| eth1 | UP | 192.168.10.1/24 | Physical IoT LAN gateway |
| wlan0 | DOWN | — | Unused |
| docker bridges | UP | 172.20.0.1, 172.21.0.1, 172.22.0.1, … | Compose networks |

### Physical topology (verified)

```
[Windows laptop]
 MAC 84:2a:fd:92:ae:91
 IP  192.168.10.79
        |
        |  IoT LAN 192.168.10.0/24
        v
[Pi eth1 192.168.10.1] ---- physical_phase1 evaluator (host)
        |
[Pi eth0 192.168.31.19] ---- operator / dashboard :5001
```

### Identity

- Physical devices are keyed primarily by **MAC** (`physical_identity.py` / evaluator state).  
- IP `192.168.10.79` is the current binding for the Windows MAC (re-check before every test).  

### Enforcement

- Logical tier **QUARANTINE** ≠ network block.  
- LIVE enforcement marker `/var/lib/trustedge/physical-enforcement.live`: **absent** at audit.  
- `TRUSTEDGE_LIVE=1`: **must not** be set for this project phase.

---

## 5. Dockerized simulation architecture

### Networks (`lab/docker-compose.yml`)

| Network | Subnet | Purpose |
|---------|--------|---------|
| `lan` | 172.20.0.0/24 | Simulated IoT LAN |
| `wan` | 172.21.0.0/24 | Simulated external services |
| `db` | 172.22.0.0/24 (internal) | Postgres + MailHog SMTP isolation |

Firewall `172.20.0.2` / `172.21.0.2` routes LAN↔WAN. Device containers attach **only** to LAN; WAN services **only** to WAN.

### LAN devices (verify against Compose)

| Name | IP | Container |
|------|-----|-----------|
| Studio laptop | 172.20.0.10 | trustedge-lab-laptop |
| Living room camera | 172.20.0.11 | trustedge-lab-iot-camera |
| Hallway thermostat | 172.20.0.12 | trustedge-lab-iot-thermostat |
| Guest phone | 172.20.0.13 | trustedge-lab-phone |
| Office printer | 172.20.0.14 | trustedge-lab-printer |

### WAN services

| Name | IP | Container |
|------|-----|-----------|
| Webserver | 172.21.0.10 | trustedge-lab-webserver |
| WAN sink | 172.21.0.11 | trustedge-lab-wan-sink |
| DNS | 172.21.0.12 | trustedge-lab-dns |

### Overlays

- `docker-compose.physical-phase1.yml` — bind-mount physical state (RO) + dashboard modules; pool size 8/8.  
- `docker-compose.mailhog.yml` — MailHog + SMTP env for firewall.  

### Why Docker simulation exists

Demonstrates trust transitions and attacks **without** targeting real IoT appliances. Traffic generators in `lab/containers/*/traffic_gen.sh` produce steady baselines; Attack Sim in the dashboard injects anomalies into the **Docker** context only.

```
LAN devices --> firewall:172.20.0.2 --> WAN services
                     |
              PostgreSQL (db net)
                     |
              Dashboard / notifications
```

---

## 6. Device-by-device role explanation

### Docker simulation

| Device | Purpose | Normal pattern | Unusual demo | Storage |
|--------|---------|----------------|--------------|---------|
| Studio laptop | General client | Web/DNS to WAN | Attack-sim floods | PostgreSQL |
| Living room camera | IoT camera stand-in | Periodic uplink | Rate / destination shifts | PostgreSQL |
| Hallway thermostat | Low-rate IoT | Sparse telemetry | Anomalous bursts | PostgreSQL |
| Guest phone | Transient client | Mobile-like flows | Quarantine demos | PostgreSQL |
| Office printer | Peripheral | Occasional jobs | Unexpected WAN | PostgreSQL |
| Webserver / sink / DNS | External deps | Serve / absorb / resolve | Destinations for LAN | N/A (targets) |

### Physical

| Device | Purpose | Identity | Audit tier/trust | Storage |
|--------|---------|----------|------------------|---------|
| Windows test laptop | Physical validation | MAC 84:2a:fd:92:ae:91 / IP 192.168.10.79 | CAUTIOUS / 0.6979 | SQLite + state JSON |
| Infra MAC b0:95:75:88:dd:2d | Adjacent AP/router | 192.168.10.120 | TRUSTED / 0.9999 | SQLite |
| Gateway | Pi eth1 | 192.168.10.1 / e8:03:12:06:19:dd | infrastructure | — |

Do **not** mix these rows in dashboard mode filters: Docker vs Physical observation contexts are isolated in API queries and notification headers.

---

## 7. Software architecture and source-code walkthrough

### Core package `trustedge/`

| Path | Responsibility | Key symbols |
|------|----------------|-------------|
| `detection.py` | Hard rules + IF/AE scoring | `hard_rule_check`, `score`, `Detector.process` |
| `trust.py` | EWMA trust + streak tier gates | `next_trust`, `evaluate`, `DOWNGRADE_WINDOWS=3`, `UPGRADE_WINDOWS=10` |
| `collection.py` | Window / feature assembly | capture-facing aggregation |
| `service.py` | Gateway service orchestration | runtime glue |
| `storage.py` | SQLite storage (legacy/sim paths) | `Storage.event` → `notify_event` |
| `db/pg_storage.py` | PostgreSQL operational store | ephemeral sessions, `event` → notify |
| `db/engine.py` | SQLAlchemy engine / pool | pool size from env |
| `phase1_compat.py` | `/p1/*` API + dashboard JSON | devices, topology, anomalies, lift |
| `phase1_auth.py` | JWT roles | admin/operator/viewer |
| `notifications.py` | SMTP backends + dedupe/cooldown | `notify_event`, `mail_config` |
| `physical_notify_watch.py` | Physical state → mail | watermark + tier watch |
| `physical_operator.py` | Quarantine lift inbox | `submit_physical_lift` |
| `physical_phase1_views.py` | Physical dashboard projections | device rows |
| `physical_bridge.py` / `physical_identity.py` | State load / MAC normalize | helpers |
| `static/phase1.html` | Dashboard UI | Network Map, modes |
| `static/trust_timeline.js` | Timeline charts | UI |
| `__main__.py` | Process entry; starts mail watcher | |

### Lab / physical

| Path | Role |
|------|------|
| `lab/docker-compose.yml` | Base lab topology |
| `lab/docker-compose.physical-phase1.yml` | Physical bind mounts |
| `lab/docker-compose.mailhog.yml` | MailHog + SMTP env |
| `lab/scripts/prepared_physical_attacks/*` | Bounded Windows tests + Pi monitor |
| `physical_phase1/` (release pin on Pi) | Host evaluator runtime |

### Inputs / outputs (simplified)

`packets → features[] → hard_rule | ML score → trust.evaluate → persist → /p1 API → UI`  
Parallel: `event()` / physical watcher → `notify_event` → SMTP worker.

---

## 8. Detection and trust model

### Observation windows

- Lab Docker often uses accelerated `TRUSTEDGE_WINDOW_SECONDS` (Compose default **5** in lab file).  
- Phase 1 conceptual default remains **60s** in production-oriented configs.  
- Physical evaluator uses its release-root windowing (host process).

### Hard rules (`detection.hard_rule_check`)

| Rule | Condition (source) |
|------|--------------------|
| `SYN_FLOOD` | `syn > 100` and almost no non-SYN TCP accounting |
| `VOLUME_ANOMALY` | `total > 5000` |
| `PORT_SCAN` | feature index 13 `> 3.5` |
| `VPN_TUNNEL_DETECTED` | ≥10 packets on VPN ports |

### ML

- IsolationForest (`n_estimators=100`) with per-device contamination.  
- Optional autoencoder path in the same module.  
- Scores feed `trust.next_trust` / `evaluate`.

### Trust and tiers (`trust.py`)

| Constant | Value | Meaning |
|----------|-------|---------|
| `HARD_RULE_TRUST` | 0.1 | Forced trust on hard rule |
| Downgrade streak | 3 windows | TRUSTED→CAUTIOUS or CAUTIOUS→QUARANTINE |
| Upgrade streak | 10 windows | Climb tiers (not out of QUARANTINE) |
| Trust bands | `<0.4` Q / `<0.75` C / else T | `target_tier` |
| Score threshold | 0.7 default | Anomalous vs clean gating |
| Mid-band | 0.50 ≤ score < threshold | Freeze streaks |

### Sticky quarantine

`evaluate`: if `current == 'QUARANTINE'`, window-based upgrades **do not** leave QUARANTINE. Only an **authorised operator lift** changes Q→C.

### Distinctions

| Term | Meaning |
|------|---------|
| Anomaly score | Detector output for a window |
| Trust score | EWMA state in \[0,1\] |
| Tier | TRUSTED / CAUTIOUS / QUARANTINE |
| Normal/Bad counts | Cumulative / streak UI fields from windows |
| Hard rule | Immediate trust floor + tier jump path |

---

## 9. Physical packet capture limitations

Verified operational notes (do not over-claim):

1. Physical path uses host capture → Unix packet/control sockets into `physical_phase1` (evaluator cmdline on Pi references `--packet-sock` / `--control-sock`).  
2. Flag-fidelity / packet-size limitations exist in the physical observation stack — treat SYN-oriented hard rules as **best-effort on observed fields**, not full PCAP forensics.  
3. **Do not** describe the system as full deep packet inspection.  
4. At audit: `loss_channel_health=True` but `evaluator_status=degraded` with `ipc_failures=52` — IPC instability can drop or delay windows without implying total capture stop (`capture_ok=True` on API for Docker path; physical continues to score devices).  

Exact kernel mirror / AF_PACKET flags: see host_capture / physical_phase1 release notes under `deployment/raspberry-pi/` and Pi release root (VERIFIED path on evaluator cmdline).

---

## 10. Databases and persistence

### PostgreSQL (Docker simulation)

- Container `trustedge-lab-postgres`, DB URL via `TRUSTEDGE_DATABASE_URL`.  
- Access through internal `db` network only.  
- `PgStorage` uses ephemeral sessions to avoid idle-in-transaction pool stalls.  
- Pool on Pi physical overlay: `TRUSTEDGE_DB_POOL_SIZE=8`, `MAX_OVERFLOW=8`.

### SQLite (physical)

- Host path `/var/lib/trustedge/physical-phase1.sqlite`.  
- Mounted RO into firewall as `/var/lib/trustedge-host/physical-phase1.sqlite`.  
- Evaluator is the **sole writer**.  
- Companion files: `physical-phase1-state.json`, `physical-phase1-events.json`, timeline sidecar, notify watermark under `/var/lib/trustedge/notify/`.

### Isolation

| Context | Store | IP space |
|---------|-------|----------|
| docker_simulation | PostgreSQL | 172.20.0.0/24 |
| physical_observation | SQLite + JSON | 192.168.10.0/24 |

API anomaly/tier queries accept `observation_context` filters so UI modes do not mix histories.

### Backup (safe)

```bash
ssh rpi 'sudo cp -a /var/lib/trustedge/physical-phase1.sqlite /var/lib/trustedge/physical-phase1.sqlite.bak.$(date -u +%Y%m%dT%H%M%SZ)'
```

Do **not** `docker compose down -v`.

---

## 11. Dashboard walkthrough

UI: `trustedge/static/phase1.html` at `http://192.168.31.19:5001/phase1`.

| Page | What it shows |
|------|----------------|
| Overview | Mode-scoped health / device summary |
| Devices | Per-device tier, trust, streaks |
| Trust Timeline | Trust over time (`trust_timeline.js`) |
| Tier Changes | Persisted tier transitions |
| Anomaly Events | Hard-rule / ML events (context-filtered) |
| Network Map | LAN / firewall / WAN topology SVG |
| Add / Remove | Docker device management (not physical enroll via restricted paths) |
| Attack Sim | Docker-only attack injection |
| Pipeline Status | Capture / API / subsystem readiness |
| Traffic Inspector | Flow-oriented inspection |
| Audit Log | Privileged audit trail |
| Users / Administration | AuthZ administration |

### Mode toggle

- **Docker Simulation** — lab containers, PostgreSQL.  
- **Physical Device Observation** — eth1 devices, SQLite.  

Never interpret a Docker quarantine as a physical block (or vice versa).

---

## 12. MailHog and real email notifications

### SMTP

SMTP is the Simple Mail Transfer Protocol used to submit messages to a mail transfer agent. TrustEdge uses Python `smtplib`.

### MailHog

MailHog is a **local SMTP sink** + web UI. It accepts mail and stores it (maildir volume) without delivering to the public Internet.

- UI: `127.0.0.1:8025` on Pi (SSH tunnel from laptop).  
- SMTP: `mailhog:1025` on Compose `db` network only.  
- Lab From/To: `trustedge@lab.local` → `operator@lab.local` (**not** a real inbox).

### Application path

1. Docker: `Storage.event` / `PgStorage.event` → `notify_event`.  
2. Physical: `physical_notify_watch` polls state/events → `notify_event`.  
3. `should_notify` applies action allow-list, dedupe, ML anomaly cooldown.  
4. Background worker delivers via MailHog or authenticated SMTP.

### Deduplication / cooldown

- 5-minute hash dedupe for identical events.  
- Physical ML anomalies: default **900s** cooldown per MAC (`TRUSTEDGE_ANOMALY_EMAIL_COOLDOWN_SEC`).  
- Hard rules and tier transitions remain distinct.  
- Physical anomaly watermark file survives firewall recreate.

### External SMTP

See `docs/SMTP_EXTERNAL_SETUP.md`. Backend `smtp` refuses placeholder recipients. Header `X-TrustEdge-Email-Backend` distinguishes `mailhog` vs `smtp`.

```
event → notify_event → queue → smtplib → MailHog OR provider MX
                              ↘ logs (no passwords)
```

**External delivery:** PENDING real credentials/recipient — **not claimed delivered**.

---

## 13. Attack and demonstration procedures

### A. Normal Docker simulation

**Preconditions:** Compose up; mode=Docker.  
**Actions:** Open Network Map / Devices; confirm five LAN + three WAN nodes.  
**Success:** Devices show tiers/trust updating; no LIVE enforcement.  
**Evidence:** Screenshot; `/p1/devices` JSON.

### B. Docker anomaly / quarantine

**Actions:** Attack Sim against a Docker device.  
**Success:** Anomaly events + possible tier drop in **Docker** context only.  
**Cleanup:** Dashboard lift-quarantine for Docker IP if needed.

### C. Physical baseline

**Actions:** Mode=Physical; confirm Windows MAC/IP/tier.  
**Success:** Observations progressing; note evaluator degraded if still set.

### D. Mild physical HTTP burst — bounds VERIFIED

| Param | Value |
|-------|-------|
| Target | `192.168.10.1:8080` fixed |
| MaxSeconds | 1..45 (default 45) |
| MaxRequests | 1..120 (default 120) |
| DelayMs | 100..5000 |

**Status this session:** **NOT RUN** (no Windows PowerShell on agent host).  
Use `windows_preflight_validate.ps1` + Pi `pi_preflight_and_monitor.sh` first.

### E. Strong SYN probe — bounds VERIFIED

| Param | Value |
|-------|-------|
| Target | `192.168.10.1:9` (must be CLOSED) |
| MaxSeconds | default 30 (cap 45) |
| MaxAttempts | 101..200 (default 120) |
| DelayMs | 20..1000 |

May trigger `SYN_FLOOD` → sticky QUARANTINE.  
**Status:** **BLOCKED** pending explicit user approval gate (Part 5).

### F. Operator recovery

Documented in §13 recovery / Part 6 below — **do not execute lift without separate approval**.

### G. Mail verification

MailHog UI via SSH tunnel; count messages; confirm subjects. External SMTP only after setup doc.

---

## 14. Windows PowerShell command reference

> Agent host is macOS — **no `pwsh`**. Run these **on the Windows laptop**.

### Read-only validation

```powershell
$PSVersionTable
cd <path-to>\prepared_physical_attacks
powershell -NoProfile -File .\windows_preflight_validate.ps1
# Also try pwsh if installed:
pwsh -NoProfile -File .\windows_preflight_validate.ps1
```

### Parser-only

```powershell
$errs=$null; $tok=$null
[System.Management.Automation.Language.Parser]::ParseFile("$pwd\mild_if_http_burst.ps1",[ref]$tok,[ref]$errs)
$errs
[System.Management.Automation.Language.Parser]::ParseFile("$pwd\strong_syn_probe.ps1",[ref]$tok,[ref]$errs)
$errs
```

### Mild test (state-changing traffic) — only after dual preflight PASS

```powershell
.\mild_if_http_burst.ps1 -MaxSeconds 45 -MaxRequests 120 -DelayMs 200
```

### Strong SYN (state-changing) — **requires separate explicit approval**

```powershell
.\strong_syn_probe.ps1 -MaxSeconds 30 -MaxAttempts 120 -DelayMs 50
```

### Confirm identity

```powershell
Get-NetAdapter | Format-Table Name,MacAddress,Status
Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -like '192.168.10.*'
Get-NetRoute -DestinationPrefix '0.0.0.0/0'
```

---

## 15. Raspberry Pi command reference

All from macOS via `ssh rpi` (alias → Pi).

```bash
# Status
ssh rpi 'date -u; systemctl show trustedge-phase1-evaluator.service -p MainPID,ActiveState'
ssh rpi 'docker ps --format "table {{.Names}}\t{{.Status}}"'
ssh rpi 'curl -sS -m 8 http://127.0.0.1:5001/p1/status'

# Interfaces / neigh
ssh rpi 'ip -br addr show eth0 eth1'
ssh rpi 'ip neigh show dev eth1'

# Postgres pool snapshot
ssh rpi 'docker exec trustedge-lab-postgres psql -U trustedge -d trustedge -c "SELECT state,count(*) FROM pg_stat_activity WHERE datname='"'"'trustedge'"'"' GROUP BY state;"'

# MailHog
ssh rpi 'curl -sS http://127.0.0.1:8025/api/v2/messages?limit=1'

# MailHog tunnel from Mac
ssh -L 8025:127.0.0.1:8025 rpi
# then open http://127.0.0.1:8025/

# Physical DB backup (safe copy)
ssh rpi 'sudo cp -a /var/lib/trustedge/physical-phase1.sqlite /var/lib/trustedge/physical-phase1.sqlite.bak.$(date -u +%Y%m%dT%H%M%SZ)'

# Prepared monitor (on Pi)
ssh rpi 'bash /opt/trustedge-p1-stage/lab/scripts/prepared_physical_attacks/pi_preflight_and_monitor.sh'
# (confirm path exists on Pi before use; copy from repo if needed)
```

**Destructive commands intentionally omitted.**

---

## 16. Technologies used

| Technology | Where | Why | Role in TrustEdge |
|------------|-------|-----|-------------------|
| Python 3 | trustedge/, physical_phase1 | Core language | Detection, API, notify |
| Docker / Compose | lab/ | Reproducible lab | Simulated IoT + WAN |
| SQLAlchemy + psycopg | db/engine.py, pg_storage.py | ORM/DB API | Docker persistence |
| PostgreSQL | trustedge-lab-postgres | Durable sim store | Devices/events/windows |
| SQLite | physical-phase1.sqlite | Physical store | Evaluator authority |
| scikit-learn | detection.py | IsolationForest | Anomaly scoring |
| NumPy | detection.py | Vector math | Features / densify |
| Flask-like custom HTTP | phase1_compat / api | `/p1` API | Dashboard backend |
| JavaScript | phase1.html, trust_timeline.js | UI | Operator console |
| Linux nftables | lab firewall / optional LIVE | Enforcement | **Disabled** for physical LIVE |
| SMTP / MailHog | notifications.py, compose | Alerts | Operator email |
| systemd | Pi host | Long-running eval | physical evaluator |
| PowerShell | prepared scripts | Windows tests | Mild/strong probes |

---

## 17. Testing and validation

| Test | Result | Evidence / date | Notes |
|------|--------|-----------------|-------|
| `pytest tests/test_notifications_mail.py` | **PASS** 12/12 | 2026-11-23 12:27 UTC `logs/test_notifications_mail_*.txt` | Current |
| Prepared script SHA-256 vs recorded | **PASS** | mild/strong/monitor/README match | Current |
| PowerShell parser on Windows | **NOT RUN** | No Windows session from agent | Use `windows_preflight_validate.ps1` |
| Mild physical HTTP | **NOT RUN** | No Windows PS | Ready when preflight PASS |
| Strong SYN | **BLOCKED** | Awaiting explicit approval | See Part 5 gate |
| External SMTP delivery | **NOT RUN** | No real recipient/credentials | Setup doc only |
| API health on Pi | **PASS** | api_available/capture_ok True | Current |
| MailHog health | **PASS** | 87 msgs, healthy container | Current |
| Evaluator health | **FAIL/DEGRADED** | status=degraded, ipc_failures=52 | Documented, not restarted |
| LIVE enforcement absent | **PASS** | no live marker | Current |
| Full `pytest tests/` | PENDING this build | Run separately if time | — |
| UI Network Map WAN paths | VERIFIED earlier same day | Pi browser | Geometry fix deployed |

### Exact notification test command

```bash
cd /Users/nihaarikapv/cursor/trustedge-phase2-integration
.venv/bin/python -m pytest tests/test_notifications_mail.py -q --tb=short
```

---

## 18. Current limitations and future work

| Item | Status |
|------|--------|
| Physical LIVE nftables enforcement | **DISABLED** — do not enable |
| Evaluator `degraded` + IPC failures | Open issue; observations still land |
| Occasional PG `idle in transaction` under load | Mitigated by ephemeral sessions; still watch |
| External email | Code ready; secrets/recipient PENDING |
| Windows mild/strong execution from CI/agent | Not possible without Windows host |
| Physical capture field fidelity | Limited vs full PCAP |
| Quarantine ≠ blocked | Operators must not assume L3 drop |

### Future work

- Stabilize physical IPC / clear degraded root cause without unsafe restarts during demos.  
- Complete external SMTP once credentials supplied.  
- Run mild then (approved) strong tests with full evidence packs.  
- Optional: harden anomaly email policy further with persistent cooldown file.

---

## 19. Viva and project-review preparation

### 2-minute explanation

TrustEdge watches IoT traffic at an edge gateway, scores each device over time, and assigns TRUSTED / CAUTIOUS / QUARANTINE. A Docker lab proves the algorithms safely; a Raspberry Pi observes a real Windows laptop on a dedicated LAN. Quarantine is sticky and logical unless LIVE enforcement is separately enabled — which we keep off.

### 5-minute technical explanation

Windows are feature-vectorised; hard rules catch SYN floods / volume / scans; IsolationForest scores subtler anomalies; EWMA trust with 3-bad / 10-good streaks drives tiers; QUARANTINE needs operator lift. Docker uses PostgreSQL; physical uses SQLite. Notifications go to MailHog locally or optional SMTP.

### 10-minute demo order

1. Dashboard Docker Network Map + devices.  
2. Show MailHog tunnel inbox.  
3. Switch to Physical; show Windows MAC/IP/tier.  
4. Explain degraded evaluator honestly.  
5. (Optional) mild test after preflight.  
6. Explain strong SYN gate + sticky Q.  
7. Show lift API exists but do not run without approval.

### Likely questions (short answers)

- **Why two databases?** Isolate simulation from physical evidence.  
- **Why sticky Q?** Prevent auto-clear after attacks.  
- **Is QUARANTINE a block?** Only if LIVE enforcement enabled — currently no.  
- **What is MailHog?** Local SMTP catcher, not Gmail.  
- **SYN_FLOOD threshold?** syn>100 with negligible non-SYN TCP (detection.py).  

---

## 20. Glossary and references

| Term | Definition |
|------|------------|
| TRUSTED / CAUTIOUS / QUARANTINE | Trust tiers |
| Sticky quarantine | No window-based escape |
| Observation window | Feature aggregation interval |
| Hard rule | Deterministic critical detector |
| EWMA | Exponentially weighted trust update |
| MailHog | Lab SMTP sink |
| LIVE enforcement | Real nftables block path (disabled) |
| observation_context | docker_simulation vs physical_observation |

### Key repository paths

- `trustedge/detection.py`, `trust.py`, `notifications.py`, `phase1_compat.py`  
- `trustedge/physical_*.py`  
- `lab/docker-compose.yml`, `docker-compose.physical-phase1.yml`, `docker-compose.mailhog.yml`  
- `lab/scripts/prepared_physical_attacks/`  
- `docs/SMTP_EXTERNAL_SETUP.md`  
- `artifacts/final_integration_20261123/BASELINE_REPORT.md`

### Quarantine & recovery (verified)

**Ingress path:** physical capture → evaluator windows → hard/ML → state JSON + SQLite → dashboard physical mode.  

**Lift API (source `phase1_compat.py` + `physical_operator.py`):**

- `POST /p1/devices/<ip>/lift-quarantine` with JSON `{"reason":"..." }` (5..300 chars), role admin/operator.  
- Writes inbox command `lift_quarantine` under `TRUSTEDGE_PHYSICAL_OPERATOR_INBOX`.  
- Evaluator applies → tier CAUTIOUS; audit `quarantine_release_requested`.  

**Docker lift:** gateway `release()` for 172.20.* only — never lifts physical IPs via Docker storage.

**Read-only verify:**

```bash
ssh rpi 'docker exec trustedge-lab-firewall python3 -c "import json;from pathlib import Path;st=json.loads(Path("/var/lib/trustedge-host/physical-phase1-state.json").read_text());
print([(d.get("mac"),d.get("last_seen_ip"),d.get("desired_tier"),d.get("trust")) for d in st.get("devices",[])])"'
```

**Do not execute lift without separate approval.**

---

*End of document. Implementation status reflects audit on the generation timestamp above.*



---

## Appendix A — Verified Compose service inventory (lab/docker-compose.yml + overlays)

Services observed running on Pi at audit: `trustedge-lab-firewall`, `trustedge-lab-mailhog`, `trustedge-lab-laptop`, `trustedge-lab-phone`, `trustedge-lab-iot-camera`, `trustedge-lab-iot-thermostat`, `trustedge-lab-printer`, `trustedge-lab-webserver`, `trustedge-lab-wan-sink`, `trustedge-lab-dns`, `trustedge-lab-postgres`.

Firewall publishes `8080` and `5001→8080`. MailHog UI `127.0.0.1:8025`. Postgres not published to host (db network internal).

## Appendix B — Notification environment reference

| Variable | Lab default | Purpose |
|----------|-------------|---------|
| TRUSTEDGE_EMAIL_BACKEND | mailhog | mailhog \| smtp |
| TRUSTEDGE_SMTP_HOST | mailhog | SMTP host |
| TRUSTEDGE_SMTP_PORT | 1025 | Port |
| TRUSTEDGE_SMTP_USERNAME | empty | Auth user (smtp) |
| TRUSTEDGE_SMTP_PASSWORD | empty | Auth secret (host file only) |
| TRUSTEDGE_SMTP_USE_TLS | 0 (lab) | STARTTLS |
| TRUSTEDGE_SMTP_USE_SSL | 0 | Implicit SSL |
| TRUSTEDGE_EMAIL_FROM | trustedge@lab.local | From |
| TRUSTEDGE_EMAIL_TO | operator@lab.local | To (replace for real smtp) |
| TRUSTEDGE_MAIL_ENABLED | 1 | Master enable |
| TRUSTEDGE_ANOMALY_EMAIL_COOLDOWN_SEC | 900 | ML anomaly cooldown |

## Appendix C — Strong SYN approval gate (copy for operator)

Verified parameters from `strong_syn_probe.ps1`:

- Source: Windows laptop MAC `84:2a:fd:92:ae:91` (confirm IP before run; last seen `192.168.10.79`)
- Target host: `192.168.10.1` (fixed; non-overridable)
- Target port: `9` (fixed; must be CLOSED)
- MaxSeconds: default 30 (allowed 1..45)
- MaxAttempts: default 120 (allowed 101..200)
- DelayMs: default 50 (allowed 20..1000)
- Expected possible consequence: `SYN_FLOOD` hard rule → trust 0.1 → sticky **QUARANTINE**
- Not a parallel DoS flood: sequential connect attempts only

**Awaiting explicit user confirmation before execution.**

## Appendix D — Implementation changelog (this integration pass)

- Extended `trustedge/notifications.py` with mailhog/smtp backends, async worker, TLS/SSL, placeholder guard, ML anomaly cooldown, backend email headers.
- Updated `lab/docker-compose.mailhog.yml` env surface.
- Added tests in `tests/test_notifications_mail.py` (12 passed).
- Added `docs/SMTP_EXTERNAL_SETUP.md` and `windows_preflight_validate.ps1`.
- Documented baseline degraded evaluator without restart.



---

## Appendix E — `/p1` API surface (from `phase1_compat.py`)

Unauthenticated: `GET /p1/status`, `POST /p1/auth/login`.

Authenticated (JWT) examples used by the dashboard:

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/p1/devices` | Mode-scoped device list |
| POST | `/p1/devices/<ip>/lift-quarantine` | Operator lift (Docker or physical overlay) |
| POST | `/p1/devices/lift-all-quarantine` | Bulk lift (mode-aware; physical via inbox) |
| POST | `/p1/devices/<ip>/attack` | Docker attack sim start |
| DELETE | `/p1/devices/<ip>/attack` | Stop attack sim |
| GET | `/p1/events/anomalies` | Anomaly events (`observation_context` filter) |
| GET | `/p1/events/tier-changes` | Tier change log |
| GET | `/p1/topology` | Network map nodes/edges |
| GET | `/p1/traffic` | Traffic inspector feed |
| GET | `/p1/audit-log` | Audit (privileged) |
| GET | `/p1/enforcement` | Enforcement view |
| GET | `/p1/diagnostics` | Diagnostics |
| GET/POST | `/p1/users`, `/p1/admin/*` | Admin surfaces |

Physical lift never writes Docker PostgreSQL device rows for `192.168.10.*` — inbox only (`physical_operator.submit_physical_lift`).

## Appendix F — PostgreSQL model tables (`trustedge/db/models.py`)

Verified SQLAlchemy tables include: `te_metadata`, `devices`, `device_mac`, `device_models`, `feature_windows` (and related auth/audit models in the same module). Feature windows store per-IP window vectors and scores used by Docker anomaly APIs (`source: postgresql_feature_windows` in compat responses).

Legacy SQLite schema strings in `storage.py` still document `devices`, `models`, `windows`, `events`, `users`, `enforcement`, `system_health`, `device_mac`, session/audit tables for non-PG paths and tests.

## Appendix G — Feature / hard-rule orientation for viva

Hard-rule inputs (indices referenced in `hard_rule_check`):

- `features[0]` — total packet count proxy  
- `features[6]` — SYN count  
- `features[9]` — TCP fraction/count proxy  
- `features[13]` — port-scan related feature  

Trust update on hard rule: `device['trust'] = 0.1` then `target_tier` → typically QUARANTINE; streaks cleared.

## Appendix H — End-to-end quarantine story (physical Windows)

1. Host capture feeds packets to evaluator sockets.  
2. Evaluator forms windows, scores, may emit `hard_rule` / `ml_anomaly_observation` / `tier_transition` into events sidecar.  
3. State JSON `devices[]` updates `desired_tier` / `trust` for MAC `84:2a:fd:92:ae:91`.  
4. Dashboard Physical mode reads via `physical_phase1_views`.  
5. Mail watcher may email `physical_tier_transition` / `physical_anomaly` (ML cooled down).  
6. Sticky Q remains until `POST .../lift-quarantine` → inbox → evaluator ack → CAUTIOUS.  
7. Without LIVE marker, LAN connectivity is unchanged by tier alone.

## Appendix I — Safety checklist (demo day)

- [ ] `physical-enforcement.live` absent  
- [ ] Evaluator PID recorded; do not restart casually  
- [ ] Windows MAC/IP rediscovered  
- [ ] Mild script hash matches  
- [ ] Pi monitor preflight PASS  
- [ ] Strong SYN: separate verbal/written approval  
- [ ] External SMTP: secrets only in `/etc/trustedge/secrets/smtp.env`  
- [ ] No `docker compose down -v`  

## Appendix J — File change list (this task)

**Modified**

- `trustedge/notifications.py`  
- `lab/docker-compose.mailhog.yml`  
- `tests/test_notifications_mail.py`  

**Created**

- `docs/TrustEdge_Complete_Technical_Documentation.md`  
- `docs/TrustEdge_Complete_Technical_Documentation.pdf`  
- `docs/SMTP_EXTERNAL_SETUP.md`  
- `lab/scripts/prepared_physical_attacks/windows_preflight_validate.ps1`  
- `artifacts/final_integration_20261123/BASELINE_REPORT.md`  

**Deployed to Pi (firewall remount only)**

- `notifications.py` → `/opt/trustedge-phase1-dashboard/trustedge/notifications.py`  
- `docker-compose.mailhog.yml` → `/opt/trustedge-p1-stage/lab/`  
- Evaluator PID **1302** preserved; LIVE marker absent; MailHog still serving.

