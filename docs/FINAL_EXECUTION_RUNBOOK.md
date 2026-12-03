# TrustEdge — Final Execution Runbook

**Date collected:** 2026-12-02 (UTC)  
**Repository:** `trustedge-phase2-integration`  
**Purpose:** Exact commands and expected outputs for software verification, Docker simulation, Pi observation, and December 3 academic demonstration readiness.

**Safety (non-negotiable):**

- Do **not** change frozen detection logic (`trustedge/detection.py`, `trustedge/trust.py`, feature schema).
- Do **not** set `TRUSTEDGE_LIVE=1` or create `/var/lib/trustedge/physical-enforcement.live`.
- Do **not** delete databases, wipe volumes on the Pi physical path, or rewrite historical windows.
- Do **not** run unapproved physical attack scripts.
- Do **not** git commit/push from this runbook unless a human explicitly asks.

---

## 1. Implemented features (inventory)

| Area | Location | Status |
|------|----------|--------|
| Phase 1 IF + AE detection | `trustedge/detection.py` | Implemented (frozen policy) |
| Trust EWMA + streak tiers | `trustedge/trust.py` | Implemented (3 downgrade / 10 upgrade; sticky Q) |
| Feature extraction | `trustedge/features.py` | Implemented (`phase1-14-v1`) |
| Docker lab gateway + devices | `lab/docker-compose.yml` | Implemented |
| Phase 1 + Phase 2 dashboards | `trustedge/static/`, `/phase1`, `/` | Implemented |
| Auth / admin | `trustedge/phase1_auth.py`, bootstrap | Implemented |
| Postgres + Alembic (lab/optional) | `alembic/`, `trustedge/db/` | Implemented |
| Physical evaluator | `physical_phase1/` | Implemented on Pi |
| Host capture export | `host_capture/`, `trustedge-runtime` | Implemented on Pi eth1 |
| Physical dashboard bridge | `trustedge/physical_*`, compose overlay | Implemented |
| Notifications / MailHog | `trustedge/notifications.py`, mailhog compose | Implemented (external SMTP optional) |
| Prepared Windows physical scripts | `lab/scripts/prepared_physical_attacks/` | Prepared; gated execution |
| LIVE nft physical enforcement | marker + env | **DISABLED** (keep off) |

**Incomplete / known gaps (not software-test failures):**

- Physical evaluator sticky `evaluator_status=degraded` + IPC counters (observations still score).
- Windows PowerShell parser execution still pending on the laptop (`pwsh` absent on Mac).
- Physical mild/strong attack scripts not yet operator-executed under dual approval.
- Laptop already **QUARANTINE** (sticky) — tier-transition demo needs a separate lift approval.
- External SMTP credentials not configured.
- Mac Tailscale client stopped (LAN SSH works).

---

## 2. Frozen security policy (do not edit for demos)

| Rule | Value |
|------|-------|
| Window (physical / production) | 60 s |
| Lab accelerated window (optional) | `TRUSTEDGE_WINDOW_SECONDS=5` |
| Min packets / COMPLETE (physical) | 5 |
| Baseline windows | 50 |
| Anomaly threshold | 0.70 |
| Mid-band freeze | 0.50 ≤ score < 0.70 |
| Downgrade streak | 3 windows → one tier |
| Upgrade streak | 10 windows (never out of QUARANTINE) |
| Hard-rule trust | 0.1 → immediate QUARANTINE |
| `SYN_FLOOD` | `syn > 100` and nearly all TCP are SYN |
| `VOLUME_ANOMALY` | `total > 5000` |
| `PORT_SCAN` | destination port entropy `> 3.5` |
| Physical flag fidelity | `syn_only` |

---

## 3. Automated software tests (macOS)

### 3.1 Working directory and environment

```sh
cd /Users/nihaarikapv/cursor/trustedge-phase2-integration

# One-time / repair if .venv missing:
python3.11 -m venv .venv
.venv/bin/python -m pip install -U pip
.venv/bin/python -m pip install -e ".[dev]"
```

**Expected:** `Successfully installed trustedge-0.1.0` (or already satisfied).

### 3.2 Full unit + integration suite

```sh
cd /Users/nihaarikapv/cursor/trustedge-phase2-integration
.venv/bin/pytest tests/ -q --tb=line
```

**Result recorded 2026-12-02:**

```text
344 passed, 2 skipped, 1 warning in ~86s
```

**Skips (expected on macOS):**

- `tests/test_nft_linux.py` — requires Linux root, `nft`, `unshare`, `TRUSTEDGE_NFT_TESTS=1`

**Coverage includes:** unit (detection/trust/features), API/compat, dashboard assets/modes, physical evaluator/storage/adapter, host_capture IPC/tee, Docker/physical isolation tests, notifications, auth, regression/parity.

### 3.3 Prepared physical script validation (no live traffic)

```sh
cd /Users/nihaarikapv/cursor/trustedge-phase2-integration
bash lab/scripts/prepared_physical_attacks/validate_local.sh
.venv/bin/pytest lab/scripts/prepared_physical_attacks/tests/ -q --tb=line
```

**Result recorded 2026-12-02:**

```text
VALIDATION_OK
3 passed, 1 skipped   # skip = Windows PowerShell parser not on Mac
```

### 3.4 Defect policy

No failing tests on 2026-12-02. **No detection/trust policy patches were applied.** Usability docs/scripts only.

---

## 4. Local simulation dashboard (no Docker)

```sh
cd /Users/nihaarikapv/cursor/trustedge-phase2-integration
.venv/bin/python -m trustedge.dashboard
# or double-click Dashboard.command
```

**Expected:** browser opens signed-in session; five fictional devices; simulation never touches host nft/capture.

Stop: `Ctrl+C` in the terminal.

---

## 5. Docker Compose lab (macOS)

Working directory: `…/trustedge-phase2-integration/lab`

### 5.1 Start (preserve data)

```sh
cd /Users/nihaarikapv/cursor/trustedge-phase2-integration/lab
# lab/.env must contain TRUSTEDGE_API_TOKEN (>=24 chars) and admin password
bash scripts/prepare_mac_demo.sh
```

**Expected excerpts:**

```text
[demo] TRUSTEDGE_WINDOW_SECONDS=5
firewall=healthy
[enroll] … registered / already present
Dashboard:  http://127.0.0.1:8080/
```

### 5.2 Status

```sh
cd /Users/nihaarikapv/cursor/trustedge-phase2-integration/lab
bash scripts/lab_status.sh
```

**Expected:** `RESULT: pass=… fail=0`

### 5.3 Smoke path

```sh
cd /Users/nihaarikapv/cursor/trustedge-phase2-integration/lab
export TRUSTEDGE_API_TOKEN="$(grep '^TRUSTEDGE_API_TOKEN=' .env | cut -d= -f2-)"
bash scripts/comm_smoke_test.sh
```

**Expected:** DNS/HTTP/default-via checks mostly `OK`. Quarantined devices may fail HTTP **by design**.

### 5.4 Dashboard URLs

| URL | Expect |
|-----|--------|
| http://127.0.0.1:8080/ | Phase 2 console |
| http://127.0.0.1:5001/phase1 | Phase 1 UI — choose **Docker Simulation** |

### 5.5 Stop

```sh
cd /Users/nihaarikapv/cursor/trustedge-phase2-integration/lab
docker compose down          # keep volumes
# docker compose down -v   # WIPES lab DB — avoid unless intentional
```

Operator narrative guide: [`lab/DEMO_OPERATOR_GUIDE.md`](../lab/DEMO_OPERATOR_GUIDE.md).

---

## 6. Raspberry Pi deployment verification (read-only)

**SSH alias (macOS `~/.ssh/config`):**

```text
Host rpi
    HostName 192.168.31.19
    User pi
    IdentityFile ~/.ssh/id_ed25519
```

### 6.1 Connectivity

```sh
ssh -o BatchMode=yes -o ConnectTimeout=8 rpi 'hostname; date -u; uptime'
```

**Expected:** `rpi` and a UTC timestamp.

Tailscale (`100.85.116.8`) is optional; on 2026-12-02 the Mac Tailscale client was **stopped** — use LAN SSH.

### 6.2 Interfaces / isolation

```sh
ssh rpi 'ip -br addr; ip -4 route show'
```

**Expected (core):**

```text
eth0 UP  192.168.31.19/24
eth1 UP  192.168.10.1/24
… 192.168.10.0/24 dev eth1 …
… 172.20.0.0/24 …   # Docker lab LAN bridge when lab up
```

### 6.3 Services (do not restart without approval)

```sh
ssh rpi 'systemctl is-active trustedge-phase1-evaluator.service trustedge-runtime.service trustedge-lab.service trustedge.service'
```

**Observed 2026-12-02:** all `active` (lab oneshot may show `active`/`exited` after bring-up).

### 6.4 LIVE / enforcement

```sh
ssh rpi 'test -e /var/lib/trustedge/physical-enforcement.live && echo MARKER=present || echo MARKER=absent'
```

**Expected:** `MARKER=absent`

### 6.5 Capture + evaluator health

```sh
ssh rpi 'journalctl -u trustedge-runtime.service --since today --no-pager | grep -E "lan_interface|phase1_export|socket_send|degraded" | tail -20'
```

**Expected line:** `lan_interface=eth1` … `phase1_export=on`

State snapshot (read-only via container bind):

```sh
ssh rpi 'docker run --rm --network none --pull=never \
  -v /var/lib/trustedge/physical-phase1-state.json:/state.json:ro \
  python:3.11-slim python -c "import json;d=json.load(open(\"/state.json\"));print(d.get(\"evaluator_status\"),d.get(\"ipc_failure_counters\"),d.get(\"loss_channel_health\"),d.get(\"enforcement_live\"))"'
```

**Observed 2026-12-02:** `degraded`, `ipc_failures` elevated (70), `loss_channel_health True`, `enforcement_live False`.

### 6.6 Physical DB / laptop attribution

```sh
ssh rpi 'python3 - <<"PY"
import sqlite3
con=sqlite3.connect("file:/var/lib/trustedge/physical-phase1.sqlite?mode=ro", uri=True)
con.row_factory=sqlite3.Row
print(dict(con.execute("SELECT mac,last_ip,desired_tier,trust,last_window_reason FROM devices WHERE mac=\"84:2a:fd:92:ae:91\"").fetchone()))
for r in con.execute("SELECT id,state,reason,packet_count,score FROM windows WHERE mac=\"84:2a:fd:92:ae:91\" ORDER BY id DESC LIMIT 3"):
    print(dict(r))
PY'
```

**Observed 2026-12-02:** MAC present, `last_ip=192.168.10.79`, tier **QUARANTINE**, trust **0.1**, COMPLETE windows with packet counts (capture alive).

Neigh (table only — no probes):

```sh
ssh rpi 'ip neigh show dev eth1'
```

**Expected when laptop on IoT LAN:** `192.168.10.79 lladdr 84:2a:fd:92:ae:91` with REACHABLE/STALE.

### 6.7 API + dashboard from Mac

```sh
curl -sS -m 5 -o /dev/null -w 'phase1=%{http_code}\n' http://192.168.31.19:5001/phase1
curl -sS -m 5 http://192.168.31.19:5001/p1/status
```

**Expected:** `phase1=200`; JSON `status=ok` with `api_available` / `capture_ok` / `firewall_ready` true when lab firewall is up.

Browser: http://192.168.31.19:5001/phase1  
Use **Physical Device Observation** for eth1 devices; **Docker Simulation** for `172.20.*`.

### 6.8 Docker lab on Pi (isolation check)

```sh
ssh rpi 'docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"'
```

**Expected when healthy:** `trustedge-lab-firewall` healthy publishing `5001->8080` and `8080`; device containers Up; Postgres healthy. Physical SQLite path remains `/var/lib/trustedge/physical-phase1.sqlite` (host), not lab volume wipe.

---

## 7. Windows PowerShell (laptop) — read-only first

Working folder: wherever you copy `lab/scripts/prepared_physical_attacks/`.

### 7.1 Network dump (required before any experiment)

```powershell
$PSVersionTable.PSVersion
Get-NetAdapter | Format-Table Name, ifIndex, Status, MacAddress -AutoSize
Get-NetIPAddress -AddressFamily IPv4 |
  Where-Object { $_.IPAddress -notlike '127.*' } |
  Format-Table InterfaceAlias, InterfaceIndex, IPAddress, PrefixLength -AutoSize
Find-NetRoute -RemoteIPAddress 192.168.10.1 | Format-List
```

**Need:** adapter MAC `84:2a:fd:92:ae:91`, IPv4 on `192.168.10.0/24`, route to `192.168.10.1` on that ifIndex.

### 7.2 Preflight script (still not an attack)

```powershell
cd <path-to-prepared_physical_attacks>
powershell -NoProfile -ExecutionPolicy Bypass -File .\windows_preflight_validate.ps1
```

**Expected:** `PREFLIGHT_PASS` or a clear `PREFLIGHT_FAIL` reason.

### 7.3 Attack scripts — gated (do not run from this runbook alone)

| Script | Target | Intent |
|--------|--------|--------|
| `mild_if_http_burst.ps1` | `192.168.10.1:8080` | Soft ML anomaly (not guaranteed) |
| `strong_syn_probe.ps1` | `192.168.10.1:9` closed | `SYN_FLOOD` hard rule |

Requires: Pi monitor `PREFLIGHT_OK` **and** separate human approvals.  
**Current blocker:** laptop already QUARANTINE; monitor allowlists evaluator `running` only (today: `degraded`).

---

## 8. Demonstration paths for December 3

### Path A — Reliable software + Docker story (recommended baseline)

1. Show `pytest` summary: **344 passed / 2 skipped**.  
2. Start lab via `prepare_mac_demo.sh` or Pi lab already up.  
3. Dashboard Docker Simulation: enroll/traffic/tiers.  
4. Explain frozen policy table (§2).  
5. Show Physical mode as **live observation** of MAC `84:2a:fd:92:ae:91` without claiming a controlled attack.

### Path B — Physical controlled mild (extra approval)

1. Windows preflight PASS.  
2. Separate approval to **lift** quarantine → CAUTIOUS (sticky Q blocks T→C storytelling).  
3. Pi read-only monitor / health honesty (`degraded` if still set).  
4. Mild script only; correlate COMPLETE windows.  
5. Strong SYN only with a **second** explicit approval.

---

## 9. Prioritized remaining work (Dec 3 submission)

| Priority | Item | Owner |
|----------|------|-------|
| P0 | Paste Windows network dump / `windows_preflight_validate.ps1` output | Operator on laptop |
| P0 | Decide demo narrative: Docker-only vs physical attack | You |
| P0 | If physical tier transitions required: explicit **quarantine lift** approval (separate task) | You → then operator |
| P1 | Document evaluator `degraded` / IPC honestly in viva (do not silent-restart) | Docs / viva |
| P1 | Optional: approve IPC stability investigation (still no unapproved restart) | You |
| P2 | External SMTP credentials if email demo required | You |
| P2 | Start Mac Tailscale only if off-LAN access needed | Optional |
| P3 | Wireshark/Npcap/Ostinato installs — only after Windows path PASS | Optional |
| P3 | Linux nft suite on a privileged Linux host (`TRUSTEDGE_NFT_TESTS=1`) | Optional |

---

## 10. Command cheat-sheet

| Host | Command | Expect |
|------|---------|--------|
| macOS | `cd …/trustedge-phase2-integration && .venv/bin/pytest tests/ -q` | 344 passed, 2 skipped |
| macOS | `bash lab/scripts/prepared_physical_attacks/validate_local.sh` | `VALIDATION_OK` |
| macOS | `cd lab && bash scripts/lab_status.sh` | `fail=0` |
| macOS | `ssh rpi 'hostname'` | `rpi` |
| macOS | `curl -sS -o /dev/null -w '%{http_code}\n' http://192.168.31.19:5001/phase1` | `200` |
| Pi | `systemctl is-active trustedge-phase1-evaluator` | `active` |
| Pi | `ip neigh show dev eth1` | laptop MAC if present |
| Windows | `windows_preflight_validate.ps1` | `PREFLIGHT_PASS` |

---

## 11. Change log for this completion pass

| Change | Policy impact |
|--------|---------------|
| Ran full pytest + prepared validations | None |
| Read-only Pi verification | None |
| Added `lab/scripts/lab_status.sh` | None |
| Expanded `lab/README.md` + `lab/DEMO_OPERATOR_GUIDE.md` | None |
| Added this runbook | None |
| Detection / trust / thresholds | **Unchanged** |
| Git commit / push | **Not performed** |
