# TRUSTEDGE — PHASE A READ-ONLY RASPBERRY PI PREFLIGHT REPORT

**Timestamp (UTC):** 2026-11-14T09:47:22Z  
**Authorization:** Explicit user authorization for **read-only SSH inspection only**  
**Verdict:** **CONDITIONAL PASS — SPECIFIC ITEMS NEED REVIEW**

A Phase A PASS/CONDITIONAL PASS does **not** authorize deployment, Phase B backup execution, or any configuration change.

---

## 1. SSH target identity

| Item | Value |
|------|-------|
| SSH host alias | `rpi` (also `rpi.local`) |
| Configured user | `pi` |
| Host key | Pre-existing in `known_hosts` (ed25519); verification not bypassed |
| BatchMode | Yes (`ssh -o BatchMode=yes`) |
| Connected identity | `whoami` → `pi`; `hostname` → `rpi` |
| Credentials printed | **No** (IdentityFile used; no passwords/tokens printed) |

Connection details beyond alias/user are omitted from this report. A database URL credential was observed in an unrelated Docker process argv during process inspection; **it is redacted and must be rotated/reviewed** (see warnings).

---

## 2. Pi hardware, OS, kernel, architecture

| Check | Result | Evidence |
|-------|--------|----------|
| Hostname | **PASS** | `rpi` |
| Raspberry Pi model | **PASS** | `/proc/device-tree/model` + `/proc/cpuinfo`: **Raspberry Pi 5 Model B Rev 1.0** (confirmed, not inferred) |
| OS | **PASS** | Debian GNU/Linux **13 (trixie)** (`VERSION_ID=13`, `DEBIAN_VERSION_FULL=13.4`) |
| Kernel | **PASS** | `Linux 6.12.75+rpt-rpi-2712` (`uname -a`) |
| Architecture | **PASS** | `aarch64` / `arm64` (`uname -m`, `dpkg --print-architecture`, `hostnamectl`) |
| CPU | **PASS** | 4× ARM Cortex-A76, max 2400 MHz (`lscpu`) |
| RAM | **PASS** | ~4.0 GiB total; ~2.9 GiB available (`free -h`; MemTotal 4146880 kB) |
| Disk | **PASS** | root `/dev/mmcblk0p2` 57G, 21G used, **33G avail (39%)** |
| Mounts | **PASS** | `/`, `/boot/firmware`, tmpfs as listed in `df -h` |
| Uptime | **PASS** | ~5h42m at inspection; load ~0.20 |

**Note (documentation drift, not a hardware fail):** Older local README text referenced Pi 4 / Bookworm; the live device is **Pi 5 / Debian 13 trixie**. Stage 6 ARM64 Pi 5 expectation matches hardware.

---

## 3. Python and dependency compatibility

### System Python (`/usr/bin/python3`)

| Item | Value | Result |
|------|-------|--------|
| Version | Python **3.13.5** | Recorded |
| Arch | aarch64 64-bit | **PASS** |
| pip | 25.1.1 (dist-packages) | Recorded |
| numpy | 2.2.4 | OK |
| scipy / sklearn / joblib | **Missing** | Expected if unused; runtime uses venv |

### Runtime venv (actual service interpreter)

| Item | Value | Result |
|------|-------|--------|
| Executable | `/opt/trustedge/.venv/bin/python` → python3.13 | **PASS** (matches unit `ExecStart`) |
| Version | Python **3.13.5** | Recorded |
| pip | 26.2.1 (venv) | Recorded |
| numpy | **2.5.2** | Import OK |
| scipy | **1.18.0** | Import OK |
| scikit-learn | **1.9.0** | Import OK |
| joblib | **1.5.3** | Import OK |
| scapy | **2.7.0** | Import OK |

### Compatibility vs frozen Phase 1 local pin

| Item | Local (integration validation) | Pi runtime venv | Result |
|------|--------------------------------|-----------------|--------|
| sklearn | **1.6.1** | **1.9.0** | **FAIL / review required** for physical Phase 1 model load/train parity |
| Python | 3.11 local venv historically | **3.13.5** on Pi | **NOT VERIFIED** for pin artifact cross-version; needs Phase B planning |

Import checks used `PYTHONDONTWRITEBYTECODE=1`. No models were loaded or written.

---

## 4. Existing service state (`trustedge-runtime.service`)

| Check | Result | Evidence |
|-------|--------|----------|
| Unit exists | **PASS** | `/etc/systemd/system/trustedge-runtime.service` |
| Enabled | **PASS** | `systemctl is-enabled` → `enabled` |
| Active | **PASS** | `active` / `running`; MainPID **1454** |
| User/Group | **PASS** | `trustedge` / `trustedge` |
| WorkingDirectory | **PASS** | `/opt/trustedge` |
| RuntimeDirectory | **NOT VERIFIED / empty** | `RuntimeDirectory=` unset on unit; `/run/trustedge` **missing** |
| TimeoutStop | **PASS** | `TimeoutStopUSec=1min 30s` |
| Restart | **PASS** | `on-failure`, `RestartSec=5` |
| Capabilities | **PASS (recorded)** | Unit base: `CAP_NET_RAW`; drop-in `capabilities.conf` adds **`CAP_NET_RAW CAP_NET_ADMIN`** (Phase 2 enforcement path — expected for current Phase 2 runtime, not Phase 1 observation) |
| Expected process | **PASS** | PID 1454: `/opt/trustedge/.venv/bin/python -m runtime.pi_service` |
| Related process | Recorded | Also `python -m firewall_code.dashboard` (trustedge user) |

Drop-ins present: `capabilities.conf`, `debug.conf`, `override.conf`.

**No** `systemctl start|stop|restart|reload|enable|disable` was executed.

---

## 5. Export OFF verification (critical)

| Check | Result | Evidence |
|-------|--------|----------|
| `/etc/trustedge/phase1-export.env` | Absent | Expected pre-deploy |
| Unit / drop-ins contain `TRUSTEDGE_PHASE1_EXPORT` | **No** | grep of unit + drop-ins |
| `systemctl` Environment list contains key | **No** | Only other `TRUSTEDGE_*` keys named (values not printed) |
| Process environ key | **NOT VERIFIED** (permission denied reading `/proc/1454/environ` as `pi`) | Cannot conclusively read live process env without elevation |
| Effective export from installed code | **PASS (fail-closed)** | Installed `pi_service.py` has **0** references to `phase1_export` / `TRUSTEDGE_PHASE1_EXPORT`; `phase1_export.py` **MISSING** on Pi → export path cannot be active |
| Physical evaluator unit | **PASS (absent/inactive)** | `trustedge-phase1-evaluator.service` **not-found**; inactive |
| Physical evaluator process | **PASS (none)** | No `physical_phase1` / packet sock processes |
| Export sockets | Absent | `/run/trustedge` missing |

**Conclusion:** Export is **OFF** for practical purposes (code not deployed + key not configured). Live process-env confirmation is **NOT VERIFIED** without elevated read approval. Do not treat absence of key as an install of `=0`; treat as fail-closed disabled until an explicit env file is introduced in a later authorized phase.

---

## 6. Interface and AF_PACKET configuration

| Check | Result | Evidence |
|-------|--------|----------|
| `eth0` exists / UP | **PASS** | UP; addr `192.168.31.19/24` |
| `eth1` exists / UP | **PASS** | UP; addr `192.168.10.1/24` (matches Stage 6 IoT LAN expectation) |
| Routes | **PASS (recorded)** | Default via `192.168.31.1` dev eth0; `192.168.10.0/24` via eth1 |
| eth1 counters | **PASS (recorded)** | RX/TX non-zero — link in use; **does not prove** AF_PACKET capture correctness |
| Capture tool processes | **PASS** | No tcpdump/tshark found |
| Host runtime AF_PACKET | **NOT VERIFIED** | Caps present on service (`CAP_NET_RAW`); live socket proof not performed (forbidden to start capture) |
| Extra interfaces | Recorded | `wlan0` DOWN; `tailscale0` UP; multiple Docker bridges/`veth*` UP |

No packet capture started; no payloads inspected; no interface/route changes.

---

## 7. Storage and backup readiness

| Path | Status |
|------|--------|
| `/var/lib/trustedge/` | **EXISTS** `drwxr-x---` trustedge:trustedge; Phase 2 state/dashboard JSON present |
| `physical-phase1.sqlite` | **MISSING** (expected pre Phase 1 deploy) |
| `physical-phase1-state.json` | **MISSING** (expected) |
| `/etc/trustedge/devices.json` | **EXISTS** `0640` root:trustedge |
| `/etc/trustedge/phase1-export.env` | **MISSING** |
| Disk headroom | **PASS** ~33G free on `/` |

### Backup readiness distinction

| Item | Status |
|------|--------|
| Backup procedure documented (Stage 6 local runbook) | **Yes** |
| Backup destination available | **Yes** — `/var/backups/trustedge-*` exists; ~33G free |
| Historical backups present | **Yes** — e.g. `trustedge-baseline`, `trustedge-phase2`, `trustedge-lab`, dated dirs |
| Stage 6 `/var/backups/trustedge-predeploy` | **Absent** |
| Existing Phase A/B authorized backup verified | **No** |
| Actual backup execution this session | **No** (forbidden) |

**Future backup can be planned safely** onto `/var/backups/` with free space, but Phase B still requires separate authorization and must not use `docker compose down -v`.

---

## 8. Runtime parity (local freeze vs Pi)

| Expectation | Pi actual | Result |
|-------------|-----------|--------|
| Host runtime at `/opt/trustedge` | Present | **PASS** |
| Python `/opt/trustedge/.venv/bin/python` | Present 3.13.5 | **PASS** |
| Service user `trustedge` | Yes | **PASS** |
| Export default OFF | Effectively OFF (undeployed) | **PASS** |
| `phase1_export.py` installed | **MISSING** | Expected gap — **report only** |
| Local frozen `pi_service.py` SHA | Local `c8f1d791…`; Pi `b5900f26…` (207 lines, no export wire) | **Differ** — Pi not yet on Stage 6.1 wire |
| Integration root `/opt/trustedge-phase1-integration` | **MISSING** | Expected gap |
| Physical DB/JSON paths | Parent dir OK; files missing | Expected gap |
| `/run/trustedge` sockets | **MISSING** | Expected gap |
| Enforcement disabled for physical Phase 1 | No physical evaluator; Phase 2 still has `CAP_NET_ADMIN` for existing Phase 2 path | **PASS** for physical Phase 1 (not deployed); Phase 2 enforcement capability remains as today |
| sklearn match to local pin validation (1.6.1) | Pi **1.9.0** | **FAIL for Phase 1 model parity planning** |

No files were copied to the Pi.

---

## 9. Commands executed (complete list)

All via `ssh -o BatchMode=yes -o ConnectTimeout=… rpi` (read-only remote shell scripts):

1. Connectivity: `echo CONNECTED; whoami; hostname`
2. Identity: `hostnamectl`, `cat /etc/os-release`, `uname -a`, `uname -m`, `dpkg --print-architecture`, `free -h`, `df -h`, `uptime`, `/proc/cpuinfo` grep, `cat /proc/device-tree/model`, `grep MemTotal /proc/meminfo`, `lscpu` (filtered)
3. Python system: `python3 -V`, platform probe, `python3 -m pip --version`, `PYTHONDONTWRITEBYTECODE=1` import probe
4. Service: `systemctl cat/is-enabled/is-active/is-failed/show` (selected properties), `ls` unit paths, `ps` filtered
5. Export: `grep TRUSTEDGE_PHASE1_EXPORT` on known paths only; `systemctl` Environment key filter; evaluator unit checks
6. Network: `ip -brief link`, `ip -brief address`, `ip route`, `ip -s link show dev eth0|eth1`, process filters, path existence
7. Storage: `ls -ld/-la`, `stat`, `df` on listed paths; backup dir `ls`
8. Parity: `find` (maxdepth 5) for named files; `systemctl cat` filtered; venv import probe; `sha256sum` / `grep -c` on `pi_service.py`
9. Local-only: local sklearn version; local `pi_service.py` sha256; report write

**Not executed:** any install/upgrade, file write on Pi, systemctl mutate, nft/ip link change, capture start, backup create, sudo modifying commands, Git commit/push.

---

## 10. PASS / FAIL / NOT VERIFIED summary

| # | Check | Result |
|---|-------|--------|
| A1 | SSH target established safely | **PASS** |
| A2 | Pi 5 / ARM64 / kernel identity | **PASS** |
| A3 | RAM/disk/uptime adequate for planning | **PASS** |
| A4 | Runtime venv Python imports | **PASS** |
| A5 | sklearn version matches local pin validation (1.6.1) | **FAIL** (Pi 1.9.0) |
| A6 | `trustedge-runtime.service` present/enabled/active | **PASS** |
| A7 | Export effectively OFF / no physical evaluator | **PASS** |
| A8 | Live process env proves `TRUSTEDGE_PHASE1_EXPORT=0` | **NOT VERIFIED** (no elevated read) |
| A9 | eth0/eth1 present and addressed as expected | **PASS** |
| A10 | AF_PACKET capture proven | **NOT VERIFIED** (not tested; forbidden) |
| A11 | Storage parent paths ready | **PASS** |
| A12 | Physical Phase 1 files present | **NOT VERIFIED** / absent (expected) |
| A13 | Backup destination available | **PASS** |
| A14 | Authorized Stage 6 backup executed/verified | **NOT VERIFIED** (not done) |
| A15 | Host wire (`phase1_export`) deployed parity | **NOT VERIFIED** / absent (expected pre-deploy) |
| A16 | No unsafe surprise blocking all Phase B planning | **PASS** with warnings |

**Counts:** PASS **10** · FAIL **1** · NOT VERIFIED **5** (plus expected absences noted)

---

## 11. Warnings / unexpected processes

1. **Docker/lab `python -m trustedge --mode live`** running as root with a **database URL containing credentials in process arguments**. Redacted here. Recommend credential hygiene review (rotate; avoid secrets on argv) under separate authorization — not changed this session.
2. Multiple Docker bridge/`veth` interfaces active alongside physical eth0/eth1 — expected for lab-on-Pi topology; Phase B must not disturb them.
3. `tailscale0` is UP — recorded; no change made.
4. Phase 2 runtime has **`CAP_NET_ADMIN`** via drop-in (existing Phase 2). Physical Phase 1 evaluator must remain observation-only without that capability when later authorized.
5. OS is Debian 13 trixie (not Bookworm) — update commissioning docs when editing locally.

---

## 12. Exact blockers and required future actions

### Blockers before Phase B *execution* (planning may proceed)

1. **sklearn mismatch:** Pi runtime venv **1.9.0** vs local freeze validation **1.6.1**. Before any physical Phase 1 model deploy/score, decide: re-validate pin/models on 1.9.0, or align environments — **do not install/upgrade on Pi without separate authorization**.
2. **No Phase B backup yet** — must be separately authorized; destination `/var/backups/` is available.
3. **Host Stage 6.1 wire not on Pi** — expected; deploy only after backup + authorization.
4. **Elevated read** (optional): if conclusive process-env proof of `TRUSTEDGE_PHASE1_EXPORT` is required, request approval for a read-only `sudo`/`systemctl` environ inspection that does not mutate state.

### Non-blockers (expected gaps)

- Missing `physical-phase1.*`, `phase1-export.env`, `/opt/trustedge-phase1-integration`, `/run/trustedge` — correct for pre-deploy Phase A.

---

## Final verdict

# **CONDITIONAL PASS — SPECIFIC ITEMS NEED REVIEW**

Ready to **plan** Phase B (backup design, sklearn compatibility decision, deploy file list), but **not** ready to execute Phase B or any deploy until:

1. sklearn 1.6.1 vs 1.9.0 compatibility decision is recorded, and  
2. Separate explicit authorization is granted for Phase B backup (and later deploy phases).

---

## Final safety confirmation

- No files modified on the Pi.  
- No packages installed or changed.  
- No services started, stopped, or restarted.  
- No networking or firewall configuration changed.  
- No backup created or restored.  
- No physical capture or evaluator started.  
- Export remains OFF (undeployed / unset fail-closed).  
- Physical enforcement remains disabled (not deployed).  
- No Git commit or push.  

**Local report path:** `docs/TRUSTEDGE_PHASE_A_READ_ONLY_REPORT.md` (created; did not exist prior).
