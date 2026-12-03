# TrustEdge — Failure Mode and Recovery Manual

**Date:** 2026-12-02 10:58 UTC  
**Perspective:** Senior reliability / architecture FMEA  
**Fixes:** marked **proposed** unless already implemented in code/docs  

Legend: L=likelihood qualitative from evidence; I=impact.

---

## How to use this manual

For each mode: detect → contain (no LIVE) → recover using approved procedures → verify with read-only checks. Prefer official operator lift over SQL edits.

---

## Hardware failures

| ID | Failure | L | I | Detect | Safe reproduce | Existing protection | Missing | Recommended fix | Test | Fixed? |
|----|---------|---|---|--------|----------------|---------------------|---------|-----------------|------|--------|
| HW-01 | Pi power loss | Med | High | device down; incomplete windows | unplug in lab only | systemd restart units | battery/UPS | UPS; ordered service start | power-cycle runbook | No |
| HW-02 | SD corruption | Low | High | boot fail; sqlite errors | — | WAL sqlite | integrity monitors | backups; A/B boot | backup restore drill | Partial docs |
| HW-03 | eth1 unplug | Med | High | no packets; neigh empty | unplug USB NIC | degraded/incomplete reasons | link alert to UI | dashboard link state | cable pull test | No |
| HW-04 | Storage full | Low | High | write errors | fill lab disk carefully | — | disk alerts | logrotate; monitor | df alert test | No |
| HW-05 | Overheat throttle | Low | Med | slow windows | stress lab | — | thermal log | case/heatsink | — | No |

## Network failures

| ID | Failure | L | I | Detect | Existing | Missing | Fix (proposed) | Fixed? |
|----|---------|---|---|--------|----------|---------|----------------|--------|
| NET-01 | DHCP IP change | Med | Med | last_ip changes; API path by IP | MAC primary physical | UI confusion | always key UI on MAC | Partial |
| NET-02 | Duplicate IP | Low | High | ARP flap | — | detection | alert on ARP conflict | No |
| NET-03 | MAC spoof/change | Low | High | new device row | MAC identity assumption | 802.1X | document limitation | No |
| NET-04 | Wrong capture iface | Med | High | zero traffic | config lan_interface | preflight assert | unit + Pi check script | Docs |
| NET-05 | :8080 filtered | High | Med | mild script fail | documented | auto alternate target | do **not** open nft casually | N/A |
| NET-06 | Lab via .1 not .2 | Med | High | no scores | ensure_gateway.sh | — | recreate devices | Scripts exist |

## Software failures

| ID | Failure | L | I | Detect | Existing | Missing | Fix | Fixed? |
|----|---------|---|---|--------|----------|---------|-----|--------|
| SW-01 | Evaluator crash | Med | High | inactive unit; FAILED state | systemd Restart=on-failure | sticky degraded clarity | ordered restart runbook | Ops docs |
| SW-02 | Runtime crash | Med | High | no export | systemd | — | same | Ops docs |
| SW-03 | IPC disconnect | Med | High | incomplete; degraded | loss/watermark handling | auto-clear degraded | proposed latch clear | **Proposed** |
| SW-04 | AF_UNIX bind fail | Low* | Med | tests/services fail | — | clearer error | *seen under sandbox | Env |
| SW-05 | Queue saturation | Med | Med | drop counters | tee put_nowait paths | metrics export | dashboards | Partial |
| SW-06 | DB lock | Low | Med | timeouts | sqlite lock + WAL | — | keep single writer | Implemented pattern |
| SW-07 | Startup order race | Med | High | sticky IPC fail | unit Before= | stronger Ready= | document order | Docs |
| SW-08 | Frontend down | Med | Med | curl fail | — | — | restart lab/dashboard | — |

## ML failures

| ID | Failure | L | I | Detect | Existing | Missing | Fix | Fixed? |
|----|---------|---|---|--------|----------|---------|-----|--------|
| ML-01 | Model not ready | High early | Low | learning flag | baseline 50 | — | wait traffic | Implemented |
| ML-02 | sklearn mismatch | Med | High | model_compat fail | stage64 gates | — | retrain | Implemented |
| ML-03 | Feature order break | Low | High | parity tests fail | FEATURE_SCHEMA | CI | keep pin | Tests |
| ML-04 | Drift / FP | Med | Med | trust flaps | densify; noise floor | drift jobs | rebaseline process | Partial |
| ML-05 | Poisoned baseline | Med | High | bad TRUSTED | hard rules during learning | cleaner gating | operator watch | Partial |
| ML-06 | Incomplete windows | Med | Med | state INCOMPLETE | MIN_PACKETS=5 | — | fix export | Implemented |

## Security failures

| ID | Failure | L | I | Detect | Existing | Missing | Fix | Fixed? |
|----|---------|---|---|--------|----------|---------|-----|--------|
| SEC-F01 | Missing auth | Low | High | 401 tests | phase1_auth | — | keep | Tests pass |
| SEC-F02 | Token theft | Med | High | odd lifts | expiry/roles | TLS | VLAN/TLS | Proposed |
| SEC-F03 | Commit .env.bak | Med | High | git status | gitignore partial | ignore bak | **Proposed SEC-01** | No |
| SEC-F04 | SQL tier edit | Med | High | audit gap | policy forbids | technical control | app-only transitions | Process |
| SEC-F05 | LIVE enable by mistake | Low | Crit | marker file | marker + env | UI hard stop | checklist | Process |
| SEC-F06 | Plane mix enroll | Med | High | 192.168.10 in PG | docs warnings | API reject | reject non-lab CIDR | Proposed |

## Operational failures

| ID | Failure | Detect | Protection | Fix |
|----|---------|--------|------------|-----|
| OPS-01 | Wrong dashboard mode | devices “missing” | mode toggle tests | train operators |
| OPS-02 | Stale UI | old trust | polling/heartbeat | refresh; check evaluator |
| OPS-03 | Capture OK evaluator degraded | journals + COMPLETE still flow | sticky latch | proposed clear |
| OPS-04 | Lift not applied | still Q | inbox/results files | check evaluator running |
| OPS-05 | State JSON ≠ SQLite | mismatch fields | views merge logic | restart publish; compare RO SQL |

---

## Recovery playbooks (safe)

### Evaluator/runtime IPC recovery (requires approval if sudo)

1. Confirm LIVE marker absent.  
2. Stop runtime → stop evaluator → start evaluator → wait sockets → start runtime.  
3. Verify COMPLETE windows resume; quarantine_mac empty.

### Quarantine recovery

1. Authenticate; use `data.token`.  
2. `POST /p1/devices/<id>/lift-quarantine`.  
3. Expect CAUTIOUS — never SQL UPDATE.

### Lab recovery

1. `docker compose ps` / logs.  
2. `docker compose restart firewall`.  
3. `docker compose down` **without** `-v` if needed.  
4. Re-enroll only if DB intact but devices missing.

---

## Top residual risks

1. Sticky degraded false alarms  
2. Credential file mishandling (`.env.bak`)  
3. Operator plane confusion  
4. Filtered ports breaking soft/strong demos  
5. No CI gate on Mac PRs  

