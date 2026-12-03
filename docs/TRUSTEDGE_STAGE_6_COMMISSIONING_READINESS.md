# TRUSTEDGE STAGE 6 — RASPBERRY PI COMMISSIONING READINESS

**Status:** Documentation and readiness only  
**Deployment:** **NOT AUTHORIZED / NOT PERFORMED**  
**Physical enforcement:** **INTENTIONALLY DISABLED / NOT AUTHORIZED**

This package prepares a reversible commissioning plan for a **future separately authorized** session. Do not execute on the Pi from this document alone.

## Historical Pi context (NOT current proof)

Treat as checklist items to verify later:

- Pi 5, ARM64; kernel ~6.12.x; Docker ~26.x (verify on device)
- WAN `eth0`, IoT LAN `eth1` @ `192.168.10.1/24`
- Host AF_PACKET on `eth1`; systemd `trustedge-runtime.service`
- Paths: `/var/lib/trustedge/physical-phase1.sqlite`, `physical-phase1-state.json`
- Registry: `/etc/trustedge/devices.json`
- Phase 2 snapshot: `/var/lib/trustedge/phase2-dashboard-state.json`

## Recommended service design

**Independent systemd unit for the physical evaluator** (preferred):

| Unit | Role |
|------|------|
| `trustedge-runtime.service` | Existing Phase 2 host runtime (unchanged primary) |
| `trustedge-phase1-evaluator.service` | `python -m physical_phase1` observation-only |

Reasoning: failure isolation; Phase 2 must not wait on evaluator; restart policy independent; matches Stage 5.3 subprocess lifecycle.

**Startup order (export ON only after Phase C parity):**

1. Ensure `/run/trustedge` (0750) exists  
2. Start evaluator (binds sockets)  
3. Start/restart runtime with `TRUSTEDGE_PHASE1_EXPORT=1`  
4. Confirm exporter connects; Phase 2 healthy  

**Initial commissioning:** always deploy with `TRUSTEDGE_PHASE1_EXPORT=0`.

## ARM64 / compatibility (local review)

| Item | Assessment |
|------|------------|
| Python 3.11+ | Required (local validated 3.11) |
| scikit-learn | Pin models record version (local 1.6.1); verify Pi match |
| SQLite | stdlib — OK |
| AF_UNIX SEQPACKET/STREAM | Linux Pi: SEQPACKET expected |
| AF_PACKET | Linux CAP_NET_RAW — **REQUIRES LIVE PI VALIDATION** |
| Memory | Evaluator + IF/AE per device — monitor on Pi |

## Configuration template (export OFF)

```
TRUSTEDGE_PHASE1_EXPORT=0
TRUSTEDGE_PHASE1_INTEGRATION_ROOT=/opt/trustedge-phase1-integration
TRUSTEDGE_PHASE1_RELEASE_ROOT=/opt/trustedge-phase1-integration/artifacts/phase1-release-pin
TRUSTEDGE_PHYSICAL_DB=/var/lib/trustedge/physical-phase1.sqlite
TRUSTEDGE_PHYSICAL_STATE=/var/lib/trustedge/physical-phase1-state.json
TRUSTEDGE_PHASE1_PACKET_SOCK=/run/trustedge/phase1-packets.sock
TRUSTEDGE_PHASE1_CONTROL_SOCK=/run/trustedge/phase1-control.sock
```

No secrets in templates.

## Commissioning runbook (future authorization only)

### Phase A — Pre-deployment inspection
Confirm Pi identity, ARM64, Python, host runtime version, Phase 2 health, disk, interfaces (read-only), record nftables for comparison. **Do not modify network/firewall.**

### Phase B — Backup
Backup runtime trees, systemd units, `devices.json`, configs, logs. Verify backup integrity. Preserve DBs.

### Phase C — Deploy with export disabled
Deploy additive files; `TRUSTEDGE_PHASE1_EXPORT=0`; verify Phase 2 parity vs baseline. No network/nft changes.

### Phase D — Observation-only export (separate auth)
Enable export; start evaluator; verify sockets, counters, MAC windows, state JSON, dashboard; confirm `enforcement_available=false`.

### Phase E — Monitor / rollback triggers
Any Phase 2 regression → set export OFF, stop evaluator, preserve evidence.

### Phase F — Enforcement
**Out of scope.** Requires separate design + authorization. Do not activate.

## Rollback

1. `TRUSTEDGE_PHASE1_EXPORT=0`  
2. Stop `trustedge-phase1-evaluator.service`  
3. Preserve SQLite/JSON/logs/counters  
4. Confirm Phase 2 health  
5. Do not delete volumes or physical evidence  

## Go / No-Go matrix

| Item | Status |
|------|--------|
| Frozen hash verification | PASS (local) |
| Host-runtime integration | PASS (local) |
| Phase 2 put_nowait parity | PASS (synthetic) |
| Export kill-switch | PASS |
| Evaluator lifecycle | PASS (local) |
| IPC reliability | PASS (synthetic) |
| Physical SQLite / JSON | PASS (synthetic) |
| Dashboard physical mode | PASS |
| ARM64 live | NOT TESTED / REQUIRES LIVE PI |
| Live AF_PACKET / eth1 | NOT AUTHORIZED |
| Service on Pi | NOT AUTHORIZED |
| Backup on Pi | NOT AUTHORIZED |
| Physical enforcement | INTENTIONALLY DISABLED |
| **Commissioning** | **NO-GO until separate authorization + live gates** |

Evidence: `evidence/stage6/`
