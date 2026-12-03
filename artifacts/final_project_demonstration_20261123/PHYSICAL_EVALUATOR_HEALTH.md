# Physical Evaluator Health — Live Pi Audit
**Captured:** 2026-11-23 ~09:49Z  
**Service:** `trustedge-phase1-evaluator.service`  
**PID:** `1302` · **NRestarts:** `0` · **Active since:** Fri 2026-11-20 22:54:17 IST  
**Cmd:** `python -m physical_phase1 --release-root …/phase1-release-pin --db /var/lib/trustedge/physical-phase1.sqlite`

## Health fields (from `physical-phase1-state.json`)

| Field | Value | Interpretation |
|-------|-------|----------------|
| `evaluator_status` | `degraded` | Sticky label (historical IPC); **not** fatal |
| `fatal_reason` | `null` | No fatal stop |
| `ipc_failure_counters.ipc_failures` | `52` | Cumulative; not reset (per policy) |
| `loss_channel_health` | `true` | Loss channel OK |
| `sequence_watermark_health` | `last_seq`≈278673, `expected_next`≈278674, watermark advancing | Exporter/evaluator sequences coherent |
| `queue_drop_counters.phase1_queue_full` | `2155` | Historical cumulative drops |
| `enforcement_available` | `false` | Observation-only |
| `enforcement_live` | `false` | LIVE disabled |
| `release_pin.ok` | `true` | Phase 1 pin verified |

## Devices (MAC authoritative)

| MAC | IP | Role | Trust | Tier | Normal/Bad | Notes |
|-----|-----|------|------:|------|------------|-------|
| `84:2a:fd:92:ae:91` | `192.168.10.79` | windows-endpoint | ~0.77–0.92 (moving) | CAUTIOUS | 396 / 119 | REACHABLE after ping; not stale |
| `b0:95:75:88:dd:2d` | `192.168.10.120` | wifi-router | 0.9999 | TRUSTED | 884 / 14 | Scoring |
| `e8:03:12:06:19:dd` | `192.168.10.1` | iot-gateway | — | — | — | `INFRASTRUCTURE` / `infrastructure_exempt` |

## Fresh COMPLETE windows (SQLite `windows`)

Integrity: `ok`. Latest laptop windows include COMPLETE/`scored` with packet counts 12–30 and scores spanning low→high (natural traffic variability). Trust history rows continue to append (`trust_history` id ≥ 265 at capture).

## Degraded vs broken

**Verdict: genuine sticky historical degradation label; pipeline is currently operational for experiments.**

Evidence:
- Fresh COMPLETE windows and trust_history growth while PID 1302 remains unchanged.
- `fatal_reason=null`, loss channel healthy, watermark advancing.
- Device `stale=false`; neigh REACHABLE for laptop.

**Not restarted** solely to clear `degraded` / IPC counters (policy).

## Safety at audit time

- No `TRUSTEDGE_LIVE` env on firewall.
- No `/var/lib/trustedge/physical-enforcement.live` marker.
- `nft` quarantine set: absent / not populated (`NO_QUARANTINE_SET`).

## Experiment readiness

**GO for mild experiment** after Windows-side script identity checks, provided natural traffic is observed and baseline snapshot retained (`logs/physical_baseline_pre_mild.json`).
