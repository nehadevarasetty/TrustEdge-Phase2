# Physical Baseline Snapshot (pre-mild)
**Authoritative file (refresh):** `logs/physical_baseline_pre_mild_v2.json`  
**Captured:** 2026-11-23T10:01:01Z  
**Earlier noisy snap:** `logs/physical_baseline_pre_mild.json` (09:49Z, CAUTIOUS)

## Summary (v2 — preferred for mild start)

| Field | Value |
|-------|-------|
| evaluator_status | degraded (sticky historical) |
| fatal_reason | null |
| ipc_failures | 52 |
| loss_channel_health | true |
| sequence | advancing (~28088x) |
| phase1_queue_full | 2155 (historical) |
| enforcement_live | false |
| LIVE marker / quarantine set | absent / empty |
| Laptop | `84:2a:fd:92:ae:91` @ `192.168.10.79` REACHABLE |
| Laptop trust/tier | **0.9992 / TRUSTED** |
| normal/bad | 407 / 119 |
| normal_streak / anomaly_streak | 1 / 0 |
| Latest laptop COMPLETE | id 4370, score **0.1646**, 32 pkts |
| Router | TRUSTED 0.9999 |
| Gateway | INFRASTRUCTURE |

**Interpretation:** Natural recovery restored TRUSTED with low anomaly scores. Use v2 as the before-mild comparison. Still correlate by window timestamps after the script runs — do not attribute earlier CAUTIOUS windows to the mild script.
