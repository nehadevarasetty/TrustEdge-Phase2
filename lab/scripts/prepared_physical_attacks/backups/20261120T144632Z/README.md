# PREPARED — NOT EXECUTED

Physical Windows laptop attack-like experiments for TrustEdge Phase 1.

**Do not run these scripts until the operator explicitly approves execution.**

Authorized lab network only: `192.168.10.0/24`  
Authorized source: Windows Test Laptop `84:2a:fd:92:ae:91` / `192.168.10.79`  
Authorized target: Raspberry Pi gateway `192.168.10.1` (MAC `e8:03:12:06:19:dd`)

| Script | Intent | Detector path |
|--------|--------|----------------|
| `mild_if_http_burst.ps1` | Soft IsolationForest feature shift | ML score (hope ≥0.70; **not guaranteed**) |
| `strong_syn_probe.ps1` | Bounded SYN-only to closed port | Hard rule `SYN_FLOOD` if conditions met |
| `pi_preflight_and_monitor.sh` | Pi-side evidence checklist | Observation only |

`VOLUME_ANOMALY` (>5000 pkts/60s) and `PORT_SCAN` (entropy >3.5) are **not** scripted here — unsafe or scan-like for this lab.
