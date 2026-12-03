# Physical Experiment Report
**Date:** 2026-11-23

## Mild IF HTTP burst — PENDING OPERATOR EXECUTION

This agent **cannot** originate IoT-LAN traffic from the Windows laptop. SSH to `192.168.10.79` timed out; no PowerShell remoting from the Mac host.

### Pre-experiment checks completed on Pi (PASS)

| Check | Result |
|-------|--------|
| Laptop MAC `84:2a:fd:92:ae:91` | Present; IP `192.168.10.79` |
| Neighbour state | REACHABLE after ICMP |
| Evaluator PID 1302 | Active; fresh COMPLETE windows |
| `TRUSTEDGE_LIVE` | Absent |
| Enforcement marker | Absent |
| Quarantine nft set | Empty / absent |
| Script SHA-256 mild | `73258ded960873f382d8f15ee29c5cae1bc38dcd6b01a8bc5dab3cda0836ea9c` |
| Baseline snapshot | `logs/physical_baseline_pre_mild.json` |

### Current natural baseline (honest)

At capture, laptop was already **CAUTIOUS** with occasional high anomaly scores from ordinary traffic (e.g. window score 0.8497). Do **not** attribute those windows to the mild script until the script has actually been run and timestamps correlated.

### Mild script bounds (source-inspected)

| Parameter | Allowed | Default |
|-----------|---------|---------|
| Target | fixed `192.168.10.1:8080` | — |
| Identity | fixed IP+MAC same ifIndex + route | — |
| MaxSeconds | 1..45 | 45 |
| MaxRequests | 1..120 | 120 |
| DelayMs | 100..5000 | 200 |

### How to execute (Windows)

See `WINDOWS_POWERSHELL_GUIDE.md`. After run, paste stdout into this folder as `logs/mild_windows_stdout.txt` and re-run on Pi:

```bash
ssh pi@rpi 'WATCH_SECS=180 bash /path/to/pi_preflight_and_monitor.sh'
```

Or copy `scripts/pi_preflight_and_monitor.sh` to the Pi and execute there **before/during** the Windows run.

### Results table (fill after run)

| Metric | Before | After |
|--------|--------|-------|
| Start/end UTC | | |
| Attempted / ResponseReceived / TransportFailed | | |
| New COMPLETE windows (laptop) | | |
| Anomaly scores in experiment windows | | |
| Trust / tier | | |
| Normal/Bad counters | | |
| MailHog new messages | | |

**Detection is not guaranteed.** A non-event is a valid scientific result.

---

## Strong SYN probe — GATED

**Do not run** until you send a separate explicit approval message.

Script SHA-256: `69986e32b5e8cbe4d7b77ee18159f178d5de472e0bb0ea144071813d6f85260e`

Defaults in source (re-inspected): MaxSeconds=30, MaxAttempts=120, DelayMs=50; hard caps MaxSeconds≤45, MaxAttempts 101..200, DelayMs 20..1000; target fixed `192.168.10.1:9`.

See `STRONG_SYN_EXECUTION_GATE.md` and `ATTACK_DETECTION_EXPLANATION.md`.
