# PREPARED — NOT EXECUTED

Physical Windows laptop attack-like **preparation** scripts for TrustEdge Phase 1.

**Status:** prepared and hardened only. Nothing in this directory has been executed against the live laptop or Pi as part of preparation. Each experiment requires **separate, explicit operator approval** before any run.

## Authorization boundary

| Role | Value |
|------|--------|
| Lab network | `192.168.10.0/24` only |
| Source laptop | MAC `84:2a:fd:92:ae:91`, IP `192.168.10.79` (fixed in scripts) |
| Target gateway | `192.168.10.1` (MAC `e8:03:12:06:19:dd`) |
| Mild target | **Fixed** `192.168.10.1:8080` |
| Strong target | **Fixed** `192.168.10.1:9` (must be closed) |
| Physical enforcement | Must remain **disabled** (`TRUSTEDGE_LIVE` absent/0, `enforcement_live=false`) |

## Scripts

| Script | Status | Intent | Approval |
|--------|--------|--------|----------|
| `mild_if_http_burst.ps1` | PREPARED — NOT EXECUTED | Soft IsolationForest feature shift via sequential HTTP GETs | **Separate approval required** before run |
| `strong_syn_probe.ps1` | PREPARED — NOT EXECUTED | Bounded closed-port connects aimed at hard rule `SYN_FLOOD` | **Separate approval required** before run |
| `pi_preflight_and_monitor.sh` | PREPARED — NOT EXECUTED | Read-only Pi evidence / watch | **Separate approval** to run as observer only |

`VOLUME_ANOMALY` (>5000 pkts/60s) and `PORT_SCAN` (entropy >3.5) are **not** scripted — unsafe or scan-like for this lab.

## Mild experiment (uncertain ML outcome)

- Sends a **capped, sequential** HTTP GET burst to the lab gateway only.
- Does **not** intentionally exercise hard rules.
- IsolationForest score **≥ 0.70 is not guaranteed**. Densified baselines and concurrent laptop traffic may keep scores Normal or mid-band.
- Soft Bad windows do **not** by themselves force QUARANTINE; soft TRUSTED→CAUTIOUS needs a validated anomaly streak under frozen policy.

## Strong SYN experiment (hard-rule / quarantine risk)

- Deliberately attempts to satisfy frozen `SYN_FLOOD` (`syn_count > 100` and almost no non-SYN TCP in the window).
- If the detector fires, the evaluator sets **logical** `desired_tier=QUARANTINE` and `trust=0.1` even while **physical enforcement stays disabled** (LIVE=0 / no nft quarantine of the MAC).
- Background Chrome/TCP in the same 60s window can **prevent** the hard rule from firing.
- Requires a verified **closed** port 9 on the gateway; aborts if open or unknown.

## Physical enforcement

Do **not** set `TRUSTEDGE_LIVE=1`, create an enforcement marker, or modify nftables for these tests. Observation only.

## Evidence (Pi)

1. Run `pi_preflight_and_monitor.sh` only after observer approval (read-only).
2. Confirm `PREFLIGHT_OK`, LIVE absent/0, MAC identity, SQLite↔API agreement, Docker/physical isolation.
3. Note `max_window_id` before any Windows script.
4. During/after a future approved Windows run, capture new window ids, packet counts, scores, trust/tier, liveness (STALE / CURRENT / IDLE_OR_WAITING).
5. Do **not** treat stale observations as proof of detection.

The monitor uses SQLite’s **online backup API** into `/tmp` (live DB opened read-only). It never writes the live physical database, never lifts quarantine, and never restarts services.

## Recovery (if logically quarantined)

1. Keep LIVE=0. Verify the laptop still pings.
2. Inspect the triggering window evidence (packet count / score / tier).
3. **Do not auto-lift.** Present the official operator lift (`POST /p1/devices/192.168.10.79/lift-quarantine`) for **separate approval**.
4. Do not reset historical windows, cumulative Normal/Bad counters, models, or fabricate trust.

## Backups

Pre-hardening copies live under `lab/scripts/prepared_physical_attacks/backups/<UTC-timestamp>/`.
