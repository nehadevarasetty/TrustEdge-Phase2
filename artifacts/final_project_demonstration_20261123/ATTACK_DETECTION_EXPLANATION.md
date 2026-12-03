# Attack Detection Explanation (Demo Speaking Notes)

## Mild HTTP burst (`mild_if_http_burst.ps1`)

**What it does:** Sequential HTTP GETs from the Windows laptop to the lab gateway `http://192.168.10.1:8080/` with ≥100 ms spacing, ≤120 requests, ≤45 s loop.

**What the Pi sees:** Additional short TCP/HTTP flows in one or more 60 s physical windows for MAC `84:2a:fd:92:ae:91`.

**What ML may do:** Isolation Forest / Autoencoder may raise the anomaly score if the feature vector shifts vs baseline. **Score ≥ 0.70 is not guaranteed.** Ordinary browsing can also raise scores (observed today without any script).

**What hard rules should NOT fire:** Script is designed to avoid SYN_FLOOD / volume floods (moderate SYN, few dports, pkt count ≪ flood thresholds).

**Dashboard:** Watch Physical mode → Anomaly Events, Trust Timeline, device trust/tier, Normal/Bad counters. Correlate by window end timestamps near the script’s run.

**MailHog:** May emit `physical_anomaly (physical_observation)` if a scored window crosses notify policy; absence is valid.

---

## Strong SYN probe (`strong_syn_probe.ps1`) — gated

**What a SYN probe does:** Opens TCP connects to a **closed** port so the stack sends SYN and receives RST (connection refused). It is **not** a port scan (single fixed dport 9).

**Why gateway port 9:** Discard/closed lab port on `192.168.10.1`. Preflight requires explicit ConnectionRefused; Open/Unknown aborts.

**Evaluator hard rule (frozen SYN_FLOOD):** Approximately `syn_count > 100` **and** fewer than ~10 other TCP packets in the window (per existing Phase 1 calculation). Background Chrome/update TCP can dilute the window and prevent the rule.

**If it matches:** Logical tier can go to **QUARANTINE** with trust ≈ 0.1. Quarantine is **sticky** — normal recovery does not auto-promote; operator lift is a separate action.

**While LIVE is off:** nftables quarantine set is not applied; the laptop stays networked. Logical QUARANTINE is a dashboard/policy label only.

**Do not run** until separate explicit approval after the mild experiment assessment.
