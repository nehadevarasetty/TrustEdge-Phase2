# 15–20 Minute Demonstration Script
**Audience:** university / project evaluation  
**Dashboard:** http://192.168.31.19:5001/phase1  
**Do not claim detections that have not occurred in the live run.**

## Speaking order

### 1. Architecture (2 min)
Raspberry Pi as edge trust gateway. eth0 = management (`192.168.31.19`); eth1 = IoT LAN gateway (`192.168.10.1`). Dual modes: Docker Simulation vs Physical Device Observation. Capture → features → 60s windows → Isolation Forest + Autoencoder + hard rules → trust/tiers → DB → dashboard → MailHog. Enforcement disabled (LIVE off).

### 2. Docker Simulation (3 min)
Toggle **Docker Simulation**. Show five devices, baseline COMPLETE, Network Load. Open **Trust Timeline** (chart should paint on first open). Open **Anomaly Events** (loads; not stuck). Optionally mention Hallway Thermostat persisted windows in PostgreSQL.

### 3. Physical mode (3 min)
Toggle **Physical Device Observation**. Banner: PHYSICAL, `flag_fidelity=syn_only`, enforcement unavailable. Show Windows Test Laptop + Wi-Fi Router; Gateway as infrastructure. Trust Timeline device checkboxes. Note SQLite-backed physical pipeline.

### 4. Evaluator honesty (1 min)
PID long-running; status may show degraded from historical IPC, but COMPLETE windows and trust history still advance — observation continues.

### 5. Mild experiment (4 min) — if Windows ready
On Windows run `mild_if_http_burst.ps1` after parser/hash check. On Pi watch monitor / dashboard Physical Anomaly Events & trust. **Say:** “Anomaly is not guaranteed.” Record what actually happens. Show MailHog only if a new physical_anomaly appears.

### 6. Strong SYN explanation (2 min) — run only if approved
Explain SYN to closed port 9, SYN_FLOOD rule, sticky logical QUARANTINE, no physical block with LIVE off. **Stop and ask for approval** before executing.

### 7. Safety & wrap (2 min)
Show no LIVE marker, empty quarantine set, MailHog persistence, dual-context emails. Summarize: implemented, tested (336/0/2), deployed, browser/API verified; Windows mild/strong as pending/gated.

## Evidence checklist

- [ ] Docker 5 devices visible  
- [ ] Timeline first paint  
- [ ] Physical laptop REACHABLE  
- [ ] Fresh COMPLETE window id noted  
- [ ] MailHog message with context label  
- [ ] Mild stdout saved (if run)  
- [ ] Safety: LIVE absent  

## Troubleshooting

| Symptom | Check |
|---------|-------|
| Login fails | Firewall admin password from lab env; JWT session |
| Timeline blank briefly | Wait 1–2s / resize; deploy SHA of trust_timeline.js |
| Events stuck Loading | Confirm deployed phase1.html lifecycle fix; mode switch once |
| Laptop stale | Ping 192.168.10.79 from Pi; confirm IoT Wi-Fi |
| No MailHog UI from laptop | UI is 127.0.0.1:8025 on Pi — use SSH tunnel or API |
