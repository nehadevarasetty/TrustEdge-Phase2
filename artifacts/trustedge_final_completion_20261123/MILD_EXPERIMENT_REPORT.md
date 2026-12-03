# Mild Experiment Report
**Status:** PENDING — not physically executed

## Blocker

Windows laptop is reachable on IoT LAN (`192.168.10.79` REACHABLE) but **no PowerShell/SSH execution path from the Mac agent**. Per safety rules, mild traffic must originate on the Windows host — not simulated from macOS.

## Preflight snapshot (Pi, ready for your run)

- Laptop TRUSTED trust≈0.995; MAC authoritative
- Evaluator operational (sticky degraded label only)
- API available; LIVE unset; no enforcement marker
- Script: `scripts/mild_if_http_burst.ps1` hash `73258ded…`

## After you run

Record start/end UTC, Attempted/ResponseReceived/TransportFailed, trust/tier before/after, anomaly rows, MailHog. A lack of anomaly is a **valid** result — do not retune thresholds.
