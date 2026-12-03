# Strong SYN Experiment — Execution Gate
**Status: ⛔ GATED — requires your separate explicit approval in chat**  
**Prerequisite:** Mild experiment executed + assessed (or you explicitly waive that order)

## Exact script bounds (source re-inspected 2026-11-23)

| Item | Value |
|------|-------|
| Path | `lab/scripts/prepared_physical_attacks/strong_syn_probe.ps1` |
| SHA-256 | `69986e32b5e8cbe4d7b77ee18159f178d5de472e0bb0ea144071813d6f85260e` |
| Identity | IP `192.168.10.79` + MAC `84:2a:fd:92:ae:91` same ifIndex + route to gateway |
| Target | fixed `192.168.10.1:9` (must be Closed / ConnectionRefused) |
| MaxSeconds | default **30**; hard range 1..**45** |
| MaxAttempts | default **120**; hard range **101..200** |
| DelayMs | default **50**; hard range **20..1000** |

Prior docs that said “default 200 attempts / 45s” were **out of date** relative to current source.

## Expected classification (if rule matches)

Frozen SYN_FLOOD: roughly `syn_count > 100` and fewer than ~10 other TCP packets in a 60s window. May set logical **QUARANTINE** and trust ≈ **0.1**. Sticky — no automatic promote. **Does not** enable nftables or disconnect the laptop while LIVE is off.

Background TCP may prevent the rule even at MaxAttempts — reaching the attempt cap is **not** a guarantee.

## Approval request (reply with this text to authorize)

> I approve running `strong_syn_probe.ps1` once from the Windows test laptop against `192.168.10.1:9` with the script’s built-in caps. I understand logical QUARANTINE may stick and that physical enforcement must remain disabled.

Until that message, **do not execute** the strong script.
