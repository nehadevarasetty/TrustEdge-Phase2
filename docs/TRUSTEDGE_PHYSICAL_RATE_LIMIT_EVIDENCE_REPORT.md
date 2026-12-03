# TrustEdge — Physical Rate-Limit Review & Evidence Report

**Date:** 2026-12-03  
**Scope:** Line-by-line migration review, local tests, privileged sequence preparation  
**nft / LIVE / CapEff changed:** **No**  
**Commit/push:** **No**

---

## Physical rate limiting verdict: **FAIL**

No kernel packet-pass, excess-drop, or post-lift recovery evidence was collected on the Pi.  
Local tests and a prepared runbook are **not** sufficient to claim success.

Overall software / LIVE=0 deploy remains **CONDITIONAL PASS** (prior report).

---

## 1. Migration review (line by line)

### Production match (live RO, 2026-12-03)

| Handle | Rule | Disposition |
|--------|------|-------------|
| 28 | `iifname "eth1" ether saddr @quarantine_mac counter drop` | **Replace** |
| 29 | `iifname "eth1" oifname "eth0" … accept` | **Must remain** |
| input | No `@quarantine_mac` | **Must remain unchanged** |

Set `quarantine_mac`: **empty**. Marker absent. `LIVE=0`. CapEff=0.

### Ordering / meter semantics — VERIFIED in analysis

1. Meter **after** 28 → unreachable (**confirmed** by conflict test).  
2. Meter **before** 28 with hard-drop kept → under-rate still dropped (**confirmed**).  
3. **Correct sequence:** `insert … position <hard-drop-handle>` meter drop-on-excess → `delete rule … handle <hard-drop>` → under-rate continues to handle 29; excess hits meter.  
4. Meter key `ether saddr` → **per-MAC** bucket, not global.  
5. Rate: `limit rate over 20/second burst 40 packets` (configurable).

### Rollback — VERIFIED in plan

1. Delete meter handle.  
2. Re-insert hard-drop before LAN accept handle.  
3. `delete element` demo MAC if present.  
4. Explicit **never flush** ruleset/table/set; never edit input SSH.

### Single-MAC demo constraint — VERIFIED

- Migration itself **does not** add any MAC.  
- Later LIVE apply gated by allowlist; demo identity `84:2a:fd:92:ae:91` only.  
- Runbook aborts if set non-empty before migration.

### Management / other devices — VERIFIED in design

- Only `forward` rule surgically replaced.  
- `input` diff check required post-migration.  
- SSH pre/post checks to `192.168.31.19`.  
- Other MACs unaffected while set empty / not allowlisted.

---

## 2. Local tests

**73 passed** including:

- `test_production_rate_limit_migration.py` (ordering, conflict, replace argv, runbook protections, lift=delete element)  
- quarantine rate-limit, executor, evaluator, dashboard, soft-demo, modes, pipeline parity  

No deploy performed after these checks (physical migration still pending operator privilege).

---

## 3. Privileged sequence (prepared — not executed)

Authoritative docs:

- `deployment/raspberry-pi/PHYSICAL_RATE_LIMIT_MIGRATION.md`  
- `render_privileged_runbook()` in `physical_phase1/production_migration.py`

**Blocked from unattended execution:** no CapEff / no passwordless sudo / LIVE intentionally 0 / laptop must stay unrestricted until approval.

Operator must:

1. Re-resolve handles with `nft -a`.  
2. Run preflight (empty set, SSH OK, input snapshot).  
3. Insert meter → delete hard-drop → diff input → confirm handle 29 still present.  
4. Only then consider LIVE single-MAC low-volume proof.  
5. On any failure → rollback immediately.

---

## 4. Evidence that was / was not obtained

| Evidence | Status |
|----------|--------|
| Plan JSON / unit tests | Present — **not** physical proof |
| Simulation allow/drop/lift | Prior PASS — **not** physical proof |
| Kernel meter installed | **No** |
| Packet allow under rate (physical) | **No** |
| Excess drop counter increase (physical) | **No** |
| Lift restores connectivity (physical) | **No** (set already empty) |

---

## 5. Final statements

- **Physical rate limiting: FAIL** (awaiting approved privileged migration + counter-backed connectivity test).  
- Laptop remains unrestricted (`quarantine_mac` empty).  
- Migration plan reviewed and local checks green; ready for **manual** operator execution when CapEff/sudo available — not auto-deployed.
