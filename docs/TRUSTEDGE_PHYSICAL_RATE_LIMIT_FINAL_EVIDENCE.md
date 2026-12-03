# TrustEdge — Final Physical Rate-Limit Migration Evidence

**Captured:** 2026-12-03 (UTC verification via SSH `rpi`)  
**Privileged nft mutation:** **NOT executed** (no operator authorisation)  
**LIVE / activation marker / CapEff grant:** **NOT enabled**  
**Attack traffic:** none  
**Commit/push:** none  

## Verdict

| Item | Result |
|------|--------|
| Live firewall vs migration plan (read-only) | **PASS** — plan still valid |
| Exact replace + rollback ops confirmed | **PASS** (prepared only) |
| Allowlist / MAC↔IP mapping confirmed | **PASS** |
| Unrelated rules protected in plan | **PASS** |
| Operator lift = delete element (unit-tested) | **PASS** (code/tests) |
| Local tests | **PASS** — 65 |
| Privileged migration applied on Pi | **NO** |
| Kernel packet-pass / excess-drop / lift recovery | **NOT obtained** |
| **Physical rate limiting** | **FAIL** |

Physical rate limiting is **not** claimed successful. Migration remains ready for **manual authorised** execution only.

---

## 1. Live revalidation (read-only)

Method: SSH to Pi; list host nft via privileged ephemeral container using **host** `/usr/sbin/nft` (list/set/chain dump only — no rule insert/delete). Evaluator CapEff/LIVE/marker read from `/proc` + systemd.

| Check | Observed now |
|-------|----------------|
| `TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE` | `0` |
| `TRUSTEDGE_PHYSICAL_ENFORCEMENT_ARMED` | `1` |
| Marker `/var/lib/trustedge/physical-enforcement.live` | **absent** |
| Evaluator CapEff | `0000000000000000` |
| `enforcement_available` (plan/state) | `false` |
| `quarantine_mac` elements | **0** (set exists, no `elem`) |
| Forward **handle 28** | `iifname "eth1" ether saddr @quarantine_mac counter packets 0 bytes 0 drop` |
| Forward **handle 29** | `iifname "eth1" oifname "eth0" ip saddr 192.168.10.0/24 ct state new … accept` |
| Meter `te_q_fwd` / `limit rate over` on forward | **absent** |
| Input `@quarantine_mac` / quarantine meter | **none** (input untouched; SSH eth0 handle 12 present) |
| Management SSH | `MGMT_SSH_OK` |
| Passwordless host `sudo -n` | **unavailable** |

### `analyze_forward_chain` on live JSON

```text
hard_drop.handle = 28
lan_accept_handle = 29
rate_excess = null
migration_required = true
safe_to_add_meter_without_delete = false
hard_drop_blocks_under_rate_traffic = true
status = hard_drop_present_migration_required
```

### Devices / mapping

| Source | Content |
|--------|---------|
| `/etc/trustedge/devices.json` | `windows-laptop-01` → MAC `84:2a:fd:92:ae:91`, IP `192.168.10.79` |
| SQLite `devices` | same MAC/IP; `desired_tier=CAUTIOUS`; `enforcement_available=0` |
| State device[0] | MAC match; `last_seen_ip=192.168.10.79`; `enforcement_status=clear`; `enforcement_kernel_verified=false` |
| Protected (plan) | gateway `e8:03:12:06:19:dd`, wifi-router `b0:95:75:88:dd:2d` |

Laptop remains **unrestricted** at the kernel set (empty `quarantine_mac`).

---

## 2. Exact rule replacement (confirmed, not run)

**Apply** (re-resolve handles with `nft -a` immediately before run):

```bash
sudo nft insert rule inet trustedge forward position 28 \
  iifname eth1 ether saddr @quarantine_mac \
  meter te_q_fwd '{ ether saddr limit rate over 20/second burst 40 packets }' \
  counter drop comment "quarantine rate excess forward"

sudo nft -a list chain inet trustedge forward
# delete the hard-drop line only (no meter) using its CURRENT handle:
sudo nft delete rule inet trustedge forward handle <HARD_DROP_HANDLE_NOW>
```

Code argv (handle 28 baseline):

```text
nft insert rule inet trustedge forward position 28 iifname eth1 ether saddr @quarantine_mac meter te_q_fwd { ether saddr limit rate over 20/second burst 40 packets } counter drop comment "quarantine rate excess forward"
nft delete rule inet trustedge forward handle 28
```

**Expected after apply:** meter present; bare hard-drop gone; LAN accept (ex-handle 29 class) still present; **input diff empty**; set still empty; SSH OK.

**Rollback** (authorised restore only):

```bash
sudo nft delete rule inet trustedge forward handle <METER_HANDLE>
sudo nft insert rule inet trustedge forward position <LAN_ACCEPT_HANDLE> \
  iifname eth1 ether saddr @quarantine_mac counter drop \
  comment "quarantine hard drop restored"
sudo nft delete element inet trustedge quarantine_mac { 84:2a:fd:92:ae:91 } 2>/dev/null || true
```

**Never:** `nft flush ruleset` / flush table / flush set; edit input; touch eth0 SSH accepts; enable LIVE/CapEff without separate approval.

Authoritative interactive script: `render_privileged_runbook(hard_drop_handle=28, lan_accept_handle=29)` and `deployment/raspberry-pi/PHYSICAL_RATE_LIMIT_MIGRATION.md`.

---

## 3. Allowlist and IP binding (later LIVE only)

| Field | Value |
|-------|--------|
| Demo MAC | `84:2a:fd:92:ae:91` |
| Demo IP | `192.168.10.79` |
| Env allowlist | `TRUSTEDGE_PHYSICAL_ENFORCEMENT_ALLOWLIST_MACS=84:2a:fd:92:ae:91` |
| Env binding | `TRUSTEDGE_PHYSICAL_ENFORCEMENT_MAC_IP_BINDINGS=84:2a:fd:92:ae:91=192.168.10.79` |

Default allowlist is empty (fail-closed). **Migration must not** add the MAC to the set.

---

## 4. Unrelated firewall rules

Live input chain has no quarantine match; migration plan edits **only** the forward hard-drop ↔ meter pair. Plan `do_not` list forbids flush and input/SSH changes. Post-apply required check: `diff` of input before/after must be empty.

---

## 5. Operator lift

Lift removes only the target MAC:

```bash
nft delete element inet trustedge quarantine_mac { 84:2a:fd:92:ae:91 }
```

Executor path matches (`reconcile_quarantine_set` / per-MAC delete). No set flush. Confirmed in local tests (`test_quarantine_rate_limit`, executor tests).

Physical lift→connectivity recovery was **not** exercised (no membership applied; set already empty).

---

## 6. Local tests

```text
65 passed in 9.07s
tests/test_production_rate_limit_migration.py
tests/test_quarantine_rate_limit.py
tests/test_physical_enforcement_executor.py
tests/test_physical_evaluator.py
tests/test_physical_dashboard_phase1.py
tests/test_soft_anomaly_demo.py
```

---

## 7. Interactive privileged sequence (prepared — stopped before execution)

Because CapEff=0, no passwordless sudo, LIVE=0, marker absent, and **no operator authorisation** for nft mutation, automation **stops here**.

Operator sequence when authorised:

1. Preflight: marker absent; set empty; SSH OK; snapshot input+forward to `/var/backups`.  
2. Confirm handles 28/29 (or current equivalents) via `nft -a`.  
3. Insert meter at hard-drop position → re-list → delete hard-drop by current handle.  
4. Verify: meter present; hard-drop gone; LAN accept present; input unchanged; set empty; SSH OK.  
5. **Do not** enable LIVE / create marker / grant CapEff in this step.  
6. Separate approval: CapEff + activation + LIVE=1 + allowlist/binding + **low-volume** controlled traffic; record kernel counters for pass / excess drop; then lift and confirm recovery.  
7. On any failure: authorised rollback only (section 2).

---

## 8. Physical packet evidence

| Required | Obtained |
|----------|----------|
| Kernel meter installed | **No** |
| Under-rate packets pass | **No** |
| Excess packets dropped (counter ↑) | **No** |
| Lift restores connectivity | **No** (nothing applied) |

---

## 9. Final statement

- Live structure still requires hard-drop→meter migration; handles **28/29** unchanged; set empty; LIVE=0; CapEff=0; input clean.  
- Local software/tests and the privileged runbook are ready.  
- **Physical rate limiting: FAIL** until authorised migration + kernel counter-backed pass/drop/recovery evidence exists.
