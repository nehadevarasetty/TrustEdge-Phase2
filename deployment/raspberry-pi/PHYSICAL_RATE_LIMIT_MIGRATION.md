# Production forward-chain: hard-drop → per-MAC rate-limit migration

**Status:** PREPARED — not executed on the Pi in automation.  
**Physical rate-limit success:** not claimed without kernel counters + connectivity proof.

**Demo MAC (only allowlisted target later):** `84:2a:fd:92:ae:91`  
Keep this MAC **out** of `quarantine_mac` until migration is verified and LIVE demo is explicitly approved.

## Why migration is required

Production `forward` rule (historically handle **28** — **re-check with `nft -a`**):

```text
iifname "eth1" ether saddr @quarantine_mac counter drop
```

Next rule (historically handle **29**) must stay intact:

```text
iifname "eth1" oifname "eth0" ip saddr 192.168.10.0/24 ct state new … accept
```

| Placement of meter | Result |
|--------------------|--------|
| After hard-drop | **Unreachable** |
| Before hard-drop, hard-drop kept | Under-rate still **dies** on hard-drop |
| Insert meter before hard-drop, **then delete hard-drop** | Under-rate → falls through to LAN accept; excess → meter drop |

**Meter semantics:** `limit rate over N/second burst M packets` matches only excess; per-`ether saddr` key ⇒ per-MAC bucket (not a shared global limit).

**input chain:** no `@quarantine_mac` rule — **do not modify** (SSH on eth0, DNS/DHCP on eth1 to the Pi stay as today).

## Protection model

| Asset | Protection |
|-------|------------|
| Pi management SSH (`eth0` / `192.168.31.19`) | `input` chain untouched; migration only edits `forward` |
| DNS/DHCP to Pi | `input` eth1 accepts unchanged |
| Other IoT MACs | Not in allowlist; set stays empty until single-MAC LIVE demo |
| Demo Windows MAC | Only affected when explicitly added to `quarantine_mac` after allowlist+LIVE |
| Unrelated nft tables | Never flushed; only one rule replace in `inet trustedge forward` |

## Exact apply (manual / privileged — re-resolve handles live)

```bash
# 0) Backup + preflight
sudo mkdir -p /var/backups
sudo nft -a list table inet trustedge | sudo tee /var/backups/trustedge-forward-pre-rate-$(date +%Y%m%dT%H%M%SZ).nft
sudo nft list set inet trustedge quarantine_mac   # must be empty
ssh -o BatchMode=yes -o ConnectTimeout=5 pi@192.168.31.19 'echo MGMT_SSH_OK'
sudo nft -a list chain inet trustedge input > /tmp/te-input-before.txt
sudo nft -a list chain inet trustedge forward > /tmp/te-forward-before.txt
# Confirm hard-drop handle H and LAN accept handle L from the listing.

# 1) Insert meter BEFORE hard-drop (example H=28 — replace if nft -a differs)
sudo nft insert rule inet trustedge forward position 28 \
  iifname eth1 ether saddr @quarantine_mac \
  meter te_q_fwd '{ ether saddr limit rate over 20/second burst 40 packets }' \
  counter drop comment "quarantine rate excess forward"

# 2) Re-list and delete the hard-drop by its CURRENT handle (no meter in that line)
sudo nft -a list chain inet trustedge forward
sudo nft delete rule inet trustedge forward handle <HARD_DROP_HANDLE_NOW>

# 3) Verify
sudo nft -a list chain inet trustedge forward
sudo nft -a list chain inet trustedge input | tee /tmp/te-input-after.txt
diff -u /tmp/te-input-before.txt /tmp/te-input-after.txt   # must be empty
# Expect: te_q_fwd / limit rate over present; bare hard-drop gone; oifname "eth0" accept still present
sudo nft list set inet trustedge quarantine_mac               # still empty
ssh -o BatchMode=yes -o ConnectTimeout=5 pi@192.168.31.19 'echo MGMT_SSH_OK_AFTER'
```

**Do not** add `84:2a:fd:92:ae:91` to the set in this step.

## Controlled LIVE demo (separate approval — low volume only)

After migration verify + CapEff + activation + `ALLOWLIST_MACS=84:2a:fd:92:ae:91` + binding to `192.168.10.79`:

1. Record `nft -a list chain inet trustedge forward` counters baseline.  
2. Add **only** the demo MAC to `quarantine_mac` (executor or single `nft add element`).  
3. From the Windows host: ordinary low-rate pings/HTTP — confirm some pass.  
4. Brief modest burst (still not a flood) — confirm meter **drop counter increases**.  
5. Operator lift / `nft delete element … { 84:2a:fd:92:ae:91 }`.  
6. Confirm set empty and normal connectivity restored; SSH still up.

If any verify fails → execute rollback immediately.

## Exact rollback

```bash
sudo nft -a list chain inet trustedge forward
sudo nft delete rule inet trustedge forward handle <METER_HANDLE>
sudo nft insert rule inet trustedge forward position <LAN_ACCEPT_HANDLE> \
  iifname eth1 ether saddr @quarantine_mac counter drop \
  comment "quarantine hard drop restored"
sudo nft delete element inet trustedge quarantine_mac { 84:2a:fd:92:ae:91 } 2>/dev/null || true
ssh -o BatchMode=yes -o ConnectTimeout=5 pi@192.168.31.19 'echo MGMT_SSH_OK_AFTER_ROLLBACK'
```

**Never:** `nft flush ruleset`, flush table/set, or edit eth0 SSH accepts.

## Code helpers

```python
from physical_phase1.production_migration import (
    analyze_forward_chain,
    build_production_rate_limit_migration,
    render_privileged_runbook,
)
print(render_privileged_runbook(hard_drop_handle=28, lan_accept_handle=29))
```
