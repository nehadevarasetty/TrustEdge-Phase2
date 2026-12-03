# TrustEdge Physical Enforcement — Raspberry Pi Deployment Prep

**Default remains observation-only.** Live nft mutation is off until every gate
below is satisfied. This document prepares deployment; it does **not** authorize
enabling LIVE enforcement on the Pi.

## Target demo identity

| Field | Value |
|-------|-------|
| Windows laptop IP | `192.168.10.79` |
| Windows laptop MAC | `84:2a:fd:92:ae:91` |
| Capture / enforce iface | `eth1` only |
| Management IP | `192.168.31.19` (never quarantined) |
| Gateway | `192.168.10.1` |

## Safety gates (all required for LIVE)

1. `TRUSTEDGE_PHYSICAL_ENFORCEMENT_ARMED=1`
2. `TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE=1`
3. Activation file: `/var/lib/trustedge/physical-enforcement.live`
4. Allowlist: `TRUSTEDGE_PHYSICAL_ENFORCEMENT_ALLOWLIST_MACS=84:2a:fd:92:ae:91`
5. Binding: `TRUSTEDGE_PHYSICAL_ENFORCEMENT_MAC_IP_BINDINGS=84:2a:fd:92:ae:91=192.168.10.79`
6. Interface `eth1` present
7. nft table/set/chains verified (`inet trustedge` / `quarantine_mac`)
8. Unit tests + mocked executor tests PASS on deploy host tree
9. Operator-authorized lift path exercised in lab (Docker NET_ADMIN) or armed dry-run

If any gate fails, `reconcile_quarantine_set` refuses and never claims `enforced`.

## Minimum capabilities

Observation-only (current default service example): **no** `CAP_NET_ADMIN`.

Live enforcement (only after gates + operator approval):

```
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
# Prefer NoNewPrivileges=true; do not use unrestricted sudo.
```

Do **not** grant `CAP_SYS_ADMIN` or run the evaluator as root.

## Database compatibility

- Physical SQLite path (`TRUSTEDGE_PHYSICAL_DB`) is **not** wiped by deployment.
- Enforcement adds audit JSONL only (`TRUSTEDGE_PHYSICAL_ENFORCEMENT_AUDIT`).
- Model-version / sklearn pin checks are unchanged — do not bypass.

## Health checks (read-only)

```bash
# Evaluator process + state
systemctl is-active trustedge-phase1-evaluator
python3 -c "import json;print(json.load(open('/var/lib/trustedge/physical-phase1-state.json')).get('enforcement_mode'))"

# nft structure (read-only list — does not mutate)
nft -j list table inet trustedge 2>/dev/null | head -c 200 || echo 'table absent (ok while LIVE=0)'

# Activation must be ABSENT until operator enables LIVE
test ! -f /var/lib/trustedge/physical-enforcement.live && echo 'activation absent (safe default)'
```

## Exact deployment commands (code sync only — LIVE stays 0)

```bash
# On operator workstation — sync tree (adjust paths)
rsync -az --delete \
  --exclude '.venv' --exclude '__pycache__' --exclude '.git' \
  --exclude '*.sqlite' --exclude 'artifacts/' \
  /Users/nihaarikapv/cursor/trustedge-phase2-integration/ \
  trustedge@192.168.31.19:/opt/trustedge-phase1-integration/

# On Pi — validate import (no restart required if already observation-only)
sudo -u trustedge /opt/trustedge/.venv/bin/python -c \
  'from physical_phase1.enforcement import enforcement_mode; print(enforcement_mode())'
# Expect: disabled

# Optional: restart evaluator ONLY if code path requires it (observation mode)
# sudo systemctl restart trustedge-phase1-evaluator
```

**Do not** create the activation file or set `LIVE=1` during routine deploy.

## Exact LIVE enable sequence (operator-gated — manual)

```bash
# 1. Confirm allowlist + bindings in /etc/trustedge/phase1-export.env
# 2. Install service drop-in with CAP_NET_ADMIN (see trustedge-phase1-evaluator-enforcement.service.example)
# 3. Ensure eth1 exists; ensure management SSH on eth0/wlan still works
# 4. Create activation ONLY after viva/demo go-ahead:
sudo install -d -o trustedge -g trustedge /var/lib/trustedge
echo "approved $(date -Is)" | sudo tee /var/lib/trustedge/physical-enforcement.live
sudo chown trustedge:trustedge /var/lib/trustedge/physical-enforcement.live
# 5. Set LIVE=1 ARMED=1 in env file, then restart evaluator once
sudo systemctl restart trustedge-phase1-evaluator
# 6. Verify mode=live and structure
nft list set inet trustedge quarantine_mac
```

## Exact rollback commands

```bash
# A. Immediate logical+kernel rollback for demo MAC
sudo nft delete element inet trustedge quarantine_mac { 84:2a:fd:92:ae:91 }

# B. Disable live enforcement (preferred)
sudo rm -f /var/lib/trustedge/physical-enforcement.live
# In env: TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE=0 (and/or ARMED=0)
sudo systemctl restart trustedge-phase1-evaluator

# C. Clear only the TrustEdge set (never flush unrelated tables)
sudo nft flush set inet trustedge quarantine_mac

# D. Dashboard: Lift quarantine on 192.168.10.79 (sets CAUTIOUS + reconcile remove)
```

## Demo workflow (physical — not Soft-Anomaly Demo)

1. Open `http://192.168.31.19:5001/phase1` → Physical Device Observation.
2. Confirm Windows `192.168.10.79` / `84:2a:fd:92:ae:91` is observed.
3. Generate controlled low-volume traffic from the Windows host (no floods).
4. Wait for physical pipeline detection / hard `VOLUME_ANOMALY` → logical `QUARANTINE`.
5. With LIVE gates on, confirm drawer shows **kernel verified** enforcement (not Soft Demo).
6. Lift via dashboard → CAUTIOUS; confirm MAC removed from `quarantine_mac`.
7. Verify Windows connectivity restored; show audit JSONL + lift history.

## Absolute do-nots

- Do not flush host nftables unrelated to `inet trustedge`.
- Do not quarantine management / gateway MACs.
- Do not claim enforcement success without `nft list set` verification.
- Do not use Soft-Anomaly Demo as evidence of physical network isolation.
