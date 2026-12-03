"""Production nft migration plan for TrustEdge quarantine rate-limiting.

Read-only analysis helpers. These functions never execute nft.

Observed Pi production layout (2026-12-03, table inet trustedge):

  chain forward (policy drop):
    … early ct / anti-spoof …
    handle 28: iifname eth1 ether saddr @quarantine_mac counter drop   ← HARD DROP
    handle 29: iifname eth1 oifname eth0 … accept                      ← LAN forward
    …

Critical ordering facts
-----------------------
1. A meter/rate rule placed *after* the hard-drop never runs for matching MACs —
   the hard-drop terminates the packet first.
2. A meter placed *before* the hard-drop is still ineffective if the hard-drop
   remains: under-rate packets miss ``limit rate over`` and then die on the
   hard-drop. Allowed traffic never reaches handle 29.
3. Therefore the hard-drop must be **replaced** (delete handle 28, insert meter
   drop-on-excess at the same logical position before the LAN accept rule).
4. ``input`` has no ``@quarantine_mac`` rule today — do not add one during the
   minimal migration (preserves DNS/DHCP to the Pi for observation).
5. Membership control remains ``nft add/delete element … quarantine_mac``;
   lift = delete element only (no flush).
"""
from __future__ import annotations

from typing import Any

from .rate_limit import rate_burst, rate_pps


HARD_DROP_COMMENT_MARKERS = (
    'quarantine physical endpoint',
    'persistent trustedge mac quarantine',
)
RATE_EXCESS_MARKERS = (
    'quarantine rate excess',
    'limit rate over',
)


def _rule_exprs(rule: dict[str, Any]) -> list[dict[str, Any]]:
    expr = rule.get('expr') or []
    return [e for e in expr if isinstance(e, dict)]


def _rule_has_quarantine_mac_match(expr: list[dict[str, Any]]) -> bool:
    for e in expr:
        m = e.get('match')
        if not isinstance(m, dict):
            continue
        right = m.get('right')
        if right == '@quarantine_mac':
            return True
        # JSON sometimes nests set name differently
        if isinstance(right, str) and 'quarantine_mac' in right:
            return True
    return False


def _rule_is_drop(expr: list[dict[str, Any]]) -> bool:
    return any('drop' in e for e in expr)


def _rule_has_meter_or_rate_over(expr: list[dict[str, Any]]) -> bool:
    blob = str(expr).lower()
    if 'limit rate over' in blob or 'rate over' in blob:
        return True
    for e in expr:
        if 'meter' in e:
            return True
    return False


def _iif_eth1(expr: list[dict[str, Any]]) -> bool:
    for e in expr:
        m = e.get('match')
        if not isinstance(m, dict):
            continue
        left = m.get('left')
        if isinstance(left, dict) and left.get('meta', {}).get('key') == 'iifname':
            if m.get('right') == 'eth1':
                return True
    return False


def analyze_forward_chain(nft_json: dict[str, Any]) -> dict[str, Any]:
    """Analyse production/lab forward(-physical) quarantine rule ordering."""
    rules: list[dict[str, Any]] = []
    chain_name = None
    for item in nft_json.get('nftables') or []:
        if not isinstance(item, dict):
            continue
        if 'chain' in item and isinstance(item['chain'], dict):
            name = item['chain'].get('name')
            if name in ('forward', 'forward_physical'):
                chain_name = name
        if 'rule' in item and isinstance(item['rule'], dict):
            rule = item['rule']
            ch = rule.get('chain')
            # Prefer rules that declare chain forward*; skip other chains.
            if ch and ch not in ('forward', 'forward_physical'):
                continue
            rules.append(rule)

    hard_drop: dict[str, Any] | None = None
    rate_excess: dict[str, Any] | None = None
    lan_accept_handle = None
    ordered_handles: list[int] = []

    for rule in rules:
        handle = rule.get('handle')
        expr = _rule_exprs(rule)
        if isinstance(handle, int):
            ordered_handles.append(handle)
        if not _iif_eth1(expr):
            # still detect LAN accept for positioning
            blob = str(expr)
            if 'oifname' in blob and 'accept' in blob and 'eth0' in blob:
                lan_accept_handle = handle
            continue
        if _rule_has_quarantine_mac_match(expr) and _rule_is_drop(expr):
            if _rule_has_meter_or_rate_over(expr):
                rate_excess = {
                    'handle': handle,
                    'kind': 'rate_excess_drop',
                }
            else:
                hard_drop = {
                    'handle': handle,
                    'kind': 'hard_drop',
                }
        blob = str(expr)
        if 'oifname' in blob and 'accept' in blob and lan_accept_handle is None:
            lan_accept_handle = handle

    hard_before_meter = False
    meter_unreachable = False
    hard_blocks_allowed = False
    if hard_drop and rate_excess:
        hh = hard_drop.get('handle')
        rh = rate_excess.get('handle')
        if isinstance(hh, int) and isinstance(rh, int):
            if hh < rh:
                meter_unreachable = True
                hard_before_meter = True
            elif rh < hh:
                # meter first, hard drop later → under-rate still dies
                hard_blocks_allowed = True
    elif hard_drop and not rate_excess:
        hard_blocks_allowed = True  # current production
        meter_unreachable = True  # any meter added after would be unreachable;
        # meter added before without removing hard-drop still blocks allowed

    return {
        'chain': chain_name or 'forward',
        'hard_drop': hard_drop,
        'rate_excess': rate_excess,
        'lan_accept_handle': lan_accept_handle,
        'ordered_handles': ordered_handles,
        'hard_drop_before_meter': hard_before_meter,
        'meter_unreachable_if_after_hard_drop': True if hard_drop else False,
        'hard_drop_blocks_under_rate_traffic': hard_blocks_allowed,
        'migration_required': bool(hard_drop) and rate_excess is None,
        'safe_to_add_meter_without_delete': False if hard_drop else True,
    }


def build_production_rate_limit_migration(
    *,
    hard_drop_handle: int,
    pps: int | None = None,
    burst: int | None = None,
) -> dict[str, Any]:
    """Exact reversible commands for production forward chain (not executed here)."""
    pps = int(pps if pps is not None else rate_pps())
    burst = int(burst if burst is not None else rate_burst())
    # Position: insert immediately before the rule that currently follows the
    # hard-drop (production: LAN accept handle 29). Using add rule without
    # index appends at end — unsafe. Use `insert rule ... position HANDLE`
    # where HANDLE is the hard-drop handle (insert before it), then delete
    # the hard-drop.
    insert_argv = [
        'nft', 'insert', 'rule', 'inet', 'trustedge', 'forward',
        'position', str(hard_drop_handle),
        'iifname', 'eth1',
        'ether', 'saddr', '@quarantine_mac',
        'meter', 'te_q_fwd', '{',
        'ether', 'saddr', 'limit', 'rate', 'over', f'{pps}/second',
        'burst', str(burst), 'packets',
        '}',
        'counter', 'drop',
        'comment', '"quarantine rate excess forward"',
    ]
    delete_hard_argv = [
        'nft', 'delete', 'rule', 'inet', 'trustedge', 'forward',
        'handle', str(hard_drop_handle),
    ]
    # Rollback: remove meter by comment/handle (operator must capture new handle),
    # restore hard-drop before LAN accept.
    restore_hard_argv_template = [
        'nft', 'insert', 'rule', 'inet', 'trustedge', 'forward',
        'position', '<LAN_ACCEPT_HANDLE>',
        'iifname', 'eth1',
        'ether', 'saddr', '@quarantine_mac',
        'counter', 'drop',
        'comment', '"quarantine hard drop restored"',
    ]
    return {
        'summary': (
            'Replace forward hard-drop with per-MAC meter drop-on-excess; '
            'under-rate packets fall through to existing LAN accept.'
        ),
        'pps': pps,
        'burst': burst,
        'steps_apply': [
            {
                'op': 'insert_meter_before_hard_drop',
                'argv': insert_argv,
                'note': 'Inserts meter rule immediately before hard-drop handle',
            },
            {
                'op': 'delete_hard_drop',
                'argv': delete_hard_argv,
                'note': f'Deletes hard-drop handle {hard_drop_handle} only — no flush',
            },
            {
                'op': 'verify',
                'commands': [
                    'nft -a list chain inet trustedge forward',
                    'nft list set inet trustedge quarantine_mac',
                ],
                'expect': [
                    'meter te_q_fwd / limit rate over present',
                    'no bare ether saddr @quarantine_mac counter drop without meter',
                    'eth0 SSH / input chain unchanged',
                    'quarantine_mac elements still empty until allowlisted LIVE apply',
                ],
            },
        ],
        'steps_rollback': [
            {
                'op': 'delete_meter_rule',
                'note': 'nft delete rule inet trustedge forward handle <NEW_METER_HANDLE>',
            },
            {
                'op': 'restore_hard_drop',
                'argv_template': restore_hard_argv_template,
                'note': 'Re-insert hard-drop before LAN accept; capture handles with nft -a',
            },
            {
                'op': 'ensure_set_empty_or_lift',
                'commands': [
                    'nft delete element inet trustedge quarantine_mac { 84:2a:fd:92:ae:91 }',
                ],
                'note': 'Keep demo MAC unrestricted after tests; never flush set/table',
            },
        ],
        'do_not': [
            'nft flush ruleset',
            'nft flush table inet trustedge',
            'nft flush set inet trustedge quarantine_mac',  # unless emergency clear of known-safe empty/demo-only
            'modify chain input SSH accepts on eth0',
            'add quarantine match on input chain in minimal migration',
            'enable LIVE or CapEff without operator review of this plan',
        ],
        'executor_notes': [
            'Membership apply/lift remains add/delete element on quarantine_mac.',
            'Kernel-verified enforced := MAC present in set after reconcile.',
            'Restriction mode rate_limit is only meaningful after this migration;',
            'before migration, set membership still means hard-drop.',
        ],
    }


def migration_status_from_analysis(analysis: dict[str, Any]) -> str:
    if analysis.get('rate_excess') and not analysis.get('hard_drop'):
        return 'rate_limit_active'
    if analysis.get('hard_drop') and analysis.get('rate_excess'):
        return 'conflict_hard_drop_and_meter'
    if analysis.get('hard_drop'):
        return 'hard_drop_present_migration_required'
    return 'no_quarantine_drop_rule'


DEMO_MAC = '84:2a:fd:92:ae:91'
DEMO_IP = '192.168.10.79'
MGMT_IP = '192.168.31.19'


def render_privileged_runbook(
    *,
    hard_drop_handle: int = 28,
    lan_accept_handle: int = 29,
    pps: int | None = None,
    burst: int | None = None,
) -> str:
    """Human-operated runbook. Does not execute nft. Handles must be re-checked live."""
    pps = int(pps if pps is not None else rate_pps())
    burst = int(burst if burst is not None else rate_burst())
    plan = build_production_rate_limit_migration(
        hard_drop_handle=hard_drop_handle, pps=pps, burst=burst)
    insert = ' '.join(plan['steps_apply'][0]['argv'])
    delete = ' '.join(plan['steps_apply'][1]['argv'])
    # Avoid nested f-string brace pitfalls — format explicitly.
    return '\n'.join([
        '# TrustEdge privileged migration runbook (REVIEW THEN RUN MANUALLY)',
        '# Re-resolve handles with: sudo nft -a list chain inet trustedge forward',
        f'# Do NOT run if quarantine_mac is non-empty or SSH to {MGMT_IP} fails.',
        '',
        'set -euo pipefail',
        f'HARD_DROP_HANDLE={hard_drop_handle}',
        f'LAN_ACCEPT_HANDLE={lan_accept_handle}',
        f'DEMO_MAC={DEMO_MAC}',
        f'PPS={pps}',
        f'BURST={burst}',
        '',
        '# --- Preflight (abort on failure) ---',
        'test ! -f /var/lib/trustedge/physical-enforcement.live',
        'sudo nft list set inet trustedge quarantine_mac | tee /tmp/te-set-before.txt',
        'if sudo nft -j list set inet trustedge quarantine_mac | python3 -c '
        '"import json,sys;d=json.load(sys.stdin);e=[];'
        '[e.extend((i.get(\"set\") or {}).get(\"elem\") or []) '
        'for i in (d.get(\"nftables\") or [])];'
        'raise SystemExit(1 if e else 0)"; then',
        '  echo "ABORT: quarantine_mac not empty — clear/lift before migration"; exit 2',
        'fi',
        f"ssh -o BatchMode=yes -o ConnectTimeout=5 pi@{MGMT_IP} 'echo MGMT_SSH_OK'",
        'sudo nft -a list chain inet trustedge input > /tmp/te-input-before.txt',
        'sudo nft -a list chain inet trustedge forward > /tmp/te-forward-before.txt',
        'sudo mkdir -p /var/backups',
        'sudo cp /tmp/te-forward-before.txt '
        '/var/backups/trustedge-forward-pre-rate-$(date +%Y%m%dT%H%M%SZ).nft',
        '',
        '# --- Confirm hard-drop handle ---',
        'grep -n "handle $HARD_DROP_HANDLE" /tmp/te-forward-before.txt',
        'grep "ether saddr @quarantine_mac" /tmp/te-forward-before.txt '
        '| grep -v meter | grep drop',
        '',
        '# --- Apply: insert meter BEFORE hard-drop ---',
        'sudo nft insert rule inet trustedge forward position "$HARD_DROP_HANDLE" \\',
        '  iifname eth1 ether saddr @quarantine_mac \\',
        '  meter te_q_fwd '
        '"{ ether saddr limit rate over ${PPS}/second burst ${BURST} packets }" \\',
        '  counter drop comment "quarantine rate excess forward"',
        '',
        'sudo nft -a list chain inet trustedge forward | tee /tmp/te-forward-mid.txt',
        '# Re-identify hard-drop (no meter); delete that handle only:',
        f'# Planned delete argv (verify handle first): {delete}',
        '# sudo nft delete rule inet trustedge forward handle <HARD_DROP_HANDLE_NOW>',
        '',
        'sudo nft -a list chain inet trustedge forward | tee /tmp/te-forward-after.txt',
        'sudo nft -a list chain inet trustedge input | tee /tmp/te-input-after.txt',
        'diff -u /tmp/te-input-before.txt /tmp/te-input-after.txt || {',
        '  echo "ABORT: input chain changed — restore from backup"; exit 3',
        '}',
        'grep -qE "te_q_fwd|limit rate over" /tmp/te-forward-after.txt',
        'grep -q "oifname \\"eth0\\"" /tmp/te-forward-after.txt',
        'sudo nft list set inet trustedge quarantine_mac',
        f"ssh -o BatchMode=yes -o ConnectTimeout=5 pi@{MGMT_IP} "
        f"'echo MGMT_SSH_OK_AFTER_MIGRATION'",
        '',
        '# --- LIVE demo only after separate approval; do not add MAC here ---',
        f'# ALLOWLIST={DEMO_MAC} BINDING={DEMO_MAC}={DEMO_IP}',
        '',
        '# --- Rollback sketch ---',
        '# sudo nft delete rule inet trustedge forward handle <METER_HANDLE>',
        '# sudo nft insert rule inet trustedge forward position "$LAN_ACCEPT_HANDLE" \\',
        '#   iifname eth1 ether saddr @quarantine_mac counter drop \\',
        '#   comment "quarantine hard drop restored"',
        '# sudo nft delete element inet trustedge quarantine_mac { '
        + DEMO_MAC + ' } || true',
        '',
        f'# Reference insert argv: {insert}',
        '',
    ])
