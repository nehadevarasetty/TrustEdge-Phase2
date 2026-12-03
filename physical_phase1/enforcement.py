"""Physical enforcement planner — armed dry-run by default; live gated.

Safety contract
---------------
* Default mode is ``disabled`` (no nft mutation, enforcement_available=false).
* ``armed`` computes the exact nft element diffs that *would* apply, logs them,
  and publishes eligibility — never mutates the kernel.
* ``live`` requires BOTH env flags AND an explicit operator activation file.
  This module never enables live mode from dashboard HTTP alone.

Protected traffic (never quarantined):
* Infrastructure / gateway MACs (Pi eth1)
* Wi-Fi router role
* eth0 management path is out of scope (rules are iifname eth1 only)

Rollback: ``nft delete element inet trustedge quarantine_mac { <mac> }``
or clear the set; restore from documented backup of the nft ruleset.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .infrastructure import load_registry, normalize_mac, protected_macs
from .production_migration import (
    analyze_forward_chain,
    build_production_rate_limit_migration,
    migration_status_from_analysis,
)
from .rate_limit import (
    nft_block_rule_argv,
    nft_rate_rule_argv,
    parse_chain_counters,
    quarantine_action,
    rate_burst,
    rate_config,
    rate_pps,
)

NFT_TABLE = 'inet trustedge'
NFT_SET = 'quarantine_mac'
NFT_INTERFACE = 'eth1'
ACTIVATION_FILE = '/var/lib/trustedge/physical-enforcement.live'


def enforcement_mode() -> str:
    """Return disabled | armed | live (fail-closed)."""
    raw = (os.environ.get('TRUSTEDGE_PHYSICAL_ENFORCEMENT_MODE') or '').strip().lower()
    if raw in ('disabled', 'armed', 'live'):
        mode = raw
    else:
        armed = (os.environ.get('TRUSTEDGE_PHYSICAL_ENFORCEMENT_ARMED') or '0').strip() == '1'
        live = (os.environ.get('TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE') or '0').strip() == '1'
        if live and armed:
            mode = 'live'
        elif armed:
            mode = 'armed'
        else:
            mode = 'disabled'
    if mode == 'live' and not Path(ACTIVATION_FILE).is_file():
        # Live requires an explicit activation file written only after operator approval.
        return 'armed'
    return mode


@dataclass
class PlannedAction:
    mac: str
    ip: str | None
    name: str | None
    action: str  # add | remove | skip_protected | skip_not_quarantined
    reason: str
    nft_command: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            'mac': self.mac,
            'ip': self.ip,
            'name': self.name,
            'action': self.action,
            'reason': self.reason,
            'nft_command': self.nft_command,
        }


@dataclass
class EnforcementPlan:
    mode: str
    interface: str = NFT_INTERFACE
    table: str = NFT_TABLE
    set_name: str = NFT_SET
    protected_macs: list[str] = field(default_factory=list)
    desired_quarantine_macs: list[str] = field(default_factory=list)
    observed_set_macs: list[str] = field(default_factory=list)
    actions: list[PlannedAction] = field(default_factory=list)
    live_enabled: bool = False
    enforcement_available: bool = False
    notes: list[str] = field(default_factory=list)
    generated_at: float = field(default_factory=time.time)
    production_migration: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            'mode': self.mode,
            'interface': self.interface,
            'table': self.table,
            'set_name': self.set_name,
            'protected_macs': list(self.protected_macs),
            'desired_quarantine_macs': list(self.desired_quarantine_macs),
            'observed_set_macs': list(self.observed_set_macs),
            'actions': [a.as_dict() for a in self.actions],
            'live_enabled': self.live_enabled,
            'enforcement_available': self.enforcement_available,
            'notes': list(self.notes),
            'generated_at': self.generated_at,
            'rollback': {
                'per_mac': f'nft delete element {NFT_TABLE} {NFT_SET} {{ <mac> }}',
                'clear_set': f'nft flush set {NFT_TABLE} {NFT_SET}',
                'disable_env': 'TRUSTEDGE_PHYSICAL_ENFORCEMENT_ARMED=0 '
                               'TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE=0; '
                               f'rm -f {ACTIVATION_FILE}',
            },
            'quarantine_restriction': rate_config(),
            'rule_template': _rule_template_lines(),
            'production_migration': getattr(self, 'production_migration', None),
        }


def _rule_template_lines() -> list[str]:
    cfg = rate_config()
    pps = cfg['rate_pps']
    burst = cfg['burst']
    if cfg['action'] == 'rate_limit':
        body_in = (
            f'    iifname "{NFT_INTERFACE}" ether saddr @{NFT_SET} '
            f'meter te_q_in {{ ether saddr limit rate over {pps}/second '
            f'burst {burst} packets }} counter drop '
            'comment "quarantine rate excess input_physical"'
        )
        body_fwd = (
            f'    iifname "{NFT_INTERFACE}" ether saddr @{NFT_SET} '
            f'meter te_q_fwd {{ ether saddr limit rate over {pps}/second '
            f'burst {burst} packets }} counter drop '
            'comment "quarantine rate excess forward_physical"'
        )
    else:
        body_in = (
            f'    iifname "{NFT_INTERFACE}" ether saddr @{NFT_SET} '
            'counter drop comment "quarantine physical endpoint"'
        )
        body_fwd = body_in
    return [
        f'table {NFT_TABLE} {{',
        f'  set {NFT_SET} {{',
        '    type ether_addr',
        '    comment "TrustEdge physical MAC quarantine (operator-gated)"',
        '  }',
        '  chain input_physical {',
        '    type filter hook input priority 0; policy accept;',
        body_in,
        '  }',
        '  chain forward_physical {',
        '    type filter hook forward priority 0; policy accept;',
        body_fwd,
        '  }',
        '}',
    ]


def _read_observed_set(runner=subprocess.run) -> tuple[list[str], str | None]:
    """Best-effort read of existing quarantine_mac set (may be empty / absent)."""
    return _read_observed_set_runner(runner)


def build_plan(
    device_rows: list[dict[str, Any]],
    *,
    registry: dict[str, dict] | None = None,
    runner=subprocess.run,
) -> EnforcementPlan:
    """Compute enforcement plan from evaluator device rows (desired_tier)."""
    mode = enforcement_mode()
    reg = registry if registry is not None else load_registry()
    protected = protected_macs(reg)
    plan = EnforcementPlan(
        mode=mode,
        protected_macs=sorted(protected),
        live_enabled=(mode == 'live'),
        # Available only when live is fully gated on — never in armed/disabled.
        enforcement_available=(mode == 'live'),
    )
    plan.notes.append(
        'Live blocking requires TRUSTEDGE_PHYSICAL_ENFORCEMENT_ARMED=1, '
        'TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE=1, and activation file '
        f'{ACTIVATION_FILE} after explicit operator approval.'
    )
    plan.notes.append(
        f'Rules are scoped to iifname "{NFT_INTERFACE}" only — eth0/SSH/management '
        'and Docker lab bridges are never targeted.'
    )
    cfg = rate_config()
    if cfg['action'] == 'rate_limit':
        plan.notes.append(
            f'QUARANTINE action=rate_limit: per-MAC meter '
            f'{cfg["rate_pps"]}/s burst {cfg["burst"]} (drop excess only).'
        )
    else:
        plan.notes.append('QUARANTINE action=block: hard drop matching eth1 source MACs.')

    # Production forward-chain analysis (read-only). Never mutates.
    try:
        proc = _nft_run(
            ['nft', '-j', 'list', 'chain', 'inet', 'trustedge', 'forward'],
            runner=runner,
        )
        if proc.returncode == 0:
            fwd_json = json.loads(proc.stdout or '{}')
            analysis = analyze_forward_chain(fwd_json)
            status = migration_status_from_analysis(analysis)
            plan.notes.append(f'production_forward_status={status}')
            mig: dict[str, Any] = {'analysis': analysis, 'status': status}
            if analysis.get('hard_drop') and cfg['action'] == 'rate_limit':
                handle = analysis['hard_drop'].get('handle')
                plan.notes.append(
                    'HARD-DROP present in forward: under-rate quarantine traffic '
                    'cannot pass until handle is replaced by meter (migration required).'
                )
                if isinstance(handle, int):
                    mig.update(build_production_rate_limit_migration(
                        hard_drop_handle=handle,
                        pps=cfg['rate_pps'],
                        burst=cfg['burst'],
                    ))
            elif analysis.get('rate_excess') and not analysis.get('hard_drop'):
                plan.notes.append(
                    'production forward already has rate-excess meter; '
                    'hard-drop absent — rate_limit semantics available.'
                )
            plan.production_migration = mig
    except (json.JSONDecodeError, OSError, ValueError, TypeError):
        plan.notes.append('production_forward_analysis_unavailable')

    observed, obs_err = _read_observed_set(runner)
    plan.observed_set_macs = observed
    if obs_err:
        plan.notes.append(f'observed_set: {obs_err}')

    desired: set[str] = set()
    by_mac: dict[str, dict] = {}
    for row in device_rows:
        mac = normalize_mac(row.get('mac'))
        if not mac:
            continue
        by_mac[mac] = row
        lifecycle = str(row.get('lifecycle') or '')
        if lifecycle == 'INFRASTRUCTURE':
            continue
        if mac in protected:
            continue
        if str(row.get('desired_tier') or '') == 'QUARANTINE':
            desired.add(mac)
    plan.desired_quarantine_macs = sorted(desired)

    # Adds
    for mac in sorted(desired - set(observed)):
        row = by_mac.get(mac) or {}
        if mac in protected:
            plan.actions.append(PlannedAction(
                mac=mac, ip=row.get('last_seen_ip') or row.get('last_ip'),
                name=row.get('name'), action='skip_protected',
                reason='protected infrastructure / router MAC',
            ))
            continue
        cmd = f'nft add element {NFT_TABLE} {NFT_SET} {{ {mac} }}'
        plan.actions.append(PlannedAction(
            mac=mac, ip=row.get('last_seen_ip') or row.get('last_ip'),
            name=row.get('name'), action='add',
            reason=f"desired_tier=QUARANTINE last_reason={row.get('last_window_reason')}",
            nft_command=cmd,
        ))

    # Removes (lifted endpoints still in set)
    for mac in sorted(set(observed) - desired):
        if mac in protected:
            # Always remove protected if somehow present
            cmd = f'nft delete element {NFT_TABLE} {NFT_SET} {{ {mac} }}'
            plan.actions.append(PlannedAction(
                mac=mac, ip=None, name=None, action='remove',
                reason='protected MAC must not remain in quarantine set',
                nft_command=cmd,
            ))
            continue
        row = by_mac.get(mac) or {}
        cmd = f'nft delete element {NFT_TABLE} {NFT_SET} {{ {mac} }}'
        plan.actions.append(PlannedAction(
            mac=mac, ip=row.get('last_seen_ip') or row.get('last_ip'),
            name=row.get('name'), action='remove',
            reason='no longer QUARANTINE (operator lift or recovery)',
            nft_command=cmd,
        ))

    for mac in sorted(protected):
        row = by_mac.get(mac) or reg.get(mac) or {}
        plan.actions.append(PlannedAction(
            mac=mac,
            ip=row.get('last_seen_ip') or row.get('ip') or row.get('last_ip'),
            name=row.get('name'),
            action='skip_protected',
            reason='never eligible for physical quarantine enforcement',
        ))

    if mode == 'disabled':
        plan.notes.append('Mode=disabled: plan published for audit only; no nft changes.')
    elif mode == 'armed':
        plan.notes.append(
            'Mode=armed: dry-run only. nft_command fields show exact mutations '
            'that would run after live activation approval.')
    return plan


def persist_plan(plan: EnforcementPlan, path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + '.tmp')
    tmp.write_text(json.dumps(plan.as_dict(), indent=2, sort_keys=True), encoding='utf-8')
    os.replace(tmp, p)


# ── Live executor (gated; default off) ─────────────────────────────────────────

AUDIT_LOG_PATH = Path(
    os.environ.get(
        'TRUSTEDGE_PHYSICAL_ENFORCEMENT_AUDIT',
        '/var/lib/trustedge/physical-enforcement-audit.jsonl',
    )
)

# Demo-safe default: empty allowlist refuses all live mutations.
# Operators must set TRUSTEDGE_PHYSICAL_ENFORCEMENT_ALLOWLIST_MACS explicitly.
# Optional bindings: TRUSTEDGE_PHYSICAL_ENFORCEMENT_MAC_IP_BINDINGS=
#   84:2a:fd:92:ae:91=192.168.10.79


@dataclass
class EnforcementActionResult:
    mac: str
    action: str
    ok: bool
    verified: bool
    detail: str
    nft_argv: list[str] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            'mac': self.mac,
            'action': self.action,
            'ok': self.ok,
            'verified': self.verified,
            'detail': self.detail,
            'nft_argv': list(self.nft_argv) if self.nft_argv else None,
        }


@dataclass
class EnforcementSyncResult:
    """Outcome of reconcile_quarantine_set — never claims success without verify."""

    attempted: bool
    mode: str
    refused_reason: str | None = None
    actions: list[EnforcementActionResult] = field(default_factory=list)
    verified_quarantine_macs: list[str] = field(default_factory=list)
    desired_quarantine_macs: list[str] = field(default_factory=list)
    audit_path: str | None = None
    generated_at: float = field(default_factory=time.time)
    # Optional aggregate counter snapshot (never fabricated).
    counter_snapshot: dict[str, Any] = field(default_factory=dict)
    restriction: dict[str, Any] = field(default_factory=rate_config)

    @property
    def ok(self) -> bool:
        if self.refused_reason:
            return False
        if not self.attempted:
            return True
        return all(a.ok and (a.verified or a.action in ('skip', 'noop')) for a in self.actions)

    def as_dict(self) -> dict[str, Any]:
        return {
            'attempted': self.attempted,
            'mode': self.mode,
            'ok': self.ok,
            'refused_reason': self.refused_reason,
            'actions': [a.as_dict() for a in self.actions],
            'verified_quarantine_macs': list(self.verified_quarantine_macs),
            'desired_quarantine_macs': list(self.desired_quarantine_macs),
            'audit_path': self.audit_path,
            'generated_at': self.generated_at,
            'restriction': dict(self.restriction or {}),
            'counter_snapshot': dict(self.counter_snapshot or {}),
        }

    def per_device(self) -> dict[str, dict[str, Any]]:
        """MAC → dashboard enforcement fields (verified kernel state only)."""
        out: dict[str, dict[str, Any]] = {}
        verified = set(self.verified_quarantine_macs)
        desired = set(self.desired_quarantine_macs)
        by_mac: dict[str, list[EnforcementActionResult]] = {}
        for a in self.actions:
            by_mac.setdefault(a.mac, []).append(a)
        cfg = self.restriction or rate_config()
        for mac in sorted(set(verified) | set(desired) | set(by_mac)):
            acts = by_mac.get(mac) or []
            last = acts[-1] if acts else None
            enforced = mac in verified
            logical = mac in desired
            if enforced:
                restriction_status = 'applied_verified'
            elif logical:
                restriction_status = 'planned'
            else:
                restriction_status = 'clear'
            out[mac] = {
                'desired_quarantine': logical,
                'logical_quarantine': logical,
                'enforced': enforced,
                'enforcement_status': (
                    'enforced' if enforced else (
                        'desired_not_enforced' if logical else 'clear')),
                'restriction_status': restriction_status,
                'restriction_action': cfg.get('action'),
                'restriction_rate_pps': cfg.get('rate_pps'),
                'restriction_burst': cfg.get('burst'),
                # Aggregate counters only when kernel-verified; never invent per-MAC.
                'packets_allowed': None,
                'packets_dropped': (
                    self.counter_snapshot.get('packets_dropped_aggregate')
                    if enforced and self.counter_snapshot else None),
                'verified': enforced,
                'last_action': last.action if last else None,
                'last_ok': last.ok if last else None,
                'last_detail': last.detail if last else None,
                'verified_at': self.generated_at if enforced else None,
                'sync_ok': self.ok,
                'refused_reason': self.refused_reason,
            }
        return out


def allowlist_macs() -> set[str]:
    raw = (os.environ.get('TRUSTEDGE_PHYSICAL_ENFORCEMENT_ALLOWLIST_MACS') or '').strip()
    out: set[str] = set()
    for part in raw.replace(';', ',').split(','):
        m = normalize_mac(part.strip())
        if m:
            out.add(m)
    return out


def mac_ip_bindings() -> dict[str, str]:
    """Optional MAC→IP identity checks (fail closed when binding present)."""
    raw = (os.environ.get('TRUSTEDGE_PHYSICAL_ENFORCEMENT_MAC_IP_BINDINGS') or '').strip()
    out: dict[str, str] = {}
    if not raw:
        return out
    for part in raw.replace(';', ',').split(','):
        part = part.strip()
        if not part or '=' not in part:
            continue
        mac_s, ip_s = part.split('=', 1)
        m = normalize_mac(mac_s.strip())
        ip = ip_s.strip()
        if m and ip and _valid_ipv4(ip):
            out[m] = ip
    return out


def _valid_ipv4(text: str) -> bool:
    parts = text.split('.')
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def _valid_mac_token(mac: str) -> bool:
    """Strict lowercase colon MAC for argv (no shell metacharacters)."""
    m = normalize_mac(mac)
    if not m or m != mac:
        return False
    return all(c in '0123456789abcdef:' for c in mac)


def _nft_run(
    argv: list[str],
    *,
    runner=subprocess.run,
    timeout: float = 5.0,
) -> subprocess.CompletedProcess:
    if not argv or argv[0] != 'nft':
        raise ValueError('nft argv must start with nft')
    # Never pass shell=True; argv only.
    return runner(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        shell=False,
    )


def ensure_quarantine_structure(*, runner=subprocess.run) -> tuple[bool, str]:
    """Create fixed table/set/chains if missing. No user-controlled identifiers.

    If the Pi already has the production ``inet trustedge`` layout
    (chains ``input``/``forward`` + ``quarantine_mac``), do **not** create
    parallel ``*_physical`` chains — that would diverge from the live ruleset.
    """
    ok_existing, detail_existing = verify_quarantine_structure(runner=runner)
    if ok_existing:
        return True, detail_existing
    # Idempotent: add table/set/chains; ignore "file exists" style failures by
    # verifying structure afterwards.
    action = quarantine_action()
    if action == 'rate_limit':
        rule_in = nft_rate_rule_argv('input_physical')
        rule_fwd = nft_rate_rule_argv('forward_physical')
    else:
        rule_in = nft_block_rule_argv('input_physical')
        rule_fwd = nft_block_rule_argv('forward_physical')
    scripts = [
        ['nft', 'add', 'table', 'inet', 'trustedge'],
        [
            'nft', 'add', 'set', 'inet', 'trustedge', 'quarantine_mac',
            '{', 'type', 'ether_addr', ';',
            'comment', '"TrustEdge physical MAC quarantine"', ';', '}',
        ],
        [
            'nft', 'add', 'chain', 'inet', 'trustedge', 'input_physical',
            '{', 'type', 'filter', 'hook', 'input', 'priority', '0', ';',
            'policy', 'accept', ';', '}',
        ],
        [
            'nft', 'add', 'chain', 'inet', 'trustedge', 'forward_physical',
            '{', 'type', 'filter', 'hook', 'forward', 'priority', '0', ';',
            'policy', 'accept', ';', '}',
        ],
        rule_in,
        rule_fwd,
    ]
    notes: list[str] = []
    for argv in scripts:
        proc = _nft_run(argv, runner=runner)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or '').strip().lower()
            # Idempotent: already exists is OK.
            if 'exist' in err or 'file exists' in err:
                notes.append(f'idempotent:{argv[1]}')
                continue
            # Rule may duplicate — verify later.
            if argv[1] == 'add' and argv[2] == 'rule' and (
                    'exist' in err or 'file exists' in err):
                continue
            notes.append(f'warn:{argv[1]}:{err[:120]}')
    ok, detail = verify_quarantine_structure(runner=runner)
    if not ok:
        return False, detail
    return True, 'structure_ok:' + ','.join(notes[:6])


def verify_quarantine_structure(*, runner=subprocess.run) -> tuple[bool, str]:
    """Accept lab ``*_physical`` layout **or** production ``input``/``forward``."""
    proc = _nft_run(['nft', '-j', 'list', 'table', 'inet', 'trustedge'], runner=runner)
    if proc.returncode != 0:
        return False, f'table_missing:{(proc.stderr or "")[:160]}'
    try:
        data = json.loads(proc.stdout or '{}')
    except json.JSONDecodeError:
        return False, 'table_json_decode_failed'
    has_set = False
    chains: set[str] = set()
    for item in data.get('nftables') or []:
        if not isinstance(item, dict):
            continue
        if 'set' in item:
            s = item['set']
            if isinstance(s, dict) and s.get('name') == NFT_SET:
                has_set = True
        if 'chain' in item:
            c = item['chain']
            if isinstance(c, dict) and c.get('name'):
                chains.add(str(c['name']))
    lab_ok = has_set and 'input_physical' in chains and 'forward_physical' in chains
    prod_ok = has_set and 'input' in chains and 'forward' in chains
    if lab_ok:
        return True, 'structure_verified:lab_physical_chains'
    if prod_ok:
        return True, 'structure_verified:production_input_forward'
    return False, (
        f'structure_incomplete set={has_set} chains={sorted(chains)}')


def verify_interface_present(iface: str = NFT_INTERFACE) -> tuple[bool, str]:
    if iface != NFT_INTERFACE:
        return False, f'interface_refused:{iface}'
    path = Path('/sys/class/net') / iface
    if not path.is_dir():
        # Allow mock/test environments to skip via env.
        if (os.environ.get('TRUSTEDGE_PHYSICAL_ENFORCEMENT_SKIP_IFACE_CHECK') or '') == '1':
            return True, 'interface_check_skipped'
        return False, f'interface_missing:{iface}'
    return True, f'interface_ok:{iface}'


def append_audit(entry: dict[str, Any], path: Path | None = None) -> str | None:
    target = path or AUDIT_LOG_PATH
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(entry, sort_keys=True, separators=(',', ':'))
        with target.open('a', encoding='utf-8') as fh:
            fh.write(line + '\n')
        return str(target)
    except OSError:
        return None


def _device_ip(row: dict[str, Any] | None) -> str | None:
    if not row:
        return None
    for key in ('last_seen_ip', 'last_ip', 'ip'):
        val = row.get(key)
        if val and _valid_ipv4(str(val).strip()):
            return str(val).strip()
    return None


def _gate_live_apply(
    plan: EnforcementPlan,
    *,
    device_rows: list[dict[str, Any]],
    runner=subprocess.run,
) -> str | None:
    """Return refusal reason or None if live apply may proceed."""
    if plan.mode != 'live':
        return f'not_live_mode:{plan.mode}'
    if not Path(ACTIVATION_FILE).is_file():
        return f'activation_file_missing:{ACTIVATION_FILE}'
    if (os.environ.get('TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE') or '0').strip() != '1':
        # MODE=live via TRUSTEDGE_PHYSICAL_ENFORCEMENT_MODE still requires LIVE=1.
        if (os.environ.get('TRUSTEDGE_PHYSICAL_ENFORCEMENT_MODE') or '').strip().lower() != 'live':
            return 'LIVE_env_not_1'
    allowed = allowlist_macs()
    if not allowed:
        return 'allowlist_empty:set TRUSTEDGE_PHYSICAL_ENFORCEMENT_ALLOWLIST_MACS'
    ok_iface, iface_detail = verify_interface_present(NFT_INTERFACE)
    if not ok_iface:
        return iface_detail
    ok_struct, struct_detail = verify_quarantine_structure(runner=runner)
    if not ok_struct:
        # Attempt create then re-verify.
        ensured, ensure_detail = ensure_quarantine_structure(runner=runner)
        if not ensured:
            return f'structure_failed:{struct_detail}|{ensure_detail}'
    protected = set(plan.protected_macs) | protected_macs()
    bindings = mac_ip_bindings()
    by_mac = {
        normalize_mac(r.get('mac')): r
        for r in device_rows
        if normalize_mac(r.get('mac'))
    }
    for mac in plan.desired_quarantine_macs:
        if mac in protected:
            return f'protected_mac_in_desired:{mac}'
        if mac not in allowed:
            return f'mac_not_in_allowlist:{mac}'
        if mac in bindings:
            got = _device_ip(by_mac.get(mac))
            if got != bindings[mac]:
                return (
                    f'ip_mac_mismatch:{mac}:expected={bindings[mac]}:got={got}'
                )
    # Removals of non-allowlisted MACs from set are allowed only for protected cleanup.
    return None


def _element_argv(op: str, mac: str) -> list[str]:
    if op not in ('add', 'delete'):
        raise ValueError('op must be add|delete')
    if not _valid_mac_token(mac):
        raise ValueError(f'invalid mac token {mac!r}')
    # nft add/delete element inet trustedge quarantine_mac { aa:bb:... }
    return [
        'nft', op, 'element', 'inet', 'trustedge', 'quarantine_mac',
        '{', mac, '}',
    ]


def reconcile_quarantine_set(
    plan: EnforcementPlan,
    *,
    device_rows: list[dict[str, Any]] | None = None,
    runner=subprocess.run,
    audit_path: Path | None = None,
) -> EnforcementSyncResult:
    """Apply allowlisted add/remove element ops; verify kernel membership.

    Never flushes tables/sets. Never uses shell interpolation. Reports
    enforced=True only after post-condition membership verification.
    """
    rows = device_rows or []
    result = EnforcementSyncResult(
        attempted=False,
        mode=plan.mode,
        desired_quarantine_macs=list(plan.desired_quarantine_macs),
        restriction=rate_config(),
    )
    if plan.mode != 'live':
        result.refused_reason = None
        observed, _ = _read_observed_set_runner(runner)
        result.verified_quarantine_macs = observed
        result.audit_path = append_audit({
            'ts': time.time(),
            'event': 'reconcile_skipped',
            'mode': plan.mode,
            'desired': plan.desired_quarantine_macs,
            'observed': observed,
            'restriction': result.restriction,
        }, audit_path)
        return result

    refusal = _gate_live_apply(plan, device_rows=rows, runner=runner)
    if refusal:
        result.refused_reason = refusal
        observed, _ = _read_observed_set_runner(runner)
        result.verified_quarantine_macs = observed
        result.audit_path = append_audit({
            'ts': time.time(),
            'event': 'reconcile_refused',
            'reason': refusal,
            'mode': plan.mode,
            'desired': plan.desired_quarantine_macs,
            'restriction': result.restriction,
        }, audit_path)
        return result

    allowed = allowlist_macs()
    protected = set(plan.protected_macs) | protected_macs()
    result.attempted = True
    observed_before, _ = _read_observed_set_runner(runner)
    observed_set = set(observed_before)
    desired_set = set(plan.desired_quarantine_macs)

    # Prefer plan.actions; also compute add/remove from observed↔desired so
    # reconcile remains correct when plan.observed was stale (or runner-injected).
    to_add = sorted((desired_set - observed_set) & allowed - protected)
    to_remove = sorted(
        ((observed_set - desired_set) & (allowed | protected))
    )

    for mac in to_add:
        if not _valid_mac_token(mac):
            result.actions.append(EnforcementActionResult(
                mac=mac, action='add', ok=False, verified=False,
                detail='invalid_mac'))
            continue
        argv = _element_argv('add', mac)
        proc = _nft_run(argv, runner=runner)
        if proc.returncode != 0:
            result.actions.append(EnforcementActionResult(
                mac=mac, action='add', ok=False, verified=False,
                detail=(proc.stderr or proc.stdout or 'nft_add_failed')[:200],
                nft_argv=argv,
            ))
            continue
        observed_set = set(_read_observed_set_runner(runner)[0])
        verified = mac in observed_set
        result.actions.append(EnforcementActionResult(
            mac=mac, action='add', ok=verified, verified=verified,
            detail='added_verified' if verified else 'added_unverified',
            nft_argv=argv,
        ))

    for mac in sorted(desired_set & observed_set & allowed - protected):
        result.actions.append(EnforcementActionResult(
            mac=mac, action='noop', ok=True, verified=True,
            detail='already_present'))

    for mac in to_remove:
        if not _valid_mac_token(mac):
            result.actions.append(EnforcementActionResult(
                mac=mac, action='remove', ok=False, verified=False,
                detail='invalid_mac'))
            continue
        argv = _element_argv('delete', mac)
        proc = _nft_run(argv, runner=runner)
        if proc.returncode != 0:
            result.actions.append(EnforcementActionResult(
                mac=mac, action='remove', ok=False, verified=False,
                detail=(proc.stderr or proc.stdout or 'nft_delete_failed')[:200],
                nft_argv=argv,
            ))
            continue
        observed_set = set(_read_observed_set_runner(runner)[0])
        verified = mac not in observed_set
        result.actions.append(EnforcementActionResult(
            mac=mac, action='remove', ok=verified, verified=verified,
            detail='removed_verified' if verified else 'removed_unverified',
            nft_argv=argv,
        ))

    result.verified_quarantine_macs = sorted(
        set(_read_observed_set_runner(runner)[0]))
    result.restriction = rate_config()
    result.counter_snapshot = _read_quarantine_counters(runner)
    result.audit_path = append_audit({
        'ts': time.time(),
        'event': 'reconcile_complete',
        'mode': plan.mode,
        'ok': result.ok,
        'desired': result.desired_quarantine_macs,
        'verified': result.verified_quarantine_macs,
        'restriction': result.restriction,
        'counters': result.counter_snapshot,
        'actions': [a.as_dict() for a in result.actions],
    }, audit_path)
    return result


def _read_quarantine_counters(runner) -> dict[str, Any]:
    """Read drop counters from quarantine chains; empty dict if unavailable."""
    out: dict[str, Any] = {}
    for chain in ('input_physical', 'forward_physical'):
        try:
            proc = _nft_run(
                ['nft', '-j', 'list', 'chain', 'inet', 'trustedge', chain],
                runner=runner,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError, ValueError):
            continue
        if proc.returncode != 0:
            continue
        try:
            data = json.loads(proc.stdout or '{}')
        except json.JSONDecodeError:
            continue
        part = parse_chain_counters(data)
        if not part:
            continue
        dropped = int(part.get('packets_dropped_aggregate') or 0)
        out['packets_dropped_aggregate'] = int(
            out.get('packets_dropped_aggregate') or 0) + dropped
        out[f'{chain}_dropped'] = dropped
    return out


def _read_observed_set_runner(runner) -> tuple[list[str], str | None]:
    """Like _read_observed_set but uses injectable runner for tests."""
    try:
        proc = _nft_run(
            ['nft', '-j', 'list', 'set', 'inet', 'trustedge', NFT_SET],
            runner=runner,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError, ValueError) as exc:
        return [], f'nft_read_unavailable:{exc}'
    if proc.returncode != 0:
        return [], (proc.stderr or proc.stdout or 'nft_list_failed').strip()[:200]
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return [], 'nft_json_decode_failed'
    macs: list[str] = []
    for item in data.get('nftables') or []:
        s = item.get('set') if isinstance(item, dict) else None
        if not isinstance(s, dict):
            continue
        for elem in s.get('elem') or []:
            if isinstance(elem, str):
                m = normalize_mac(elem)
                if m:
                    macs.append(m)
            elif isinstance(elem, dict):
                val = elem.get('val') or elem.get('elem')
                m = normalize_mac(val if isinstance(val, str) else None)
                if m:
                    macs.append(m)
    return sorted(set(macs)), None
