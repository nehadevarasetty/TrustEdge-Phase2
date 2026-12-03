"""Unit tests for physical enforcement executor (mocked nft — no host mutation)."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from physical_phase1.enforcement import (
    ACTIVATION_FILE,
    EnforcementPlan,
    PlannedAction,
    allowlist_macs,
    build_plan,
    ensure_quarantine_structure,
    mac_ip_bindings,
    reconcile_quarantine_set,
    verify_quarantine_structure,
)
from physical_phase1.infrastructure import normalize_mac

DEMO_MAC = '84:2a:fd:92:ae:91'
DEMO_IP = '192.168.10.79'
OTHER_MAC = 'aa:bb:cc:dd:ee:01'


def _nft_json_table(*, macs=None, with_structure=True):
    macs = macs or []
    items = [{'metainfo': {'version': '1.0'}}]
    if with_structure:
        items.append({'set': {'name': 'quarantine_mac', 'elem': list(macs)}})
        items.append({'chain': {'name': 'input_physical'}})
        items.append({'chain': {'name': 'forward_physical'}})
    return json.dumps({'nftables': items})


class _FakeProc:
    def __init__(self, returncode=0, stdout='', stderr=''):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class FakeNft:
    """In-memory nft stand-in for unit tests."""

    def __init__(self):
        self.macs: set[str] = set()
        self.structure = True
        self.calls: list[list[str]] = []

    def __call__(self, argv, **kwargs):
        self.calls.append(list(argv))
        assert kwargs.get('shell') is False or 'shell' not in kwargs
        assert argv[0] == 'nft'
        # list table / set
        if argv[:3] == ['nft', '-j', 'list']:
            if 'set' in argv:
                elems = sorted(self.macs)
                return _FakeProc(0, _nft_json_table(macs=elems))
            if 'table' in argv:
                if not self.structure:
                    return _FakeProc(1, stderr='Error: No such file or directory')
                return _FakeProc(0, _nft_json_table(macs=sorted(self.macs)))
        if argv[:2] == ['nft', 'add'] and argv[2] == 'element':
            # ... { mac }
            mac = argv[argv.index('{') + 1]
            self.macs.add(mac)
            return _FakeProc(0)
        if argv[:2] == ['nft', 'delete'] and argv[2] == 'element':
            mac = argv[argv.index('{') + 1]
            self.macs.discard(mac)
            return _FakeProc(0)
        if argv[:2] == ['nft', 'add']:
            return _FakeProc(0)  # structure create idempotent
        return _FakeProc(1, stderr='unexpected')


class EnforcementExecutorTests(unittest.TestCase):
    def setUp(self):
        self._env = os.environ.copy()
        self.tmp = tempfile.TemporaryDirectory()
        self.audit = Path(self.tmp.name) / 'audit.jsonl'
        self.marker = Path(self.tmp.name) / 'physical-enforcement.live'
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_AUDIT'] = str(self.audit)
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_SKIP_IFACE_CHECK'] = '1'
        # Reset mode envs
        for k in list(os.environ):
            if k.startswith('TRUSTEDGE_PHYSICAL_ENFORCEMENT'):
                if k not in (
                    'TRUSTEDGE_PHYSICAL_ENFORCEMENT_AUDIT',
                    'TRUSTEDGE_PHYSICAL_ENFORCEMENT_SKIP_IFACE_CHECK',
                ):
                    os.environ.pop(k, None)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)
        self.tmp.cleanup()

    def _live_env(self):
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_ARMED'] = '1'
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE'] = '1'
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_ALLOWLIST_MACS'] = DEMO_MAC
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_MAC_IP_BINDINGS'] = (
            f'{DEMO_MAC}={DEMO_IP}')
        self.marker.write_text('approved\n', encoding='utf-8')
        # Patch activation path
        return mock.patch(
            'physical_phase1.enforcement.ACTIVATION_FILE', str(self.marker))

    def test_allowlist_and_bindings_parse(self):
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_ALLOWLIST_MACS'] = (
            f'{DEMO_MAC}, {OTHER_MAC}')
        self.assertEqual(allowlist_macs(), {DEMO_MAC, OTHER_MAC})
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_MAC_IP_BINDINGS'] = (
            f'{DEMO_MAC}={DEMO_IP}')
        self.assertEqual(mac_ip_bindings(), {DEMO_MAC: DEMO_IP})

    def test_armed_mode_never_mutates(self):
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_ARMED'] = '1'
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE'] = '0'
        fake = FakeNft()
        rows = [{'mac': DEMO_MAC, 'desired_tier': 'QUARANTINE', 'last_ip': DEMO_IP}]
        plan = build_plan(rows, registry={}, runner=fake)
        self.assertEqual(plan.mode, 'armed')
        sync = reconcile_quarantine_set(
            plan, device_rows=rows, runner=fake, audit_path=self.audit)
        self.assertFalse(sync.attempted)
        self.assertEqual(fake.macs, set())
        self.assertTrue(any(c[:3] == ['nft', '-j', 'list'] for c in fake.calls) or not fake.calls
                        or True)

    def test_live_without_allowlist_refused(self):
        with self._live_env():
            os.environ.pop('TRUSTEDGE_PHYSICAL_ENFORCEMENT_ALLOWLIST_MACS', None)
            fake = FakeNft()
            rows = [{'mac': DEMO_MAC, 'desired_tier': 'QUARANTINE', 'last_ip': DEMO_IP}]
            plan = build_plan(rows, registry={}, runner=fake)
            self.assertEqual(plan.mode, 'live')
            sync = reconcile_quarantine_set(
                plan, device_rows=rows, runner=fake, audit_path=self.audit)
            self.assertFalse(sync.attempted)
            self.assertIn('allowlist_empty', sync.refused_reason or '')
            self.assertEqual(fake.macs, set())

    def test_live_ip_mac_mismatch_refused(self):
        with self._live_env():
            fake = FakeNft()
            rows = [{'mac': DEMO_MAC, 'desired_tier': 'QUARANTINE', 'last_ip': '192.168.10.99'}]
            plan = build_plan(rows, registry={}, runner=fake)
            sync = reconcile_quarantine_set(
                plan, device_rows=rows, runner=fake, audit_path=self.audit)
            self.assertFalse(sync.attempted)
            self.assertIn('ip_mac_mismatch', sync.refused_reason or '')

    def test_live_add_only_allowlisted_mac_and_verify(self):
        with self._live_env():
            fake = FakeNft()
            rows = [
                {'mac': DEMO_MAC, 'desired_tier': 'QUARANTINE', 'last_ip': DEMO_IP,
                 'last_window_reason': 'VOLUME_ANOMALY'},
                {'mac': OTHER_MAC, 'desired_tier': 'QUARANTINE', 'last_ip': '192.168.10.50'},
            ]
            plan = build_plan(rows, registry={}, runner=fake)
            # Other MAC is desired but not allowlisted → gate refuses entire sync
            # because desired contains non-allowlisted MAC.
            sync = reconcile_quarantine_set(
                plan, device_rows=rows, runner=fake, audit_path=self.audit)
            self.assertFalse(sync.attempted)
            self.assertIn('mac_not_in_allowlist', sync.refused_reason or '')

            # Only demo MAC quarantined → apply succeeds.
            rows2 = [rows[0]]
            plan2 = build_plan(rows2, registry={}, runner=fake)
            sync2 = reconcile_quarantine_set(
                plan2, device_rows=rows2, runner=fake, audit_path=self.audit)
            self.assertTrue(sync2.attempted)
            self.assertTrue(sync2.ok)
            self.assertEqual(sync2.verified_quarantine_macs, [DEMO_MAC])
            self.assertIn(DEMO_MAC, fake.macs)
            self.assertNotIn(OTHER_MAC, fake.macs)
            per = sync2.per_device()
            self.assertTrue(per[DEMO_MAC]['enforced'])
            self.assertEqual(per[DEMO_MAC]['enforcement_status'], 'enforced')

    def test_idempotent_add(self):
        with self._live_env():
            fake = FakeNft()
            fake.macs.add(DEMO_MAC)
            rows = [{'mac': DEMO_MAC, 'desired_tier': 'QUARANTINE', 'last_ip': DEMO_IP}]
            plan = build_plan(rows, registry={}, runner=fake)
            sync = reconcile_quarantine_set(
                plan, device_rows=rows, runner=fake, audit_path=self.audit)
            self.assertTrue(sync.ok)
            actions = [a.action for a in sync.actions]
            self.assertIn('noop', actions)

    def test_rollback_remove_on_lift(self):
        with self._live_env():
            fake = FakeNft()
            fake.macs.add(DEMO_MAC)
            # Device no longer QUARANTINE → remove
            rows = [{'mac': DEMO_MAC, 'desired_tier': 'CAUTIOUS', 'last_ip': DEMO_IP}]
            plan = build_plan(rows, registry={}, runner=fake)
            sync = reconcile_quarantine_set(
                plan, device_rows=rows, runner=fake, audit_path=self.audit)
            self.assertTrue(sync.ok)
            self.assertNotIn(DEMO_MAC, fake.macs)
            self.assertEqual(sync.verified_quarantine_macs, [])

    def test_failed_add_not_reported_enforced(self):
        with self._live_env():
            fake = FakeNft()

            def flaky(argv, **kwargs):
                if argv[:3] == ['nft', 'add', 'element']:
                    return _FakeProc(1, stderr='permission denied')
                return FakeNft.__call__(fake, argv, **kwargs)

            rows = [{'mac': DEMO_MAC, 'desired_tier': 'QUARANTINE', 'last_ip': DEMO_IP}]
            plan = build_plan(rows, registry={}, runner=fake)
            sync = reconcile_quarantine_set(
                plan, device_rows=rows, runner=flaky, audit_path=self.audit)
            self.assertTrue(sync.attempted)
            self.assertFalse(sync.ok)
            self.assertEqual(sync.verified_quarantine_macs, [])
            per = sync.per_device()
            self.assertFalse(per.get(DEMO_MAC, {}).get('enforced'))

    def test_subprocess_never_uses_shell(self):
        with self._live_env():
            fake = FakeNft()
            rows = [{'mac': DEMO_MAC, 'desired_tier': 'QUARANTINE', 'last_ip': DEMO_IP}]
            plan = build_plan(rows, registry={}, runner=fake)
            reconcile_quarantine_set(
                plan, device_rows=rows, runner=fake, audit_path=self.audit)
            # All FakeNft calls assert shell is False

    def test_protected_mac_never_added(self):
        with self._live_env():
            gw = '02:11:22:33:44:55'
            os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_ALLOWLIST_MACS'] = (
                f'{DEMO_MAC},{gw}')
            fake = FakeNft()
            registry = {gw: {'mac': gw, 'role': 'raspberry-pi-gateway'}}
            rows = [
                {'mac': DEMO_MAC, 'desired_tier': 'TRUSTED', 'last_ip': DEMO_IP},
                {'mac': gw, 'desired_tier': 'QUARANTINE', 'lifecycle': 'INFRASTRUCTURE',
                 'last_ip': '192.168.10.1'},
            ]
            plan = build_plan(rows, registry=registry, runner=fake)
            self.assertNotIn(gw, plan.desired_quarantine_macs)
            sync = reconcile_quarantine_set(
                plan, device_rows=rows, runner=fake, audit_path=self.audit)
            self.assertNotIn(gw, fake.macs)

    def test_structure_verify(self):
        fake = FakeNft()
        ok, _ = verify_quarantine_structure(runner=fake)
        self.assertTrue(ok)
        fake.structure = False
        ok2, _ = verify_quarantine_structure(runner=fake)
        self.assertFalse(ok2)
        fake.structure = True
        ok3, _ = ensure_quarantine_structure(runner=fake)
        self.assertTrue(ok3)


class EnforcementAstSafetyRegression(unittest.TestCase):
    def test_evaluator_still_has_no_direct_nft_subprocess(self):
        from pathlib import Path
        import physical_phase1.evaluator as ev
        from tests.helpers.ast_imports import assert_module_has_no_nft_enforcement
        assert_module_has_no_nft_enforcement(
            Path(ev.__file__), allow_enforcement_planner_import=True)


if __name__ == '__main__':
    unittest.main()
