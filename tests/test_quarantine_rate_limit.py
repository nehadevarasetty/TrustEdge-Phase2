"""Quarantine traffic rate-limiting — unit tests (mocked nft; no host mutation)."""
from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from physical_phase1.enforcement import (
    build_plan,
    ensure_quarantine_structure,
    reconcile_quarantine_set,
)
from physical_phase1.rate_limit import (
    PerDeviceRateRegistry,
    TokenBucketLimiter,
    nft_rate_rule_argv,
    quarantine_action,
    rate_burst,
    rate_config,
    rate_pps,
)

DEMO_MAC = '84:2a:fd:92:ae:91'
DEMO_IP = '192.168.10.79'
OTHER_MAC = 'aa:bb:cc:dd:ee:02'
OTHER_MAC_B = 'aa:bb:cc:dd:ee:03'


class _FakeProc:
    def __init__(self, returncode=0, stdout='', stderr=''):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class FakeNft:
    def __init__(self):
        self.macs: set[str] = set()
        self.structure = True
        self.calls: list[list[str]] = []
        self.drop_packets = 0

    def __call__(self, argv, **kwargs):
        self.calls.append(list(argv))
        assert kwargs.get('shell') is False or 'shell' not in kwargs
        assert argv[0] == 'nft'
        if argv[:3] == ['nft', '-j', 'list']:
            if 'set' in argv:
                return _FakeProc(0, json.dumps({
                    'nftables': [{'set': {'name': 'quarantine_mac',
                                          'elem': sorted(self.macs)}}],
                }))
            if 'chain' in argv:
                return _FakeProc(0, json.dumps({
                    'nftables': [{
                        'rule': {
                            'expr': [
                                {'comment': 'quarantine rate excess forward_physical'},
                                {'counter': {'packets': self.drop_packets, 'bytes': 0}},
                            ],
                        },
                    }],
                }))
            if 'table' in argv:
                if not self.structure:
                    return _FakeProc(1, stderr='missing')
                return _FakeProc(0, json.dumps({
                    'nftables': [
                        {'set': {'name': 'quarantine_mac', 'elem': sorted(self.macs)}},
                        {'chain': {'name': 'input_physical'}},
                        {'chain': {'name': 'forward_physical'}},
                    ],
                }))
        if argv[:2] == ['nft', 'add'] and argv[2] == 'element':
            self.macs.add(argv[argv.index('{') + 1])
            return _FakeProc(0)
        if argv[:2] == ['nft', 'delete'] and argv[2] == 'element':
            self.macs.discard(argv[argv.index('{') + 1])
            return _FakeProc(0)
        if argv[:2] == ['nft', 'add']:
            return _FakeProc(0)
        return _FakeProc(1, stderr='unexpected')


class TokenBucketUnitTests(unittest.TestCase):
    def test_burst_then_drop_excess(self):
        b = TokenBucketLimiter(rate_pps=20, burst=40)
        r = b.offer_batch(40)
        self.assertEqual(r['allowed'], 40)
        self.assertEqual(r['dropped'], 0)
        r2 = b.offer_batch(10)
        self.assertEqual(r2['allowed'], 0)
        self.assertEqual(r2['dropped'], 10)

    def test_refill_allows_more(self):
        b = TokenBucketLimiter(rate_pps=20, burst=40)
        b.offer_batch(40)
        # Simulate 1s refill without sleeping.
        b._refill(b.last_ts + 1.0)
        r = b.offer_batch(20)
        self.assertEqual(r['allowed'], 20)

    def test_per_device_independent(self):
        reg = PerDeviceRateRegistry(rate_pps=10, burst=5)
        a = reg.offer(DEMO_MAC, 5)
        b = reg.offer(OTHER_MAC, 5)
        self.assertEqual(a['allowed'], 5)
        self.assertEqual(b['allowed'], 5)
        a2 = reg.offer(DEMO_MAC, 3)
        self.assertEqual(a2['allowed'], 0)
        # Other device still independent after its own burst spent.
        b2 = reg.offer(OTHER_MAC, 1)
        self.assertEqual(b2['allowed'], 0)
        # Third device untouched
        c = reg.offer(OTHER_MAC_B, 5)
        self.assertEqual(c['allowed'], 5)

    def test_lift_removes_bucket(self):
        reg = PerDeviceRateRegistry(rate_pps=20, burst=40)
        reg.offer(DEMO_MAC, 10)
        removed = reg.remove(DEMO_MAC)
        self.assertIsNotNone(removed)
        self.assertNotIn(DEMO_MAC, reg.snapshot())


class ProductionStructureCompatTests(unittest.TestCase):
    def test_verify_accepts_production_input_forward(self):
        from physical_phase1.enforcement import verify_quarantine_structure

        def runner(argv, **kwargs):
            assert argv[:5] == ['nft', '-j', 'list', 'table', 'inet']
            return _FakeProc(0, json.dumps({
                'nftables': [
                    {'set': {'name': 'quarantine_mac'}},
                    {'chain': {'name': 'input'}},
                    {'chain': {'name': 'forward'}},
                    {'chain': {'name': 'output'}},
                ],
            }))

        ok, detail = verify_quarantine_structure(runner=runner)
        self.assertTrue(ok)
        self.assertIn('production', detail)


class RateConfigTests(unittest.TestCase):
    def setUp(self):
        self._env = os.environ.copy()

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)

    def test_defaults_and_override(self):
        os.environ.pop('TRUSTEDGE_PHYSICAL_QUARANTINE_ACTION', None)
        os.environ.pop('TRUSTEDGE_PHYSICAL_QUARANTINE_RATE_PPS', None)
        os.environ.pop('TRUSTEDGE_PHYSICAL_QUARANTINE_BURST', None)
        self.assertEqual(quarantine_action(), 'rate_limit')
        self.assertEqual(rate_pps(), 20)
        self.assertEqual(rate_burst(), 40)
        os.environ['TRUSTEDGE_PHYSICAL_QUARANTINE_RATE_PPS'] = '15'
        os.environ['TRUSTEDGE_PHYSICAL_QUARANTINE_BURST'] = '30'
        cfg = rate_config()
        self.assertEqual(cfg['rate_pps'], 15)
        self.assertEqual(cfg['burst'], 30)
        argv = nft_rate_rule_argv('forward_physical', pps=15, burst=30)
        self.assertIn('15/second', argv)
        self.assertIn('30', argv)
        self.assertNotIn('shell', ' '.join(argv))


class EnforcementRatePlanTests(unittest.TestCase):
    def setUp(self):
        self._env = os.environ.copy()
        self.tmp = tempfile.TemporaryDirectory()
        self.audit = Path(self.tmp.name) / 'audit.jsonl'
        self.marker = Path(self.tmp.name) / 'physical-enforcement.live'
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_AUDIT'] = str(self.audit)
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_SKIP_IFACE_CHECK'] = '1'
        for k in list(os.environ):
            if k.startswith('TRUSTEDGE_PHYSICAL_ENFORCEMENT') and k not in (
                'TRUSTEDGE_PHYSICAL_ENFORCEMENT_AUDIT',
                'TRUSTEDGE_PHYSICAL_ENFORCEMENT_SKIP_IFACE_CHECK',
            ):
                os.environ.pop(k, None)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)
        self.tmp.cleanup()

    def _live(self):
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_ARMED'] = '1'
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE'] = '1'
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_ALLOWLIST_MACS'] = DEMO_MAC
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_MAC_IP_BINDINGS'] = (
            f'{DEMO_MAC}={DEMO_IP}')
        self.marker.write_text('approved\n', encoding='utf-8')
        return mock.patch(
            'physical_phase1.enforcement.ACTIVATION_FILE', str(self.marker))

    def test_plan_template_is_rate_limit_by_default(self):
        fake = FakeNft()
        plan = build_plan([], registry={}, runner=fake)
        text = '\n'.join(plan.as_dict()['rule_template'])
        self.assertIn('limit rate over', text)
        self.assertIn('meter', text)
        self.assertEqual(plan.as_dict()['quarantine_restriction']['action'], 'rate_limit')

    def test_structure_adds_meter_rules(self):
        class CreatingFake(FakeNft):
            def __call__(self, argv, **kwargs):
                # Become structured after any successful add so final verify passes.
                if argv[:2] == ['nft', 'add']:
                    self.structure = True
                return FakeNft.__call__(self, argv, **kwargs)

        fake = CreatingFake()
        fake.structure = False
        ok, detail = ensure_quarantine_structure(runner=fake)
        self.assertTrue(ok, detail)
        joined = [' '.join(c) for c in fake.calls]
        self.assertTrue(any('meter' in j and 'rate' in j for j in joined))

    def test_allowlist_only_and_restriction_status(self):
        with self._live():
            fake = FakeNft()
            fake.drop_packets = 7
            rows = [{'mac': DEMO_MAC, 'desired_tier': 'QUARANTINE', 'last_ip': DEMO_IP}]
            plan = build_plan(rows, registry={}, runner=fake)
            sync = reconcile_quarantine_set(
                plan, device_rows=rows, runner=fake, audit_path=self.audit)
            self.assertTrue(sync.ok)
            per = sync.per_device()
            self.assertEqual(per[DEMO_MAC]['restriction_status'], 'applied_verified')
            self.assertEqual(per[DEMO_MAC]['restriction_action'], 'rate_limit')
            # Aggregates input+forward chain counters (7+7) when both present.
            self.assertEqual(per[DEMO_MAC]['packets_dropped'], 14)
            # Planned without verify
            fake2 = FakeNft()
            os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE'] = '0'
            plan2 = build_plan(rows, registry={}, runner=fake2)
            sync2 = reconcile_quarantine_set(
                plan2, device_rows=rows, runner=fake2, audit_path=self.audit)
            per2 = sync2.per_device()
            self.assertEqual(per2[DEMO_MAC]['restriction_status'], 'planned')
            self.assertFalse(per2[DEMO_MAC]['enforced'])

    def test_protected_and_other_mac_unaffected(self):
        with self._live():
            fake = FakeNft()
            gw = '02:11:22:33:44:55'
            os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_ALLOWLIST_MACS'] = DEMO_MAC
            reg = {gw: {'mac': gw, 'role': 'raspberry-pi-gateway'}}
            rows = [
                {'mac': DEMO_MAC, 'desired_tier': 'QUARANTINE', 'last_ip': DEMO_IP},
                {'mac': gw, 'desired_tier': 'QUARANTINE', 'lifecycle': 'INFRASTRUCTURE',
                 'last_ip': '192.168.10.1'},
                {'mac': OTHER_MAC, 'desired_tier': 'QUARANTINE', 'last_ip': '192.168.10.50'},
            ]
            plan = build_plan(rows, registry=reg, runner=fake)
            self.assertNotIn(gw, plan.desired_quarantine_macs)
            # Other MAC desired → gate refuses entire live apply
            sync = reconcile_quarantine_set(
                plan, device_rows=rows, runner=fake, audit_path=self.audit)
            self.assertFalse(sync.attempted)
            self.assertIn('mac_not_in_allowlist', sync.refused_reason or '')

    def test_rollback_clears_restriction_status(self):
        with self._live():
            fake = FakeNft()
            fake.macs.add(DEMO_MAC)
            rows = [{'mac': DEMO_MAC, 'desired_tier': 'CAUTIOUS', 'last_ip': DEMO_IP}]
            plan = build_plan(rows, registry={}, runner=fake)
            sync = reconcile_quarantine_set(
                plan, device_rows=rows, runner=fake, audit_path=self.audit)
            self.assertTrue(sync.ok)
            self.assertNotIn(DEMO_MAC, fake.macs)
            per = sync.per_device()
            # After remove, MAC may still appear from actions with clear status
            if DEMO_MAC in per:
                self.assertIn(per[DEMO_MAC]['restriction_status'], ('clear', 'planned'))


class QuarantineRateDemoTests(unittest.TestCase):
    def test_simulation_isolation_and_counters(self):
        from trustedge.quarantine_rate_demo import (
            DEMO_IP, DEMO_MAC, FORBIDDEN_MACS, QuarantineRateDemoController,
            assert_not_physical_identity,
        )
        self.assertNotIn(DEMO_MAC.lower(), FORBIDDEN_MACS)
        self.assertTrue(DEMO_IP.startswith('172.20.'))
        with self.assertRaises(ValueError):
            assert_not_physical_identity(mac='84:2a:fd:92:ae:91')
        ctrl = QuarantineRateDemoController()
        st = ctrl.start()
        self.assertTrue(st['running'] or st['phase'] != 'idle')
        deadline = time.time() + 60
        final = None
        while time.time() < deadline:
            final = ctrl.status()
            if final.get('phase') in ('complete', 'failed'):
                break
            time.sleep(0.05)
        self.assertIsNotNone(final)
        self.assertEqual(final['phase'], 'complete', final.get('error'))
        self.assertTrue(final['success'])
        self.assertGreater(final['packets_dropped'], 0)
        self.assertGreater(final['packets_allowed'], 0)
        self.assertEqual(final['lift']['post_lift_packets_dropped'], 0)
        self.assertEqual(final['restriction_status'], 'clear')
        self.assertFalse(final['logical_quarantine'])


class DashboardRestrictionFieldTests(unittest.TestCase):
    def test_views_expose_restriction_fields(self):
        from trustedge.physical_phase1_views import physical_phase1_views
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / 'state.json'
            devices = Path(td) / 'devices.json'
            devices.write_text(json.dumps({
                'devices': [{'mac': DEMO_MAC, 'ip': DEMO_IP, 'name': 'win'}],
            }), encoding='utf-8')
            state.write_text(json.dumps({
                'schema': 'physical-phase1-state-v1',
                'evaluator_status': 'running',
                'enforcement_mode': 'armed',
                'enforcement_live': False,
                'enforcement_available': False,
                'devices': [{
                    'mac': DEMO_MAC,
                    'last_seen_ip': DEMO_IP,
                    'lifecycle': 'TRUST_EVALUATED',
                    'learning': False,
                    'model_ready': True,
                    'trust': 0.2,
                    'desired_tier': 'QUARANTINE',
                    'logical_quarantine': True,
                    'restriction_status': 'planned',
                    'restriction_action': 'rate_limit',
                    'restriction_rate_pps': 20,
                    'restriction_burst': 40,
                    'restriction_packets_allowed': None,
                    'restriction_packets_dropped': None,
                    'enforcement_kernel_verified': False,
                    'enforcement_available': False,
                    'enforcement_eligible': True,
                    'flag_fidelity': 'syn_only',
                    'packet_size_semantics': 'ipv4_total_length',
                }],
            }), encoding='utf-8')
            bundle = physical_phase1_views(str(state), str(devices))
            d = bundle['devices'][0]
            self.assertTrue(d['logical_quarantine'])
            self.assertEqual(d['restriction_status'], 'planned')
            self.assertEqual(d['restriction_rate_pps'], 20)
            self.assertIsNone(d['restriction_packets_dropped'])
            self.assertFalse(d['enforcement_kernel_verified'])


if __name__ == '__main__':
    unittest.main()
