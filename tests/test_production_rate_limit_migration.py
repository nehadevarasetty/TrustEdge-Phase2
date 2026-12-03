"""Production forward-chain ordering + migration plan (no host nft mutation)."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from physical_phase1.enforcement import build_plan, reconcile_quarantine_set
from physical_phase1.production_migration import (
    DEMO_MAC,
    analyze_forward_chain,
    build_production_rate_limit_migration,
    migration_status_from_analysis,
    render_privileged_runbook,
)

# Minimal reproduction of Pi production forward JSON (handles matter for ordering).
PROD_FORWARD_JSON = {
    'nftables': [
        {'metainfo': {'version': '1.1.3'}},
        {'chain': {
            'family': 'inet', 'table': 'trustedge', 'name': 'forward',
            'handle': 2, 'type': 'filter', 'hook': 'forward', 'prio': 0,
            'policy': 'drop',
        }},
        {'rule': {'family': 'inet', 'table': 'trustedge', 'chain': 'forward', 'handle': 21,
                  'expr': [{'match': {'op': 'in', 'left': {'ct': {'key': 'state'}},
                                     'right': ['established', 'related']}},
                           {'counter': {'packets': 1, 'bytes': 1}}, {'accept': None}]}},
        {'rule': {'family': 'inet', 'table': 'trustedge', 'chain': 'forward', 'handle': 28,
                  'expr': [
                      {'match': {'op': '==', 'left': {'meta': {'key': 'iifname'}},
                                 'right': 'eth1'}},
                      {'match': {'op': '==',
                                 'left': {'payload': {'protocol': 'ether', 'field': 'saddr'}},
                                 'right': '@quarantine_mac'}},
                      {'counter': {'packets': 0, 'bytes': 0}},
                      {'drop': None},
                  ]}},
        {'rule': {'family': 'inet', 'table': 'trustedge', 'chain': 'forward', 'handle': 29,
                  'expr': [
                      {'match': {'op': '==', 'left': {'meta': {'key': 'iifname'}},
                                 'right': 'eth1'}},
                      {'match': {'op': '==', 'left': {'meta': {'key': 'oifname'}},
                                 'right': 'eth0'}},
                      {'counter': {'packets': 1, 'bytes': 1}},
                      {'accept': None},
                  ]}},
    ],
}

METER_FORWARD_JSON = {
    'nftables': [
        {'chain': {'name': 'forward'}},
        {'rule': {'chain': 'forward', 'handle': 40,
                  'expr': [
                      {'match': {'op': '==', 'left': {'meta': {'key': 'iifname'}},
                                 'right': 'eth1'}},
                      {'match': {'op': '==',
                                 'left': {'payload': {'protocol': 'ether', 'field': 'saddr'}},
                                 'right': '@quarantine_mac'}},
                      {'meter': {'name': 'te_q_fwd'}},
                      {'match': {'op': '==', 'left': 'limit rate over', 'right': '20/second'}},
                      {'counter': {'packets': 3, 'bytes': 3}},
                      {'drop': None},
                  ]}},
        {'rule': {'chain': 'forward', 'handle': 29,
                  'expr': [
                      {'match': {'op': '==', 'left': {'meta': {'key': 'iifname'}},
                                 'right': 'eth1'}},
                      {'match': {'op': '==', 'left': {'meta': {'key': 'oifname'}},
                                 'right': 'eth0'}},
                      {'accept': None},
                  ]}},
    ],
}

CONFLICT_JSON = {
    'nftables': [
        {'chain': {'name': 'forward'}},
        {'rule': {'chain': 'forward', 'handle': 28,
                  'expr': [
                      {'match': {'op': '==', 'left': {'meta': {'key': 'iifname'}},
                                 'right': 'eth1'}},
                      {'match': {'op': '==',
                                 'left': {'payload': {'protocol': 'ether', 'field': 'saddr'}},
                                 'right': '@quarantine_mac'}},
                      {'drop': None},
                  ]}},
        {'rule': {'chain': 'forward', 'handle': 40,
                  'expr': [
                      {'match': {'op': '==', 'left': {'meta': {'key': 'iifname'}},
                                 'right': 'eth1'}},
                      {'match': {'op': '==',
                                 'left': {'payload': {'protocol': 'ether', 'field': 'saddr'}},
                                 'right': '@quarantine_mac'}},
                      {'meter': {'name': 'te_q_fwd'}},
                      {'drop': None},
                  ]}},
    ],
}


class ProductionOrderingTests(unittest.TestCase):
    def test_hard_drop_blocks_meter_and_requires_migration(self):
        analysis = analyze_forward_chain(PROD_FORWARD_JSON)
        self.assertEqual(analysis['hard_drop']['handle'], 28)
        self.assertIsNone(analysis['rate_excess'])
        self.assertTrue(analysis['migration_required'])
        self.assertFalse(analysis['safe_to_add_meter_without_delete'])
        self.assertTrue(analysis['hard_drop_blocks_under_rate_traffic'])
        self.assertEqual(
            migration_status_from_analysis(analysis),
            'hard_drop_present_migration_required',
        )

    def test_meter_after_hard_drop_unreachable(self):
        analysis = analyze_forward_chain(CONFLICT_JSON)
        self.assertTrue(analysis['hard_drop_before_meter'])
        self.assertTrue(analysis['meter_unreachable_if_after_hard_drop'])
        self.assertEqual(
            migration_status_from_analysis(analysis),
            'conflict_hard_drop_and_meter',
        )

    def test_meter_only_is_rate_limit_active(self):
        analysis = analyze_forward_chain(METER_FORWARD_JSON)
        self.assertIsNone(analysis['hard_drop'])
        self.assertIsNotNone(analysis['rate_excess'])
        self.assertEqual(migration_status_from_analysis(analysis), 'rate_limit_active')

    def test_migration_plan_replaces_handle_28(self):
        plan = build_production_rate_limit_migration(hard_drop_handle=28, pps=20, burst=40)
        apply_ops = [s['op'] for s in plan['steps_apply']]
        self.assertEqual(apply_ops[:2], [
            'insert_meter_before_hard_drop', 'delete_hard_drop',
        ])
        insert = plan['steps_apply'][0]['argv']
        self.assertEqual(insert[:6], [
            'nft', 'insert', 'rule', 'inet', 'trustedge', 'forward',
        ])
        self.assertIn('position', insert)
        self.assertIn('28', insert)
        self.assertIn('meter', insert)
        self.assertIn('20/second', insert)
        self.assertIn('te_q_fwd', insert)
        # Never touches input chain
        self.assertNotIn('input', insert)
        delete = plan['steps_apply'][1]['argv']
        self.assertEqual(delete, [
            'nft', 'delete', 'rule', 'inet', 'trustedge', 'forward', 'handle', '28',
        ])
        self.assertNotIn('input', delete)
        self.assertIn('nft flush ruleset', plan['do_not'])
        self.assertIn('modify chain input SSH accepts on eth0', plan['do_not'])
        self.assertIn('add quarantine match on input chain in minimal migration', plan['do_not'])

    def test_runbook_protects_mgmt_and_single_mac(self):
        text = render_privileged_runbook(hard_drop_handle=28, lan_accept_handle=29)
        self.assertIn(DEMO_MAC, text)
        self.assertIn('MGMT_SSH_OK', text)
        self.assertIn('te-input-before', text)
        self.assertIn('input chain changed', text)
        self.assertIn('quarantine_mac not empty', text)
        self.assertIn('insert rule inet trustedge forward position', text)
        self.assertNotIn('flush ruleset', text.split('Never')[0] if False else text)
        # Runbook must not auto-add the demo MAC during migration
        self.assertNotIn(f'add element inet trustedge quarantine_mac {{ {DEMO_MAC} }}', text)


class ExecutorLiftStillMembershipBased(unittest.TestCase):
    """Lift/rollback remains delete element — independent of hard-drop vs meter."""

    def setUp(self):
        self._env = os.environ.copy()
        self.tmp = tempfile.TemporaryDirectory()
        self.audit = Path(self.tmp.name) / 'a.jsonl'
        self.marker = Path(self.tmp.name) / 'live'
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

    def test_build_plan_embeds_migration_when_hard_drop_seen(self):
        class Runner:
            def __init__(self):
                self.macs = set()

            def __call__(self, argv, **kwargs):
                class P:
                    returncode = 0
                    stdout = ''
                    stderr = ''

                if argv[:3] == ['nft', '-j', 'list'] and 'forward' in argv:
                    p = P()
                    p.stdout = json.dumps(PROD_FORWARD_JSON)
                    return p
                if argv[:3] == ['nft', '-j', 'list'] and 'set' in argv:
                    p = P()
                    p.stdout = json.dumps({
                        'nftables': [{'set': {'name': 'quarantine_mac', 'elem': []}}],
                    })
                    return p
                if argv[:3] == ['nft', '-j', 'list'] and 'table' in argv:
                    p = P()
                    p.stdout = json.dumps({
                        'nftables': [
                            {'set': {'name': 'quarantine_mac'}},
                            {'chain': {'name': 'input'}},
                            {'chain': {'name': 'forward'}},
                        ],
                    })
                    return p
                p = P()
                p.returncode = 1
                return p

        plan = build_plan([], registry={}, runner=Runner())
        d = plan.as_dict()
        self.assertIn('production_migration', d)
        self.assertEqual(
            d['production_migration']['status'],
            'hard_drop_present_migration_required',
        )
        self.assertIn('steps_apply', d['production_migration'])
        self.assertTrue(any('HARD-DROP' in n for n in d['notes']))

    def test_lift_deletes_element_only(self):
        from tests.test_physical_enforcement_executor import FakeNft, DEMO_MAC, DEMO_IP

        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_ARMED'] = '1'
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE'] = '1'
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_ALLOWLIST_MACS'] = DEMO_MAC
        os.environ['TRUSTEDGE_PHYSICAL_ENFORCEMENT_MAC_IP_BINDINGS'] = f'{DEMO_MAC}={DEMO_IP}'
        self.marker.write_text('ok\n', encoding='utf-8')
        fake = FakeNft()
        fake.macs.add(DEMO_MAC)
        with mock.patch('physical_phase1.enforcement.ACTIVATION_FILE', str(self.marker)):
            rows = [{'mac': DEMO_MAC, 'desired_tier': 'CAUTIOUS', 'last_ip': DEMO_IP}]
            plan = build_plan(rows, registry={}, runner=fake)
            sync = reconcile_quarantine_set(
                plan, device_rows=rows, runner=fake, audit_path=self.audit)
        self.assertTrue(sync.ok)
        self.assertNotIn(DEMO_MAC, fake.macs)
        # Never flush
        self.assertFalse(any('flush' in ' '.join(c) for c in fake.calls))


if __name__ == '__main__':
    unittest.main()
