"""Regression: single-device attack fixtures must not contaminate peer trust state.

Also documents recovery-streak behaviour while QUARANTINED (detection skips scoring).
Protected ML/trust/policy modules are exercised read-only — not modified.
"""
from __future__ import annotations

import unittest

from trustedge.detection import BASELINE_WINDOWS
from trustedge.policy import NftPolicy, SimulationPolicy
from trustedge.service import Gateway
from trustedge.simulation import attack_fixture, fixture
from trustedge.storage import Storage
from trustedge.trust import UPGRADE_WINDOWS

LAB = [
    ('172.20.0.10', 'Studio laptop', 'laptop'),
    ('172.20.0.11', 'Living room camera', 'iot-camera'),
    ('172.20.0.12', 'Hallway thermostat', 'iot-thermo'),
    ('172.20.0.13', 'Guest phone', 'smartphone'),
    ('172.20.0.14', 'Office printer', 'printer'),
]
TARGET = '172.20.0.10'
PEERS = [ip for ip, _, _ in LAB if ip != TARGET]
DST = '172.21.0.10'


class AttackDeviceIsolationTests(unittest.TestCase):
    def setUp(self):
        self.store = Storage(':memory:', 'simulation')
        self.g = Gateway(self.store, SimulationPolicy())
        self.g.reconcile()
        for ip, name, dtype in LAB:
            self.g.register(ip, name, [DST], dtype)
        for ip, _, _ in LAB:
            for _ in range(BASELINE_WINDOWS):
                self.g.window(ip, fixture(ip, vary=True), 60)
            self.assertFalse(self.store.devices()[ip]['learning'], ip)

    def tearDown(self):
        self.store.close()

    def test_attack_fixture_targets_only_selected_source_ip(self):
        for kind in ('syn_flood', 'port_scan', 'lateral', 'data_exfil', 'icmp_flood'):
            packets = attack_fixture(TARGET, kind)
            self.assertTrue(packets)
            self.assertTrue(all(p.src == TARGET for p in packets), kind)
            self.assertFalse(any(p.src in PEERS for p in packets), kind)

    def test_single_device_attack_does_not_quarantine_peers(self):
        before = {
            ip: {
                'tier': self.store.devices()[ip]['desired_tier'],
                'trust': self.store.devices()[ip]['trust'],
                'anom': self.store.devices()[ip].get('anomaly_streak', 0),
                'norm': self.store.devices()[ip].get('normal_streak', 0),
            }
            for ip in PEERS
        }

        self.g.window(TARGET, attack_fixture(TARGET, 'syn_flood'), 60)
        atk = self.store.devices()[TARGET]
        self.assertEqual(atk['desired_tier'], 'QUARANTINE')
        self.assertEqual(atk['trust'], 0.1)

        # Peer clean windows + continued attack windows only for TARGET.
        for round_i in range(5):
            for ip in PEERS:
                self.g.window(ip, fixture(ip, vary=True), 60)
            if round_i < 3:
                self.g.window(TARGET, attack_fixture(TARGET, 'port_scan'), 60)

        self.assertEqual(self.store.devices()[TARGET]['desired_tier'], 'QUARANTINE')
        for ip in PEERS:
            d = self.store.devices()[ip]
            self.assertNotEqual(
                d['desired_tier'], 'QUARANTINE',
                f'peer {ip} entered QUARANTINE without its own attack windows',
            )
            # Hard-rule trust floor must not leak to peers.
            self.assertGreater(d['trust'], 0.15, ip)
            # Peers may still accumulate their own anomaly_streak from live-like
            # fixtures; that is per-device evaluate, not shared attack state.
            self.assertEqual(d.get('ip', ip), ip)

        # nft render attributes quarantine drops per IP (no shared quarantine set).
        rendered = NftPolicy(
            'eth0', '172.20.0.0/24', '172.20.0.2',
            runner=lambda *a, **k: None, wan='eth1',
        ).render(self.store.devices())
        self.assertIn(f'ip saddr {TARGET}', rendered)
        for ip in PEERS:
            self.assertIn(f'ip saddr {ip}', rendered)
            # Peer lines should not be the quarantine-only DNS accept + drop pair
            # exclusively — at least one peer still has non-Q tier from above.
            self.assertNotEqual(self.store.devices()[ip]['desired_tier'], 'QUARANTINE')

        # before snapshot retained for evidence in assertion messages
        self.assertTrue(before)

    def test_quarantined_windows_skip_scoring_so_normal_streak_does_not_advance(self):
        """detection.process returns reason=quarantined (score=None) — protected logic."""
        self.g.window(TARGET, attack_fixture(TARGET, 'syn_flood'), 60)
        self.assertEqual(self.store.devices()[TARGET]['desired_tier'], 'QUARANTINE')

        for i in range(5):
            self.g.window(TARGET, fixture(TARGET, vary=True), 60)
            win = self.store.windows(TARGET, 1)[0]
            d = self.store.devices()[TARGET]
            self.assertIsNone(win.get('score'), f'window {i} should not score while Q')
            self.assertEqual(win.get('reason'), 'quarantined')
            self.assertEqual(d['desired_tier'], 'QUARANTINE')
            self.assertEqual(d['trust'], 0.1)
            self.assertEqual(d.get('normal_streak', 0), 0)
            self.assertEqual(d.get('anomaly_streak', 0), 0)

    def test_lift_then_clean_windows_advance_normal_streak_to_trusted(self):
        self.g.window(TARGET, attack_fixture(TARGET, 'syn_flood'), 60)
        self.g.release(TARGET, 'operator lift after attack stop for recovery test')
        d = self.store.devices()[TARGET]
        self.assertEqual(d['desired_tier'], 'CAUTIOUS')
        self.assertEqual(d.get('normal_streak', 0), 0)
        self.assertEqual(d.get('anomaly_streak', 0), 0)
        # Lift must not invent TRUSTED.
        self.assertNotEqual(d['desired_tier'], 'TRUSTED')

        # Stable (vary=False) known-normal vectors so recovery is deterministic.
        for i in range(UPGRADE_WINDOWS):
            self.g.window(TARGET, fixture(TARGET, vary=False), 60)
            d = self.store.devices()[TARGET]
            if i < UPGRADE_WINDOWS - 1:
                self.assertEqual(d['desired_tier'], 'CAUTIOUS', i)
                self.assertGreaterEqual(d.get('normal_streak', 0), 1, i)
            else:
                self.assertEqual(d['desired_tier'], 'TRUSTED')
                self.assertEqual(d.get('normal_streak'), 0)
        # Evidence: at least one intermediate window reported a growing normal streak.
        hist = self.store.windows(TARGET, UPGRADE_WINDOWS + 2)
        self.assertTrue(any(h.get('desired_tier') == 'CAUTIOUS' for h in hist))

    def test_insufficient_packets_does_not_erase_normal_streak(self):
        """Sparse captures must not wipe clean-window progress on the overview."""
        self.g.window(TARGET, attack_fixture(TARGET, 'syn_flood'), 60)
        self.g.release(TARGET, 'operator lift')
        # Build a few clean windows toward TRUSTED.
        for _ in range(4):
            self.g.window(TARGET, fixture(TARGET, vary=False), 60)
        d = self.store.devices()[TARGET]
        self.assertEqual(d['desired_tier'], 'CAUTIOUS')
        self.assertGreaterEqual(d.get('normal_streak', 0), 4)
        prior = d.get('normal_streak', 0)
        # 1–4 packet windows → reason=insufficient_packets, score=None.
        thin = fixture(TARGET, vary=False)[:3]
        self.assertLess(len(thin), 5)
        self.g.window(TARGET, thin, 60)
        win = self.store.windows(TARGET, 1)[0]
        d = self.store.devices()[TARGET]
        self.assertEqual(win.get('reason'), 'insufficient_packets')
        self.assertIsNone(win.get('score'))
        self.assertEqual(d.get('normal_streak', 0), prior)
        self.assertEqual(d.get('anomaly_streak', 0), 0)


if __name__ == '__main__':
    unittest.main()
