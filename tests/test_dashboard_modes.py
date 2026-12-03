"""Dashboard Docker Simulation vs Physical Device Observation modes."""
from __future__ import annotations

import unittest
from pathlib import Path

from trustedge.phase1_compat import (
    OBSERVATION_DOCKER,
    OBSERVATION_PHYSICAL,
    device_view,
    observation_context_for_ip,
)
from trustedge.registry import new_device

ROOT = Path(__file__).resolve().parents[1]
HTML = ROOT / 'trustedge' / 'static' / 'phase1.html'


class ObservationContextTests(unittest.TestCase):
    def test_lab_ips_are_docker_simulation(self):
        for ip in (
            '172.20.0.10', '172.20.0.11', '172.20.0.12',
            '172.20.0.13', '172.20.0.14', '172.20.0.99',
        ):
            self.assertEqual(observation_context_for_ip(ip), OBSERVATION_DOCKER)

    def test_physical_iot_subnet(self):
        self.assertEqual(
            observation_context_for_ip('192.168.10.50'), OBSERVATION_PHYSICAL)
        self.assertEqual(
            observation_context_for_ip('192.168.10.1'), OBSERVATION_PHYSICAL)

    def test_unclassified_ips_return_none(self):
        self.assertIsNone(observation_context_for_ip('192.168.50.10'))
        self.assertIsNone(observation_context_for_ip(''))
        self.assertIsNone(observation_context_for_ip(None))

    def test_device_view_exposes_context_and_simulated_flag(self):
        lab = new_device('172.20.0.10', 'laptop', ['172.21.0.10'], 'laptop')
        phys = new_device('192.168.10.40', 'bulb', ['192.168.10.1'], 'custom')
        lab_view = device_view(lab)
        phys_view = device_view(phys)
        self.assertEqual(lab_view['observation_context'], OBSERVATION_DOCKER)
        self.assertTrue(lab_view['simulated'])
        self.assertEqual(phys_view['observation_context'], OBSERVATION_PHYSICAL)
        self.assertFalse(phys_view['simulated'])
        self.assertIn('anomaly_windows', lab_view)
        self.assertIn('total_windows', lab_view)
        self.assertIn('contamination', lab_view)


class DashboardModeUiContractTests(unittest.TestCase):
    def test_mode_selector_in_topbar(self):
        html = HTML.read_text(encoding='utf-8')
        self.assertIn('id="dashboard-mode-switch"', html)
        self.assertIn('Docker Simulation', html)
        self.assertIn('Physical Device Observation', html)
        self.assertIn('id="mode-btn-docker"', html)
        self.assertIn('id="mode-btn-physical"', html)
        # Top-right placement: mode switch appears before theme toggle in header.
        topbar = html.split('<header class="topbar">', 1)[1].split('</header>', 1)[0]
        self.assertLess(
            topbar.index('dashboard-mode-switch'),
            topbar.index('theme-btn'),
        )
        self.assertIn('setDashboardMode', html)
        self.assertIn('modeDevices()', html)
        self.assertIn('te_dashboard_mode', html)
        self.assertIn('Waiting for physical IoT devices', html)
        self.assertIn('Attack simulation controls are available only', html)
        self.assertIn('sortDevicesStable', html)
        self.assertIn('data-atk-toggle', html)
        self.assertIn('isHostOverlay', html)
        self.assertIn('displayTier', html)
        self.assertIn('host eth1 observation', html)
        self.assertIn('devicePath', html)
        self.assertIn('enforcement unavailable', html)
        self.assertIn('flag_fidelity=syn_only', html)
        self.assertIn('packet_size_semantics=ipv4_total_length', html)


if __name__ == '__main__':
    unittest.main()
