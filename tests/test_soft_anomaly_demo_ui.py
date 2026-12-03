"""Static UI checks for Soft-Anomaly Demo mode gating (no browser)."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

HTML = Path(__file__).resolve().parents[1] / 'trustedge' / 'static' / 'phase1.html'


class SoftAnomalyDemoUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = HTML.read_text(encoding='utf-8')

    def test_physical_mode_stops_soft_demo_poll(self):
        # syncModeSelectorUi must stop polling when entering Physical mode.
        self.assertIn('if (dashboardMode === MODE_PHYSICAL)', self.html)
        self.assertIn('_softDemoStopPoll()', self.html)
        # Physical branch disables Soft Demo controls.
        self.assertRegex(
            self.html,
            re.compile(
                r"MODE_PHYSICAL[\s\S]{0,400}?soft-demo-run[\s\S]{0,200}?disabled\s*=\s*true",
                re.M,
            ),
        )

    def test_reset_requires_docker_mode(self):
        self.assertIn('async function resetSoftAnomalyDemo()', self.html)
        idx = self.html.index('async function resetSoftAnomalyDemo()')
        body = self.html[idx:idx + 800]
        self.assertIn('dashboardMode !== MODE_DOCKER', body)
        self.assertIn('observation_context: MODE_DOCKER', body)

    def test_start_sends_docker_observation_context(self):
        idx = self.html.index('async function startSoftAnomalyDemo()')
        body = self.html[idx:idx + 1200]
        self.assertIn('observation_context: MODE_DOCKER', body)


if __name__ == '__main__':
    unittest.main()
