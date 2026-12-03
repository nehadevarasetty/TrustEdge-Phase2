"""LocalServer / attack-runner window_seconds consistency."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from trustedge.api import LocalServer
from trustedge.collection import LiveCollector
from trustedge.phase1_compat import _active_window_seconds, _start_attack_runner, _stop_attack_runner
from trustedge.policy import SimulationPolicy
from trustedge.service import Gateway
from trustedge.storage import Storage


class WindowSecondsApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / 'api.sqlite')
        self.store = Storage(self.path, 'simulation')
        self.gateway = Gateway(self.store, SimulationPolicy())
        self.gateway.register('172.20.0.10', 'Studio laptop', device_type='laptop')

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_localserver_exposes_collector_window_seconds(self):
        collector = MagicMock(spec=LiveCollector)
        collector.seconds = 5
        server = LocalServer(('127.0.0.1', 0), self.gateway, 'x' * 32, 'live',
                             collector=collector, allow_non_loopback=False)
        try:
            self.assertEqual(server.window_seconds, 5)
            self.assertEqual(_active_window_seconds(server), 5)
        finally:
            server.server_close()

    def test_attack_runner_uses_active_collector_duration(self):
        collector = MagicMock(spec=LiveCollector)
        collector.seconds = 5
        server = LocalServer(('127.0.0.1', 0), self.gateway, 'x' * 32, 'live',
                             collector=collector, allow_non_loopback=False)
        # Train baseline at 5s so attack injection can score/hard-rule.
        for _ in range(50):
            from trustedge.simulation import fixture
            self.gateway.window('172.20.0.10', fixture('172.20.0.10'), 5)
        try:
            _start_attack_runner(server, '172.20.0.10', 'syn_flood')
            win = self.store.windows('172.20.0.10', 1)[0]
            self.assertEqual(win.get('seconds'), 5)
            self.assertTrue(win.get('hard'))
        finally:
            _stop_attack_runner(server, '172.20.0.10')
            server.server_close()


if __name__ == '__main__':
    unittest.main()
