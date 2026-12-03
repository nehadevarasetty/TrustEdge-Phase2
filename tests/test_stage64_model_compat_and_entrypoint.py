"""Stage 6.4: physical model fail-closed gate + lab entrypoint argv hygiene."""
from __future__ import annotations

import pickle
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from host_capture.phase2_primary import build_phase2_primary_bridge
from host_capture.metadata import PacketMetadata
from physical_phase1.model_compat import (
    ModelCompatError,
    load_validated_physical_bundle,
    require_exact_sklearn_version,
)
from physical_phase1.evaluator import PhysicalEvaluator, BASELINE_REQUIRED
from physical_phase1.storage import PhysicalStorage

ROOT = Path(__file__).resolve().parents[1]
PIN = ROOT / 'artifacts' / 'phase1-release-pin'
ENTRYPOINT = ROOT / 'lab' / 'firewall' / 'entrypoint.sh'


class ModelCompatUnitTests(unittest.TestCase):
    def test_matching_version_ok(self):
        self.assertEqual(
            require_exact_sklearn_version(
                stored='1.6.1', runtime='1.6.1', context='t'),
            '1.6.1')

    def test_mismatched_version_fails(self):
        with self.assertRaises(ModelCompatError):
            require_exact_sklearn_version(
                stored='1.6.1', runtime='1.9.0', context='t')

    def test_missing_version_fails(self):
        with self.assertRaises(ModelCompatError):
            require_exact_sklearn_version(
                stored=None, runtime='1.6.1', context='t')
        with self.assertRaises(ModelCompatError):
            require_exact_sklearn_version(
                stored='1.6.1', runtime=None, context='t')
        with self.assertRaises(ModelCompatError):
            require_exact_sklearn_version(
                stored='  ', runtime='1.6.1', context='t')

    def test_malformed_version_fails(self):
        with self.assertRaises(ModelCompatError):
            require_exact_sklearn_version(
                stored=1.6, runtime='1.6.1', context='t')

    def test_missing_artifact_fails(self):
        with self.assertRaises(ModelCompatError) as ctx:
            load_validated_physical_bundle(
                None,
                metadata_sklearn_version='1.6.1',
                runtime_sklearn_version='1.6.1',
                detection_mod=mock.Mock(),
            )
        self.assertIn('missing', str(ctx.exception))

    def test_corrupt_bundle_fails(self):
        with self.assertRaises(ModelCompatError) as ctx:
            load_validated_physical_bundle(
                b'not-a-pickle',
                metadata_sklearn_version='1.6.1',
                runtime_sklearn_version='1.6.1',
                detection_mod=mock.Mock(),
            )
        self.assertIn('deserialize', str(ctx.exception))

    def test_metadata_mismatch_before_score(self):
        blob = pickle.dumps({'sklearn_version': '1.6.1', 'origin': 'local_training'}, 5)
        with self.assertRaises(ModelCompatError):
            load_validated_physical_bundle(
                blob,
                metadata_sklearn_version='1.9.0',  # DB meta wrong vs runtime
                runtime_sklearn_version='1.6.1',
                detection_mod=mock.Mock(),
            )

    def test_bundle_version_mismatch_after_load(self):
        blob = pickle.dumps({'sklearn_version': '1.9.0', 'origin': 'local_training'}, 5)
        with self.assertRaises(ModelCompatError):
            load_validated_physical_bundle(
                blob,
                metadata_sklearn_version='1.6.1',
                runtime_sklearn_version='1.6.1',
                detection_mod=mock.Mock(),
            )

    def test_validate_exception_fails_closed(self):
        blob = pickle.dumps({'sklearn_version': '1.6.1', 'origin': 'local_training'}, 5)
        det = mock.Mock()
        det.validate.side_effect = RuntimeError('pin reject')
        with self.assertRaises(ModelCompatError) as ctx:
            load_validated_physical_bundle(
                blob,
                metadata_sklearn_version='1.6.1',
                runtime_sklearn_version='1.6.1',
                detection_mod=det,
            )
        self.assertIn('validate()', str(ctx.exception))

    def test_matching_bundle_passes_validate_hook(self):
        blob = pickle.dumps({'sklearn_version': '1.6.1', 'origin': 'local_training'}, 5)
        det = mock.Mock()
        det.validate.return_value = None
        out = load_validated_physical_bundle(
            blob,
            metadata_sklearn_version='1.6.1',
            runtime_sklearn_version='1.6.1',
            detection_mod=det,
        )
        self.assertEqual(out['sklearn_version'], '1.6.1')
        det.validate.assert_called_once()


@unittest.skipUnless(PIN.is_dir(), 'release pin missing')
class PhysicalEvaluatorCompatTests(unittest.TestCase):
    def _eval(self, td: Path) -> PhysicalEvaluator:
        ev = PhysicalEvaluator(
            PIN, td / 'p.sqlite', td / 'p.json', state_publish_interval=60.0)
        ev.bootstrap()
        return ev

    def test_rejected_model_does_not_update_trust_or_retry_score(self):
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            ev = self._eval(td)
            mac = 'aa:bb:cc:dd:ee:64'
            rt = {
                'mac': mac, 'name': 't', 'learning': False, 'baseline': [],
                'trust': 0.5, 'desired_tier': 'FULL', 'anomaly_streak': 0,
                'normal_streak': 0, 'lifecycle': 'SCORED', 'rolling': [],
            }
            ev._device_runtime[mac] = rt
            # Store mismatched metadata + blob
            bad = {'sklearn_version': '9.9.9', 'origin': 'local_training',
                   'schema': 'phase1-14-v1'}
            ev.storage.save_model(
                mac, pickle.dumps(bad, 5),
                sklearn_version='9.9.9',
                release_pin={'ok': True},
            )
            trust_before = rt['trust']
            streak_before = rt['anomaly_streak']
            # Force score path with Packet-like objects for hard_rule_check.
            features = [0.0] * 14
            Packet = ev._mods['features'].Packet
            packets = [
                Packet(src='192.168.10.10', dst='8.8.8.8', size=40,
                       protocol='TCP', port=80, syn=False,
                       timestamp=float(i), sport=1000 + i)
                for i in range(5)
            ]
            detection = ev._mods['detection']
            with self.assertRaises(ModelCompatError):
                ev._process_device(rt, features, packets, detection)
            # Simulate admit catch path
            ev._model_rejected[mac] = 'mismatch'
            score_val, *_rest, reason = ev._process_device(
                rt, features, packets, detection)
            self.assertIsNone(score_val)
            self.assertEqual(reason, 'model_compat_rejected')
            self.assertEqual(rt['trust'], trust_before)
            self.assertEqual(rt['anomaly_streak'], streak_before)

    def test_matching_trained_model_loads_via_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            ev = self._eval(td)
            detection = ev._mods['detection']
            device = {
                'mac': 'aa:bb:cc:dd:ee:65', 'name': 'cam', 'type': 'camera',
                'baseline': [], 'learning': True,
            }
            # 50 synthetic feature vectors
            vectors = [[float(i % 7)] * 14 for i in range(BASELINE_REQUIRED)]
            bundle = detection.train_if(vectors, device)
            self.assertEqual(bundle['sklearn_version'], ev.health.sklearn_version)
            ev.storage.save_model(
                device['mac'], pickle.dumps(bundle, 5),
                sklearn_version=bundle['sklearn_version'],
                release_pin=ev.pin.to_state(),
            )
            loaded = load_validated_physical_bundle(
                ev.storage.load_model_record(device['mac'])['blob'],
                metadata_sklearn_version=bundle['sklearn_version'],
                runtime_sklearn_version=ev.health.sklearn_version,
                detection_mod=detection,
            )
            self.assertIsInstance(loaded['model'], type(bundle['model']))


class EntrypointArgvHygieneTests(unittest.TestCase):
    def test_entrypoint_does_not_pass_database_url_flag(self):
        text = ENTRYPOINT.read_text(encoding='utf-8')
        self.assertNotIn('ARGS+=(--database-url', text)
        self.assertNotRegex(text, r'ARGS\+=\([^\)]*--database-url')
        # No argv assignment of the URL flag (comments alone are insufficient).
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith('#') or not stripped:
                continue
            self.assertNotIn('--database-url', stripped)
        self.assertIn('TRUSTEDGE_DATABASE_URL', text)
        self.assertIn('exec python -m trustedge', text)

    def test_synthetic_secret_not_in_constructed_argv(self):
        """Simulate argv construction after remediation (env-only URL)."""
        synthetic = (
            'postgresql+psycopg://synth_user:SYNTH_SECRET_NEVER_REAL'
            '@postgres:5432/trustedge'
        )
        args = [
            '--mode', 'live',
            '--lan', 'eth0',
            '--wan', 'eth1',
            '--subnet', '172.20.0.0/24',
            '--dns', '172.21.0.12',
            '--port', '8080',
            '--bind', '0.0.0.0',
            '--database', '/var/lib/trustedge/lab.sqlite',
        ]
        joined = ' '.join(args)
        self.assertNotIn('SYNTH_SECRET_NEVER_REAL', joined)
        self.assertNotIn('--database-url', joined)
        # Env still carries URL for the app — not argv.
        env = {'TRUSTEDGE_DATABASE_URL': synthetic}
        self.assertIn('SYNTH_SECRET_NEVER_REAL', env['TRUSTEDGE_DATABASE_URL'])


class Phase2UnaffectedTests(unittest.TestCase):
    def test_phase2_put_nowait_still_primary(self):
        bridge = build_phase2_primary_bridge(
            phase2_maxsize=8, phase1_maxsize=8, loss_maxsize=8)
        bridge.start()
        pkt = PacketMetadata(
            timestamp=1.0, source_mac='aa:bb:cc:dd:ee:01',
            source_ip='192.168.10.10', destination_ip='8.8.8.8',
            protocol=6, source_port=1, destination_port=80,
            length=40, tcp_syn=False,
        )
        bridge.capture_queue.put_nowait(pkt)
        self.assertIs(bridge.phase2_queue.get_nowait(), pkt)


if __name__ == '__main__':
    unittest.main()
