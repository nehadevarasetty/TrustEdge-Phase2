"""Physical anomaly-event derivation + mode isolation (no live quarantine)."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from physical_phase1.export_events_sidecar import (
    ANOMALY_THRESHOLD,
    build_events,
    classify_window,
)
from trustedge.physical_phase1_views import (
    classify_physical_window_event,
    physical_anomaly_event_rows,
    physical_tier_change_bundle,
)
from trustedge.physical_notify_watch import (
    poll_physical_anomaly_notifications,
    reset_watch_state_for_tests,
)
from trustedge import notifications as mail


def _init_db(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path))
    conn.executescript("""
    CREATE TABLE devices (
      mac TEXT PRIMARY KEY, last_ip TEXT, name TEXT, desired_tier TEXT, trust REAL
    );
    CREATE TABLE windows (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      mac TEXT NOT NULL, window_start REAL NOT NULL, window_end REAL NOT NULL,
      export_epoch INTEGER NOT NULL, state TEXT NOT NULL, reason TEXT,
      packet_count INTEGER NOT NULL DEFAULT 0, score REAL
    );
    CREATE TABLE trust_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      mac TEXT NOT NULL, ts REAL NOT NULL, trust REAL NOT NULL, tier TEXT,
      anomaly_score REAL, reason TEXT, window_start REAL, window_end REAL,
      export_epoch INTEGER, source TEXT NOT NULL DEFAULT 'scored_window'
    );
    """)
    return conn


class ClassifyTests(unittest.TestCase):
    def test_incomplete_never_anomaly(self):
        self.assertIsNone(classify_window('INCOMPLETE', 'ipc_disconnect', None))
        self.assertIsNone(classify_physical_window_event(
            'INCOMPLETE', 'sequence_gap', 0.99))

    def test_hard_rule_preserved(self):
        meta = classify_window('COMPLETE', 'PORT_SCAN', 1.0)
        self.assertEqual(meta['event_type'], 'hard_rule')
        self.assertEqual(meta['layer'], 'hard_rule')
        self.assertEqual(meta['rule'], 'PORT_SCAN')

    def test_historical_scored_is_undetermined(self):
        self.assertIsNone(classify_window('COMPLETE', 'scored', ANOMALY_THRESHOLD - 0.01))
        meta = classify_window('COMPLETE', 'scored', ANOMALY_THRESHOLD)
        self.assertEqual(meta['event_type'], 'undetermined')
        self.assertEqual(meta['layer'], 'undetermined')
        meta1 = classify_physical_window_event('COMPLETE', 'scored', 1.0)
        self.assertEqual(meta1['event_type'], 'undetermined')

    def test_explicit_ml_reason(self):
        meta = classify_window('COMPLETE', 'isolation_forest', ANOMALY_THRESHOLD)
        self.assertEqual(meta['event_type'], 'ml_anomaly_observation')
        self.assertEqual(meta['layer'], 'isolation_forest')
        meta2 = classify_physical_window_event(
            'COMPLETE', 'isolation_forest', 0.85)
        self.assertEqual(meta2['event_type'], 'ml_anomaly_observation')


class SqliteEventsTests(unittest.TestCase):
    def test_build_events_from_persisted_windows(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / 'p.sqlite'
            conn = _init_db(db)
            conn.execute(
                "INSERT INTO devices VALUES (?,?,?,?,?)",
                ('aa:bb:cc:dd:ee:01', '192.168.10.79', 'Laptop', 'TRUSTED', 0.9),
            )
            conn.execute(
                "INSERT INTO devices VALUES (?,?,?,?,?)",
                ('aa:bb:cc:dd:ee:02', '192.168.10.120', 'Router', 'CAUTIOUS', 0.5),
            )
            # Eligible: hard rule + explicit ML + undetermined scored. Ineligible: low score + incomplete.
            conn.executemany(
                'INSERT INTO windows(mac,window_start,window_end,export_epoch,'
                'state,reason,packet_count,score) VALUES (?,?,?,?,?,?,?,?)',
                [
                    ('aa:bb:cc:dd:ee:01', 1, 60, 1, 'COMPLETE', 'PORT_SCAN', 40, 1.0),
                    ('aa:bb:cc:dd:ee:01', 61, 120, 1, 'COMPLETE', 'isolation_forest', 40, 0.85),
                    ('aa:bb:cc:dd:ee:01', 121, 180, 1, 'COMPLETE', 'scored', 40, 0.2),
                    ('aa:bb:cc:dd:ee:01', 181, 240, 1, 'COMPLETE', 'scored', 40, 0.90),
                    ('aa:bb:cc:dd:ee:02', 1, 60, 1, 'INCOMPLETE', 'ipc_disconnect', 2, None),
                    ('aa:bb:cc:dd:ee:02', 61, 120, 1, 'COMPLETE', 'VOLUME_ANOMALY', 9000, 1.0),
                ],
            )
            conn.execute(
                'INSERT INTO trust_history(mac,ts,trust,tier,anomaly_score,reason,'
                'window_start,window_end,export_epoch,source) VALUES (?,?,?,?,?,?,?,?,?,?)',
                ('aa:bb:cc:dd:ee:01', 200, 0.4, 'CAUTIOUS', 0.85,
                 'tier:TRUSTED->CAUTIOUS', 61, 120, 1, 'tier_transition'),
            )
            conn.commit()
            events = build_events(conn, limit=50)
            conn.close()
            types = {e['event_type'] for e in events}
            self.assertIn('hard_rule', types)
            self.assertIn('ml_anomaly_observation', types)
            self.assertIn('undetermined', types)
            self.assertIn('tier_transition', types)
            self.assertTrue(all(
                e['observation_context'] == 'physical_observation' for e in events))
            # No incomplete, no low-score.
            self.assertFalse(any(e.get('rule') == 'ipc_disconnect' for e in events))
            self.assertFalse(any(
                e.get('event_type') == 'ml_anomaly_observation' and e.get('score', 1) < 0.7
                for e in events))
            scored_high = [e for e in events if e.get('rule') == 'scored']
            self.assertTrue(scored_high)
            self.assertTrue(all(e['event_type'] == 'undetermined' for e in scored_high))
            ids = [e['id'] for e in events if e['event_type'] == 'hard_rule']
            self.assertTrue(all(i.startswith('phys-win-') for i in ids))

    def test_views_prefer_sqlite_and_resolve_names(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            db = td / 'physical-phase1.sqlite'
            devices = td / 'devices.json'
            conn = _init_db(db)
            conn.execute(
                "INSERT INTO devices VALUES (?,?,?,?,?)",
                ('84:2a:fd:92:ae:91', '192.168.10.79', None, 'TRUSTED', 0.9),
            )
            conn.execute(
                'INSERT INTO windows(mac,window_start,window_end,export_epoch,'
                'state,reason,packet_count,score) VALUES (?,?,?,?,?,?,?,?)',
                ('84:2a:fd:92:ae:91', 1, 60, 1, 'COMPLETE', 'PORT_SCAN', 10, 1.0),
            )
            conn.commit()
            conn.close()
            devices.write_text(json.dumps({
                'devices': {
                    'windows-laptop-01': {
                        'name': 'Windows Test Laptop',
                        'mac': '84:2a:fd:92:ae:91',
                        'ip': '192.168.10.79',
                        'role': 'windows-endpoint',
                        'device_type': 'windows-endpoint',
                        'classification': 'Windows Endpoint',
                    }
                }
            }))
            import os
            os.environ['TRUSTEDGE_PHYSICAL_DB'] = str(db)
            os.environ['TRUSTEDGE_PHYSICAL_DEVICES_PATH'] = str(devices)
            os.environ['TRUSTEDGE_PHYSICAL_EVENTS_SIDECAR'] = str(td / 'missing.json')
            try:
                rows = physical_anomaly_event_rows(n=50)
            finally:
                for k in (
                    'TRUSTEDGE_PHYSICAL_DB',
                    'TRUSTEDGE_PHYSICAL_DEVICES_PATH',
                    'TRUSTEDGE_PHYSICAL_EVENTS_SIDECAR',
                ):
                    os.environ.pop(k, None)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['device'], '192.168.10.79')
            self.assertEqual(rows[0]['name'], 'Windows Test Laptop')
            self.assertEqual(rows[0]['layer'], 'hard_rule')
            self.assertNotIn('172.20.', rows[0]['device'])

    def test_gateway_infrastructure_excluded(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            db = td / 'physical-phase1.sqlite'
            devices = td / 'devices.json'
            conn = _init_db(db)
            conn.execute('ALTER TABLE devices ADD COLUMN lifecycle TEXT')
            conn.execute(
                "INSERT INTO devices(mac,last_ip,name,desired_tier,trust,lifecycle) "
                "VALUES (?,?,?,?,?,?)",
                ('e8:03:12:06:19:dd', '192.168.10.1', 'Gateway', None, None,
                 'INFRASTRUCTURE'),
            )
            conn.execute(
                "INSERT INTO devices(mac,last_ip,name,desired_tier,trust,lifecycle) "
                "VALUES (?,?,?,?,?,?)",
                ('84:2a:fd:92:ae:91', '192.168.10.79', 'Laptop', 'TRUSTED', 0.9,
                 'TRUST_EVALUATED'),
            )
            conn.executemany(
                'INSERT INTO windows(mac,window_start,window_end,export_epoch,'
                'state,reason,packet_count,score) VALUES (?,?,?,?,?,?,?,?)',
                [
                    ('e8:03:12:06:19:dd', 1, 60, 1, 'COMPLETE', 'PORT_SCAN', 40, 1.0),
                    ('84:2a:fd:92:ae:91', 1, 60, 1, 'COMPLETE', 'scored', 40, 0.85),
                ],
            )
            conn.commit()
            conn.close()
            devices.write_text(json.dumps({
                'devices': {
                    'iot-gateway': {
                        'name': 'Gateway', 'mac': 'e8:03:12:06:19:dd',
                        'ip': '192.168.10.1', 'role': 'raspberry-pi-gateway',
                        'device_type': 'iot-gateway',
                    },
                    'windows-laptop-01': {
                        'name': 'Windows Test Laptop',
                        'mac': '84:2a:fd:92:ae:91', 'ip': '192.168.10.79',
                        'role': 'windows-endpoint',
                        'device_type': 'windows-endpoint',
                    },
                }
            }))
            import os
            from trustedge.physical_phase1_views import physical_anomaly_event_bundle
            os.environ['TRUSTEDGE_PHYSICAL_DB'] = str(db)
            os.environ['TRUSTEDGE_PHYSICAL_DEVICES_PATH'] = str(devices)
            os.environ['TRUSTEDGE_PHYSICAL_EVENTS_SIDECAR'] = str(td / 'missing.json')
            try:
                bundle = physical_anomaly_event_bundle(n=50)
            finally:
                for k in (
                    'TRUSTEDGE_PHYSICAL_DB',
                    'TRUSTEDGE_PHYSICAL_DEVICES_PATH',
                    'TRUSTEDGE_PHYSICAL_EVENTS_SIDECAR',
                ):
                    os.environ.pop(k, None)
            rows = bundle['events']
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['device'], '192.168.10.79')
            self.assertTrue(bundle['meta']['excluded_infrastructure'])
            self.assertEqual(bundle['meta']['total_eligible'], 1)


class AnomalyNotifyWatermarkTests(unittest.TestCase):
    def setUp(self):
        reset_watch_state_for_tests()
        mail.reset_notify_state_for_tests()

    def tearDown(self):
        reset_watch_state_for_tests()
        mail.reset_notify_state_for_tests()

    def test_no_historical_backfill_then_new_event(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'events.json'
            path.write_text(json.dumps({
                'schema': 'physical-phase1-events-v1',
                'max_window_id': 100,
                'events': [{
                    'id': 'phys-win-100',
                    'window_id': 100,
                    'event_type': 'hard_rule',
                    'device': '192.168.10.79',
                    'mac': 'aa:bb:cc:dd:ee:ff',
                    'score': 1.0,
                    'reason': 'PORT_SCAN',
                    'ts': '2026-01-01 00:00:00',
                }],
            }))
            # Prime watermark — must not notify historical.
            self.assertEqual(poll_physical_anomaly_notifications(path), 0)

            path.write_text(json.dumps({
                'schema': 'physical-phase1-events-v1',
                'max_window_id': 101,
                'events': [{
                    'id': 'phys-win-101',
                    'window_id': 101,
                    'event_type': 'ml_anomaly_observation',
                    'device': '192.168.10.79',
                    'mac': 'aa:bb:cc:dd:ee:ff',
                    'score': 0.8,
                    'reason': 'scored',
                    'ts': '2026-01-01 00:01:00',
                }],
            }))
            import os
            os.environ['TRUSTEDGE_SMTP_HOST'] = ''
            os.environ['TRUSTEDGE_MAIL_ENABLED'] = '0'
            # Mail disabled — still counts attempt path without raising.
            n = poll_physical_anomaly_notifications(path)
            self.assertGreaterEqual(n, 1)
            # Dedupe second poll of same event.
            n2 = poll_physical_anomaly_notifications(path)
            self.assertEqual(n2, 0)

    def test_undetermined_not_notified(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'events.json'
            path.write_text(json.dumps({
                'schema': 'physical-phase1-events-v1',
                'max_window_id': 50,
                'events': [],
            }))
            self.assertEqual(poll_physical_anomaly_notifications(path), 0)
            path.write_text(json.dumps({
                'schema': 'physical-phase1-events-v1',
                'max_window_id': 51,
                'events': [{
                    'id': 'phys-win-51',
                    'window_id': 51,
                    'event_type': 'undetermined',
                    'device': '192.168.10.79',
                    'mac': 'aa:bb:cc:dd:ee:ff',
                    'score': 1.0,
                    'reason': 'scored',
                    'ts': '2026-01-01 00:00:00',
                }],
            }))
            self.assertEqual(poll_physical_anomaly_notifications(path), 0)


class MacOnlyAndTierLogTests(unittest.TestCase):
    def test_mac_only_event_emitted(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            db = td / 'physical-phase1.sqlite'
            devices = td / 'devices.json'
            conn = _init_db(db)
            conn.execute(
                "INSERT INTO devices VALUES (?,?,?,?,?)",
                ('84:2a:fd:92:ae:91', None, None, 'TRUSTED', 0.9),
            )
            conn.execute(
                'INSERT INTO windows(mac,window_start,window_end,export_epoch,'
                'state,reason,packet_count,score) VALUES (?,?,?,?,?,?,?,?)',
                ('84:2a:fd:92:ae:91', 1, 60, 1, 'COMPLETE', 'PORT_SCAN', 10, 1.0),
            )
            conn.commit()
            conn.close()
            devices.write_text(json.dumps({'devices': {}}))
            import os
            os.environ['TRUSTEDGE_PHYSICAL_DB'] = str(db)
            os.environ['TRUSTEDGE_PHYSICAL_DEVICES_PATH'] = str(devices)
            os.environ['TRUSTEDGE_PHYSICAL_EVENTS_SIDECAR'] = str(td / 'missing.json')
            try:
                rows = physical_anomaly_event_rows(n=50)
            finally:
                for k in (
                    'TRUSTEDGE_PHYSICAL_DB',
                    'TRUSTEDGE_PHYSICAL_DEVICES_PATH',
                    'TRUSTEDGE_PHYSICAL_EVENTS_SIDECAR',
                ):
                    os.environ.pop(k, None)
            self.assertEqual(len(rows), 1)
            self.assertIsNone(rows[0].get('device'))
            self.assertEqual(rows[0]['device_id'], '84:2a:fd:92:ae:91')
            self.assertEqual(rows[0]['mac'], '84:2a:fd:92:ae:91')
            self.assertEqual(rows[0]['layer'], 'hard_rule')

    def test_physical_tier_change_includes_lift_audit(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            db = td / 'physical-phase1.sqlite'
            devices = td / 'devices.json'
            conn = _init_db(db)
            conn.execute(
                "INSERT INTO devices VALUES (?,?,?,?,?)",
                ('84:2a:fd:92:ae:91', '192.168.10.79', 'Laptop', 'CAUTIOUS', 0.1),
            )
            conn.execute(
                'INSERT INTO trust_history(mac,ts,trust,tier,anomaly_score,reason,'
                'window_start,window_end,export_epoch,source) VALUES (?,?,?,?,?,?,?,?,?,?)',
                ('84:2a:fd:92:ae:91', 100, 0.1, 'QUARANTINE', 1.0,
                 'tier:TRUSTED->QUARANTINE', 1, 60, 1, 'tier_transition'),
            )
            conn.execute(
                "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            conn.execute(
                "INSERT INTO meta(key, value) VALUES (?, ?)",
                ('operator_lift_audit', json.dumps([{
                    'id': 'abc123',
                    'mac': '84:2a:fd:92:ae:91',
                    'ip': '192.168.10.79',
                    'reason': 'demo recovery',
                    'actor': 'operator',
                    'role': 'operator',
                    'trust': 0.1,
                    'previous_tier': 'QUARANTINE',
                    'new_tier': 'CAUTIOUS',
                    'ts': 200.0,
                }])),
            )
            conn.commit()
            conn.close()
            devices.write_text(json.dumps({'devices': {}}))
            import os
            os.environ['TRUSTEDGE_PHYSICAL_DB'] = str(db)
            os.environ['TRUSTEDGE_PHYSICAL_DEVICES_PATH'] = str(devices)
            try:
                bundle = physical_tier_change_bundle(n=50)
            finally:
                os.environ.pop('TRUSTEDGE_PHYSICAL_DB', None)
                os.environ.pop('TRUSTEDGE_PHYSICAL_DEVICES_PATH', None)
            events = bundle['events']
            meta = bundle['meta']
            self.assertTrue(meta.get('lift_audit_available'))
            self.assertEqual(meta.get('lift_audit_count'), 1)
            self.assertFalse(meta.get('lift_audit_possibly_truncated'))
            sources = {e.get('source') for e in events}
            self.assertIn('trust_history', sources)
            self.assertIn('operator_lift_audit', sources)
            lift = next(e for e in events if e['source'] == 'operator_lift_audit')
            self.assertEqual(lift['old_tier'], 'QUARANTINE')
            self.assertEqual(lift['new_tier'], 'CAUTIOUS')
            self.assertEqual(lift['actor'], 'operator')


if __name__ == '__main__':
    unittest.main()
