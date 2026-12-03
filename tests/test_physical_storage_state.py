"""Storage isolation and atomic JSON publication."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from physical_phase1.state import publish_state, load_state, STATE_SCHEMA
from physical_phase1.storage import PhysicalStorage


class StorageTests(unittest.TestCase):
    def test_single_writer_and_readonly(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / 'p.sqlite'
            store = PhysicalStorage(db)
            store.upsert_device('aa:bb:cc:dd:ee:01', last_ip='192.168.10.10',
                                lifecycle='OBSERVED', enforcement_available=0)
            store.append_baseline('aa:bb:cc:dd:ee:01', 0, 60, 1, [0.0] * 14)
            ro = store.readonly_connect()
            row = ro.execute('SELECT baseline_count FROM devices WHERE mac=?',
                             ('aa:bb:cc:dd:ee:01',)).fetchone()
            self.assertEqual(row['baseline_count'], 1)
            with self.assertRaises(Exception):
                ro.execute("INSERT INTO meta(key,value) VALUES('x','y')")
                ro.commit()
            ro.close()
            store.close()

    def test_atomic_json(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'state.json'
            publish_state(path, {'evaluator_status': 'running', 'devices': []})
            doc = load_state(path)
            self.assertEqual(doc['schema'], STATE_SCHEMA)
            self.assertEqual(doc['evaluator_status'], 'running')

    def test_no_postgres_import_in_storage(self):
        import physical_phase1.storage as st
        self.assertNotIn('psycopg', st.__dict__)
        self.assertNotIn('psycopg2', st.__dict__)
        self.assertNotIn('sqlalchemy', st.__dict__)
        # Import graph must stay SQLite-only.
        import sys
        self.assertTrue(any('sqlite3' in m for m in sys.modules))
        self.assertFalse(any(
            m.startswith('psycopg') or m.startswith('sqlalchemy')
            for m in sys.modules
            if m in getattr(st, '__dict__', {})
        ))


if __name__ == '__main__':
    unittest.main()
