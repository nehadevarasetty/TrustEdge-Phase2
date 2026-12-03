"""Physical-only SQLite storage. Never writes lab PostgreSQL."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any


SCHEMA_VERSION = 2

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
  mac TEXT PRIMARY KEY,
  last_ip TEXT,
  name TEXT,
  device_type TEXT,
  lifecycle TEXT NOT NULL,
  baseline_count INTEGER NOT NULL DEFAULT 0,
  learning INTEGER NOT NULL DEFAULT 1,
  trust REAL,
  desired_tier TEXT,
  anomaly_streak INTEGER NOT NULL DEFAULT 0,
  normal_streak INTEGER NOT NULL DEFAULT 0,
  model_ready INTEGER NOT NULL DEFAULT 0,
  incomplete_windows INTEGER NOT NULL DEFAULT 0,
  last_window_reason TEXT,
  last_seen REAL,
  stale INTEGER NOT NULL DEFAULT 0,
  degraded INTEGER NOT NULL DEFAULT 0,
  enforcement_available INTEGER NOT NULL DEFAULT 0,
  flag_fidelity TEXT NOT NULL DEFAULT 'syn_only',
  packet_size_semantics TEXT NOT NULL DEFAULT 'ipv4_total_length',
  epoch INTEGER NOT NULL DEFAULT 0,
  generation INTEGER NOT NULL DEFAULT 0,
  extra_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS baseline_vectors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  mac TEXT NOT NULL,
  window_start REAL NOT NULL,
  window_end REAL NOT NULL,
  export_epoch INTEGER NOT NULL,
  features_json TEXT NOT NULL,
  UNIQUE(mac, window_start, export_epoch)
);
CREATE TABLE IF NOT EXISTS models (
  mac TEXT PRIMARY KEY,
  blob BLOB NOT NULL,
  sklearn_version TEXT,
  release_pin_json TEXT,
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS windows (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  mac TEXT NOT NULL,
  window_start REAL NOT NULL,
  window_end REAL NOT NULL,
  export_epoch INTEGER NOT NULL,
  state TEXT NOT NULL,
  reason TEXT,
  packet_count INTEGER NOT NULL DEFAULT 0,
  score REAL,
  UNIQUE(mac, window_start, export_epoch)
);
CREATE TABLE IF NOT EXISTS trust_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  mac TEXT NOT NULL,
  ts REAL NOT NULL,
  trust REAL NOT NULL,
  tier TEXT,
  anomaly_score REAL,
  reason TEXT,
  window_start REAL,
  window_end REAL,
  export_epoch INTEGER,
  source TEXT NOT NULL DEFAULT 'scored_window',
  UNIQUE(mac, window_start, export_epoch, source)
);
"""

_TRUST_HISTORY_SQL = """
CREATE TABLE IF NOT EXISTS trust_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  mac TEXT NOT NULL,
  ts REAL NOT NULL,
  trust REAL NOT NULL,
  tier TEXT,
  anomaly_score REAL,
  reason TEXT,
  window_start REAL,
  window_end REAL,
  export_epoch INTEGER,
  source TEXT NOT NULL DEFAULT 'scored_window',
  UNIQUE(mac, window_start, export_epoch, source)
);
CREATE INDEX IF NOT EXISTS idx_trust_history_mac_ts
  ON trust_history(mac, ts);
"""


class PhysicalStorage:
    """Single-writer physical SQLite DB with WAL."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.path),
            check_same_thread=False,
            isolation_level=None,  # autocommit; we use explicit transactions
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute('PRAGMA journal_mode=WAL')
        self._conn.execute('PRAGMA synchronous=NORMAL')
        self._conn.execute('PRAGMA foreign_keys=ON')
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(_SCHEMA_SQL)
            row = self._conn.execute(
                "SELECT value FROM meta WHERE key='schema_version'").fetchone()
            if row is None:
                self._conn.execute(
                    "INSERT INTO meta(key, value) VALUES('schema_version', ?)",
                    (str(SCHEMA_VERSION),))
                return
            ver = int(row['value'])
            if ver > SCHEMA_VERSION:
                raise RuntimeError(
                    f"physical DB schema version {ver} newer than code {SCHEMA_VERSION}")
            if ver < 2:
                # Additive v2: trust snapshots for timeline (never invents past values).
                self._conn.executescript(_TRUST_HISTORY_SQL)
                self._conn.execute(
                    "UPDATE meta SET value=? WHERE key='schema_version'",
                    (str(SCHEMA_VERSION),))
                ver = SCHEMA_VERSION
            if ver != SCHEMA_VERSION:
                raise RuntimeError(
                    f"physical DB schema version {ver} != {SCHEMA_VERSION}")

    def set_meta(self, key: str, value: Any) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO meta(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, json.dumps(value) if not isinstance(value, str) else value),
            )

    def get_meta(self, key: str, default=None):
        with self._lock:
            row = self._conn.execute(
                'SELECT value FROM meta WHERE key=?', (key,)).fetchone()
            if row is None:
                return default
            raw = row['value']
            try:
                return json.loads(raw)
            except (TypeError, json.JSONDecodeError):
                return raw

    def upsert_device(self, mac: str, **fields) -> None:
        with self._lock:
            existing = self._conn.execute(
                'SELECT mac FROM devices WHERE mac=?', (mac,)).fetchone()
            if existing is None:
                cols = ['mac'] + list(fields.keys())
                placeholders = ','.join('?' for _ in cols)
                self._conn.execute(
                    f"INSERT INTO devices({','.join(cols)}) VALUES({placeholders})",
                    [mac, *fields.values()],
                )
            else:
                if not fields:
                    return
                sets = ', '.join(f'{k}=?' for k in fields)
                self._conn.execute(
                    f'UPDATE devices SET {sets} WHERE mac=?',
                    [*fields.values(), mac],
                )

    def get_device(self, mac: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                'SELECT * FROM devices WHERE mac=?', (mac,)).fetchone()
            return dict(row) if row else None

    def all_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                'SELECT * FROM devices ORDER BY mac').fetchall()
            return [dict(r) for r in rows]

    def append_baseline(self, mac: str, window_start: float, window_end: float,
                        export_epoch: int, features: list[float]) -> None:
        with self._lock:
            self._conn.execute('BEGIN IMMEDIATE')
            try:
                self._conn.execute(
                    'INSERT OR IGNORE INTO baseline_vectors'
                    '(mac, window_start, window_end, export_epoch, features_json) '
                    'VALUES(?,?,?,?,?)',
                    (mac, window_start, window_end, export_epoch, json.dumps(features)),
                )
                count = self._conn.execute(
                    'SELECT COUNT(*) AS c FROM baseline_vectors WHERE mac=?',
                    (mac,)).fetchone()['c']
                self._conn.execute(
                    'UPDATE devices SET baseline_count=? WHERE mac=?',
                    (count, mac))
                self._conn.execute('COMMIT')
            except Exception:
                self._conn.execute('ROLLBACK')
                raise

    def baseline_vectors(self, mac: str) -> list[list[float]]:
        with self._lock:
            rows = self._conn.execute(
                'SELECT features_json FROM baseline_vectors WHERE mac=? ORDER BY id',
                (mac,)).fetchall()
            return [json.loads(r['features_json']) for r in rows]

    def save_model(self, mac: str, blob: bytes, *, sklearn_version: str,
                   release_pin: dict) -> None:
        with self._lock:
            self._conn.execute(
                'INSERT INTO models(mac, blob, sklearn_version, release_pin_json, updated_at) '
                'VALUES(?,?,?,?,?) '
                'ON CONFLICT(mac) DO UPDATE SET blob=excluded.blob, '
                'sklearn_version=excluded.sklearn_version, '
                'release_pin_json=excluded.release_pin_json, '
                'updated_at=excluded.updated_at',
                (mac, blob, sklearn_version, json.dumps(release_pin), time.time()),
            )
            self._conn.execute(
                'UPDATE devices SET model_ready=1, learning=0 WHERE mac=?', (mac,))

    def load_model(self, mac: str) -> bytes | None:
        with self._lock:
            row = self._conn.execute(
                'SELECT blob FROM models WHERE mac=?', (mac,)).fetchone()
            return bytes(row['blob']) if row else None

    def load_model_record(self, mac: str) -> dict[str, Any] | None:
        """Return blob + sklearn_version metadata without deserializing the blob."""
        with self._lock:
            row = self._conn.execute(
                'SELECT blob, sklearn_version, release_pin_json, updated_at '
                'FROM models WHERE mac=?',
                (mac,),
            ).fetchone()
            if row is None:
                return None
            return {
                'blob': bytes(row['blob']),
                'sklearn_version': row['sklearn_version'],
                'release_pin_json': row['release_pin_json'],
                'updated_at': row['updated_at'],
            }

    def baseline_count(self, mac: str) -> int:
        with self._lock:
            row = self._conn.execute(
                'SELECT COUNT(*) AS c FROM baseline_vectors WHERE mac=?',
                (mac,),
            ).fetchone()
            return int(row['c'] if row else 0)

    def clear_baseline_and_model(self, mac: str) -> dict[str, Any]:
        """Remove trained model + baseline vectors for an authorized relearn.

        Does not delete historical windows rows (audit/history preserved).
        """
        with self._lock:
            prior_bv = self._conn.execute(
                'SELECT COUNT(*) AS c FROM baseline_vectors WHERE mac=?',
                (mac,),
            ).fetchone()['c']
            prior_model = self._conn.execute(
                'SELECT sklearn_version, updated_at FROM models WHERE mac=?',
                (mac,),
            ).fetchone()
            self._conn.execute('DELETE FROM baseline_vectors WHERE mac=?', (mac,))
            self._conn.execute('DELETE FROM models WHERE mac=?', (mac,))
            self._conn.execute(
                'UPDATE devices SET baseline_count=0, learning=1, model_ready=0, '
                'lifecycle=?, last_window_reason=? WHERE mac=?',
                ('LEARNING', 'relearn_baseline', mac),
            )
            return {
                'prior_baseline_count': int(prior_bv or 0),
                'prior_model_sklearn': (
                    prior_model['sklearn_version'] if prior_model else None),
                'prior_model_updated_at': (
                    prior_model['updated_at'] if prior_model else None),
            }

    def record_window(self, mac: str, window_start: float, window_end: float,
                      export_epoch: int, state: str, reason: str | None,
                      packet_count: int, score: float | None = None) -> None:
        with self._lock:
            self._conn.execute(
                'INSERT INTO windows(mac, window_start, window_end, export_epoch, '
                'state, reason, packet_count, score) VALUES(?,?,?,?,?,?,?,?) '
                'ON CONFLICT(mac, window_start, export_epoch) DO UPDATE SET '
                'state=excluded.state, reason=excluded.reason, '
                'packet_count=excluded.packet_count, score=excluded.score',
                (mac, window_start, window_end, export_epoch, state, reason,
                 packet_count, score),
            )

    def record_trust_snapshot(
        self,
        mac: str,
        *,
        trust: float,
        tier: str | None,
        anomaly_score: float | None,
        reason: str | None,
        window_start: float | None,
        window_end: float | None,
        export_epoch: int | None,
        source: str = 'scored_window',
        ts: float | None = None,
    ) -> None:
        """Persist post-evaluation trust for a completed scored window.

        Incomplete / polling paths must not call this. Does not invent history.
        """
        when = float(ts if ts is not None else time.time())
        with self._lock:
            self._conn.execute(
                'INSERT INTO trust_history('
                'mac, ts, trust, tier, anomaly_score, reason, '
                'window_start, window_end, export_epoch, source) '
                'VALUES(?,?,?,?,?,?,?,?,?,?) '
                'ON CONFLICT(mac, window_start, export_epoch, source) DO UPDATE SET '
                'ts=excluded.ts, trust=excluded.trust, tier=excluded.tier, '
                'anomaly_score=excluded.anomaly_score, reason=excluded.reason, '
                'window_end=excluded.window_end',
                (
                    mac, when, float(trust), tier, anomaly_score, reason,
                    window_start, window_end, export_epoch, source,
                ),
            )

    def trust_history_for_mac(
        self, mac: str, limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return trust snapshots oldest→newest (limited from the end when set)."""
        with self._lock:
            if limit is None:
                rows = self._conn.execute(
                    'SELECT mac, ts, trust, tier, anomaly_score, reason, '
                    'window_start, window_end, export_epoch, source '
                    'FROM trust_history WHERE mac=? ORDER BY ts ASC, id ASC',
                    (mac,),
                ).fetchall()
            else:
                lim = max(1, int(limit))
                rows = self._conn.execute(
                    'SELECT mac, ts, trust, tier, anomaly_score, reason, '
                    'window_start, window_end, export_epoch, source '
                    'FROM trust_history WHERE mac=? ORDER BY ts DESC, id DESC '
                    'LIMIT ?',
                    (mac, lim),
                ).fetchall()
                rows = list(reversed(rows))
            return [dict(r) for r in rows]

    def windows_for_mac(self, mac: str, limit: int | None = None) -> list[dict[str, Any]]:
        """Return persisted windows for a MAC (oldest→newest when limited from end)."""
        with self._lock:
            cols = (
                'state, reason, score, packet_count, window_start, '
                'window_end, export_epoch'
            )
            if limit is None:
                rows = self._conn.execute(
                    f'SELECT {cols} FROM windows WHERE mac=? ORDER BY id ASC',
                    (mac,),
                ).fetchall()
            else:
                lim = max(1, int(limit))
                rows = self._conn.execute(
                    f'SELECT {cols} FROM windows WHERE mac=? ORDER BY id DESC '
                    f'LIMIT ?',
                    (mac, lim),
                ).fetchall()
                rows = list(reversed(rows))
            return [dict(r) for r in rows]

    def window_classification_counts(self, mac: str) -> dict[str, int]:
        """Cumulative normal/bad from full window history (not streaks)."""
        from physical_phase1.window_counts import count_physical_windows
        return count_physical_windows(self.windows_for_mac(mac))

    def readonly_connect(self) -> sqlite3.Connection:
        """Open a separate read-only connection for dashboard use."""
        uri = f'file:{self.path}?mode=ro'
        conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn
