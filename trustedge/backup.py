"""Consistent SQLite backup/restore helpers for local-only operation.

Never overwrite a live production database from these helpers during tests —
callers must pass an explicit destination path that is not the live volume.
"""
from __future__ import annotations

import os
import sqlite3
from pathlib import Path

from .storage import Storage


def backup_sqlite(source_path: str, dest_path: str) -> dict:
    """Create a consistent backup using the SQLite backup API (WAL-safe).

    The destination file is created/overwritten. Returns validation metadata.
    """
    src = Path(source_path)
    dst = Path(dest_path)
    if not src.exists():
        raise FileNotFoundError(source_path)
    if src.resolve() == dst.resolve():
        raise ValueError('refusing to backup a database onto itself')
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        dst.unlink()
    source = sqlite3.connect(f'file:{src}?mode=ro', uri=True)
    try:
        dest = sqlite3.connect(str(dst))
        try:
            source.backup(dest)
            dest.commit()
        finally:
            dest.close()
    finally:
        source.close()
    return validate_sqlite(str(dst))


def validate_sqlite(path: str) -> dict:
    """Open a database copy and return integrity + counts.

    Uses the file's recorded mode so live/simulation copies validate correctly.
    """
    mode = _detect_mode(path)
    store = Storage(path, mode)
    try:
        integrity = store.integrity_check()
        counts = store.counts()
        meta = {
            'path': str(Path(path).resolve()),
            'schema_version': store.get_meta('schema_version'),
            'mode': store.get_meta('mode'),
            'integrity': integrity,
            'counts': counts,
            'bytes': Path(path).stat().st_size,
            'ok': integrity == 'ok',
        }
        return meta
    finally:
        store.close()


def restore_into(backup_path: str, dest_path: str, *, expected_mode: str | None = None) -> dict:
    """Restore a validated backup into a *separate* destination database.

    Refuses to write onto the source path. Does not touch Docker volumes.
    """
    src = Path(backup_path).resolve()
    dst = Path(dest_path).resolve()
    if not src.exists():
        raise FileNotFoundError(backup_path)
    if src == dst:
        raise ValueError('refusing to restore a backup onto itself')
    # Block accidental restore onto common live volume mount points if present.
    live_markers = ('/var/lib/docker/volumes/lab_lab-db/', '/var/lib/trustedge/lab.sqlite')
    dst_s = str(dst)
    for marker in live_markers:
        if marker in dst_s:
            raise ValueError(f'refusing restore into live path marker: {marker}')
    meta = backup_sqlite(str(src), str(dst))
    if expected_mode is not None and meta.get('mode') != expected_mode:
        raise ValueError(f"mode mismatch: backup={meta.get('mode')} expected={expected_mode}")
    if not meta.get('ok'):
        raise ValueError(f"restored database failed integrity: {meta.get('integrity')}")
    return meta


def _detect_mode(path: str) -> str:
    con = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
    try:
        row = con.execute("SELECT value FROM metadata WHERE key='mode'").fetchone()
        if not row:
            # Fresh/empty copies opened for validation after CREATE still need a mode;
            # Storage.__init__ will set it when writable. For RO validate of incomplete
            # files, default to simulation to avoid live/sim collisions.
            return 'simulation'
        return row[0]
    finally:
        con.close()


def database_file_bytes(path: str) -> dict:
    """Report on-disk size for the main DB and sibling WAL/SHM if present."""
    base = Path(path)
    out = {'main': base.stat().st_size if base.exists() else 0}
    for suffix in ('-wal', '-shm'):
        p = Path(str(base) + suffix)
        out[suffix.lstrip('-')] = p.stat().st_size if p.exists() else 0
    out['total'] = sum(out.values())
    return out
