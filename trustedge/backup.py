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


def backup_postgresql(database_url: str, dest_path: str) -> dict:
    """Dump PostgreSQL with pg_dump into dest_path (custom or plain SQL by suffix).

    Requires ``pg_dump`` on PATH. Never logs the URL (may contain a password).
    """
    import subprocess
    import urllib.parse

    dst = Path(dest_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        dst.unlink()
    # Normalize driver prefix for libpq.
    url = database_url
    if url.startswith('postgresql+psycopg://'):
        url = 'postgresql://' + url[len('postgresql+psycopg://'):]
    fmt = 'custom' if dst.suffix in ('.dump', '.backup', '.pgdump') else 'plain'
    cmd = ['pg_dump', '--no-owner', '--no-acl', f'--format={fmt}', '--file', str(dst), url]
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
    except FileNotFoundError as exc:
        raise RuntimeError('pg_dump not found on PATH') from exc
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f'pg_dump failed: {exc.stderr[-500:] if exc.stderr else exc}') from exc
    # Redact credentials from any stored metadata.
    parsed = urllib.parse.urlparse(url)
    safe_netloc = parsed.hostname or 'localhost'
    if parsed.port:
        safe_netloc = f'{safe_netloc}:{parsed.port}'
    return {
        'ok': dst.exists() and dst.stat().st_size > 0,
        'path': str(dst.resolve()),
        'bytes': dst.stat().st_size if dst.exists() else 0,
        'format': fmt,
        'target': f'{parsed.scheme}://{safe_netloc}{parsed.path}',
        'backend': 'postgresql',
    }


def restore_postgresql(backup_path: str, database_url: str, *, create_empty: bool = False) -> dict:
    """Restore a pg_dump into a *non-production* PostgreSQL database.

    Refuses URLs that look like the live Pi compose service hostname without an
    explicit TRUSTEDGE_ALLOW_PG_RESTORE=1 override.
    """
    import subprocess

    if 'postgres' in database_url and '172.20.0.20' in database_url:
        if os.environ.get('TRUSTEDGE_ALLOW_PG_RESTORE') != '1':
            raise ValueError('refusing restore into lab compose postgres without TRUSTEDGE_ALLOW_PG_RESTORE=1')
    src = Path(backup_path)
    if not src.exists():
        raise FileNotFoundError(backup_path)
    url = database_url
    if url.startswith('postgresql+psycopg://'):
        url = 'postgresql://' + url[len('postgresql+psycopg://'):]
    fmt = 'custom' if src.suffix in ('.dump', '.backup', '.pgdump') else 'plain'
    if fmt == 'custom':
        cmd = ['pg_restore', '--clean', '--if-exists', '--no-owner', '--no-acl',
               f'--dbname={url}', str(src)]
    else:
        cmd = ['psql', url, '-v', 'ON_ERROR_STOP=1', '-f', str(src)]
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
    except FileNotFoundError as exc:
        raise RuntimeError('pg_restore/psql not found on PATH') from exc
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f'restore failed: {exc.stderr[-500:] if exc.stderr else exc}') from exc
    return {'ok': True, 'path': str(src.resolve()), 'backend': 'postgresql', 'format': fmt}
