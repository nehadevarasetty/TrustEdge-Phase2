"""Select SQLite Storage or PostgreSQL PgStorage from configuration."""
from __future__ import annotations

import os

from ..storage import Storage
from .engine import database_url_from_env
from .pg_storage import PgStorage


def open_storage(database: str | None, mode: str, database_url: str | None = None):
    """Open the operational store.

    Priority:
    1. Explicit database_url argument
    2. TRUSTEDGE_DATABASE_URL environment variable
    3. SQLite path via ``database`` (legacy / tests / migration source)
    """
    # Explicit database_url='' forces SQLite even if TRUSTEDGE_DATABASE_URL is set
    # (useful for tests and emergency rollback tooling).
    if database_url is not None:
        url = database_url.strip() or None
    else:
        url = (database_url_from_env() or '').strip() or None
    # Allow ``database`` itself to be a postgresql URL for convenience.
    if not url and database and (
            database.startswith('postgresql') or database.startswith('postgres://')):
        url = database
    if url:
        return PgStorage(url, mode)
    if not database:
        raise ValueError('provide a SQLite database path or TRUSTEDGE_DATABASE_URL')
    return Storage(database, mode)


def backend_name(storage) -> str:
    if isinstance(storage, PgStorage):
        return 'postgresql'
    return 'sqlite'
