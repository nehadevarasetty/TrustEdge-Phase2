"""Engine / session factory with Pi-appropriate pool limits."""
from __future__ import annotations

import os
from functools import lru_cache

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

# Raspberry Pi 5: modest pools; ephemeral read sessions keep checkout brief.
DEFAULT_POOL_SIZE = 5
DEFAULT_MAX_OVERFLOW = 5
DEFAULT_POOL_TIMEOUT = 15
DEFAULT_POOL_RECYCLE = 1800


def database_url_from_env() -> str | None:
    """Return postgresql URL from env, or None to use SQLite Storage."""
    url = (os.environ.get('TRUSTEDGE_DATABASE_URL') or '').strip()
    if not url:
        return None
    if url.startswith('postgres://'):
        url = 'postgresql+psycopg://' + url[len('postgres://'):]
    elif url.startswith('postgresql://') and '+psycopg' not in url:
        url = 'postgresql+psycopg://' + url[len('postgresql://'):]
    return url


def create_db_engine(url: str | None = None, *, echo: bool = False) -> Engine:
    url = url or database_url_from_env()
    if not url:
        raise ValueError('TRUSTEDGE_DATABASE_URL is required for PostgreSQL backend')
    pool_size = int(os.environ.get('TRUSTEDGE_DB_POOL_SIZE', DEFAULT_POOL_SIZE))
    max_overflow = int(os.environ.get('TRUSTEDGE_DB_MAX_OVERFLOW', DEFAULT_MAX_OVERFLOW))
    return create_engine(
        url,
        echo=echo,
        pool_pre_ping=True,
        pool_size=max(1, min(pool_size, 8)),
        max_overflow=max(0, min(max_overflow, 8)),
        pool_timeout=DEFAULT_POOL_TIMEOUT,
        pool_recycle=DEFAULT_POOL_RECYCLE,
        # Ensure returned connections never stay "idle in transaction".
        pool_reset_on_return='rollback',
        connect_args={
            'connect_timeout': int(os.environ.get('TRUSTEDGE_DB_CONNECT_TIMEOUT', '10')),
        },
    )


@lru_cache(maxsize=4)
def get_session_factory(url: str | None = None) -> sessionmaker[Session]:
    engine = create_db_engine(url)
    return sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)


def dispose_engine(url: str | None = None) -> None:
    factory = get_session_factory.cache_info()
    get_session_factory.cache_clear()
    # Drop cached engines by recreating then disposing if URL known.
    try:
        engine = create_db_engine(url or database_url_from_env())
        engine.dispose()
    except Exception:
        pass
    _ = factory


def ping_database(engine: Engine | None = None, url: str | None = None) -> dict:
    """Return health dict; never includes credentials."""
    try:
        eng = engine or create_db_engine(url)
        with eng.connect() as conn:
            version = conn.execute(text('SHOW server_version')).scalar()
            conn.execute(text('SELECT 1'))
        return {'ok': True, 'backend': 'postgresql', 'server_version': version, 'error': None}
    except Exception as exc:  # noqa: BLE001 — surface as health
        return {'ok': False, 'backend': 'postgresql', 'server_version': None, 'error': str(exc)}
