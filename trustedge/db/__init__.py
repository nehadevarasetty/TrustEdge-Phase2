"""PostgreSQL data layer for TrustEdge (SQLAlchemy 2 + Alembic).

SQLite Storage remains the migration source and default for existing tests until
TRUSTEDGE_DATABASE_URL selects PostgreSQL as the operational backend.
"""
from .engine import (
    create_db_engine,
    database_url_from_env,
    dispose_engine,
    get_session_factory,
    ping_database,
)
from .models import Base

__all__ = [
    'Base',
    'create_db_engine',
    'database_url_from_env',
    'dispose_engine',
    'get_session_factory',
    'ping_database',
]
