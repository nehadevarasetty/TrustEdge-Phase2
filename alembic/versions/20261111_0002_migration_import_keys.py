"""Add migration_import_keys for idempotent SQLite→PG import.

Revision ID: 20261111_0002
Revises: 20261109_0001
Create Date: 2026-11-11
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '20261111_0002'
down_revision: Union[str, None] = '20261109_0001'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'migration_import_keys',
        sa.Column('entity', sa.String(length=32), primary_key=True),
        sa.Column('source_id', sa.String(length=128), primary_key=True),
        sa.Column('dest_id', sa.BigInteger()),
        sa.Column('imported_at', sa.DateTime(timezone=True), server_default=sa.text('now()')),
    )
    op.create_index('ix_mig_keys_entity', 'migration_import_keys', ['entity'])


def downgrade() -> None:
    op.drop_index('ix_mig_keys_entity', table_name='migration_import_keys')
    op.drop_table('migration_import_keys')
