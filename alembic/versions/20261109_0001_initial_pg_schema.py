"""Initial TrustEdge PostgreSQL schema.

Revision ID: 20261109_0001
Revises:
Create Date: 2026-11-09

Creates the full operational schema. PgStorage.create_all remains a safety net
for disposable local DBs; production cutover should prefer ``alembic upgrade head``.
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = '20261109_0001'
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JsonType = sa.JSON().with_variant(postgresql.JSONB(), 'postgresql')


def upgrade() -> None:
    op.create_table(
        'te_metadata',
        sa.Column('key', sa.String(length=128), primary_key=True),
        sa.Column('value', sa.Text()),
    )
    op.create_table(
        'devices',
        sa.Column('ip', sa.String(length=45), primary_key=True),
        sa.Column('device_id', sa.String(length=64), nullable=False, unique=True),
        sa.Column('name', sa.String(length=80), nullable=False),
        sa.Column('mac', sa.String(length=17)),
        sa.Column('device_type', sa.String(length=64)),
        sa.Column('enrollment_status', sa.String(length=32)),
        sa.Column('trust', sa.Float()),
        sa.Column('desired_tier', sa.String(length=16)),
        sa.Column('applied_tier', sa.String(length=16)),
        sa.Column('requested_tier', sa.String(length=16)),
        sa.Column('verified_tier', sa.String(length=16)),
        sa.Column('enforcement_state', sa.String(length=32)),
        sa.Column('first_seen_at', sa.String(length=32)),
        sa.Column('last_seen_at', sa.String(length=32)),
        sa.Column('enrolled_at', sa.String(length=32)),
        sa.Column('previous_ips', JsonType),
        sa.Column('state', JsonType, nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()')),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()')),
    )
    op.create_index('ix_devices_device_id', 'devices', ['device_id'])
    op.create_index('ix_devices_mac', 'devices', ['mac'])
    op.create_index('ix_devices_desired_tier', 'devices', ['desired_tier'])

    op.create_table(
        'device_mac',
        sa.Column('mac', sa.String(length=17), primary_key=True),
        sa.Column('ip', sa.String(length=45), sa.ForeignKey('devices.ip', ondelete='CASCADE'),
                  nullable=False, unique=True),
        sa.Column('device_id', sa.String(length=64), nullable=False),
        sa.Column('updated_at', sa.String(length=32), nullable=False),
    )
    op.create_table(
        'device_models',
        sa.Column('ip', sa.String(length=45), sa.ForeignKey('devices.ip', ondelete='CASCADE'),
                  primary_key=True),
        sa.Column('payload', sa.LargeBinary(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()')),
    )
    op.create_table(
        'feature_windows',
        sa.Column('id', sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column('ip', sa.String(length=45), sa.ForeignKey('devices.ip', ondelete='CASCADE'),
                  nullable=False),
        sa.Column('ts', sa.DateTime(timezone=True), server_default=sa.text('now()')),
        sa.Column('detail', JsonType, nullable=False),
    )
    op.create_index('ix_windows_ip_id', 'feature_windows', ['ip', 'id'])

    op.create_table(
        'detection_events',
        sa.Column('id', sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column('ts', sa.DateTime(timezone=True), server_default=sa.text('now()')),
        sa.Column('action', sa.String(length=64)),
        sa.Column('ip', sa.String(length=45)),
        sa.Column('detail', JsonType, nullable=False),
    )
    op.create_index('ix_events_id_desc', 'detection_events', ['id'])
    op.create_index('ix_events_action', 'detection_events', ['action'])
    op.create_index('ix_events_ip', 'detection_events', ['ip'])

    op.create_table(
        'trust_history',
        sa.Column('id', sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column('ts', sa.DateTime(timezone=True), server_default=sa.text('now()')),
        sa.Column('ip', sa.String(length=45), nullable=False),
        sa.Column('trust', sa.Float()),
        sa.Column('previous_tier', sa.String(length=16)),
        sa.Column('tier', sa.String(length=16)),
        sa.Column('reason', sa.String(length=128)),
        sa.Column('detail', JsonType),
    )
    op.create_index('ix_trust_hist_ip_id', 'trust_history', ['ip', 'id'])

    op.create_table(
        'security_alerts',
        sa.Column('id', sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column('ts', sa.DateTime(timezone=True), server_default=sa.text('now()')),
        sa.Column('ip', sa.String(length=45)),
        sa.Column('severity', sa.String(length=16)),
        sa.Column('alert_type', sa.String(length=64), nullable=False),
        sa.Column('message', sa.Text()),
        sa.Column('detail', JsonType),
        sa.Column('acknowledged', sa.Boolean(), server_default=sa.text('false')),
    )
    op.create_index('ix_alerts_ip_id', 'security_alerts', ['ip', 'id'])

    op.create_table(
        'enforcement_events',
        sa.Column('id', sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column('ts', sa.DateTime(timezone=True), server_default=sa.text('now()')),
        sa.Column('ip', sa.String(length=45)),
        sa.Column('desired_tier', sa.String(length=16)),
        sa.Column('applied_tier', sa.String(length=16)),
        sa.Column('action', sa.String(length=64), nullable=False),
        sa.Column('result', sa.String(length=32), nullable=False),
        sa.Column('rule_id', sa.String(length=64)),
        sa.Column('counters', JsonType),
        sa.Column('detail', JsonType),
        sa.Column('error', sa.Text()),
    )
    op.create_index('ix_enf_id', 'enforcement_events', ['id'])
    op.create_index('ix_enf_ip_id', 'enforcement_events', ['ip', 'id'])

    op.create_table(
        'system_health',
        sa.Column('id', sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column('ts', sa.DateTime(timezone=True), server_default=sa.text('now()')),
        sa.Column('component', sa.String(length=64), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('detail', JsonType),
    )
    op.create_index('ix_health_comp_id', 'system_health', ['component', 'id'])

    op.create_table(
        'administrators',
        sa.Column('username', sa.String(length=64), primary_key=True),
        sa.Column('password_hash', sa.Text(), nullable=False),
        sa.Column('role', sa.String(length=16), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()')),
        sa.Column('password_changed_at', sa.DateTime(timezone=True)),
        sa.Column('disabled', sa.Boolean(), server_default=sa.text('false')),
    )
    op.create_table(
        'authentication_sessions',
        sa.Column('id', sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column('jti', sa.String(length=64), nullable=False),
        sa.Column('username', sa.String(length=64),
                  sa.ForeignKey('administrators.username', ondelete='CASCADE'), nullable=False),
        sa.Column('role', sa.String(length=16), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()')),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('revoked_at', sa.DateTime(timezone=True)),
        sa.Column('client_ip', sa.String(length=45)),
        sa.Column('user_agent', sa.String(length=256)),
    )
    op.create_index('ix_sessions_user', 'authentication_sessions', ['username'])
    op.create_index('ix_sessions_jti', 'authentication_sessions', ['jti'], unique=True)

    op.create_table(
        'administrative_audit_logs',
        sa.Column('id', sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column('ts', sa.DateTime(timezone=True), server_default=sa.text('now()')),
        sa.Column('username', sa.String(length=64)),
        sa.Column('action', sa.String(length=64), nullable=False),
        sa.Column('target', sa.String(length=128)),
        sa.Column('detail', JsonType),
        sa.Column('result', sa.String(length=16)),
    )
    op.create_index('ix_admin_audit_id', 'administrative_audit_logs', ['id'])

    op.create_table(
        'login_attempts',
        sa.Column('id', sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column('ts', sa.DateTime(timezone=True), server_default=sa.text('now()')),
        sa.Column('username', sa.String(length=64)),
        sa.Column('client_ip', sa.String(length=45)),
        sa.Column('success', sa.Boolean(), server_default=sa.text('false')),
        sa.Column('detail', sa.String(length=128)),
    )
    op.create_index('ix_login_attempts_user_ts', 'login_attempts', ['username', 'ts'])

    op.create_table(
        'backup_records',
        sa.Column('id', sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column('ts', sa.DateTime(timezone=True), server_default=sa.text('now()')),
        sa.Column('path', sa.Text(), nullable=False),
        sa.Column('backend', sa.String(length=32)),
        sa.Column('ok', sa.Boolean(), server_default=sa.text('false')),
        sa.Column('detail', JsonType),
    )


def downgrade() -> None:
    for table in (
        'backup_records', 'login_attempts', 'administrative_audit_logs',
        'authentication_sessions', 'administrators', 'system_health',
        'enforcement_events', 'security_alerts', 'trust_history',
        'detection_events', 'feature_windows', 'device_models', 'device_mac',
        'devices', 'te_metadata',
    ):
        op.drop_table(table)
