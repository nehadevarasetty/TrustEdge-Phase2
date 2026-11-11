"""SQLAlchemy 2.0 ORM models for TrustEdge PostgreSQL schema."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import INET, JSONB, MACADDR
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import JSON


class Base(DeclarativeBase):
    pass


# Use JSONB on PostgreSQL; JSON elsewhere (tests / tooling).
JsonType = JSON().with_variant(JSONB(), 'postgresql')


class MetadataRow(Base):
    __tablename__ = 'te_metadata'

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value: Mapped[str | None] = mapped_column(Text)


class Device(Base):
    __tablename__ = 'devices'
    __table_args__ = (
        Index('ix_devices_device_id', 'device_id'),
        Index('ix_devices_mac', 'mac'),
        Index('ix_devices_desired_tier', 'desired_tier'),
    )

    ip: Mapped[str] = mapped_column(String(45), primary_key=True)
    device_id: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    mac: Mapped[str | None] = mapped_column(String(17))
    device_type: Mapped[str | None] = mapped_column(String(64))
    enrollment_status: Mapped[str] = mapped_column(String(32), default='enrolled')
    trust: Mapped[float | None] = mapped_column()
    desired_tier: Mapped[str | None] = mapped_column(String(16))
    applied_tier: Mapped[str | None] = mapped_column(String(16))
    requested_tier: Mapped[str | None] = mapped_column(String(16))
    verified_tier: Mapped[str | None] = mapped_column(String(16))
    enforcement_state: Mapped[str | None] = mapped_column(String(32))
    first_seen_at: Mapped[str | None] = mapped_column(String(32))
    last_seen_at: Mapped[str | None] = mapped_column(String(32))
    enrolled_at: Mapped[str | None] = mapped_column(String(32))
    previous_ips: Mapped[list | None] = mapped_column(JsonType)
    state: Mapped[dict] = mapped_column(JsonType, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    model = relationship('DeviceModel', back_populates='device', uselist=False,
                         cascade='all, delete-orphan')


class DeviceMac(Base):
    __tablename__ = 'device_mac'

    mac: Mapped[str] = mapped_column(String(17), primary_key=True)
    ip: Mapped[str] = mapped_column(String(45), ForeignKey('devices.ip', ondelete='CASCADE'),
                                   nullable=False, unique=True)
    device_id: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(32), nullable=False)


class DeviceModel(Base):
    __tablename__ = 'device_models'

    ip: Mapped[str] = mapped_column(String(45), ForeignKey('devices.ip', ondelete='CASCADE'),
                                   primary_key=True)
    payload: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    device = relationship('Device', back_populates='model')


class FeatureWindow(Base):
    __tablename__ = 'feature_windows'
    __table_args__ = (Index('ix_windows_ip_id', 'ip', 'id'),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ip: Mapped[str] = mapped_column(String(45), ForeignKey('devices.ip', ondelete='CASCADE'),
                                   nullable=False)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    detail: Mapped[dict] = mapped_column(JsonType, nullable=False)


class DetectionEvent(Base):
    """Security / operator events (migrated from SQLite events.detail JSON)."""
    __tablename__ = 'detection_events'
    __table_args__ = (
        Index('ix_events_id_desc', 'id'),
        Index('ix_events_action', 'action'),
        Index('ix_events_ip', 'ip'),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    action: Mapped[str | None] = mapped_column(String(64))
    ip: Mapped[str | None] = mapped_column(String(45))
    detail: Mapped[dict] = mapped_column(JsonType, nullable=False)


class TrustHistory(Base):
    __tablename__ = 'trust_history'
    __table_args__ = (Index('ix_trust_hist_ip_id', 'ip', 'id'),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    ip: Mapped[str] = mapped_column(String(45), nullable=False)
    trust: Mapped[float | None] = mapped_column()
    previous_tier: Mapped[str | None] = mapped_column(String(16))
    tier: Mapped[str | None] = mapped_column(String(16))
    reason: Mapped[str | None] = mapped_column(String(128))
    detail: Mapped[dict | None] = mapped_column(JsonType)


class SecurityAlert(Base):
    __tablename__ = 'security_alerts'
    __table_args__ = (Index('ix_alerts_ip_id', 'ip', 'id'),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    ip: Mapped[str | None] = mapped_column(String(45))
    severity: Mapped[str] = mapped_column(String(16), default='info')
    alert_type: Mapped[str] = mapped_column(String(64), nullable=False)
    message: Mapped[str | None] = mapped_column(Text)
    detail: Mapped[dict | None] = mapped_column(JsonType)
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False)


class EnforcementEvent(Base):
    __tablename__ = 'enforcement_events'
    __table_args__ = (
        Index('ix_enf_id', 'id'),
        Index('ix_enf_ip_id', 'ip', 'id'),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    ip: Mapped[str | None] = mapped_column(String(45))
    desired_tier: Mapped[str | None] = mapped_column(String(16))
    applied_tier: Mapped[str | None] = mapped_column(String(16))
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    result: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_id: Mapped[str | None] = mapped_column(String(64))
    counters: Mapped[dict | None] = mapped_column(JsonType)
    detail: Mapped[dict | None] = mapped_column(JsonType)
    error: Mapped[str | None] = mapped_column(Text)


class SystemHealth(Base):
    __tablename__ = 'system_health'
    __table_args__ = (Index('ix_health_comp_id', 'component', 'id'),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    component: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    detail: Mapped[dict | None] = mapped_column(JsonType)


class Administrator(Base):
    """Administrator accounts (also used for Phase 1 JWT roles via role column)."""
    __tablename__ = 'administrators'

    username: Mapped[str] = mapped_column(String(64), primary_key=True)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False, default='admin')
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    password_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)


class AuthSession(Base):
    __tablename__ = 'authentication_sessions'
    __table_args__ = (Index('ix_sessions_user', 'username'), Index('ix_sessions_jti', 'jti', unique=True),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    jti: Mapped[str] = mapped_column(String(64), nullable=False)
    username: Mapped[str] = mapped_column(
        String(64), ForeignKey('administrators.username', ondelete='CASCADE'), nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    client_ip: Mapped[str | None] = mapped_column(String(45))
    user_agent: Mapped[str | None] = mapped_column(String(256))


class AdminAuditLog(Base):
    __tablename__ = 'administrative_audit_logs'
    __table_args__ = (Index('ix_admin_audit_id', 'id'),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    username: Mapped[str | None] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target: Mapped[str | None] = mapped_column(String(128))
    detail: Mapped[dict | None] = mapped_column(JsonType)
    result: Mapped[str] = mapped_column(String(16), default='ok')


class LoginAttempt(Base):
    __tablename__ = 'login_attempts'
    __table_args__ = (Index('ix_login_attempts_user_ts', 'username', 'ts'),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    username: Mapped[str | None] = mapped_column(String(64))
    client_ip: Mapped[str | None] = mapped_column(String(45))
    success: Mapped[bool] = mapped_column(Boolean, default=False)
    detail: Mapped[str | None] = mapped_column(String(128))


class BackupRecord(Base):
    __tablename__ = 'backup_records'

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    path: Mapped[str] = mapped_column(Text, nullable=False)
    backend: Mapped[str] = mapped_column(String(32), default='postgresql')
    ok: Mapped[bool] = mapped_column(Boolean, default=False)
    detail: Mapped[dict | None] = mapped_column(JsonType)


class MigrationImportKey(Base):
    """Idempotency ledger for SQLite→PG migration (entity + source row id)."""
    __tablename__ = 'migration_import_keys'
    __table_args__ = (Index('ix_mig_keys_entity', 'entity'),)

    entity: Mapped[str] = mapped_column(String(32), primary_key=True)
    source_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    dest_id: Mapped[int | None] = mapped_column(BigInteger)
    imported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())
