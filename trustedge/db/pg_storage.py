"""PostgreSQL Storage implementing the same gateway-facing API as SQLite Storage."""
from __future__ import annotations

import json
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from ..storage import (
    ENFORCEMENT_TOTAL,
    EVENTS_TOTAL,
    WINDOWS_PER_DEVICE,
    WINDOWS_TOTAL,
    normalize_mac,
)
from .engine import create_db_engine, ping_database
from .models import (
    Administrator,
    AdminAuditLog,
    AuthSession,
    BackupRecord,
    Base,
    DetectionEvent,
    Device,
    DeviceMac,
    DeviceModel,
    EnforcementEvent,
    FeatureWindow,
    LoginAttempt,
    MetadataRow,
    SecurityAlert,
    SystemHealth,
    TrustHistory,
)

SCHEMA_VERSION = 'pg-1'


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def _ts_str(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    return str(value).replace('T', ' ')[:19]


class PgStorage:
    """Drop-in operational backend for Gateway / Phase 1 API."""

    def __init__(self, url: str, mode: str):
        self.path = url.split('@')[-1] if '@' in url else 'postgresql'
        self.mode = mode
        self.url = url
        self.engine = create_db_engine(url)
        self._Session = sessionmaker(bind=self.engine, expire_on_commit=False, autoflush=False)
        Base.metadata.create_all(self.engine)
        # ThreadingHTTPServer handles requests concurrently. Thread-local Sessions
        # are only held across an explicit transaction(); standalone reads use
        # ephemeral checkouts so concurrent dashboard polls cannot exhaust the pool.
        self._local = threading.local()
        self.db = _SessionProxy(self)  # limited sqlite-like execute for rare call sites
        with self.transaction():
            existing = self.get_meta('mode')
            if existing and existing != mode:
                self.close()
                raise ValueError('Simulation and live databases must be separate')
            if not existing:
                self.set_meta('mode', mode)
            self.set_meta('schema_version', SCHEMA_VERSION)
            self.set_meta('backend', 'postgresql')

    def _s(self) -> Session:
        session = getattr(self._local, 'session', None)
        if session is None:
            session = self._Session()
            self._local.session = session
        return session

    def _tx_depth(self) -> int:
        return int(getattr(self._local, 'tx_depth', 0) or 0)

    @contextmanager
    def _ephemeral(self):
        """Checkout for a standalone read; always returned to the pool.

        Nested inside transaction() reuses the thread-local write Session.
        """
        if self._tx_depth() > 0:
            yield self._s()
            return
        session = self._Session()
        try:
            yield session
        finally:
            try:
                if session.in_transaction():
                    session.rollback()
            except Exception:
                try:
                    session.rollback()
                except Exception:
                    pass
            session.close()

    def release_thread(self) -> None:
        """Close this thread's Session so QueuePool connections are returned.

        ThreadingHTTPServer reuses worker threads; keeping a Session across
        requests holds a pool checkout and starves concurrent dashboard polls.

        Always rollback before close: SQLAlchemy autobegin leaves read-only
        SELECTs in an open transaction ("idle in transaction"), which still
        occupies a pool slot until rollback/close.
        """
        session = getattr(self._local, 'session', None)
        if session is None:
            return
        try:
            try:
                if session.in_transaction():
                    session.rollback()
            except Exception:
                try:
                    session.rollback()
                except Exception:
                    pass
            session.close()
        finally:
            self._local.session = None

    @contextmanager
    def transaction(self):
        self._local.tx_depth = self._tx_depth() + 1
        session = self._s()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            self._local.tx_depth = max(0, self._tx_depth() - 1)
            if self._tx_depth() <= 0:
                # Return checkout promptly after write paths (window flush, events).
                # HTTP handlers still call release_thread() in api.Handler.finally.
                self.release_thread()

    def devices(self) -> dict:
        with self._ephemeral() as session:
            rows = session.execute(select(Device)).scalars().all()
            out = {}
            for row in rows:
                state = dict(row.state or {})
                state['ip'] = row.ip
                out[row.ip] = state
            return out

    def save(self, device: dict):
        ip = device['ip']
        device_id = device.get('device_id') or device.get('epoch') or ip
        device = dict(device)
        device['device_id'] = device_id
        session = self._s()
        row = session.get(Device, ip)
        if row is None:
            row = Device(ip=ip, device_id=device_id, name=device.get('name') or ip, state=device)
            session.add(row)
        row.device_id = device_id
        row.name = device.get('name') or ip
        row.mac = normalize_mac(device.get('mac')) if device.get('mac') else None
        row.device_type = device.get('device_type')
        row.enrollment_status = device.get('enrollment_status') or 'enrolled'
        row.trust = device.get('trust')
        row.desired_tier = device.get('desired_tier')
        row.applied_tier = device.get('applied_tier')
        row.requested_tier = device.get('requested_tier')
        row.verified_tier = device.get('verified_tier')
        row.enforcement_state = device.get('enforcement_state')
        row.first_seen_at = device.get('first_seen_at')
        row.last_seen_at = device.get('last_seen_at')
        row.enrolled_at = device.get('enrolled_at')
        row.previous_ips = list(device.get('previous_ips') or [])
        row.state = device
        session.flush()
        self._sync_mac_index(device)

    def _sync_mac_index(self, device: dict):
        session = self._s()
        ip = device.get('ip')
        session.execute(delete(DeviceMac).where(DeviceMac.ip == ip))
        mac = normalize_mac(device.get('mac')) if device.get('mac') else None
        if not mac:
            return
        device_id = device.get('device_id') or device.get('epoch') or ip
        existing = session.get(DeviceMac, mac)
        if existing and existing.ip != ip and existing.device_id != device_id:
            raise ValueError(f'mac {mac} already bound to {existing.ip}')
        session.merge(DeviceMac(mac=mac, ip=ip, device_id=device_id, updated_at=_utc_now()))

    def find_ip_by_mac(self, mac):
        mac = normalize_mac(mac)
        if not mac:
            return None
        with self._ephemeral() as session:
            row = session.get(DeviceMac, mac)
            return row.ip if row else None

    def find_device_by_mac(self, mac):
        ip = self.find_ip_by_mac(mac)
        return self.devices().get(ip) if ip else None

    def rebind_ip(self, old_ip, new_ip):
        from ..registry import ipv4
        old_ip, new_ip = ipv4(old_ip), ipv4(new_ip)
        if old_ip == new_ip:
            return old_ip
        devices = self.devices()
        if old_ip not in devices:
            raise KeyError(old_ip)
        if new_ip in devices:
            raise ValueError('target IP already enrolled')
        state = devices[old_ip]
        previous = list(state.get('previous_ips') or [])
        if old_ip not in previous:
            previous.append(old_ip)
        state['previous_ips'] = previous
        state['ip'] = new_ip
        device_id = state.get('device_id') or state.get('epoch') or new_ip
        with self.transaction():
            session = self._s()
            old_row = session.get(Device, old_ip)
            # Free unique(device_id) before inserting the rebound row.
            if old_row is not None:
                old_row.device_id = f'{device_id}:rebind-pending'
                old_row.state = dict(old_row.state or {}, device_id=old_row.device_id)
                session.flush()
            self.save(state)
            session.execute(
                update(DeviceModel).where(DeviceModel.ip == old_ip).values(ip=new_ip))
            session.execute(
                update(FeatureWindow).where(FeatureWindow.ip == old_ip).values(ip=new_ip))
            session.execute(
                update(EnforcementEvent).where(EnforcementEvent.ip == old_ip).values(ip=new_ip))
            session.execute(delete(DeviceMac).where(DeviceMac.ip == old_ip))
            session.execute(delete(Device).where(Device.ip == old_ip))
            self._sync_mac_index(state)
            self.event(action='device_ip_rebound', previous_ip=old_ip, ip=new_ip,
                       device_id=device_id, mac=state.get('mac'))
        return new_ip

    def model(self, ip):
        with self._ephemeral() as session:
            row = session.get(DeviceModel, ip)
            return bytes(row.payload) if row else None

    def has_model(self, ip):
        with self._ephemeral() as session:
            return session.get(DeviceModel, ip) is not None

    def save_model(self, ip, payload):
        session = self._s()
        row = session.get(DeviceModel, ip)
        blob = bytes(payload)
        if row is None:
            session.add(DeviceModel(ip=ip, payload=blob))
        else:
            row.payload = blob

    def delete_model(self, ip):
        self._s().execute(delete(DeviceModel).where(DeviceModel.ip == ip))

    def event(self, **detail):
        action = detail.get('action')
        ip = detail.get('ip')
        session = self._s()
        session.add(DetectionEvent(action=action, ip=ip, detail=detail))
        if action == 'tier_changed':
            session.add(TrustHistory(
                ip=ip or '',
                trust=detail.get('trust'),
                previous_tier=detail.get('previous'),
                tier=detail.get('tier'),
                reason=detail.get('reason') or 'tier_changed',
                detail=detail,
            ))
        if action in ('enforcement_failed', 'detection_failed', 'attack_simulation_started'):
            session.add(SecurityAlert(
                ip=ip,
                severity='error' if 'fail' in (action or '') else 'warning',
                alert_type=action or 'event',
                message=str(detail.get('error') or detail.get('attack_type') or action),
                detail=detail,
            ))
        session.flush()
        self._prune_events()
        # Lab SMTP notifications (MailHog). Never raise into detection path.
        try:
            from ..notifications import notify_event
            notify_event(**detail)
        except Exception:
            pass

    def _prune_events(self):
        session = self._s()
        total = session.execute(select(func.count()).select_from(DetectionEvent)).scalar() or 0
        if total <= EVENTS_TOTAL:
            return
        overflow = total - EVENTS_TOTAL
        noisy = session.execute(
            select(DetectionEvent.id)
            .where(DetectionEvent.action.in_(('window', 'policy_applied')))
            .order_by(DetectionEvent.id.asc())
            .limit(overflow)
        ).scalars().all()
        if noisy:
            session.execute(delete(DetectionEvent).where(DetectionEvent.id.in_(noisy)))
        total = session.execute(select(func.count()).select_from(DetectionEvent)).scalar() or 0
        if total <= EVENTS_TOTAL:
            return
        max_id = session.execute(select(func.max(DetectionEvent.id))).scalar() or 0
        session.execute(delete(DetectionEvent).where(DetectionEvent.id <= max_id - EVENTS_TOTAL))

    def events(self, actions=None, limit=200):
        limit = max(1, min(int(limit), 5000))
        q = select(DetectionEvent).order_by(DetectionEvent.id.desc()).limit(limit)
        if actions:
            q = select(DetectionEvent).where(
                DetectionEvent.action.in_(tuple(actions))
            ).order_by(DetectionEvent.id.desc()).limit(limit)
        with self._ephemeral() as session:
            rows = session.execute(q).scalars().all()
            out = []
            for row in rows:
                item = dict(row.detail or {})
                item['id'] = row.id
                item['timestamp'] = _ts_str(row.ts)
                if row.action and 'action' not in item:
                    item['action'] = row.action
                out.append(item)
            return out

    def record_window(self, ip, **detail):
        session = self._s()
        session.add(FeatureWindow(ip=ip, detail=detail))
        session.flush()
        # Per-device retention
        keep = session.execute(
            select(FeatureWindow.id)
            .where(FeatureWindow.ip == ip)
            .order_by(FeatureWindow.id.desc())
            .limit(WINDOWS_PER_DEVICE)
        ).scalars().all()
        if keep:
            session.execute(
                delete(FeatureWindow).where(
                    FeatureWindow.ip == ip, FeatureWindow.id.not_in(keep)))
        max_id = session.execute(select(func.max(FeatureWindow.id))).scalar() or 0
        if max_id > WINDOWS_TOTAL:
            session.execute(delete(FeatureWindow).where(FeatureWindow.id <= max_id - WINDOWS_TOTAL))

    def windows(self, ip=None, limit=300):
        limit = max(1, min(int(limit), 1000))
        q = select(FeatureWindow).order_by(FeatureWindow.id.desc()).limit(limit)
        if ip:
            q = select(FeatureWindow).where(FeatureWindow.ip == ip).order_by(
                FeatureWindow.id.desc()).limit(limit)
        with self._ephemeral() as session:
            rows = session.execute(q).scalars().all()
            return [dict(id=r.id, ip=r.ip, timestamp=_ts_str(r.ts), **(r.detail or {})) for r in rows]

    def window_classification_counts(self, ip):
        """Cumulative normal/bad counts from retained windows (not streaks)."""
        from trustedge.window_counts import count_from_rows
        # Cap at per-device retention so we never invent history beyond storage.
        rows = self.windows(ip, WINDOWS_PER_DEVICE)
        return count_from_rows(rows, physical=False)

    def record_enforcement(self, *, action, result, ip=None, desired_tier=None,
                           applied_tier=None, rule_id=None, counters=None,
                           detail=None, error=None):
        session = self._s()
        session.add(EnforcementEvent(
            ip=ip, desired_tier=desired_tier, applied_tier=applied_tier,
            action=action, result=result, rule_id=rule_id,
            counters=counters, detail=detail, error=error))
        session.flush()
        max_id = session.execute(select(func.max(EnforcementEvent.id))).scalar() or 0
        if max_id > ENFORCEMENT_TOTAL:
            session.execute(
                delete(EnforcementEvent).where(EnforcementEvent.id <= max_id - ENFORCEMENT_TOTAL))

    def enforcement(self, ip=None, limit=100):
        limit = max(1, min(int(limit), 1000))
        q = select(EnforcementEvent).order_by(EnforcementEvent.id.desc()).limit(limit)
        if ip:
            q = select(EnforcementEvent).where(EnforcementEvent.ip == ip).order_by(
                EnforcementEvent.id.desc()).limit(limit)
        with self._ephemeral() as session:
            rows = session.execute(q).scalars().all()
            return [dict(
                id=r.id, timestamp=_ts_str(r.ts), ip=r.ip, desired_tier=r.desired_tier,
                applied_tier=r.applied_tier, action=r.action, result=r.result,
                rule_id=r.rule_id, counters=r.counters, detail=r.detail, error=r.error,
            ) for r in rows]

    def record_health(self, component, status, detail=None):
        session = self._s()
        session.add(SystemHealth(component=component, status=status, detail=detail))
        session.flush()
        max_id = session.execute(select(func.max(SystemHealth.id))).scalar() or 0
        if max_id > 2000:
            session.execute(delete(SystemHealth).where(SystemHealth.id <= max_id - 2000))

    def latest_health(self, component=None, limit=50):
        limit = max(1, min(int(limit), 500))
        q = select(SystemHealth).order_by(SystemHealth.id.desc()).limit(limit)
        if component:
            q = select(SystemHealth).where(SystemHealth.component == component).order_by(
                SystemHealth.id.desc()).limit(limit)
        with self._ephemeral() as session:
            rows = session.execute(q).scalars().all()
            return [dict(id=r.id, timestamp=_ts_str(r.ts), component=r.component,
                         status=r.status, detail=r.detail) for r in rows]

    def checkpoint(self, mode='PASSIVE'):
        return {'backend': 'postgresql', 'mode': mode, 'note': 'no WAL checkpoint required'}

    def integrity_check(self):
        try:
            with self.engine.connect() as conn:
                conn.execute(text('SELECT 1'))
            return 'ok'
        except Exception as exc:  # noqa: BLE001
            return f'error: {exc}'

    def counts(self):
        with self._ephemeral() as s:
            return dict(
                devices=s.execute(select(func.count()).select_from(Device)).scalar() or 0,
                models=s.execute(select(func.count()).select_from(DeviceModel)).scalar() or 0,
                windows=s.execute(select(func.count()).select_from(FeatureWindow)).scalar() or 0,
                events=s.execute(select(func.count()).select_from(DetectionEvent)).scalar() or 0,
                users=s.execute(select(func.count()).select_from(Administrator)).scalar() or 0,
                enforcement=s.execute(select(func.count()).select_from(EnforcementEvent)).scalar() or 0,
            )

    def diagnostics(self):
        # Never nest a pool checkout (ping) under an open thread-local Session —
        # that deadlocks when pool_size+overflow is already exhausted.
        self.release_thread()
        health = ping_database(self.engine)
        last_fw = self.latest_health('firewall', limit=1)
        pool = {
            'size': self.engine.pool.size(),
            'checked_in': self.engine.pool.checkedin(),
            'checked_out': self.engine.pool.checkedout(),
        }
        try:
            pool['overflow'] = self.engine.pool.overflow()
        except Exception:
            pass
        return {
            'path': self.path,
            'backend': 'postgresql',
            'schema_version': self.get_meta('schema_version'),
            'mode': self.get_meta('mode'),
            'integrity': self.integrity_check(),
            'counts': self.counts(),
            'database_health': {k: v for k, v in health.items() if k != 'error' or not health.get('ok')},
            'retention': {
                'windows_per_device': WINDOWS_PER_DEVICE,
                'windows_total': WINDOWS_TOTAL,
                'events_total': EVENTS_TOTAL,
                'enforcement_total': ENFORCEMENT_TOTAL,
            },
            'last_firewall_health': last_fw[0] if last_fw else None,
            'pool': pool,
        }

    def user_count(self):
        with self._ephemeral() as session:
            return session.execute(select(func.count()).select_from(Administrator)).scalar() or 0

    def list_users(self):
        with self._ephemeral() as session:
            rows = session.execute(
                select(Administrator).order_by(Administrator.username)).scalars().all()
            return [{'username': r.username, 'role': r.role,
                     'created_at': _ts_str(r.created_at)} for r in rows]

    def get_user(self, username):
        with self._ephemeral() as session:
            row = session.get(Administrator, username)
            if not row or row.disabled:
                return None
            return {
                'username': row.username,
                'password_hash': row.password_hash,
                'role': row.role,
                'created_at': _ts_str(row.created_at),
            }

    def create_user(self, username, password_hash, role):
        if role not in ('admin', 'operator', 'viewer'):
            raise ValueError('role must be admin, operator, or viewer')
        if not isinstance(username, str) or not username or len(username) > 64:
            raise ValueError('invalid username')
        try:
            with self.transaction():
                self._s().add(Administrator(
                    username=username, password_hash=password_hash, role=role))
            return True
        except IntegrityError:
            return False

    def delete_user(self, username):
        with self.transaction():
            res = self._s().execute(delete(Administrator).where(Administrator.username == username))
        return res.rowcount > 0

    def update_user_role(self, username, role):
        if role not in ('admin', 'operator', 'viewer'):
            raise ValueError('role must be admin, operator, or viewer')
        with self.transaction():
            res = self._s().execute(
                update(Administrator).where(Administrator.username == username).values(role=role))
        return res.rowcount > 0

    def update_password_hash(self, username, password_hash):
        with self.transaction():
            res = self._s().execute(
                update(Administrator).where(Administrator.username == username).values(
                    password_hash=password_hash,
                    password_changed_at=datetime.now(timezone.utc)))
        return res.rowcount > 0

    def get_meta(self, key, default=None):
        with self._ephemeral() as session:
            row = session.get(MetadataRow, key)
            return row.value if row else default

    def set_meta(self, key, value):
        session = self._s()
        row = session.get(MetadataRow, key)
        if row is None:
            session.add(MetadataRow(key=key, value=str(value)))
        else:
            row.value = str(value)

    def delete_meta(self, key):
        self._s().execute(delete(MetadataRow).where(MetadataRow.key == key))

    def record_admin_audit(self, username, action, target=None, detail=None, result='ok'):
        self._s().add(AdminAuditLog(
            username=username, action=action, target=target, detail=detail, result=result))

    def record_login_attempt(self, username, client_ip, success, detail=None):
        self._s().add(LoginAttempt(
            username=username, client_ip=client_ip, success=success, detail=detail))

    def recent_failed_logins(self, username, since: datetime) -> int:
        with self._ephemeral() as session:
            return session.execute(
                select(func.count()).select_from(LoginAttempt).where(
                    LoginAttempt.username == username,
                    LoginAttempt.success.is_(False),
                    LoginAttempt.ts >= since,
                )
            ).scalar() or 0

    def create_auth_session(self, jti, username, role, expires_at, client_ip=None, user_agent=None):
        self._s().add(AuthSession(
            jti=jti, username=username, role=role, expires_at=expires_at,
            client_ip=client_ip, user_agent=user_agent))

    def revoke_auth_session(self, jti):
        self._s().execute(
            update(AuthSession).where(AuthSession.jti == jti).values(
                revoked_at=datetime.now(timezone.utc)))

    def revoke_all_sessions(self, username):
        self._s().execute(
            update(AuthSession).where(
                AuthSession.username == username,
                AuthSession.revoked_at.is_(None),
            ).values(revoked_at=datetime.now(timezone.utc)))

    def session_revoked(self, jti) -> bool:
        with self._ephemeral() as session:
            row = session.execute(
                select(AuthSession).where(AuthSession.jti == jti)
            ).scalar_one_or_none()
            return bool(row and row.revoked_at)

    def list_auth_sessions(self, username, limit=50):
        with self._ephemeral() as session:
            rows = session.execute(
                select(AuthSession).where(AuthSession.username == username)
                .order_by(AuthSession.id.desc()).limit(limit)
            ).scalars().all()
        return [dict(
            id=r.id, jti=r.jti, role=r.role, created_at=_ts_str(r.created_at),
            expires_at=_ts_str(r.expires_at), revoked=bool(r.revoked_at),
            client_ip=r.client_ip,
        ) for r in rows]

    def admin_audit(self, limit=100):
        limit = max(1, min(int(limit), 1000))
        with self._ephemeral() as session:
            rows = session.execute(
                select(AdminAuditLog).order_by(AdminAuditLog.id.desc()).limit(limit)
            ).scalars().all()
            return [dict(
                id=r.id, timestamp=_ts_str(r.ts), username=r.username, action=r.action,
                target=r.target, detail=r.detail, result=r.result,
            ) for r in rows]

    def record_backup(self, path, ok, detail=None):
        with self.transaction():
            self._s().add(BackupRecord(path=path, ok=ok, detail=detail, backend='postgresql'))

    def last_backup(self):
        with self._ephemeral() as session:
            row = session.execute(
                select(BackupRecord).order_by(BackupRecord.id.desc()).limit(1)
            ).scalar_one_or_none()
            if not row:
                return None
            return dict(id=row.id, timestamp=_ts_str(row.ts), path=row.path, ok=row.ok,
                        detail=row.detail)

    def close(self):
        self.release_thread()
        self.engine.dispose()


class _SessionProxy:
    """Minimal shim for rare `storage.db.execute(...)` call sites in demos."""

    def __init__(self, storage: PgStorage):
        self._storage = storage

    def execute(self, *args, **kwargs):
        raise RuntimeError('raw SQL on PgStorage.db is not supported; use Storage API methods')
