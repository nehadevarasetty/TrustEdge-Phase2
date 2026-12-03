"""SQLite owns device state and trusted local serialized model bundles.

Phase A/B hardening: WAL-backed local persistence with additive schema migrations.
No cloud backends. Detection/trust algorithms live elsewhere and stay frozen.
"""
import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = 4

# Retention bounds (rows). Tuned for Pi SD-card wear vs operator visibility.
WINDOWS_PER_DEVICE = 300
WINDOWS_TOTAL = 10000
EVENTS_TOTAL = 10000
ENFORCEMENT_TOTAL = 5000
# Prefer pruning high-volume noise before security history.
_PRUNE_FIRST_ACTIONS = frozenset({'window', 'policy_applied'})
_MAC_RE = re.compile(r'^([0-9A-Fa-f]{2}([-:])){5}[0-9A-Fa-f]{2}$|^[0-9A-Fa-f]{12}$')


def _utc_now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def normalize_mac(mac):
    """Return canonical lowercase aa:bb:… MAC, or None."""
    if mac is None:
        return None
    if not isinstance(mac, str):
        raise ValueError('mac must be a string')
    text = mac.strip()
    if not text:
        return None
    if not _MAC_RE.match(text):
        raise ValueError('invalid mac address')
    hex_only = re.sub(r'[^0-9A-Fa-f]', '', text).lower()
    if len(hex_only) != 12:
        raise ValueError('invalid mac address')
    return ':'.join(hex_only[i:i + 2] for i in range(0, 12, 2))


class Storage:
    def __init__(self, path, mode):
        self.path = path
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=30.0)
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA busy_timeout=5000")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS devices (ip TEXT PRIMARY KEY, state TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS models (
            ip TEXT PRIMARY KEY REFERENCES devices(ip) ON DELETE CASCADE,
            payload BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS windows (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL REFERENCES devices(ip) ON DELETE CASCADE,
            ts TEXT DEFAULT CURRENT_TIMESTAMP,
            detail TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS windows_ip_id ON windows(ip,id);
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY,
            ts TEXT DEFAULT CURRENT_TIMESTAMP,
            detail TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin','operator','viewer')),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        """)
        existing = self.db.execute("SELECT value FROM metadata WHERE key='mode'").fetchone()
        if existing and existing[0] != mode:
            self.db.close()
            raise ValueError("Simulation and live databases must be separate")
        self.db.execute("INSERT OR IGNORE INTO metadata VALUES ('mode', ?)", (mode,))
        self.db.commit()
        self._migrate()

    def _migrate(self):
        """Additive, idempotent schema upgrades. Never drop user data."""
        raw = self.get_meta('schema_version')
        try:
            version = int(raw) if raw is not None else 1
        except (TypeError, ValueError):
            version = 1
        if version < 2:
            self.db.executescript("""
            CREATE TABLE IF NOT EXISTS enforcement (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                ip TEXT,
                desired_tier TEXT,
                applied_tier TEXT,
                action TEXT NOT NULL,
                result TEXT NOT NULL,
                rule_id TEXT,
                counters TEXT,
                detail TEXT,
                error TEXT
            );
            CREATE INDEX IF NOT EXISTS enforcement_ts ON enforcement(id DESC);
            CREATE INDEX IF NOT EXISTS enforcement_ip_id ON enforcement(ip, id DESC);
            CREATE TABLE IF NOT EXISTS system_health (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                component TEXT NOT NULL,
                status TEXT NOT NULL,
                detail TEXT
            );
            CREATE INDEX IF NOT EXISTS system_health_comp ON system_health(component, id DESC);
            CREATE INDEX IF NOT EXISTS events_id_desc ON events(id DESC);
            """)
            try:
                self.db.execute(
                    "CREATE INDEX IF NOT EXISTS events_action "
                    "ON events(json_extract(detail,'$.action'), id DESC)"
                )
            except sqlite3.OperationalError:
                pass
            self.set_meta('schema_version', '2')
            self.set_meta('schema_migrated_at', _utc_now())
            self.db.commit()
            version = 2
        if version < 3:
            self.db.executescript("""
            CREATE TABLE IF NOT EXISTS device_mac (
                mac TEXT PRIMARY KEY,
                ip TEXT NOT NULL UNIQUE,
                device_id TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS device_mac_ip ON device_mac(ip);
            CREATE INDEX IF NOT EXISTS device_mac_device_id ON device_mac(device_id);
            """)
            # Rebuild MAC index from existing device JSON without inventing identities.
            for ip, state in self.db.execute("SELECT ip, state FROM devices"):
                try:
                    device = json.loads(state)
                except json.JSONDecodeError:
                    continue
                mac = normalize_mac(device.get('mac')) if device.get('mac') else None
                if not mac:
                    continue
                device_id = device.get('device_id') or device.get('epoch') or ip
                self.db.execute(
                    "INSERT OR REPLACE INTO device_mac(mac,ip,device_id,updated_at) VALUES (?,?,?,?)",
                    (mac, ip, device_id, _utc_now()))
            self.set_meta('schema_version', '3')
            self.set_meta('schema_migrated_at', _utc_now())
            self.db.commit()
            version = 3
        if version < 4:
            self.db.executescript("""
            CREATE TABLE IF NOT EXISTS authentication_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                jti TEXT NOT NULL UNIQUE,
                username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                role TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                expires_at TEXT NOT NULL,
                revoked_at TEXT,
                client_ip TEXT,
                user_agent TEXT
            );
            CREATE INDEX IF NOT EXISTS auth_sessions_user ON authentication_sessions(username);
            CREATE TABLE IF NOT EXISTS administrative_audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                username TEXT,
                action TEXT NOT NULL,
                target TEXT,
                detail TEXT,
                result TEXT NOT NULL DEFAULT 'ok'
            );
            CREATE INDEX IF NOT EXISTS admin_audit_id ON administrative_audit_logs(id DESC);
            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                username TEXT,
                client_ip TEXT,
                success INTEGER NOT NULL DEFAULT 0,
                detail TEXT
            );
            CREATE INDEX IF NOT EXISTS login_attempts_user_ts ON login_attempts(username, ts);
            CREATE TABLE IF NOT EXISTS backup_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                path TEXT NOT NULL,
                backend TEXT NOT NULL DEFAULT 'sqlite',
                ok INTEGER NOT NULL DEFAULT 0,
                detail TEXT
            );
            """)
            self.set_meta('schema_version', str(SCHEMA_VERSION))
            self.set_meta('schema_migrated_at', _utc_now())
            self.db.commit()
            version = SCHEMA_VERSION
        if version < SCHEMA_VERSION:
            self.set_meta('schema_version', str(SCHEMA_VERSION))
            self.db.commit()

    @contextmanager
    def transaction(self):
        with self.db:
            yield

    def devices(self):
        return {ip: json.loads(state) for ip, state in self.db.execute("SELECT ip,state FROM devices")}

    def save(self, device):
        self.db.execute(
            "INSERT INTO devices VALUES (?,?) ON CONFLICT(ip) DO UPDATE SET state=excluded.state",
            (device['ip'], json.dumps(device)))
        self._sync_mac_index(device)

    def _sync_mac_index(self, device):
        ip = device.get('ip')
        if not ip:
            return
        self.db.execute("DELETE FROM device_mac WHERE ip=?", (ip,))
        mac = normalize_mac(device.get('mac')) if device.get('mac') else None
        if not mac:
            return
        device_id = device.get('device_id') or device.get('epoch') or ip
        # Enforce uniqueness: refuse to point the same MAC at two IPs silently.
        row = self.db.execute("SELECT ip, device_id FROM device_mac WHERE mac=?", (mac,)).fetchone()
        if row and row[0] != ip and row[1] != device_id:
            raise ValueError(f'mac {mac} already bound to {row[0]}')
        self.db.execute(
            "INSERT INTO device_mac(mac,ip,device_id,updated_at) VALUES (?,?,?,?) "
            "ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, device_id=excluded.device_id, "
            "updated_at=excluded.updated_at",
            (mac, ip, device_id, _utc_now()))

    def find_ip_by_mac(self, mac):
        mac = normalize_mac(mac)
        if not mac:
            return None
        row = self.db.execute("SELECT ip FROM device_mac WHERE mac=?", (mac,)).fetchone()
        return row[0] if row else None

    def find_device_by_mac(self, mac):
        ip = self.find_ip_by_mac(mac)
        if not ip:
            return None
        return self.devices().get(ip)

    def rebind_ip(self, old_ip, new_ip):
        """Move an enrolled device to a new IP, preserving models/windows/history.

        Requires the target IP to be free. Does not invent or merge identities.
        """
        from .registry import ipv4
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
        with self.transaction():
            self.db.execute(
                "INSERT INTO devices(ip,state) VALUES (?,?)",
                (new_ip, json.dumps(state)))
            self.db.execute("UPDATE models SET ip=? WHERE ip=?", (new_ip, old_ip))
            self.db.execute("UPDATE windows SET ip=? WHERE ip=?", (new_ip, old_ip))
            self.db.execute("UPDATE enforcement SET ip=? WHERE ip=?", (new_ip, old_ip))
            self.db.execute("DELETE FROM device_mac WHERE ip=?", (old_ip,))
            self.db.execute("DELETE FROM devices WHERE ip=?", (old_ip,))
            self._sync_mac_index(state)
            self.event(action='device_ip_rebound', previous_ip=old_ip, ip=new_ip,
                       device_id=state.get('device_id') or state.get('epoch'),
                       mac=state.get('mac'))
        return new_ip

    def model(self, ip):
        row = self.db.execute('SELECT payload FROM models WHERE ip=?', (ip,)).fetchone()
        return row[0] if row else None

    def has_model(self, ip):
        return bool(self.db.execute(
            'SELECT EXISTS(SELECT 1 FROM models WHERE ip=?)', (ip,)).fetchone()[0])

    def save_model(self, ip, payload):
        self.db.execute(
            'INSERT INTO models VALUES (?,?) ON CONFLICT(ip) DO UPDATE SET payload=excluded.payload',
            (ip, payload))

    def delete_model(self, ip):
        self.db.execute('DELETE FROM models WHERE ip=?', (ip,))

    def event(self, **detail):
        self.db.execute("INSERT INTO events(detail) VALUES (?)", (json.dumps(detail),))
        self._prune_events()
        # Lab SMTP notifications (MailHog). Never raise into detection path.
        try:
            from .notifications import notify_event
            notify_event(**detail)
        except Exception:
            pass

    def _prune_events(self):
        total = self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        if total <= EVENTS_TOTAL:
            return
        overflow = total - EVENTS_TOTAL
        # Delete oldest noisy actions first so security history lasts longer.
        placeholders = ','.join('?' for _ in _PRUNE_FIRST_ACTIONS)
        self.db.execute(
            f"DELETE FROM events WHERE id IN ("
            f" SELECT id FROM events WHERE json_extract(detail,'$.action') IN ({placeholders})"
            f" ORDER BY id ASC LIMIT ?)",
            (*_PRUNE_FIRST_ACTIONS, overflow))
        total = self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        if total <= EVENTS_TOTAL:
            return
        self.db.execute(
            "DELETE FROM events WHERE id <= (SELECT COALESCE(MAX(id),0)-? FROM events)",
            (EVENTS_TOTAL,))

    def events(self, actions=None, limit=200):
        """Return recent events, newest first.

        ``actions`` optionally filters to those action names. Tier-change UIs must
        filter — unfiltered LIMIT 200 is dominated by ``window`` / ``policy_applied``.
        """
        limit = max(1, min(int(limit), 5000))
        if actions:
            wanted = tuple(actions)
            placeholders = ','.join('?' for _ in wanted)
            try:
                rows = self.db.execute(
                    f"SELECT id,ts,detail FROM events "
                    f"WHERE json_extract(detail,'$.action') IN ({placeholders}) "
                    f"ORDER BY id DESC LIMIT ?",
                    (*wanted, limit),
                ).fetchall()
            except sqlite3.OperationalError:
                scanned = self.db.execute(
                    "SELECT id,ts,detail FROM events ORDER BY id DESC LIMIT ?",
                    (max(limit * 50, 2000),),
                ).fetchall()
                want = set(wanted)
                rows = []
                for i, t, d in scanned:
                    if json.loads(d).get('action') in want:
                        rows.append((i, t, d))
                        if len(rows) >= limit:
                            break
        else:
            rows = self.db.execute(
                "SELECT id,ts,detail FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(id=i, timestamp=t, **json.loads(d)) for i, t, d in rows]

    def record_window(self, ip, **detail):
        self.db.execute(
            'INSERT INTO windows(ip,detail) VALUES (?,?)', (ip, json.dumps(detail)))
        self.db.execute(
            'DELETE FROM windows WHERE ip=? AND id NOT IN '
            '(SELECT id FROM windows WHERE ip=? ORDER BY id DESC LIMIT ?)',
            (ip, ip, WINDOWS_PER_DEVICE))
        self.db.execute(
            'DELETE FROM windows WHERE id <= (SELECT COALESCE(MAX(id),0)-? FROM windows)',
            (WINDOWS_TOTAL,))

    def windows(self, ip=None, limit=300):
        limit = max(1, min(int(limit), 1000))
        where, params = ('WHERE ip=?', [ip]) if ip else ('', [])
        rows = self.db.execute(
            f'SELECT id,ip,ts,detail FROM windows {where} ORDER BY id DESC LIMIT ?',
            params + [limit])
        return [dict(id=i, ip=address, timestamp=ts, **json.loads(detail))
                for i, address, ts, detail in rows]

    def window_classification_counts(self, ip):
        """Cumulative normal/bad counts from retained windows (not streaks)."""
        from trustedge.window_counts import count_from_rows
        rows = self.windows(ip, WINDOWS_PER_DEVICE)
        return count_from_rows(rows, physical=False)

    def record_enforcement(self, *, action, result, ip=None, desired_tier=None,
                           applied_tier=None, rule_id=None, counters=None,
                           detail=None, error=None):
        self.db.execute(
            'INSERT INTO enforcement(ip,desired_tier,applied_tier,action,result,'
            'rule_id,counters,detail,error) VALUES (?,?,?,?,?,?,?,?,?)',
            (ip, desired_tier, applied_tier, action, result, rule_id,
             json.dumps(counters) if counters is not None else None,
             json.dumps(detail) if detail is not None else None,
             error))
        self.db.execute(
            'DELETE FROM enforcement WHERE id <= '
            '(SELECT COALESCE(MAX(id),0)-? FROM enforcement)',
            (ENFORCEMENT_TOTAL,))

    def enforcement(self, ip=None, limit=100):
        limit = max(1, min(int(limit), 1000))
        if ip:
            rows = self.db.execute(
                'SELECT id,ts,ip,desired_tier,applied_tier,action,result,rule_id,'
                'counters,detail,error FROM enforcement WHERE ip=? '
                'ORDER BY id DESC LIMIT ?', (ip, limit)).fetchall()
        else:
            rows = self.db.execute(
                'SELECT id,ts,ip,desired_tier,applied_tier,action,result,rule_id,'
                'counters,detail,error FROM enforcement '
                'ORDER BY id DESC LIMIT ?', (limit,)).fetchall()
        out = []
        for row in rows:
            (i, ts, address, desired, applied, action, result, rule_id,
             counters, detail, error) = row
            item = dict(id=i, timestamp=ts, ip=address, desired_tier=desired,
                        applied_tier=applied, action=action, result=result,
                        rule_id=rule_id, error=error)
            if counters:
                try:
                    item['counters'] = json.loads(counters)
                except json.JSONDecodeError:
                    item['counters'] = counters
            if detail:
                try:
                    item['detail'] = json.loads(detail)
                except json.JSONDecodeError:
                    item['detail'] = detail
            out.append(item)
        return out

    def record_health(self, component, status, detail=None):
        self.db.execute(
            'INSERT INTO system_health(component,status,detail) VALUES (?,?,?)',
            (component, status, json.dumps(detail) if detail is not None else None))
        self.db.execute(
            'DELETE FROM system_health WHERE id <= '
            '(SELECT COALESCE(MAX(id),0)-2000 FROM system_health)')

    def latest_health(self, component=None, limit=50):
        limit = max(1, min(int(limit), 500))
        if component:
            rows = self.db.execute(
                'SELECT id,ts,component,status,detail FROM system_health '
                'WHERE component=? ORDER BY id DESC LIMIT ?',
                (component, limit)).fetchall()
        else:
            rows = self.db.execute(
                'SELECT id,ts,component,status,detail FROM system_health '
                'ORDER BY id DESC LIMIT ?', (limit,)).fetchall()
        out = []
        for i, ts, comp, status, detail in rows:
            item = dict(id=i, timestamp=ts, component=comp, status=status)
            if detail:
                try:
                    item['detail'] = json.loads(detail)
                except json.JSONDecodeError:
                    item['detail'] = detail
            out.append(item)
        return out

    def checkpoint(self, mode='PASSIVE'):
        """Controlled WAL checkpoint. PASSIVE avoids blocking writers when busy."""
        allowed = {'PASSIVE', 'FULL', 'RESTART', 'TRUNCATE'}
        if mode not in allowed:
            raise ValueError('invalid checkpoint mode')
        row = self.db.execute(f'PRAGMA wal_checkpoint({mode})').fetchone()
        return dict(busy=row[0], log=row[1], checkpointed=row[2]) if row else {}

    def integrity_check(self):
        row = self.db.execute('PRAGMA integrity_check').fetchone()
        return row[0] if row else 'unknown'

    def counts(self):
        return dict(
            devices=self.db.execute('SELECT COUNT(*) FROM devices').fetchone()[0],
            models=self.db.execute('SELECT COUNT(*) FROM models').fetchone()[0],
            windows=self.db.execute('SELECT COUNT(*) FROM windows').fetchone()[0],
            events=self.db.execute('SELECT COUNT(*) FROM events').fetchone()[0],
            users=self.db.execute('SELECT COUNT(*) FROM users').fetchone()[0],
            enforcement=self.db.execute('SELECT COUNT(*) FROM enforcement').fetchone()[0],
        )

    def diagnostics(self):
        """Local observability snapshot — no secrets, no Tailscale dependency."""
        path = Path(self.path)
        sizes = {'main': path.stat().st_size if path.exists() else 0}
        for suffix, key in (('-wal', 'wal'), ('-shm', 'shm')):
            p = Path(str(path) + suffix)
            sizes[key] = p.stat().st_size if p.exists() else 0
        sizes['total'] = sum(sizes.values())
        last_fw = self.latest_health('firewall', limit=1)
        return {
            'path': str(path),
            'backend': 'sqlite',
            'schema_version': self.get_meta('schema_version'),
            'mode': self.get_meta('mode'),
            'integrity': self.integrity_check(),
            'counts': self.counts(),
            'file_bytes': sizes,
            'busy_timeout_ms': 5000,
            'journal_mode': self.db.execute('PRAGMA journal_mode').fetchone()[0],
            'foreign_keys': bool(self.db.execute('PRAGMA foreign_keys').fetchone()[0]),
            'retention': {
                'windows_per_device': WINDOWS_PER_DEVICE,
                'windows_total': WINDOWS_TOTAL,
                'events_total': EVENTS_TOTAL,
                'enforcement_total': ENFORCEMENT_TOTAL,
            },
            'last_firewall_health': last_fw[0] if last_fw else None,
            'database_health': {
                'ok': self.integrity_check() == 'ok',
                'backend': 'sqlite',
                'server_version': None,
            },
        }

    def user_count(self):
        return self.db.execute('SELECT COUNT(*) FROM users').fetchone()[0]

    def list_users(self):
        return [{'username': u, 'role': r, 'created_at': c}
                for u, r, c in self.db.execute(
                    'SELECT username, role, created_at FROM users ORDER BY username')]

    def get_user(self, username):
        row = self.db.execute(
            'SELECT username, password_hash, role, created_at FROM users WHERE username=?',
            (username,)).fetchone()
        if not row:
            return None
        return {'username': row[0], 'password_hash': row[1], 'role': row[2], 'created_at': row[3]}

    def create_user(self, username, password_hash, role):
        if role not in ('admin', 'operator', 'viewer'):
            raise ValueError('role must be admin, operator, or viewer')
        if not isinstance(username, str) or not username or len(username) > 64:
            raise ValueError('invalid username')
        try:
            with self.transaction():
                self.db.execute(
                    'INSERT INTO users(username, password_hash, role) VALUES (?,?,?)',
                    (username, password_hash, role))
            return True
        except sqlite3.IntegrityError:
            return False

    def delete_user(self, username):
        with self.transaction():
            cur = self.db.execute('DELETE FROM users WHERE username=?', (username,))
        return cur.rowcount > 0

    def update_user_role(self, username, role):
        if role not in ('admin', 'operator', 'viewer'):
            raise ValueError('role must be admin, operator, or viewer')
        with self.transaction():
            cur = self.db.execute('UPDATE users SET role=? WHERE username=?', (role, username))
        return cur.rowcount > 0

    def update_password_hash(self, username, password_hash):
        with self.transaction():
            cur = self.db.execute(
                'UPDATE users SET password_hash=? WHERE username=?',
                (password_hash, username))
        return cur.rowcount > 0

    def get_meta(self, key, default=None):
        row = self.db.execute('SELECT value FROM metadata WHERE key=?', (key,)).fetchone()
        return row[0] if row else default

    def set_meta(self, key, value):
        self.db.execute(
            "INSERT INTO metadata(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value))

    def delete_meta(self, key):
        self.db.execute('DELETE FROM metadata WHERE key=?', (key,))

    def record_admin_audit(self, username, action, target=None, detail=None, result='ok'):
        self.db.execute(
            'INSERT INTO administrative_audit_logs(username,action,target,detail,result) '
            'VALUES (?,?,?,?,?)',
            (username, action, target, json.dumps(detail) if detail is not None else None, result))

    def record_login_attempt(self, username, client_ip, success, detail=None):
        self.db.execute(
            'INSERT INTO login_attempts(username,client_ip,success,detail) VALUES (?,?,?,?)',
            (username, client_ip, 1 if success else 0, detail))

    def recent_failed_logins(self, username, since: datetime) -> int:
        since_s = since.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
        row = self.db.execute(
            'SELECT COUNT(*) FROM login_attempts WHERE username=? AND success=0 AND ts>=?',
            (username, since_s)).fetchone()
        return row[0] if row else 0

    def create_auth_session(self, jti, username, role, expires_at, client_ip=None, user_agent=None):
        if isinstance(expires_at, datetime):
            expires_at = expires_at.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
        self.db.execute(
            'INSERT INTO authentication_sessions'
            '(jti,username,role,expires_at,client_ip,user_agent) VALUES (?,?,?,?,?,?)',
            (jti, username, role, expires_at, client_ip, user_agent))

    def revoke_auth_session(self, jti):
        self.db.execute(
            'UPDATE authentication_sessions SET revoked_at=? WHERE jti=?',
            (_utc_now(), jti))

    def revoke_all_sessions(self, username):
        self.db.execute(
            'UPDATE authentication_sessions SET revoked_at=? '
            'WHERE username=? AND revoked_at IS NULL',
            (_utc_now(), username))

    def session_revoked(self, jti) -> bool:
        row = self.db.execute(
            'SELECT revoked_at FROM authentication_sessions WHERE jti=?', (jti,)).fetchone()
        return bool(row and row[0])

    def list_auth_sessions(self, username, limit=50):
        limit = max(1, min(int(limit), 200))
        rows = self.db.execute(
            'SELECT id,jti,role,created_at,expires_at,revoked_at,client_ip '
            'FROM authentication_sessions WHERE username=? ORDER BY id DESC LIMIT ?',
            (username, limit)).fetchall()
        return [dict(id=r[0], jti=r[1], role=r[2], created_at=r[3], expires_at=r[4],
                     revoked=bool(r[5]), client_ip=r[6]) for r in rows]

    def admin_audit(self, limit=100):
        limit = max(1, min(int(limit), 500))
        rows = self.db.execute(
            'SELECT id,ts,username,action,target,detail,result '
            'FROM administrative_audit_logs ORDER BY id DESC LIMIT ?', (limit,)).fetchall()
        out = []
        for r in rows:
            detail = r[5]
            if detail:
                try:
                    detail = json.loads(detail)
                except json.JSONDecodeError:
                    pass
            out.append(dict(id=r[0], timestamp=r[1], username=r[2], action=r[3],
                            target=r[4], detail=detail, result=r[6]))
        return out

    def record_backup(self, path, ok, detail=None):
        with self.transaction():
            self.db.execute(
                'INSERT INTO backup_records(path,backend,ok,detail) VALUES (?,?,?,?)',
                (path, 'sqlite', 1 if ok else 0,
                 json.dumps(detail) if detail is not None else None))

    def last_backup(self):
        row = self.db.execute(
            'SELECT id,ts,path,ok,detail FROM backup_records ORDER BY id DESC LIMIT 1'
        ).fetchone()
        if not row:
            return None
        detail = row[4]
        if detail:
            try:
                detail = json.loads(detail)
            except json.JSONDecodeError:
                pass
        return dict(id=row[0], timestamp=row[1], path=row[2], ok=bool(row[3]), detail=detail)

    def close(self):
        self.db.close()
