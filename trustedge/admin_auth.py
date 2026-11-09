"""Administrator authentication: Argon2id hashing, sessions, rate limits.

Complements phase1_auth JWT issuance. Passwords never logged.
"""
from __future__ import annotations

import getpass
import os
import re
import secrets
import sys
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from . import phase1_auth

_HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
_STRONG = re.compile(r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{12,}$')


def hash_password(password: str) -> str:
    if not isinstance(password, str) or len(password) < 12:
        raise ValueError('password must be at least 12 characters')
    if not _STRONG.match(password):
        raise ValueError('password must include upper, lower, and digit')
    return _HASHER.hash(password)


def verify_password(password: str, encoded: str) -> bool:
    if not encoded:
        return False
    if encoded.startswith('$argon2'):
        try:
            return _HASHER.verify(encoded, password)
        except (VerifyMismatchError, Exception):
            return False
    # Legacy PBKDF2 hashes from Phase 1 seed users
    return phase1_auth.verify_password_hash(password, encoded)


def needs_rehash(encoded: str) -> bool:
    return not (encoded or '').startswith('$argon2')


def strong_password_ok(password: str) -> bool:
    return bool(isinstance(password, str) and _STRONG.match(password))


def bootstrap_admin(storage, username: str = 'admin', password: str | None = None) -> str:
    """Create the initial administrator. Refuses if any admin already exists."""
    if storage.user_count():
        raise RuntimeError('administrators already exist; refuse duplicate bootstrap')
    if password is None:
        password = os.environ.get('TRUSTEDGE_BOOTSTRAP_ADMIN_PASSWORD', '').strip()
    if not password:
        if sys.stdin.isatty():
            password = getpass.getpass('New administrator password: ')
            confirm = getpass.getpass('Confirm password: ')
            if password != confirm:
                raise ValueError('passwords do not match')
        else:
            raise ValueError('set TRUSTEDGE_BOOTSTRAP_ADMIN_PASSWORD or use a TTY')
    if not strong_password_ok(password):
        raise ValueError('password must be ≥12 chars with upper, lower, and digit')
    if not storage.create_user(username, hash_password(password), 'admin'):
        raise RuntimeError('failed to create administrator')
    if hasattr(storage, 'record_admin_audit'):
        with storage.transaction():
            storage.record_admin_audit(username, 'bootstrap_admin', target=username)
    return username


def login_allowed(storage, username: str, window_seconds: int = 300, max_failures: int = 8) -> bool:
    if not hasattr(storage, 'recent_failed_logins'):
        return True
    since = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
    return storage.recent_failed_logins(username, since) < max_failures


def issue_session(storage, username: str, role: str, secret: str, client_ip=None, user_agent=None):
    """Create JWT + persisted session jti for revocation."""
    jti = secrets.token_hex(16)
    token = phase1_auth.make_token(username, role, secret)
    # Embed jti by minting custom token
    import base64
    import hashlib
    import hmac
    import json
    import time
    now = int(time.time())
    exp = now + phase1_auth.jwt_expiry_seconds()
    header = phase1_auth._b64url_json({'alg': 'HS256', 'typ': 'JWT'})
    payload = phase1_auth._b64url_json({
        'sub': username, 'role': role, 'iat': now, 'exp': exp, 'jti': jti,
    })
    signing = f'{header}.{payload}'.encode()
    sig = phase1_auth._b64url(hmac.new(secret.encode(), signing, hashlib.sha256).digest())
    token = f'{header}.{payload}.{sig}'
    if hasattr(storage, 'create_auth_session'):
        with storage.transaction():
            storage.create_auth_session(
                jti, username, role,
                datetime.fromtimestamp(exp, tz=timezone.utc),
                client_ip=client_ip, user_agent=user_agent,
            )
    return token, jti, exp


def decode_session(storage, token: str, secret: str):
    payload = phase1_auth.decode_token(token, secret)
    if payload is None:
        return None
    # Re-decode to get jti (phase1 decode_token strips unknown? it returns full payload)
    jti = payload.get('jti')
    if jti and hasattr(storage, 'session_revoked') and storage.session_revoked(jti):
        return None
    return {'username': payload['sub'], 'role': payload['role'], 'jti': jti}
