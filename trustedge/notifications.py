"""Phase 1 / Phase 2 email notifications.

Backends (TRUSTEDGE_EMAIL_BACKEND):
  - mailhog  — unauthenticated SMTP to a local MailHog (lab default)
  - smtp     — authenticated external SMTP (STARTTLS / SSL as configured)

Disabled unless a host is set (or TRUSTEDGE_MAIL_ENABLED=1 with host).
SMTP failures never raise into capture / evaluation / API paths.
Delivery runs on a background worker thread so callers are not blocked.
"""
from __future__ import annotations

import hashlib
import logging
import os
import queue
import smtplib
import ssl
import threading
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Any


_log = logging.getLogger('trustedge.notifications')

# Actions that may generate operator email (never window / packet / poll spam).
_NOTIFY_ACTIONS = frozenset({
    'tier_changed',
    'enforcement_failed',
    'detection_failed',
    'attack_simulation_started',
    'evaluator_health',
    'physical_tier_transition',
    'physical_anomaly',
})

# In-memory dedupe for identical events (tier transitions, etc.).
_DEDUPE_TTL_SEC = 300
_DEDUPE_MAX = 512

# Extra cooldown for repetitive physical ML anomaly windows (not hard rules /
# not tier transitions). Survives process lifetime; watermark covers restarts.
_ANOMALY_COOLDOWN_DEFAULT_SEC = 900

_lock = threading.Lock()
_dedupe: dict[str, float] = {}
_anomaly_cooldown: dict[str, float] = {}
_stats = {
    'sent': 0,
    'queued': 0,
    'suppressed_dedupe': 0,
    'suppressed_cooldown': 0,
    'suppressed_disabled': 0,
    'errors': 0,
}

_send_q: queue.Queue | None = None
_worker_started = False


def _env_truthy(val: str | None) -> bool | None:
    if val is None:
        return None
    text = str(val).strip().lower()
    if text in ('1', 'true', 'yes', 'on'):
        return True
    if text in ('0', 'false', 'no', 'off'):
        return False
    return None


def mail_config(env=None) -> dict[str, Any]:
    """Resolve mail settings from environment (no secrets logged)."""
    env = env or os.environ
    host = (env.get('TRUSTEDGE_SMTP_HOST') or '').strip()
    enabled_flag = _env_truthy(env.get('TRUSTEDGE_MAIL_ENABLED'))
    enabled = bool(host) and enabled_flag is not False
    if enabled_flag is True and not host:
        enabled = False

    backend = (env.get('TRUSTEDGE_EMAIL_BACKEND') or '').strip().lower()
    username_peek = (env.get('TRUSTEDGE_SMTP_USERNAME') or '').strip()
    if not backend:
        # Unauthenticated lab SMTP (MailHog / test sinks) vs authenticated external.
        backend = 'smtp' if username_peek else 'mailhog'
    if backend not in ('mailhog', 'smtp'):
        backend = 'mailhog'

    # Prefer TRUSTEDGE_EMAIL_* names; fall back to legacy TRUSTEDGE_SMTP_*.
    from_addr = (
        env.get('TRUSTEDGE_EMAIL_FROM')
        or env.get('TRUSTEDGE_SMTP_FROM')
        or 'trustedge@localhost'
    ).strip()
    to_addr = (
        env.get('TRUSTEDGE_EMAIL_TO')
        or env.get('TRUSTEDGE_SMTP_TO')
        or 'REPLACE_WITH_OPERATOR_EMAIL@example.com'
    ).strip()

    port = int(env.get('TRUSTEDGE_SMTP_PORT') or ('1025' if backend == 'mailhog' else '587'))
    use_tls_flag = _env_truthy(env.get('TRUSTEDGE_SMTP_USE_TLS'))
    use_ssl_flag = _env_truthy(env.get('TRUSTEDGE_SMTP_USE_SSL'))
    # Defaults: mailhog → plain; smtp port 465 → SSL; otherwise STARTTLS when smtp.
    if use_ssl_flag is None and use_tls_flag is None:
        if backend == 'mailhog':
            use_tls, use_ssl = False, False
        elif port == 465:
            use_tls, use_ssl = False, True
        else:
            use_tls, use_ssl = True, False
    else:
        use_ssl = bool(use_ssl_flag)
        use_tls = bool(use_tls_flag) if use_tls_flag is not None else (not use_ssl)

    username = (env.get('TRUSTEDGE_SMTP_USERNAME') or '').strip()
    password = env.get('TRUSTEDGE_SMTP_PASSWORD') or ''
    timeout = float(env.get('TRUSTEDGE_SMTP_TIMEOUT') or '10')
    cooldown = float(
        env.get('TRUSTEDGE_ANOMALY_EMAIL_COOLDOWN_SEC')
        or _ANOMALY_COOLDOWN_DEFAULT_SEC
    )

    return {
        'enabled': enabled,
        'backend': backend,
        'host': host,
        'port': port,
        'from_addr': from_addr,
        'to_addr': to_addr,
        'username': username,
        'password': password,
        'use_tls': use_tls,
        'use_ssl': use_ssl,
        'timeout': timeout,
        'anomaly_cooldown_sec': max(0.0, cooldown),
        # Placeholder until operator supplies a real recipient.
        'to_is_placeholder': to_addr.endswith('@example.com')
            or to_addr in ('operator@localhost', 'operator@lab.local'),
    }


def observation_context_for_ip(ip: str | None) -> str | None:
    text = str(ip or '').strip()
    if not text:
        return None
    if text.startswith('172.20.') or text in {
        '172.20.0.10', '172.20.0.11', '172.20.0.12', '172.20.0.13', '172.20.0.14',
    }:
        return 'docker_simulation'
    if text.startswith('192.168.10.'):
        return 'physical_observation'
    return None


def _dedupe_key(action: str, detail: dict) -> str:
    # Physical anomalies: stable MAC + window_id + event_type (no poll spam).
    if action == 'physical_anomaly' and (
            detail.get('window_id') is not None or detail.get('event_id')):
        parts = [
            action,
            str(detail.get('mac') or ''),
            str(detail.get('window_id') if detail.get('window_id') is not None
                else detail.get('event_id') or ''),
            str(detail.get('event_type') or detail.get('layer') or ''),
            str(detail.get('observation_context') or 'physical_observation'),
        ]
    else:
        parts = [
            action,
            str(detail.get('ip') or ''),
            str(detail.get('mac') or ''),
            str(detail.get('tier') or detail.get('new_tier') or ''),
            str(detail.get('previous') or detail.get('old_tier') or ''),
            str(detail.get('observation_context') or ''),
            str(detail.get('reason') or detail.get('error') or ''),
            str(detail.get('window_id') or ''),
            str(detail.get('event_type') or ''),
        ]
    raw = '|'.join(parts)
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def _anomaly_cooldown_key(detail: dict) -> str:
    return '|'.join([
        'ml_anomaly',
        str(detail.get('mac') or detail.get('ip') or ''),
        str(detail.get('observation_context') or 'physical_observation'),
        str(detail.get('event_type') or 'ml_anomaly_observation'),
    ])


def _prune_dedupe(now: float) -> None:
    stale = [k for k, ts in _dedupe.items() if now - ts > _DEDUPE_TTL_SEC]
    for k in stale:
        _dedupe.pop(k, None)
    if len(_dedupe) > _DEDUPE_MAX:
        oldest = sorted(_dedupe.items(), key=lambda kv: kv[1])[: len(_dedupe) - _DEDUPE_MAX]
        for k, _ in oldest:
            _dedupe.pop(k, None)


def should_notify(action: str | None, detail: dict | None = None) -> bool:
    if not action or action not in _NOTIFY_ACTIONS:
        return False
    detail = detail or {}
    if action in ('window', 'policy_applied'):
        return False
    cfg = mail_config()
    if not cfg['enabled']:
        return False

    # Separate path: cooldown only for repetitive ML anomaly observations.
    et = str(detail.get('event_type') or '')
    if action == 'physical_anomaly' and et == 'ml_anomaly_observation':
        cool = float(cfg.get('anomaly_cooldown_sec') or 0)
        if cool > 0:
            key = _anomaly_cooldown_key(detail)
            now = time.time()
            with _lock:
                last = _anomaly_cooldown.get(key)
                if last is not None and (now - last) < cool:
                    _stats['suppressed_cooldown'] += 1
                    return False
                _anomaly_cooldown[key] = now

    key = _dedupe_key(action, detail)
    now = time.time()
    with _lock:
        _prune_dedupe(now)
        if key in _dedupe:
            _stats['suppressed_dedupe'] += 1
            return False
        _dedupe[key] = now
    return True


def build_message(action: str, detail: dict, cfg: dict | None = None) -> EmailMessage:
    cfg = cfg or mail_config()
    ip = detail.get('ip')
    mac = detail.get('mac')
    ctx = detail.get('observation_context') or observation_context_for_ip(ip)
    when = detail.get('ts') or datetime.now(timezone.utc).isoformat()
    if isinstance(when, (int, float)):
        when = datetime.fromtimestamp(float(when), tz=timezone.utc).isoformat()

    subject_bits = ['[TrustEdge]', action]
    if ctx:
        subject_bits.append(f'({ctx})')
    if ip:
        subject_bits.append(str(ip))
    elif mac:
        subject_bits.append(str(mac))
    subject = ' '.join(subject_bits)

    backend = cfg.get('backend') or 'mailhog'
    delivery_note = (
        'Delivery backend: mailhog (local capture only — not external delivery).'
        if backend == 'mailhog'
        else 'Delivery backend: smtp (authenticated external SMTP).'
    )

    lines = [
        f'Action: {action}',
        f'Timestamp: {when}',
        f'Observation context: {ctx or "unclassified"}',
        f'Device IP: {ip or "—"}',
        f'Device MAC: {mac or "—"}',
        f'Tier: {detail.get("tier") or detail.get("new_tier") or "—"}',
        f'Previous tier: {detail.get("previous") or detail.get("old_tier") or "—"}',
        f'Trust: {detail.get("trust") if detail.get("trust") is not None else "—"}',
        f'Score: {detail.get("score") if detail.get("score") is not None else "—"}',
        f'Event type: {detail.get("event_type") or "—"}',
        f'Window ID: {detail.get("window_id") if detail.get("window_id") is not None else "—"}',
        f'Reason: {detail.get("reason") or detail.get("error") or "—"}',
        '',
        'This message was generated by TrustEdge notifications.',
        delivery_note,
    ]
    msg = EmailMessage()
    msg['Subject'] = subject
    msg['From'] = cfg['from_addr']
    msg['To'] = cfg['to_addr']
    msg['X-TrustEdge-Action'] = action
    msg['X-TrustEdge-Email-Backend'] = backend
    if ctx:
        msg['X-TrustEdge-Observation-Context'] = ctx
    if ip:
        msg['X-TrustEdge-Device-IP'] = str(ip)
    if mac:
        msg['X-TrustEdge-Device-MAC'] = str(mac)
    msg.set_content('\n'.join(lines))
    return msg


def _smtp_send(msg: EmailMessage, cfg: dict) -> None:
    """Blocking SMTP send. Raises on failure. Never logs password."""
    host = cfg['host']
    port = int(cfg['port'])
    timeout = float(cfg['timeout'])
    context = ssl.create_default_context()

    if cfg.get('use_ssl'):
        with smtplib.SMTP_SSL(host, port, timeout=timeout, context=context) as smtp:
            if cfg.get('username'):
                smtp.login(cfg['username'], cfg['password'])
            smtp.send_message(msg)
        return

    with smtplib.SMTP(host, port, timeout=timeout) as smtp:
        smtp.ehlo()
        if cfg.get('use_tls'):
            smtp.starttls(context=context)
            smtp.ehlo()
        if cfg.get('username'):
            smtp.login(cfg['username'], cfg['password'])
        smtp.send_message(msg)


def _ensure_worker() -> None:
    global _send_q, _worker_started
    with _lock:
        if _worker_started:
            return
        _send_q = queue.Queue(maxsize=256)
        _worker_started = True

    def _loop():
        while True:
            item = _send_q.get()
            if item is None:
                continue
            msg, cfg = item
            try:
                _smtp_send(msg, cfg)
                with _lock:
                    _stats['sent'] += 1
                _log.info(
                    'email_delivered backend=%s action=%s to_set=%s',
                    cfg.get('backend'), msg.get('X-TrustEdge-Action'),
                    bool(cfg.get('to_addr')),
                )
            except Exception as exc:
                with _lock:
                    _stats['errors'] += 1
                _log.warning(
                    'email_delivery_failed backend=%s host=%s port=%s err=%s',
                    cfg.get('backend'), cfg.get('host'), cfg.get('port'),
                    type(exc).__name__,
                )
            finally:
                _send_q.task_done()

    t = threading.Thread(target=_loop, name='te-mail-smtp-worker', daemon=True)
    t.start()


def send_message(msg: EmailMessage, cfg: dict | None = None, *, sync: bool = False) -> bool:
    """Queue (default) or synchronously deliver one message. Never raises."""
    cfg = cfg or mail_config()
    if not cfg['enabled'] or not cfg['host']:
        with _lock:
            _stats['suppressed_disabled'] += 1
        return False
    # Refuse accidental external send while recipient is still a placeholder.
    if cfg.get('backend') == 'smtp' and cfg.get('to_is_placeholder'):
        with _lock:
            _stats['suppressed_disabled'] += 1
        _log.warning(
            'smtp_backend_refused_placeholder_recipient set TRUSTEDGE_EMAIL_TO'
        )
        return False
    try:
        if sync:
            _smtp_send(msg, cfg)
            with _lock:
                _stats['sent'] += 1
            return True
        _ensure_worker()
        assert _send_q is not None
        try:
            _send_q.put_nowait((msg, dict(cfg)))
        except queue.Full:
            with _lock:
                _stats['errors'] += 1
            _log.warning('email_queue_full dropping message')
            return False
        with _lock:
            _stats['queued'] += 1
        return True
    except Exception:
        with _lock:
            _stats['errors'] += 1
        return False


def notify_event(action: str | None = None, **detail) -> bool:
    """Fire-and-forget notification for a storage/evaluator event.

    Safe to call from hot paths: all failures are swallowed. Delivery is
    asynchronous so SMTP RTT never blocks detection or the dashboard.
    """
    try:
        action = action or detail.get('action')
        if not action:
            return False
        payload = dict(detail)
        payload.setdefault('action', action)
        if not payload.get('observation_context'):
            payload['observation_context'] = observation_context_for_ip(payload.get('ip'))
        if not should_notify(action, payload):
            if not mail_config()['enabled']:
                with _lock:
                    _stats['suppressed_disabled'] += 1
            return False
        msg = build_message(action, payload)
        return send_message(msg)
    except Exception:
        with _lock:
            _stats['errors'] += 1
        return False


def notify_stats() -> dict[str, int]:
    with _lock:
        return dict(_stats)


def reset_notify_state_for_tests() -> None:
    """Test-only: clear dedupe + cooldown + counters."""
    with _lock:
        _dedupe.clear()
        _anomaly_cooldown.clear()
        for k in _stats:
            _stats[k] = 0
