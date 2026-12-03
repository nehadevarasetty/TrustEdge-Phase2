"""Watch physical Phase 1 state JSON and emit SMTP notifications.

Runs inside the dashboard/firewall process so SMTP stays on the internal
Compose `db` network (MailHog). Never imports into the evaluator process.
Never blocks capture — all work is best-effort and exception-swallowed.

Physical anomaly emails use a startup watermark (max window id). The watermark
is persisted on a host bind-mounted directory so firewall recreates do not
re-notify history. First sight of a higher id after a cold start still primes
without backfill when no persisted watermark exists yet.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from .notifications import notify_event


_DEFAULT_STATE = '/var/lib/trustedge-host/physical-phase1-state.json'
_DEFAULT_EVENTS = '/var/lib/trustedge-host/physical-phase1-events.json'
# Host-persisted via compose bind /var/lib/trustedge/notify → container path
# (directory mount so atomic os.replace() stays on the same filesystem).
_DEFAULT_WATERMARK = '/var/lib/trustedge/notify/physical-notify-watermark.json'
_lock = threading.Lock()
_last_status = None
_last_tiers: dict[str, str] = {}
_anomaly_watermark: int | None = None  # None = not primed
_notified_anomaly_ids: set[str] = set()
_started = False


def _state_path() -> Path:
    return Path(os.environ.get(
        'TRUSTEDGE_PHYSICAL_PHASE1_STATE',
        os.environ.get('TRUSTEDGE_PHYSICAL_STATE', _DEFAULT_STATE),
    ))


def _events_path() -> Path:
    return Path(os.environ.get(
        'TRUSTEDGE_PHYSICAL_EVENTS_SIDECAR',
        _DEFAULT_EVENTS,
    ))


def _watermark_path() -> Path:
    return Path(os.environ.get(
        'TRUSTEDGE_PHYSICAL_NOTIFY_WATERMARK',
        _DEFAULT_WATERMARK,
    ))


def _load_persisted_watermark() -> int | None:
    path = _watermark_path()
    try:
        raw = json.loads(path.read_text(encoding='utf-8'))
        if isinstance(raw, dict) and raw.get('max_window_id') is not None:
            return int(raw['max_window_id'])
    except Exception:
        return None
    return None


def _persist_watermark(value: int) -> None:
    path = _watermark_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + '.tmp')
        tmp.write_text(json.dumps({
            'schema': 'physical-notify-watermark-v1',
            'max_window_id': int(value),
            'updated_at': time.time(),
        }), encoding='utf-8')
        tmp.replace(path)
    except Exception:
        pass


def poll_physical_notifications(state_path=None) -> int:
    """Compare physical state to prior snapshot; notify on health/tier changes.

    Returns number of notify attempts (not deliveries). Safe when mail disabled.
    """
    global _last_status
    path = Path(state_path) if state_path else _state_path()
    try:
        raw = path.read_text(encoding='utf-8')
        state = json.loads(raw)
    except Exception:
        return 0
    if not isinstance(state, dict):
        return 0

    sent = 0
    status = state.get('evaluator_status')
    with _lock:
        prev = _last_status
        if status and status != prev and prev is not None:
            # Only notify transitions into degraded/unavailable (not chatter).
            if status in ('degraded', 'unavailable'):
                if notify_event(
                    action='evaluator_health',
                    observation_context='physical_observation',
                    tier=None,
                    previous=prev,
                    reason=state.get('fatal_reason') or f'status:{status}',
                    ts=state.get('updated_at'),
                    ipc_failures=(state.get('ipc_failure_counters') or {}).get('ipc_failures'),
                    loss_channel_health=state.get('loss_channel_health'),
                ):
                    sent += 1
                else:
                    sent += 1  # attempt counted even if deduped/disabled
        if status:
            _last_status = status

        for row in state.get('devices') or []:
            if not isinstance(row, dict):
                continue
            mac = (row.get('mac') or '').lower()
            if not mac or row.get('infrastructure'):
                continue
            tier = row.get('desired_tier')
            if not tier:
                continue
            prev_tier = _last_tiers.get(mac)
            if prev_tier and prev_tier != tier:
                notify_event(
                    action='physical_tier_transition',
                    observation_context='physical_observation',
                    ip=row.get('last_seen_ip'),
                    mac=mac,
                    previous=prev_tier,
                    tier=tier,
                    trust=row.get('trust'),
                    reason=row.get('tier_change_reason') or 'physical_tier_transition',
                    ts=state.get('updated_at'),
                )
                sent += 1
            _last_tiers[mac] = tier
    sent += poll_physical_anomaly_notifications()
    return sent


def poll_physical_anomaly_notifications(events_path=None) -> int:
    """Notify for *new* physical anomaly events above the watermark.

    Priming rules:
    - If a persisted watermark exists, load it (no historical flood on restart).
    - Else first call sets watermark to current max and returns 0.
    """
    global _anomaly_watermark
    path = Path(events_path) if events_path else _events_path()
    try:
        payload = json.loads(path.read_text(encoding='utf-8'))
    except Exception:
        return 0
    if not isinstance(payload, dict):
        return 0
    events = payload.get('events') or []
    if not isinstance(events, list):
        return 0
    max_win = int(payload.get('max_window_id') or 0)
    for e in events:
        if not isinstance(e, dict):
            continue
        wid = e.get('window_id')
        if wid is not None:
            try:
                max_win = max(max_win, int(wid))
            except (TypeError, ValueError):
                pass

    with _lock:
        if _anomaly_watermark is None:
            persisted = _load_persisted_watermark()
            if persisted is not None:
                _anomaly_watermark = int(persisted)
            else:
                _anomaly_watermark = max_win
                _persist_watermark(_anomaly_watermark)
                return 0

        sent = 0
        for e in events:
            if not isinstance(e, dict):
                continue
            et = e.get('event_type')
            # undetermined is never notified (no hard/ML evidence).
            if et not in ('hard_rule', 'ml_anomaly_observation', 'tier_transition'):
                continue
            wid = e.get('window_id')
            eid = str(e.get('id') or '')
            if wid is not None:
                try:
                    if int(wid) <= int(_anomaly_watermark):
                        continue
                except (TypeError, ValueError):
                    continue
            if eid and eid in _notified_anomaly_ids:
                continue
            ok = notify_event(
                action='physical_anomaly',
                observation_context='physical_observation',
                ip=e.get('device'),
                mac=e.get('mac'),
                tier=e.get('tier'),
                score=e.get('score'),
                trust=e.get('trust'),
                reason=e.get('reason') or e.get('rule'),
                event_type=et,
                window_id=wid,
                event_id=eid,
                ts=e.get('ts') or e.get('timestamp'),
            )
            if eid:
                _notified_anomaly_ids.add(eid)
                if len(_notified_anomaly_ids) > 2048:
                    keep = list(_notified_anomaly_ids)[-1024:]
                    _notified_anomaly_ids.clear()
                    _notified_anomaly_ids.update(keep)
            if ok or eid:
                sent += 1
        _anomaly_watermark = max(int(_anomaly_watermark), max_win)
        _persist_watermark(_anomaly_watermark)
        return sent


def start_background_watcher(interval_sec: float = 15.0) -> None:
    """Daemon thread: poll physical state for notification triggers."""
    global _started
    with _lock:
        if _started:
            return
        _started = True

    def _loop():
        # Prime baseline without notifying on first sight.
        poll_physical_notifications()
        while True:
            time.sleep(max(5.0, float(interval_sec)))
            try:
                poll_physical_notifications()
            except Exception:
                pass

    t = threading.Thread(target=_loop, name='te-physical-mail-watch', daemon=True)
    t.start()


def reset_watch_state_for_tests() -> None:
    global _last_status, _last_tiers, _started, _anomaly_watermark
    with _lock:
        _last_status = None
        _last_tiers = {}
        _started = False
        _anomaly_watermark = None
        _notified_anomaly_ids.clear()
