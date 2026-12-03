"""Phase 1 dashboard API compatibility wrapper over the Phase 2 gateway.

Served under `/p1/*`. JWT + admin/operator/viewer roles are enforced via
phase1_auth. Cloud telemetry is omitted. Attack simulation injects bounded
fixture windows through Gateway.window (same path as Scapy capture) — never
a second detection engine and never external flooding.
"""
import json
import re
import threading
import time

from datetime import datetime, timezone

from .detection import BASELINE_WINDOWS, CONTAMINATION, DetectionError
from .policy import PolicyError
from .simulation import ATTACK_TYPES, attack_fixture
from . import phase1_auth

# Bounded lab attack runner: inject through Gateway.window only (no NIC flood).
_ATTACK_MAX_INJECTIONS = 4
_ATTACK_INTERVAL_SEC = 12.0
_AUDIT_SKIP = frozenset({'window', 'policy_applied'})

# Physical anomaly events — background refresh + non-blocking cache so HTTP
# workers never stall on the evaluator's SQLite writer.
_PHYS_ANOM_CACHE = {'at': 0.0, 'n': 0, 'bundle': None, 'error': None}
_PHYS_ANOM_LOCK = threading.Lock()
_PHYS_ANOM_TTL_SEC = 5.0
_PHYS_ANOM_REFRESHING = False
_PHYS_ANOM_THREAD = None


def _phys_anom_do_refresh(n=200):
    global _PHYS_ANOM_REFRESHING
    try:
        from .physical_phase1_views import physical_anomaly_event_bundle
        bundle = physical_anomaly_event_bundle(n=n) or {'events': [], 'meta': {}}
        with _PHYS_ANOM_LOCK:
            _PHYS_ANOM_CACHE['at'] = time.time()
            _PHYS_ANOM_CACHE['n'] = n
            _PHYS_ANOM_CACHE['bundle'] = bundle
            _PHYS_ANOM_CACHE['error'] = None
    except Exception as exc:  # noqa: BLE001 — cache soft-fail
        with _PHYS_ANOM_LOCK:
            _PHYS_ANOM_CACHE['error'] = f'{type(exc).__name__}:{exc}'
    finally:
        _PHYS_ANOM_REFRESHING = False


def _phys_anom_schedule_refresh(n=200):
    """Kick a daemon refresh if cache is missing/stale and none in flight."""
    global _PHYS_ANOM_REFRESHING, _PHYS_ANOM_THREAD
    now = time.time()
    with _PHYS_ANOM_LOCK:
        age = now - float(_PHYS_ANOM_CACHE.get('at') or 0)
        need = (
            _PHYS_ANOM_CACHE['bundle'] is None
            or age >= _PHYS_ANOM_TTL_SEC
            or int(_PHYS_ANOM_CACHE.get('n') or 0) < n
        )
        if not need or _PHYS_ANOM_REFRESHING:
            return
        _PHYS_ANOM_REFRESHING = True
    t = threading.Thread(
        target=_phys_anom_do_refresh, args=(max(n, 200),),
        daemon=True, name='phys-anom-refresh')
    _PHYS_ANOM_THREAD = t
    t.start()


def _physical_anomaly_bundle_cached(n):
    """Non-blocking: return cache immediately; refresh in a daemon thread."""
    n = max(1, min(int(n or 200), 1000))
    _phys_anom_schedule_refresh(n)
    with _PHYS_ANOM_LOCK:
        bundle = _PHYS_ANOM_CACHE.get('bundle')
        if bundle is not None:
            return bundle
        err = _PHYS_ANOM_CACHE.get('error')
    # First request before refresh completes — empty, not a hang.
    return {
        'events': [],
        'meta': {
            'limit': n,
            'returned': 0,
            'warming_up': True,
            'error': err,
            'observation_context': OBSERVATION_PHYSICAL,
            'source': 'physical_cache_warming',
        },
    }

# Five-device lab topology used for the Mac/Pi demonstration checklist.
LAB_DEMO_IPS = (
    '172.20.0.10', '172.20.0.11', '172.20.0.12', '172.20.0.13', '172.20.0.14',
)

# Dashboard observation contexts (same backend / DB — view filter only).
OBSERVATION_DOCKER = 'docker_simulation'
OBSERVATION_PHYSICAL = 'physical_observation'
# Docker Compose lab LAN (simulated devices).
_LAB_SIM_PREFIXES = ('172.20.',)
# Physical IoT LAN on the Pi gateway (eth1), gateway 192.168.10.1.
_PHYSICAL_IOT_PREFIXES = ('192.168.10.',)


def observation_context_for_ip(ip):
    """Classify an IP for dashboard mode filtering. Never invents devices."""
    text = str(ip or '').strip()
    if not text:
        return None
    if text in LAB_DEMO_IPS or any(text.startswith(p) for p in _LAB_SIM_PREFIXES):
        return OBSERVATION_DOCKER
    if any(text.startswith(p) for p in _PHYSICAL_IOT_PREFIXES):
        return OBSERVATION_PHYSICAL
    return None


def ok(data=None, msg='ok', code=200, meta=None):
    body = {'status': 'ok', 'message': msg}
    if data is not None:
        body['data'] = data
    if meta is not None:
        body['meta'] = meta
    return code, body


def err(msg, code=400):
    return code, {'status': 'error', 'message': msg}


def _attack_state(server):
    state = getattr(server, 'attack_simulations', None)
    if state is None:
        server.attack_simulations = {}
        state = server.attack_simulations
    return state


def _latest_window(gateway, ip):
    rows = gateway.storage.windows(ip, 1)
    return rows[0] if rows else None


def _stop_attack_runner(server, ip):
    """Signal stop and join the runner thread. Returns prior entry or None."""
    state = _attack_state(server)
    entry = state.pop(ip, None)
    if entry is None:
        return None
    stop = entry.get('stop')
    if stop is not None:
        stop.set()
    thread = entry.get('thread')
    if thread is not None and thread.is_alive() and thread is not threading.current_thread():
        thread.join(timeout=8)
    return entry


def _active_window_seconds(server):
    """Use the live collector cadence; fall back to LocalServer.window_seconds or 60."""
    collector = getattr(server, 'collector', None)
    if collector is not None and getattr(collector, 'seconds', None):
        return int(collector.seconds)
    configured = getattr(server, 'window_seconds', None)
    if configured not in (None, ''):
        return int(configured)
    return 60


def _start_attack_runner(server, ip, attack_type, actor=None, role=None):
    """Inject the first window synchronously, then continue on a bounded daemon."""
    state = _attack_state(server)
    if ip in state:
        raise RuntimeError(f'attack simulation already running for {ip}; stop it first')
    gateway = server.gateway
    window_seconds = _active_window_seconds(server)
    packets = attack_fixture(ip, attack_type)
    gateway.window(ip, packets, window_seconds)
    stop = threading.Event()

    def _run():
        injections = 1
        try:
            while injections < _ATTACK_MAX_INJECTIONS:
                if stop.wait(_ATTACK_INTERVAL_SEC):
                    break
                try:
                    gateway.window(ip, attack_fixture(ip, attack_type), window_seconds)
                    injections += 1
                except Exception as exc:
                    with gateway.lock:
                        with gateway.storage.transaction():
                            gateway.storage.event(
                                action='attack_simulation_error', ip=ip,
                                attack_type=attack_type, error=str(exc),
                                actor=actor, role=role)
                    break
        finally:
            cur = _attack_state(server).get(ip)
            if cur is not None and cur.get('stop') is stop:
                _attack_state(server).pop(ip, None)
                with gateway.lock:
                    with gateway.storage.transaction():
                        gateway.storage.event(
                            action='attack_simulation_stopped', ip=ip,
                            attack_type=attack_type, reason='runner_finished',
                            injections=injections, actor=actor, role=role)

    thread = threading.Thread(target=_run, name=f'trustedge-attack-{ip}', daemon=True)
    state[ip] = {
        'type': attack_type,
        'started_at': time.time(),
        'stop': stop,
        'thread': thread,
        'actor': actor,
        'role': role,
    }
    thread.start()
    return state[ip]


def _device_is_stale(device, last_seen, window_seconds=None):
    """True when a non-learning device has not reported within ~3 capture windows."""
    if device.get('learning'):
        return False
    ts = _parse_ts(last_seen)
    if ts is None:
        return True
    try:
        cadence = float(window_seconds) if window_seconds not in (None, '') else 60.0
    except (TypeError, ValueError):
        cadence = 60.0
    cadence = max(5.0, min(cadence, 600.0))
    age = (datetime.now(timezone.utc) - ts).total_seconds()
    return age > (cadence * 3.0)


def device_view(device, server=None, *, recent_windows=None):
    """Dashboard device DTO.

    ``recent_windows`` — optional preloaded newest-first rows for this IP.
    When provided (batch snapshot / topology), skips per-device storage fan-out
    that previously caused multi-second /p1/devices latency and pool pressure.
    """
    signatures = device.get('signature_state') or {}
    destinations = device.get('destinations') or []
    attacking = False
    window_seconds = None
    win_rows = list(recent_windows) if recent_windows is not None else []
    cum_normal = 0
    cum_bad = 0
    if server is not None:
        attacking = device['ip'] in _attack_state(server)
        window_seconds = getattr(server, 'window_seconds', None)
        if recent_windows is None:
            # Latest window only for packet/last-seen; counts from a modest sample.
            win_rows = server.gateway.storage.windows(device['ip'], 1)
            sample = server.gateway.storage.windows(device['ip'], 80)
        else:
            sample = win_rows
        from .window_counts import count_from_rows
        counts = count_from_rows(sample, physical=False)
        cum_normal = int(counts.get('normal_windows') or 0)
        cum_bad = int(counts.get('bad_windows') or 0)
        # Keep a short newest-first slice for latest_* fields when batched.
        if win_rows and recent_windows is not None:
            win_rows = win_rows[:1]
    current_packets = 0
    last_seen = None
    latest_classification = None
    if win_rows:
        latest = win_rows[0]
        current_packets = int(latest.get('packets') or 0)
        last_seen = latest.get('timestamp')
        from .window_counts import classify_docker_window
        latest_classification = classify_docker_window(latest)
    seen = last_seen or device.get('last_seen_at')
    dtype = device.get('device_type', 'custom')
    contamination = device.get('model_contamination')
    if contamination is None:
        contamination = CONTAMINATION.get(dtype)
    anomaly_windows = sum(
        1 for w in win_rows
        if float(w.get('score') or 0) >= 0.5 or w.get('anomaly') is True
    )
    total_windows = int(device.get('detection_windows') or 0) or len(win_rows)
    ctx = observation_context_for_ip(device.get('ip'))
    return {
        'ip': device['ip'],
        'name': device['name'],
        'rate': device.get('rate', 5),
        'dst': destinations[0] if destinations else '172.21.0.10',
        'type': dtype,
        'trust_score': round(float(device.get('trust', 0)), 4),
        'tier': device.get('desired_tier'),
        'policy_tier': device.get('applied_tier') or device.get('desired_tier'),
        'learning': bool(device.get('learning')),
        'is_attacking': attacking,
        'baseline_windows': len(device.get('baseline') or []),
        'baseline_required': BASELINE_WINDOWS,
        'baseline_remaining': max(0, BASELINE_WINDOWS - len(device.get('baseline') or [])),
        'learning_started_at': device.get('learning_started_at'),
        'learning_completed_at': device.get('learning_completed_at'),
        'baseline_complete': (not bool(device.get('learning'))) and (
            len(device.get('baseline') or []) >= BASELINE_WINDOWS
            or bool((device.get('model_info') or {}))),
        'current_packets': current_packets,
        'anomaly_streak': device.get('anomaly_streak', 0),
        'normal_streak': device.get('normal_streak', 0),
        # Cumulative classified windows — independent of streak reset.
        'normal_windows': cum_normal,
        'bad_windows': cum_bad,
        'normal_windows_total': cum_normal,
        'bad_windows_total': cum_bad,
        'latest_window_classification': latest_classification,
        'anomaly_windows': anomaly_windows,
        'total_windows': total_windows,
        'contamination': contamination,
        'signatures': signatures.get('count', 0),
        'threshold': signatures.get('threshold', .7),
        'sig_complete': signatures.get('complete', False),
        'last_seen': seen,
        'first_seen': device.get('first_seen_at'),
        'mac': device.get('mac'),
        'enrollment_status': device.get('enrollment_status', 'enrolled'),
        'stale': _device_is_stale(device, seen, window_seconds),
        'desired_tier': device.get('desired_tier'),
        'applied_tier': device.get('applied_tier'),
        'requested_tier': device.get('requested_tier'),
        'verified_tier': device.get('verified_tier'),
        'enforcement_state': device.get('enforcement_state'),
        'enforcement_pending': (
            device.get('enforcement_state') in ('requested', 'failed', 'pending')
            or (device.get('applied_tier') or device.get('desired_tier')) != device.get('desired_tier')
            or device.get('verified_tier') != device.get('desired_tier')
        ),
        'last_policy_verified_at': device.get('last_policy_verified_at'),
        'last_enforcement_error': device.get('last_enforcement_error'),
        'previous_tier': device.get('previous_tier'),
        'tier_changed_at': device.get('tier_changed_at'),
        'tier_change_reason': device.get('tier_change_reason'),
        'device_id': device.get('device_id') or device.get('epoch'),
        'previous_ips': list(device.get('previous_ips') or []),
        'model_ready': bool((device.get('model_info') or {})),
        'feature_schema': device.get('feature_schema'),
        # View-only label so the single dashboard can filter Docker vs physical.
        'observation_context': ctx,
        'simulated': ctx == OBSERVATION_DOCKER,
    }


def _parse_ts(value):
    if not value:
        return None
    text = str(value).replace('T', ' ').replace('Z', '')
    for fmt in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M:%S.%f'):
        try:
            return datetime.strptime(text[:26], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def learning_status(gateway, server=None):
    """Aggregate baseline-learning progress from persisted device + metadata state.

    Lab/Docker rows come from Gateway storage (Postgres). Physical Device
    Observation rows are appended read-only from physical_devices_for_dashboard()
    (host state JSON / registry) — never from Lab Postgres.
    """
    # One batched windows query for lab devices (avoids N+1 device_view fan-out).
    views = _batched_docker_device_views(gateway, server)
    required = BASELINE_WINDOWS
    per_device = []
    for view in views:
        collected = min(int(view.get('baseline_windows') or 0), required)
        complete = bool(view.get('baseline_complete'))
        if complete:
            collected = required
        per_device.append({
            'ip': view['ip'],
            'name': view['name'],
            'type': view['type'],
            'learning': view['learning'],
            'baseline_windows': collected,
            'baseline_required': required,
            'baseline_remaining': 0 if complete else max(0, required - collected),
            'complete': complete,
            'learning_started_at': view.get('learning_started_at'),
            'learning_completed_at': view.get('learning_completed_at'),
            'observation_context': view.get('observation_context'),
            'simulated': view.get('simulated'),
        })
    # Append physical overlays for Physical Device Observation baseline UI.
    # Does not affect attacks_ready / lab completeness (those use Gateway devices).
    lab_ips = {row['ip'] for row in per_device}
    window_seconds = getattr(server, 'window_seconds', None) if server else None
    try:
        from .physical_phase1_views import physical_devices_for_dashboard
        physical_views = physical_devices_for_dashboard(window_seconds=window_seconds)
    except Exception:
        try:
            from .physical_bridge import physical_overlay_views
            physical_views = physical_overlay_views(window_seconds=window_seconds)
        except Exception:
            physical_views = []
    for view in physical_views:
        ip = view.get('ip')
        if not ip or ip in lab_ips:
            continue
        # Gateway / infrastructure is not an endpoint learner — exclude from
        # baseline completion accounting so it never blocks attacks_ready or
        # appears as an unfinished 14/50 endpoint.
        if (view.get('infrastructure')
                or view.get('lifecycle') == 'INFRASTRUCTURE'
                or (view.get('role') or '').lower().replace(' ', '-') in (
                    'raspberry-pi-gateway', 'iot-gateway', 'gateway')):
            continue
        phys_required = int(view.get('baseline_required') or required)
        collected = min(int(view.get('baseline_windows') or 0), phys_required)
        complete = bool(view.get('baseline_complete'))
        if complete:
            collected = phys_required
        per_device.append({
            'ip': ip,
            'name': view.get('name') or ip,
            'type': view.get('type') or 'custom',
            'learning': bool(view.get('learning')),
            'baseline_windows': collected,
            'baseline_required': phys_required,
            'baseline_remaining': 0 if complete else max(0, phys_required - collected),
            'complete': complete,
            'learning_started_at': view.get('learning_started_at'),
            'learning_completed_at': view.get('learning_completed_at'),
            'observation_context': view.get('observation_context') or OBSERVATION_PHYSICAL,
            'simulated': False,
        })
        lab_ips.add(ip)
    completed = sum(1 for row in per_device if row['complete'])
    total = len(per_device)
    # Lab metrics stay scoped to Gateway/Docker rows (exclude physical overlays).
    lab_present = {
        row['ip'] for row in per_device
        if row.get('observation_context') != OBSERVATION_PHYSICAL
    }
    lab_enrolled = all(ip in lab_present for ip in LAB_DEMO_IPS)
    lab_complete = lab_enrolled and all(
        next((r for r in per_device if r['ip'] == ip), {}).get('complete') for ip in LAB_DEMO_IPS)
    enrolled = [
        d for d in gateway.storage.devices().values() if not d.get('deleting')]
    all_enrolled_ready = (
        len(enrolled) > 0
        and all(not d.get('learning') for d in enrolled)
        and all(gateway.storage.has_model(d['ip']) for d in enrolled)
    )
    # Lab demo (any of the five lab IPs enrolled): require all five present + complete.
    # Unit/simulation fixtures that use other IPs only require enrolled devices ready.
    using_lab_topology = any(ip in lab_present for ip in LAB_DEMO_IPS)
    attacks_ready = all_enrolled_ready and (lab_complete if using_lab_topology else True)
    started_at = gateway.storage.get_meta('learning_session_started_at')
    if not started_at:
        starts = [r['learning_started_at'] for r in per_device if r.get('learning_started_at')]
        started_at = min(starts) if starts else None
    completed_at = gateway.storage.get_meta('baseline_complete_at')
    if attacks_ready and not completed_at:
        # Backfill durable completion for labs that finished before this metadata existed.
        completed_at = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
        with gateway.lock:
            with gateway.storage.transaction():
                gateway.storage.set_meta('baseline_complete_at', completed_at)
    elapsed_seconds = None
    start_dt = _parse_ts(started_at)
    end_dt = _parse_ts(completed_at) or datetime.now(timezone.utc)
    if start_dt:
        elapsed_seconds = max(0, int((end_dt - start_dt).total_seconds()))
    status = 'COMPLETE' if attacks_ready else (
        'IN_PROGRESS' if any(r['baseline_windows'] > 0 or r['learning'] for r in per_device) else 'PENDING')
    return {
        'status': status,
        'baseline_required': required,
        'devices_total': total,
        'devices_complete': completed,
        'devices_learning': sum(1 for r in per_device if r['learning']),
        'lab_devices_expected': len(LAB_DEMO_IPS),
        'lab_devices_enrolled': sum(1 for ip in LAB_DEMO_IPS if ip in lab_present),
        'lab_devices_complete': sum(
            1 for ip in LAB_DEMO_IPS
            if next((r for r in per_device if r['ip'] == ip), {}).get('complete')),
        'attacks_ready': attacks_ready,
        'learning_started_at': started_at,
        'baseline_complete_at': completed_at,
        'elapsed_seconds': elapsed_seconds,
        'message': (
            'Baseline learning COMPLETE — system ready for attack testing.'
            if attacks_ready else
            'Collecting 50 valid baseline windows per device. Attack simulation is blocked until all five lab devices finish.'
            if status == 'IN_PROGRESS' else
            'Waiting for enrolled devices and valid traffic through the firewall.'
        ),
        'devices': per_device,
    }


def attacks_allowed(gateway):
    return bool(learning_status(gateway).get('attacks_ready'))


def history_rows(windows):
    rows = []
    for window in reversed(windows):
        ts = window.get('timestamp')
        trust = window.get('trust')
        rows.append({
            'ts': ts,
            'timestamp': ts,
            'trust': trust,
            'trust_score': trust,
            'anomaly': window.get('score'),
            'tier': window.get('desired_tier') or window.get('applied_tier'),
            'ae_suppressed': bool(window.get('ae_suppressed')),
            'hard': bool(window.get('hard')),
            'reason': window.get('reason'),
            'packets': window.get('packets'),
        })
    return rows

def anomaly_rows(windows, names=None):
    names = names or {}
    rows = []
    for window in windows:
        score = window.get('score')
        if not window.get('hard') and (score is None or score < .5):
            continue
        layer = 'hard_rule' if window.get('hard') else (
            'autoencoder' if window.get('ae_suppressed') else 'isolation_forest')
        ts = window.get('timestamp')
        ip = window.get('ip')
        reason = window.get('reason') or ''
        rows.append({
            'ts': ts,
            'timestamp': ts,
            'device': ip,
            'name': names.get(ip, ip),
            'layer': layer,
            'score': score,
            'anomaly_score': score,
            'rule': reason,
            'reason': reason,
            'tier': window.get('desired_tier'),
            'ae_suppressed': bool(window.get('ae_suppressed')),
        })
    return rows


def tier_change_rows(events, names=None):
    names = names or {}
    rows = []
    for event in events:
        action = event.get('action')
        ts = event.get('timestamp')
        ip = event.get('ip')
        trust = event.get('trust')
        if action == 'tier_changed':
            previous = event.get('previous')
            tier = event.get('tier')
            reason = event.get('reason') or event.get('detail') or ''
            # Q→C never happens via windows (operator release only). The paired
            # quarantine_release_requested row is the canonical Manual entry —
            # skip the reconcile twin so the log does not double-count lifts.
            if previous == 'QUARANTINE' and tier == 'CAUTIOUS' and not reason:
                continue
            rows.append({
                'ts': ts,
                'timestamp': ts,
                'device': ip,
                'name': names.get(ip, ip),
                'old_tier': previous,
                'new_tier': tier,
                'trust': trust,
                'trust_score': trust,
                'anomaly_score': event.get('score'),
                'reason': reason,
            })
        elif action == 'quarantine_release_requested':
            rows.append({
                'ts': ts,
                'timestamp': ts,
                'device': ip,
                'name': names.get(ip, ip),
                'old_tier': 'QUARANTINE',
                'new_tier': 'CAUTIOUS',
                'trust': 0.55 if trust is None else trust,
                'trust_score': 0.55 if trust is None else trust,
                'anomaly_score': None,
                'reason': 'manual lift',
            })
    return rows


def _proto_label(value):
    if value is None or value == '':
        return None
    if isinstance(value, int):
        return {6: 'tcp', 17: 'udp', 1: 'icmp'}.get(value, str(value))
    text = str(value).lower()
    if text in ('6', 'tcp'):
        return 'tcp'
    if text in ('17', 'udp'):
        return 'udp'
    if text in ('1', 'icmp'):
        return 'icmp'
    return text


def traffic_rows(windows, proto_filter=None):
    want = _proto_label(proto_filter) if proto_filter not in (None, '', []) else None
    if isinstance(proto_filter, list):
        want = _proto_label(proto_filter[0]) if proto_filter else None
    rows = []
    for window in windows:
        proto = _proto_label(window.get('proto'))
        if want and proto != want:
            continue
        size = window.get('size')
        if size is None:
            size = window.get('bytes')
        sport = window.get('sport')
        dport = window.get('dport')
        # ICMP must not show fabricated ports.
        if proto == 'icmp':
            sport = dport = None
        rows.append({
            'ts': window.get('timestamp'),
            'timestamp': window.get('timestamp'),
            'device': window.get('ip'),
            'packets': window.get('packets'),
            'bytes': window.get('bytes'),
            'size': size,
            'proto': proto,
            'src': window.get('src') or window.get('ip'),
            'dst': window.get('dst'),
            'sport': sport,
            'dport': dport,
            'flags': window.get('flags'),
            'direction': window.get('direction') or 'outbound',
            'tier': window.get('desired_tier'),
            'trust': window.get('trust'),
            'score': window.get('score'),
            'reason': window.get('reason'),
            'verdict': window.get('reason') if window.get('hard') else (
                'anomaly' if (window.get('score') or 0) >= .5 else 'allow'),
        })
    return rows


def _batched_docker_device_views(gateway, server=None):
    """Build Docker device DTOs with one shared windows query."""
    raw = [d for d in gateway.storage.devices().values() if not d.get('deleting')]
    by_ip = {}
    if server is not None and raw:
        try:
            bulk = gateway.storage.windows(limit=min(500, max(80, len(raw) * 80)))
        except Exception:
            bulk = []
        for w in bulk:
            ip = w.get('ip')
            if not ip:
                continue
            bucket = by_ip.setdefault(ip, [])
            if len(bucket) < 80:
                bucket.append(w)
    return [
        device_view(d, server, recent_windows=by_ip.get(d['ip'], []))
        for d in raw
    ]


def topology(gateway, topology_cfg, server=None, observation_context=None):
    """Shape matches Phase 1 `/topology`: `{nodes, edges}` for the SVG map.

    Layout contract (lab + Pi lab-on-pi):
      LAN devices → Firewall hub → WAN services (webserver / sink / DNS).
    Never publish the LAN firewall IP as a WAN/external node — that left the
    map with orphan flows and a card stuck away from its path.

    Physical overlays (192.168.10.0/24) are merged read-only so Physical Device
    Observation mode can render the IoT LAN map without querying Docker PG.
    Explicit physical observation_context skips Docker PG window batching.
    """
    import hashlib
    import os
    ctx = (observation_context or '').strip()
    if ctx in ('physical', 'phys', 'host'):
        ctx = OBSERVATION_PHYSICAL
    elif ctx in ('docker', 'sim', 'simulation'):
        ctx = OBSERVATION_DOCKER
    physical_only = ctx == OBSERVATION_PHYSICAL
    if physical_only:
        devices = []
        stored_ips = set()
    else:
        devices = _batched_docker_device_views(gateway, server)
        stored_ips = {d.get('ip') for d in devices}
    # Merge physical Phase 1 overlays (same source as /devices snapshot).
    window_seconds = getattr(server, 'window_seconds', None) if server else None
    if ctx != OBSERVATION_DOCKER:
        try:
            from .physical_phase1_views import physical_devices_for_dashboard
            overlays = physical_devices_for_dashboard(window_seconds=window_seconds)
        except Exception:
            try:
                from .physical_bridge import physical_overlay_views
                overlays = physical_overlay_views(window_seconds=window_seconds)
            except Exception:
                overlays = []
        for ov in overlays or []:
            ip = ov.get('ip')
            if not ip or ip in stored_ips:
                continue
            devices.append(ov)
            stored_ips.add(ip)

    cfg = topology_cfg or {}
    dns_ip = cfg.get('dns') or os.environ.get('TRUSTEDGE_DNS_IP') or '172.21.0.12'
    web_ip = cfg.get('webserver') or os.environ.get('TRUSTEDGE_WEBSERVER_IP') or '172.21.0.10'
    sink_ip = cfg.get('sink') or os.environ.get('TRUSTEDGE_SINK_IP') or '172.21.0.11'
    lan_gateway = cfg.get('gateway') or os.environ.get('TRUSTEDGE_LAN_IP') or '172.20.0.2'
    lab_map = os.environ.get('TRUSTEDGE_LAB_BIND', '') == '1' or bool(
        cfg.get('webserver') or cfg.get('sink') or cfg.get('lab'))
    phys_uplink = cfg.get('uplink') or 'internet'

    def _node_from_device(d):
        ctx = d.get('observation_context') or observation_context_for_ip(d.get('ip'))
        return {
            'ip': d['ip'], 'name': d.get('name'), 'tier': d.get('tier'),
            'trust_score': d.get('trust_score'), 'learning': bool(d.get('learning')),
            'type': d.get('type'),
            'mac': d.get('mac'),
            'anomaly_streak': d.get('anomaly_streak', 0),
            'normal_streak': d.get('normal_streak', 0),
            'side': 'lan',
            'observation_context': ctx,
            'infrastructure': bool(d.get('infrastructure')),
        }

    nodes = [_node_from_device(d) for d in devices]
    seen = {n['ip'] for n in nodes}
    # Explicit WAN services for the lab map (fixed Compose IPs).
    if lab_map:
        for ip, name, typ in (
            (web_ip, 'Webserver', 'external'),
            (sink_ip, 'WAN sink', 'external'),
            (dns_ip, 'DNS', 'dns'),
        ):
            if ip and ip not in seen and ip != lan_gateway:
                nodes.append({
                    'ip': ip, 'name': name, 'tier': 'EXTERNAL', 'trust_score': None,
                    'learning': False, 'type': typ, 'side': 'wan',
                    'observation_context': OBSERVATION_DOCKER,
                })
                seen.add(ip)
        # Physical IoT LAN also needs an uplink when overlays are present.
        has_physical = any(
            (n.get('observation_context') == OBSERVATION_PHYSICAL) for n in nodes)
        if has_physical and phys_uplink not in seen:
            nodes.append({
                'ip': phys_uplink, 'name': 'Internet', 'tier': 'EXTERNAL',
                'trust_score': None, 'learning': False, 'type': 'external',
                'side': 'wan', 'observation_context': OBSERVATION_PHYSICAL,
            })
            seen.add(phys_uplink)
    else:
        # Physical / Pi native: one uplink placeholder (not the LAN gateway).
        if phys_uplink not in seen and phys_uplink != lan_gateway:
            nodes.append({
                'ip': phys_uplink, 'name': 'Internet', 'tier': 'EXTERNAL',
                'trust_score': None, 'learning': False, 'type': 'external',
                'side': 'wan', 'observation_context': OBSERVATION_PHYSICAL,
            })
            seen.add(phys_uplink)
    # Extra destinations observed in storage (still never the LAN gateway as WAN).
    for d in devices:
        ctx = d.get('observation_context') or observation_context_for_ip(d.get('ip'))
        if ctx == OBSERVATION_PHYSICAL:
            continue  # physical destinations are not lab WAN services
        for dst in (gateway.storage.devices().get(d['ip'], {}) or {}).get('destinations') or []:
            if dst and dst not in seen and dst != lan_gateway:
                nodes.append({
                    'ip': dst, 'name': dst, 'tier': 'EXTERNAL', 'trust_score': None,
                    'learning': False, 'type': 'external', 'side': 'wan',
                    'observation_context': OBSERVATION_DOCKER,
                })
                seen.add(dst)
    edges = []
    default_wan = [ip for ip in (web_ip, sink_ip, dns_ip) if ip and ip != lan_gateway] if lab_map else [dns_ip]
    for d in devices:
        ctx = d.get('observation_context') or observation_context_for_ip(d.get('ip'))
        if ctx == OBSERVATION_PHYSICAL:
            # Physical LAN → Internet uplink (observation map only).
            if not d.get('infrastructure'):
                edges.append({
                    'source': d['ip'], 'target': phys_uplink,
                    'packets': 0, 'bytes': 0, 'last_seen': d.get('last_seen'),
                    'observation_context': OBSERVATION_PHYSICAL,
                })
            continue
        dests = (gateway.storage.devices().get(d['ip'], {}) or {}).get('destinations') or []
        for dst in dests or default_wan:
            if dst == lan_gateway:
                continue
            edges.append({
                'source': d['ip'], 'target': dst, 'packets': 0, 'bytes': 0,
                'last_seen': None, 'observation_context': OBSERVATION_DOCKER,
            })
    lan_subnet = cfg.get('subnet') or (
        '172.20.0.0/24' if lab_map else '192.168.10.0/24')
    wan_subnet = '172.21.0.0/24' if lab_map else 'uplink'
    # Topology-specific revision (nodes+edges+subnets) — not device-inventory alone.
    rev_payload = json.dumps({
        'nodes': sorted(
            (n.get('ip'), n.get('side'), n.get('observation_context'))
            for n in nodes),
        'edges': sorted(
            (e.get('source'), e.get('target'), e.get('observation_context'))
            for e in edges),
        'lan_subnet': lan_subnet,
        'wan_subnet': wan_subnet,
        'firewall_ip': lan_gateway,
    }, sort_keys=True, separators=(',', ':'))
    topology_revision = hashlib.sha256(rev_payload.encode('utf-8')).hexdigest()[:16]
    return {
        'nodes': nodes,
        'edges': edges,
        'lan_subnet': lan_subnet,
        'wan_subnet': wan_subnet,
        'firewall_ip': lan_gateway,
        'physical_lan_subnet': '192.168.10.0/24',
        'topology_revision': topology_revision,
    }


def device_snapshot(gateway, server=None, observation_context=None):
    """Stable IP order so dashboard cards never reshuffle on poll/attack.

    Appends read-only host-runtime physical overlays (192.168.10.0/24) when the
    snapshot/devices bind-mounts are present. Overlays are never written to
    Gateway storage / PostgreSQL / nft reconcile.

    When ``observation_context`` is physical_observation (or aliases), skip the
    Docker PostgreSQL window batch and return physical overlays only.
    Unscoped / Docker calls keep the previous combined behavior.
    """
    ctx = (observation_context or '').strip()
    if ctx in ('physical', 'phys', 'host'):
        ctx = OBSERVATION_PHYSICAL
    elif ctx in ('docker', 'sim', 'simulation'):
        ctx = OBSERVATION_DOCKER

    window_seconds = getattr(server, 'window_seconds', None) if server else None
    physical_only = ctx == OBSERVATION_PHYSICAL

    if physical_only:
        views = []
        stored_ips = set()
    else:
        views = _batched_docker_device_views(gateway, server)
        stored_ips = {v.get('ip') for v in views}
        if ctx == OBSERVATION_DOCKER:
            lab_rank = {ip: i for i, ip in enumerate(LAB_DEMO_IPS)}

            def _key_docker(view):
                ip = view.get('ip') or ''
                if ip in lab_rank:
                    return (0, lab_rank[ip], ip)
                return (1, ip)

            return sorted(views, key=_key_docker)

    try:
        from .physical_phase1_views import physical_devices_for_dashboard
        overlays = physical_devices_for_dashboard(window_seconds=window_seconds)
    except Exception:
        try:
            from .physical_bridge import physical_overlay_views
            overlays = physical_overlay_views(window_seconds=window_seconds)
        except Exception:
            overlays = []
    for ov in overlays:
        ip = ov.get('ip')
        if not ip or ip in stored_ips:
            continue
        # Physical enforcement must never appear available via dashboard overlay.
        ov['enforcement_available'] = False
        views.append(ov)
        stored_ips.add(ip)
    lab_rank = {ip: i for i, ip in enumerate(LAB_DEMO_IPS)}

    def _key(view):
        ip = view.get('ip') or ''
        if ip in lab_rank:
            return (0, lab_rank[ip], ip)
        return (1, 0, ip)

    views.sort(key=_key)
    return views


def _audit_action_label(action):
    return {
        'registered': 'REGISTER_DEVICE',
        'device_updated': 'UPDATE_DEVICE',
        'deleted': 'REMOVE_DEVICE',
        'rebaseline': 'REBASELINE_DEVICE',
        'quarantine_release_requested': 'LIFT_QUARANTINE',
        'tier_changed': 'TIER_CHANGED',
        'attack_simulation_started': 'START_ATTACK',
        'attack_simulation_stopped': 'STOP_ATTACK',
        'attack_simulation_error': 'ATTACK_ERROR',
        'baseline_learning_complete': 'BASELINE_COMPLETE',
        'policy_applied': 'POLICY_APPLIED',
        'enforcement_failed': 'ENFORCEMENT_FAILED',
        'detection_failed': 'DETECTION_FAILED',
        'window': 'WINDOW',
    }.get(action or '', (action or 'EVENT').upper())


_AUDIT_CORE_KEYS = frozenset({
    'action', 'ip', 'timestamp', 'id', 'actor', 'role', 'username', 'previous',
    'tier', 'trust', 'trust_score', 'reason', 'error', 'score', 'src', 'dst',
    'source_ip', 'dest_ip', 'destination_ip', 'detail',
})
_NOT_RECORDED = 'Not recorded'
_REDACTED = '[REDACTED]'

# Normalized key tokens (lowercase, separators removed) treated as secrets.
_AUDIT_SECRET_KEY_NORMS = frozenset({
    'password', 'passwd', 'pass', 'secret', 'token', 'jwt', 'accesstoken',
    'refreshtoken', 'idtoken', 'authorization', 'cookie', 'setcookie',
    'apikey', 'xapikey', 'clientsecret', 'credentials', 'credential',
    'privatekey', 'privkey', 'databaseurl', 'connectionstring', 'dsn',
    'connstr', 'dburl', 'session', 'sessionid', 'authheader',
})
_AUDIT_SECRET_KEY_SUBSTRINGS = (
    'password', 'passwd', 'secret', 'token', 'jwt', 'authorization',
    'cookie', 'apikey', 'credential', 'privatekey', 'privkey',
    'connectionstring', 'databaseurl', 'clientsecret',
)

_PEM_PRIVATE_RE = re.compile(
    r'-----BEGIN(?: [A-Z0-9]+)? PRIVATE KEY-----.*?-----END(?: [A-Z0-9]+)? PRIVATE KEY-----',
    re.IGNORECASE | re.DOTALL,
)
_BEARER_RE = re.compile(r'(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*')
_URI_CREDS_RE = re.compile(
    r'(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@'
)
_CONN_PASSWORD_RE = re.compile(
    r'(?i)(\b(?:password|pwd|pass|secret|token|api[_-]?key)\s*[=:]\s*)([^\s;,&]+)'
)
_JWT_RE = re.compile(r'\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b')


def _audit_present(value):
    if value is None:
        return False
    if isinstance(value, str) and not value.strip():
        return False
    return True


def _audit_field(value):
    return value if _audit_present(value) else _NOT_RECORDED


def _normalize_audit_key(key):
    if not isinstance(key, str):
        return ''
    return re.sub(r'[^a-z0-9]', '', key.lower())


def _is_secret_audit_key(key):
    norm = _normalize_audit_key(key)
    if not norm:
        return False
    if norm in _AUDIT_SECRET_KEY_NORMS:
        return True
    return any(token in norm for token in _AUDIT_SECRET_KEY_SUBSTRINGS)


def _redact_sensitive_string(value):
    """Redact credential material embedded in otherwise ordinary strings."""
    if not isinstance(value, str) or not value:
        return value
    try:
        out = value
        if _PEM_PRIVATE_RE.search(out):
            out = _PEM_PRIVATE_RE.sub(_REDACTED, out)
        out = _URI_CREDS_RE.sub(r'\1' + _REDACTED + '@', out)
        out = _CONN_PASSWORD_RE.sub(r'\1' + _REDACTED, out)
        out = _BEARER_RE.sub('Bearer ' + _REDACTED, out)
        out = _JWT_RE.sub(_REDACTED, out)
        return out
    except Exception:
        # Fail closed: never return the original if redaction itself errors.
        return _REDACTED


def redact_audit_value(value, *, drop_core=False):
    """Recursively copy a value with secrets removed or scrubbed.

    Does not mutate the input. Secret keys are omitted from objects; sensitive
    substrings inside strings are replaced with ``[REDACTED]``.
    """
    try:
        if isinstance(value, dict):
            out = {}
            for key, child in value.items():
                if _is_secret_audit_key(key):
                    continue
                if drop_core and isinstance(key, str) and key in _AUDIT_CORE_KEYS:
                    continue
                out[key] = redact_audit_value(child, drop_core=False)
            return out
        if isinstance(value, list):
            return [redact_audit_value(item, drop_core=False) for item in value]
        if isinstance(value, tuple):
            return [redact_audit_value(item, drop_core=False) for item in value]
        if isinstance(value, str):
            return _redact_sensitive_string(value)
        return value
    except Exception:
        return _REDACTED


def _redact_audit_dict(detail, *, drop_core=False):
    """Backward-compatible name for recursive object redaction."""
    if not isinstance(detail, dict):
        return {}
    return redact_audit_value(detail, drop_core=drop_core)


def _redact_audit_metadata(detail):
    return _redact_audit_dict(detail, drop_core=True)


def _match_enforcement(enforcement_rows, ip, ts):
    """Best-effort match of an enforcement row to an audit event (same IP, nearest ts)."""
    if not ip or not enforcement_rows:
        return None
    target_ms = None
    if ts:
        try:
            from datetime import datetime
            if hasattr(ts, 'timestamp'):
                target_ms = ts.timestamp() * 1000
            else:
                s = str(ts).replace(' ', 'T')
                if not s.endswith('Z') and '+' not in s:
                    s += 'Z'
                target_ms = datetime.fromisoformat(s.replace('Z', '+00:00')).timestamp() * 1000
        except (TypeError, ValueError, OSError):
            target_ms = None
    best = None
    best_delta = None
    for row in enforcement_rows:
        if row.get('ip') != ip:
            continue
        if target_ms is None:
            return row
        row_ts = row.get('timestamp')
        try:
            if hasattr(row_ts, 'timestamp'):
                row_ms = row_ts.timestamp() * 1000
            else:
                s = str(row_ts).replace(' ', 'T')
                if not s.endswith('Z') and '+' not in s:
                    s += 'Z'
                from datetime import datetime
                row_ms = datetime.fromisoformat(s.replace('Z', '+00:00')).timestamp() * 1000
            delta = abs(row_ms - target_ms)
        except (TypeError, ValueError, OSError):
            continue
        if best_delta is None or delta < best_delta:
            best, best_delta = row, delta
    # Only accept matches within 2 minutes.
    if best is not None and best_delta is not None and best_delta <= 120_000:
        return best
    return None


def build_audit_log_rows(events, *, device_names=None, enforcement_rows=None):
    """Structured audit rows for the expandable dashboard view.

    Preserves existing summary keys (action/target/detail/ip_addr) for CSV/compat
    and adds explicit fields. Missing values are ``Not recorded`` — never invented.
    """
    device_names = device_names or {}
    enforcement_rows = enforcement_rows or []
    rows = []
    for event in events:
        action = event.get('action')
        if action in _AUDIT_SKIP:
            continue
        ip = event.get('ip') or ''
        raw_detail = {k: v for k, v in event.items()
                      if k not in ('action', 'ip', 'timestamp', 'id', 'actor', 'role')}
        detail = _redact_audit_dict(raw_detail, drop_core=False)
        meta = _redact_audit_metadata(raw_detail)
        enf = None
        if action in ('tier_changed', 'enforcement_failed', 'quarantine_release_requested',
                      'policy_applied'):
            enf = _match_enforcement(enforcement_rows, ip, event.get('timestamp'))
        prev_score = detail.get('previous_trust')
        if prev_score is None:
            prev_score = detail.get('old_trust')
        new_score = event.get('trust')
        if new_score is None:
            new_score = event.get('trust_score')
        src = (event.get('src') or event.get('source_ip') or detail.get('src')
               or detail.get('source_ip'))
        dst = (event.get('dst') or event.get('dest_ip') or event.get('destination_ip')
               or detail.get('dst') or detail.get('dest_ip') or detail.get('destination_ip'))
        requested = None
        applied = None
        verification = None
        if enf:
            requested = enf.get('desired_tier') or enf.get('action')
            applied = enf.get('applied_tier') or enf.get('action')
            verification = enf.get('result')
        if verification is None:
            verification = detail.get('verify') or detail.get('verification') or detail.get('result')
        if action and ('fail' in action or 'error' in action):
            outcome = 'error'
        elif verification and str(verification).lower() in ('error', 'failed', 'fail'):
            outcome = 'error'
        else:
            outcome = 'ok'
        reason = event.get('reason') or event.get('error') or detail.get('reason') or detail.get('error')
        rows.append({
            'id': event.get('id'),
            'ts': event.get('timestamp'),
            'timestamp': event.get('timestamp'),
            'event_type': action or _NOT_RECORDED,
            'username': event.get('actor') or event.get('username') or 'system',
            'role': event.get('role') or 'system',
            'action': _audit_action_label(action),
            'raw_action': action,
            'target': ip,
            'detail': json.dumps(detail, default=str),
            'ip_addr': ip,
            'device_ip': _audit_field(ip),
            'device_name': _audit_field(device_names.get(ip)),
            'source_ip': _audit_field(src),
            'destination_ip': _audit_field(dst),
            'previous': event.get('previous'),
            'new_state': event.get('tier'),
            'previous_trust_state': _audit_field(event.get('previous')),
            'new_trust_state': _audit_field(event.get('tier')),
            'previous_trust_score': _audit_field(prev_score),
            'new_trust_score': _audit_field(new_score),
            'requested_enforcement': _audit_field(requested),
            'applied_enforcement': _audit_field(applied),
            'verification_result': _audit_field(verification),
            'reason': _audit_field(reason),
            'outcome': outcome,
            'result': outcome,
            'metadata': meta,
        })
    return rows


def network_load(gateway, limit=120):
    """Lab traffic rates derived from persisted detection windows (not host NIC)."""
    windows = list(reversed(gateway.storage.windows(limit=min(limit, 500))))
    series = []
    for window in windows:
        seconds = float(window.get('seconds') or 60) or 60.0
        packets = int(window.get('packets') or 0)
        nbytes = int(window.get('bytes') or window.get('size') or 0)
        series.append({
            'ts': window.get('timestamp'),
            'timestamp': window.get('timestamp'),
            'device': window.get('ip'),
            'packets': packets,
            'bytes': nbytes,
            'pps': round(packets / seconds, 3),
            'bps': round((nbytes * 8) / seconds, 3),
            'scope': 'docker_lab',
        })
    total_packets = sum(row['packets'] for row in series)
    total_bytes = sum(row['bytes'] for row in series)
    by_device = {}
    for row in series:
        ip = row['device'] or 'unknown'
        bucket = by_device.setdefault(ip, {'device': ip, 'packets': 0, 'bytes': 0})
        bucket['packets'] += row['packets']
        bucket['bytes'] += row['bytes']
    return {
        'scope': 'docker_lab',
        'host_nic': 'unavailable',
        'note': 'Rates are from firewall detection windows on lab traffic, not host eth0/eth1 counters.',
        'total_packets': total_packets,
        'total_bytes': total_bytes,
        'devices': sorted(by_device.values(), key=lambda r: r['packets'], reverse=True),
        'series': series,
    }


def handle(server, method, path, query, body, bearer):
    """Dispatch one Phase 1-compatible request. Returns (code, payload_dict)."""
    g = server.gateway
    parts = [p for p in path.strip('/').split('/') if p]
    secret = phase1_auth.jwt_secret(server.token)
    # Public liveness must not depend on seeding / extra pool checkouts.
    if not (method == 'GET' and parts == ['status']):
        phase1_auth.ensure_seed_users(g.storage)

    allowed, status, message, principal = phase1_auth.authorize(method, parts, bearer, secret)
    if not allowed:
        return err(message, status)

    # Enforce session revocation (jti) on every authenticated request.
    if principal is not None and bearer:
        from . import admin_auth as _admin_auth
        decoded = _admin_auth.decode_session(g.storage, bearer, secret)
        if decoded is None:
            return err('session revoked or expired', 401)
        principal = decoded

    if method == 'POST' and parts == ['auth', 'login']:
        from . import admin_auth
        username = (body.get('username') or '').strip()
        password = body.get('password') or ''
        client_ip = body.get('client_ip')  # optional; proxies may omit
        if not username or not password:
            return err('username and password are required', 400)
        if g.storage.user_count() == 0:
            return err(
                'no administrators configured; run bootstrap-admin or set TRUSTEDGE_ADMIN_PASSWORD',
                503)
        if not admin_auth.login_allowed(g.storage, username):
            return err('too many failed login attempts; try again later', 429)
        user = g.storage.get_user(username)
        if not user or not phase1_auth.verify_password_hash(password, user['password_hash']):
            if hasattr(g.storage, 'record_login_attempt'):
                with g.storage.transaction():
                    g.storage.record_login_attempt(username, client_ip, False, 'invalid')
            return err('Invalid username or password', 401)
        if admin_auth.needs_rehash(user['password_hash']) and hasattr(g.storage, 'update_password_hash'):
            try:
                g.storage.update_password_hash(username, admin_auth.hash_password(password))
            except ValueError:
                pass  # keep legacy hash if password policy blocks rehash
        token, jti, exp = admin_auth.issue_session(
            g.storage, user['username'], user['role'], secret, client_ip=client_ip)
        if hasattr(g.storage, 'record_login_attempt'):
            with g.storage.transaction():
                g.storage.record_login_attempt(username, client_ip, True, 'ok')
                if hasattr(g.storage, 'record_admin_audit'):
                    g.storage.record_admin_audit(username, 'login', result='ok')
        return ok({'token': token, 'username': user['username'], 'role': user['role'],
                   'jti': jti, 'expires_at': exp},
                  msg='Login successful')

    if method == 'POST' and parts == ['auth', 'refresh']:
        from . import admin_auth
        # Principal already validated by authorize(); mint a fresh expiry so the
        # dashboard can stay connected without forcing a full page reload.
        if principal is None:
            return err('authentication required', 401)
        token, jti, exp = admin_auth.issue_session(
            g.storage, principal['username'], principal['role'], secret)
        return ok({'token': token, 'username': principal['username'], 'role': principal['role'],
                   'jti': jti, 'expires_at': exp},
                  msg='Token refreshed')

    if method == 'POST' and parts == ['auth', 'logout']:
        from . import admin_auth
        if principal is None:
            return err('authentication required', 401)
        # Revoke jti from bearer if present
        payload = phase1_auth.decode_token(bearer or '', secret) if bearer else None
        jti = (payload or {}).get('jti') or principal.get('jti')
        if jti and hasattr(g.storage, 'revoke_auth_session'):
            with g.storage.transaction():
                g.storage.revoke_auth_session(jti)
                if hasattr(g.storage, 'record_admin_audit'):
                    g.storage.record_admin_audit(principal['username'], 'logout', result='ok')
        return ok(msg='Logged out')

    if method == 'GET' and parts == ['auth', 'session']:
        # Authenticated liveness probe for the dashboard heartbeat. Unlike GET /status
        # (public), this fails closed on missing/expired/invalid JWTs.
        if principal is None:
            return err('authentication required', 401)
        return ok({
            'username': principal['username'],
            'role': principal['role'],
            'authenticated': True,
        }, msg='Session valid')

    if method == 'GET' and parts == ['status']:
        # Public readiness — keep payload free of DB paths / diagnostics dumps.
        # Subsystems are reported independently so a sticky capture/pool soft-error
        # does not get mislabelled as "API unavailable" in the dashboard.
        status = g.status()
        collector = getattr(server, 'collector', None)
        capture = None
        capture_ok = True
        if collector is not None:
            capture = collector.health() if hasattr(collector, 'health') else {
                'running': bool(getattr(collector, 'running', False)),
                'error': getattr(collector, 'error', None),
                'dropped': getattr(collector, 'dropped', 0),
            }
            capture_ok = bool(capture.get('running')) and not capture.get('error')
            # Gateway "ready" remains policy/nft reconcile state; capture is separate.
            # Do not force ready=False on transient capture soft-errors — that made the
            # UI show API DEGRADED while HTTP itself was healthy.
        users_configured = False
        try:
            users_configured = g.storage.user_count() > 0
        except Exception:
            # Pool exhaustion / DB blip must not fail the public liveness probe.
            users_configured = False
        firewall_ready = bool(status.get('ready'))
        return ok({
            'ready': firewall_ready and capture_ok,
            'api_available': True,
            'mode': server.mode,
            'window_seconds': getattr(server, 'window_seconds', None),
            'auth_enabled': True,
            'users_configured': users_configured,
            'cloud_telemetry': 'disabled',
            'firewall_ready': firewall_ready,
            'capture_ok': capture_ok,
            'capture': capture,
            'subsystems': {
                'api': 'available',
                'firewall': 'ready' if firewall_ready else 'not_ready',
                'docker_capture': 'ok' if capture_ok else 'degraded',
            },
        }, msg='TrustEdge API running (local-only; cloud telemetry disabled)')

    # Remaining routes require a principal (authorize already enforced JWT except public).
    if principal is None and not (method == 'GET' and parts == ['status']):
        # GET status is public; everything else past login must be authenticated.
        if not (method == 'POST' and parts == ['auth', 'login']):
            return err('authentication required', 401)

    try:
        if method == 'GET' and parts == ['device-types']:
            return ok([{'type': key, 'description': key, 'default_rate': 5}
                       for key in CONTAMINATION])

        if method == 'GET' and parts == ['attack-types']:
            return ok([
                {'type': 'syn_flood', 'description': 'Bounded SYN flood fixture → HARD_RULE SYN_FLOOD'},
                {'type': 'port_scan', 'description': 'High dest-port entropy fixture → HARD_RULE PORT_SCAN'},
                {'type': 'data_exfil', 'description': 'High packet-count fixture → HARD_RULE VOLUME_ANOMALY'},
                {'type': 'icmp_flood', 'description': 'Bounded ICMP volume fixture → HARD_RULE VOLUME_ANOMALY'},
                {'type': 'lateral', 'description': 'Multi-destination port sweep → HARD_RULE PORT_SCAN'},
            ])

        if method == 'GET' and parts == ['learning-status']:
            return ok(learning_status(g, server))

        # Soft-Anomaly Demonstration — isolated :memory: SimulationPolicy gateway.
        # Never uses server.gateway storage, physical SQLite, eth1, or enforcement.
        if parts[:2] == ['demo', 'soft-anomaly']:
            from .soft_anomaly_demo import get_controller

            def _soft_demo_context():
                """Require explicit docker_simulation for mutating Soft Demo APIs."""
                raw = ''
                if isinstance(body, dict):
                    raw = (body.get('observation_context') or body.get('mode') or '')
                if not raw:
                    raw = (query.get('observation_context') or query.get('mode') or [''])[0]
                ctx = (raw or '').strip()
                if ctx in ('docker', 'sim', 'simulation'):
                    ctx = OBSERVATION_DOCKER
                elif ctx in ('physical', 'phys', 'host'):
                    ctx = OBSERVATION_PHYSICAL
                return ctx

            ctrl = get_controller(server)
            if method == 'GET' and parts == ['demo', 'soft-anomaly']:
                # Status is labelled simulated; no physical data is returned.
                return ok(ctrl.status())
            if method == 'POST' and parts == ['demo', 'soft-anomaly']:
                ctx = _soft_demo_context()
                if not ctx:
                    return err(
                        'observation_context=docker_simulation is required to start '
                        'the soft-anomaly demonstration',
                        400)
                if ctx == OBSERVATION_PHYSICAL:
                    return err(
                        'soft-anomaly demonstration is forbidden under '
                        'physical_observation — use docker_simulation only',
                        403)
                if ctx != OBSERVATION_DOCKER:
                    return err(
                        f'invalid observation_context {ctx!r}; '
                        f'require {OBSERVATION_DOCKER!r}',
                        400)
                try:
                    pace = body.get('pace_sec') if isinstance(body, dict) else None
                    kwargs = {}
                    if pace is not None:
                        kwargs['pace_sec'] = float(pace)
                    st = ctrl.start(
                        actor=(principal or {}).get('username'),
                        **kwargs,
                    )
                except RuntimeError as exc:
                    return err(str(exc), 409)
                except (TypeError, ValueError) as exc:
                    return err(str(exc), 400)
                return ok(st, msg='soft-anomaly demonstration started (simulation only)')
            if method == 'POST' and parts == ['demo', 'soft-anomaly', 'reset']:
                ctx = _soft_demo_context()
                if not ctx:
                    return err(
                        'observation_context=docker_simulation is required to reset '
                        'the soft-anomaly demonstration',
                        400)
                if ctx == OBSERVATION_PHYSICAL:
                    return err(
                        'soft-anomaly demonstration reset is forbidden under '
                        'physical_observation — use docker_simulation only',
                        403)
                if ctx != OBSERVATION_DOCKER:
                    return err(
                        f'invalid observation_context {ctx!r}; '
                        f'require {OBSERVATION_DOCKER!r}',
                        400)
                try:
                    st = ctrl.reset()
                except RuntimeError as exc:
                    return err(str(exc), 409)
                return ok(st, msg='soft-anomaly demonstration reset')
            return err('unknown soft-anomaly demo endpoint', 404)

        # Full tier-transition demonstration — isolated :memory: SimulationPolicy.
        # Soft + hard + lift + recovery. Never touches physical SQLite / nft / LIVE.
        if parts[:2] == ['demo', 'tier-transition']:
            from .tier_transition_demo import get_controller as _tier_ctrl

            def _tier_demo_context():
                raw = ''
                if isinstance(body, dict):
                    raw = (body.get('observation_context') or body.get('mode') or '')
                if not raw:
                    raw = (query.get('observation_context') or query.get('mode') or [''])[0]
                ctx = (raw or '').strip()
                if ctx in ('docker', 'sim', 'simulation'):
                    ctx = OBSERVATION_DOCKER
                elif ctx in ('physical', 'phys', 'host'):
                    ctx = OBSERVATION_PHYSICAL
                return ctx

            ctrl = _tier_ctrl(server)
            if method == 'GET' and parts == ['demo', 'tier-transition']:
                return ok(ctrl.status())
            if method == 'POST' and parts == ['demo', 'tier-transition']:
                ctx = _tier_demo_context()
                if not ctx:
                    return err(
                        'observation_context=docker_simulation is required to start '
                        'the tier-transition demonstration',
                        400)
                if ctx == OBSERVATION_PHYSICAL:
                    return err(
                        'tier-transition demonstration is forbidden under '
                        'physical_observation — use docker_simulation only',
                        403)
                if ctx != OBSERVATION_DOCKER:
                    return err(
                        f'invalid observation_context {ctx!r}; '
                        f'require {OBSERVATION_DOCKER!r}',
                        400)
                if not isinstance(body, dict):
                    return err('JSON body required', 400)
                scenario = (body.get('scenario') or body.get('action') or '').strip()
                if not scenario:
                    return err(
                        'scenario is required '
                        '(prepare|soft_path|soft_to_cautious|soft_to_quarantine|'
                        'hard_path|lift|recover|full_soft_recovery|full_hard_recovery)',
                        400)
                try:
                    pace = body.get('pace_sec')
                    kwargs = {'scenario': scenario}
                    if pace is not None:
                        kwargs['pace_sec'] = float(pace)
                    if body.get('hard_type') is not None:
                        kwargs['hard_type'] = body.get('hard_type')
                    st = ctrl.start(
                        actor=(principal or {}).get('username'),
                        **kwargs,
                    )
                except RuntimeError as exc:
                    return err(str(exc), 409)
                except (TypeError, ValueError) as exc:
                    return err(str(exc), 400)
                return ok(st, msg=f'tier-transition scenario={scenario} started (simulation only)')
            if method == 'POST' and parts == ['demo', 'tier-transition', 'reset']:
                ctx = _tier_demo_context()
                if not ctx:
                    return err(
                        'observation_context=docker_simulation is required to reset '
                        'the tier-transition demonstration',
                        400)
                if ctx == OBSERVATION_PHYSICAL:
                    return err(
                        'tier-transition demonstration reset is forbidden under '
                        'physical_observation — use docker_simulation only',
                        403)
                if ctx != OBSERVATION_DOCKER:
                    return err(
                        f'invalid observation_context {ctx!r}; '
                        f'require {OBSERVATION_DOCKER!r}',
                        400)
                try:
                    st = ctrl.reset()
                except RuntimeError as exc:
                    return err(str(exc), 409)
                return ok(st, msg='tier-transition demonstration reset')
            return err('unknown tier-transition demo endpoint', 404)

        # Quarantine rate-limit demonstration — Docker simulation only.
        if parts[:2] == ['demo', 'quarantine-rate']:
            from .quarantine_rate_demo import get_controller as _qrate_ctrl

            def _qrate_context():
                raw = ''
                if isinstance(body, dict):
                    raw = (body.get('observation_context') or body.get('mode') or '')
                if not raw:
                    raw = (query.get('observation_context') or query.get('mode') or [''])[0]
                ctx = (raw or '').strip()
                if ctx in ('docker', 'sim', 'simulation'):
                    ctx = OBSERVATION_DOCKER
                elif ctx in ('physical', 'phys', 'host'):
                    ctx = OBSERVATION_PHYSICAL
                return ctx

            ctrl = _qrate_ctrl(server)
            if method == 'GET' and parts == ['demo', 'quarantine-rate']:
                return ok(ctrl.status())
            if method == 'POST' and parts == ['demo', 'quarantine-rate']:
                ctx = _qrate_context()
                if not ctx:
                    return err(
                        'observation_context=docker_simulation is required to start '
                        'the quarantine-rate demonstration',
                        400)
                if ctx == OBSERVATION_PHYSICAL:
                    return err(
                        'quarantine-rate demonstration is forbidden under '
                        'physical_observation — use docker_simulation only',
                        403)
                if ctx != OBSERVATION_DOCKER:
                    return err(
                        f'invalid observation_context {ctx!r}; '
                        f'require {OBSERVATION_DOCKER!r}',
                        400)
                try:
                    st = ctrl.start(actor=(principal or {}).get('username'))
                except RuntimeError as exc:
                    return err(str(exc), 409)
                except (TypeError, ValueError) as exc:
                    return err(str(exc), 400)
                return ok(st, msg='quarantine-rate demonstration started (simulation only)')
            if method == 'POST' and parts == ['demo', 'quarantine-rate', 'reset']:
                ctx = _qrate_context()
                if not ctx:
                    return err(
                        'observation_context=docker_simulation is required to reset '
                        'the quarantine-rate demonstration',
                        400)
                if ctx == OBSERVATION_PHYSICAL:
                    return err(
                        'quarantine-rate demonstration reset is forbidden under '
                        'physical_observation',
                        403)
                if ctx != OBSERVATION_DOCKER:
                    return err(
                        f'invalid observation_context {ctx!r}; '
                        f'require {OBSERVATION_DOCKER!r}',
                        400)
                try:
                    st = ctrl.reset()
                except RuntimeError as exc:
                    return err(str(exc), 409)
                return ok(st, msg='quarantine-rate demonstration reset')
            return err('unknown quarantine-rate demo endpoint', 404)

        if method == 'GET' and parts == ['devices']:
            ctx_q = (query.get('observation_context') or query.get('mode') or [''])[0]
            return ok(device_snapshot(
                g, server, observation_context=(ctx_q or '').strip() or None))

        if method == 'POST' and parts == ['devices']:
            ip = (body.get('ip') or '').strip()
            name = body.get('name') or f"device-{ip.split('.')[-1]}"
            device_type = body.get('type') or body.get('device_type') or 'custom'
            dst = body.get('dst') or '172.21.0.10'
            rate = body.get('rate', 5)
            mac = body.get('mac')
            if not ip:
                return err('ip is required', 400)
            if device_type not in CONTAMINATION:
                return err(f'Unknown device type {device_type!r}', 400)
            enrolled = g.register(ip, name, [dst], device_type, rate, mac=mac)
            return ok(device_view(g.storage.devices()[enrolled], server),
                      msg=f'Device {enrolled} registered — entering LEARNING phase', code=201)

        if len(parts) >= 2 and parts[0] == 'devices':
            ip = parts[1]
            overlay_match = None
            if ip not in g.storage.devices():
                try:
                    from .physical_phase1_views import physical_devices_for_dashboard
                    for ov in physical_devices_for_dashboard(
                            window_seconds=getattr(server, 'window_seconds', None)):
                        if ov.get('ip') == ip:
                            overlay_match = ov
                            break
                except Exception:
                    try:
                        from .physical_bridge import physical_overlay_views
                        for ov in physical_overlay_views(
                                window_seconds=getattr(server, 'window_seconds', None)):
                            if ov.get('ip') == ip:
                                overlay_match = ov
                                break
                    except Exception:
                        overlay_match = None
            if method == 'GET' and len(parts) == 2:
                if overlay_match is not None:
                    overlay_match['enforcement_available'] = False
                    return ok(overlay_match)
                return ok(device_view(g._device(ip), server))
            if overlay_match is not None and method == 'POST' and len(parts) == 3 and parts[2] == 'lift-quarantine':
                # Physical observation lift: evaluator inbox → SQLite + state JSON.
                # Does not enroll, attack, rebaseline, or enable enforcement.
                from .physical_operator import submit_physical_lift
                reason = (body.get('reason') or 'Phase 1 dashboard lift-quarantine').strip()
                actor = (principal or {}).get('username')
                role = (principal or {}).get('role')
                try:
                    view = submit_physical_lift(
                        ip,
                        reason=reason,
                        actor=actor,
                        role=role,
                        window_seconds=getattr(server, 'window_seconds', None),
                    )
                except ValueError as exc:
                    return err(str(exc), 400)
                except TimeoutError as exc:
                    return err(str(exc), 504)
                view['enforcement_available'] = False
                with g.lock:
                    with g.storage.transaction():
                        g.storage.event(
                            action='quarantine_release_requested',
                            ip=ip,
                            reason=reason,
                            actor=actor,
                            role=role,
                            observation_context=OBSERVATION_PHYSICAL,
                            mac=view.get('mac'),
                            pipeline_trust='physical_phase1',
                        )
                return ok(view, msg=f'{ip} released to CAUTIOUS')
            if overlay_match is not None and method in ('PATCH', 'DELETE', 'POST'):
                return err(
                    'physical Phase 1 / host-runtime overlay is read-only in this dashboard '
                    '(no enroll/attack/rebaseline via /p1; lift-quarantine is allowed)',
                    409)
            if method == 'PATCH' and len(parts) == 2:
                d = g._device(ip)
                name = body.get('name', d['name'])
                destinations = d['destinations']
                if 'dst' in body and body['dst']:
                    destinations = [body['dst']] + [x for x in destinations if x != body['dst']]
                g.update(ip, name, destinations)
                return ok(device_view(g.storage.devices()[ip], server), msg=f'Device {ip} updated')
            if method == 'DELETE' and len(parts) == 2:
                g.delete(ip)
                _attack_state(server).pop(ip, None)
                return ok(msg=f'Device {ip} removed')
            if method == 'GET' and len(parts) == 3 and parts[2] == 'history':
                if overlay_match is not None:
                    # Physical overlay: real snapshots / window observations from
                    # evaluator state JSON — never Docker feature_windows / PG.
                    n = min(int((query.get('n') or ['100'])[0]), 1000)
                    try:
                        from .physical_phase1_views import physical_history_rows_for_ip
                        rows = physical_history_rows_for_ip(ip, n=n)
                    except Exception:
                        rows = []
                    return ok(rows)
                g._device(ip)
                n = min(int((query.get('n') or ['100'])[0]), 1000)
                return ok(history_rows(g.storage.windows(ip, n)))
            if method == 'POST' and len(parts) == 3 and parts[2] == 'lift-quarantine':
                g.release(
                    ip,
                    'Phase 1 dashboard lift-quarantine',
                    actor=(principal or {}).get('username'),
                    role=(principal or {}).get('role'),
                )
                return ok(device_view(g.storage.devices()[ip], server), msg=f'{ip} released to CAUTIOUS')
            if method == 'POST' and len(parts) == 3 and parts[2] == 'rebaseline':
                g.rebaseline(ip)
                return ok(msg=f'{ip} rebaselined')
            if method == 'POST' and len(parts) == 3 and parts[2] == 'attack':
                # Bounded fixture windows through Gateway.window (same path as capture).
                # Allowed in simulation and live lab; never emits packets on physical WAN.
                attack_type = (body.get('type') or 'syn_flood').strip().lower()
                if attack_type not in ATTACK_TYPES:
                    return err(f'unsupported attack type {attack_type!r}', 400)
                learn = learning_status(g, server)
                if not learn.get('attacks_ready'):
                    return err(
                        'attack simulation blocked until baseline learning is COMPLETE '
                        f'({learn.get("lab_devices_complete", 0)}/{learn.get("lab_devices_expected", 5)} '
                        'lab devices finished 50 valid windows)',
                        403)
                g._device(ip)
                if ip in _attack_state(server):
                    return err(f'attack simulation already running for {ip}; stop it first', 409)
                actor = (principal or {}).get('username')
                role = (principal or {}).get('role')
                try:
                    _start_attack_runner(server, ip, attack_type, actor=actor, role=role)
                except RuntimeError as exc:
                    return err(str(exc), 409)
                except ValueError as exc:
                    return err(str(exc), 400)
                with g.lock:
                    with g.storage.transaction():
                        g.storage.event(action='attack_simulation_started', ip=ip, attack_type=attack_type,
                                        actor=actor, role=role, mode=server.mode)
                return ok(device_view(g.storage.devices()[ip], server),
                          msg=f'Attack simulation started for {ip} ({attack_type})')
            if method == 'DELETE' and len(parts) == 3 and parts[2] == 'attack':
                g._device(ip)
                prior = _stop_attack_runner(server, ip)
                if prior is None:
                    return err(f'no attack simulation running for {ip}', 404)
                with g.lock:
                    with g.storage.transaction():
                        g.storage.event(action='attack_simulation_stopped', ip=ip,
                                        attack_type=prior.get('type'),
                                        actor=(principal or {}).get('username'),
                                        role=(principal or {}).get('role'),
                                        mode=server.mode, reason='operator_stop')
                return ok(device_view(g.storage.devices()[ip], server),
                          msg=f'Attack simulation stopped for {ip}')
        if method == 'POST' and parts == ['devices', 'lift-all-quarantine']:
            lifted = []
            actor = (principal or {}).get('username')
            role = (principal or {}).get('role')
            # Mode scopes Lift All to the currently selected dashboard plane only.
            mode = (body.get('mode') or body.get('observation_context') or '').strip()
            if mode not in (OBSERVATION_DOCKER, OBSERVATION_PHYSICAL, ''):
                return err(f'unsupported lift-all mode {mode!r}', 400)
            if mode in ('', OBSERVATION_DOCKER):
                for ip, d in list(g.storage.devices().items()):
                    if d.get('deleting'):
                        continue
                    # Never lift physical IPs via Gateway storage (defense in depth).
                    if observation_context_for_ip(ip) == OBSERVATION_PHYSICAL:
                        continue
                    if mode == OBSERVATION_DOCKER and observation_context_for_ip(ip) != OBSERVATION_DOCKER:
                        continue
                    if d.get('desired_tier') == 'QUARANTINE' or d.get('applied_tier') == 'QUARANTINE':
                        g.release(ip, 'Phase 1 dashboard lift-all-quarantine', actor=actor, role=role)
                        lifted.append(ip)
            if mode == OBSERVATION_PHYSICAL:
                from .physical_operator import submit_physical_lift_all
                try:
                    phys = submit_physical_lift_all(
                        reason='Phase 1 dashboard lift-all-quarantine',
                        actor=actor,
                        role=role,
                        window_seconds=getattr(server, 'window_seconds', None),
                    )
                except ValueError as exc:
                    return err(str(exc), 400)
                except TimeoutError as exc:
                    return err(str(exc), 504)
                for ip in phys:
                    with g.lock:
                        with g.storage.transaction():
                            g.storage.event(
                                action='quarantine_release_requested',
                                ip=ip,
                                reason='Phase 1 dashboard lift-all-quarantine',
                                actor=actor,
                                role=role,
                                observation_context=OBSERVATION_PHYSICAL,
                                pipeline_trust='physical_phase1',
                            )
                    lifted.append(ip)
            return ok(lifted, msg=f'lifted {len(lifted)} devices')

        if method == 'GET' and parts == ['events', 'anomalies']:
            n = min(int((query.get('n') or ['200'])[0]), 1000)
            ctx_q = (query.get('observation_context') or query.get('mode') or [''])[0]
            ctx_q = (ctx_q or '').strip()
            # Normalize short aliases used by operators / older clients.
            if ctx_q in ('docker', 'sim', 'simulation'):
                ctx_q = OBSERVATION_DOCKER
            elif ctx_q in ('physical', 'phys', 'host'):
                ctx_q = OBSERVATION_PHYSICAL
            release = getattr(g.storage, 'release_thread', None)
            if callable(release):
                try:
                    release()
                except Exception:
                    pass
            docker_rows = []
            if ctx_q in ('', OBSERVATION_DOCKER):
                names = {ip: d.get('name', ip) for ip, d in g.storage.devices().items()}
                # Cap scan — anomaly filter only needs recent scored windows.
                docker_rows = anomaly_rows(
                    g.storage.windows(limit=min(max(n * 4, n), 400)), names)[-n:]
                for row in docker_rows:
                    row.setdefault('observation_context', OBSERVATION_DOCKER)
                    row.setdefault('event_type', (
                        'hard_rule' if row.get('layer') == 'hard_rule'
                        else 'ml_anomaly_observation'))
                if callable(release):
                    try:
                        release()
                    except Exception:
                        pass
            phys_rows = []
            phys_meta = {}
            if ctx_q in ('', OBSERVATION_PHYSICAL):
                try:
                    # TTL cache + direct SQLite read (never ThreadPoolExecutor
                    # from HTTP workers — that deadlocks ThreadingHTTPServer).
                    bundle = _physical_anomaly_bundle_cached(n) or {}
                    phys_rows = bundle.get('events') or []
                    phys_meta = dict(bundle.get('meta') or {})
                    age = time.time() - float(_PHYS_ANOM_CACHE.get('at') or 0)
                    if age > 0.05:
                        phys_meta['cache_age_sec'] = round(age, 2)
                except Exception as exc:
                    try:
                        from .physical_phase1_views import physical_anomaly_event_rows
                        phys_rows = physical_anomaly_event_rows(n=n) or []
                        phys_meta = {'limit': n, 'returned': len(phys_rows)}
                    except Exception:
                        phys_rows = []
                        phys_meta = {
                            'limit': n, 'returned': 0,
                            'error': f'physical_events_unavailable:{type(exc).__name__}',
                            'observation_context': OBSERVATION_PHYSICAL,
                        }
            if ctx_q == OBSERVATION_PHYSICAL:
                meta = dict(phys_meta)
                meta.setdefault('limit', n)
                meta.setdefault('returned', len(phys_rows[-n:]))
                meta['observation_context'] = OBSERVATION_PHYSICAL
                return ok(phys_rows[-n:], meta=meta)
            if ctx_q == OBSERVATION_DOCKER:
                return ok(docker_rows[-n:], meta={
                    'limit': n,
                    'returned': len(docker_rows[-n:]),
                    'observation_context': OBSERVATION_DOCKER,
                    'source': 'postgresql_feature_windows',
                })
            # Combined (legacy clients): tag both; UI filters by mode devices.
            combined = list(docker_rows) + list(phys_rows)
            combined.sort(key=lambda r: str(r.get('ts') or ''))
            return ok(combined[-n:], meta={
                'limit': n,
                'returned': len(combined[-n:]),
                'observation_context': 'combined',
                'physical_meta': phys_meta,
            })

        if method == 'GET' and parts == ['events', 'tier-changes']:
            ctx_q = (query.get('observation_context') or query.get('mode') or [''])[0]
            ctx_q = (ctx_q or '').strip()
            if ctx_q in ('physical', 'phys', 'host'):
                ctx_q = OBSERVATION_PHYSICAL
            elif ctx_q in ('docker', 'sim', 'simulation'):
                ctx_q = OBSERVATION_DOCKER
            if ctx_q == OBSERVATION_PHYSICAL:
                n = min(int((query.get('n') or ['200'])[0]), 1000)
                try:
                    from .physical_phase1_views import physical_tier_change_bundle
                    bundle = physical_tier_change_bundle(n=n) or {}
                    rows = bundle.get('events') or []
                    meta = dict(bundle.get('meta') or {})
                    meta.setdefault('observation_context', OBSERVATION_PHYSICAL)
                    return ok(rows, meta=meta)
                except Exception as exc:
                    return ok([], meta={
                        'observation_context': OBSERVATION_PHYSICAL,
                        'error': f'physical_tier_changes_unavailable:{type(exc).__name__}',
                        'returned': 0,
                    })
            names = {ip: d.get('name', ip) for ip, d in g.storage.devices().items()}
            # Filter at storage — unfiltered events() is flooded by window/policy_applied.
            # Default / Docker: lab storage only (unchanged).
            return ok(tier_change_rows(
                g.storage.events(
                    actions=('tier_changed', 'quarantine_release_requested'),
                    limit=500,
                ),
                names,
            ), meta={
                'observation_context': OBSERVATION_DOCKER if ctx_q == OBSERVATION_DOCKER else 'docker_default',
            })

        if method == 'GET' and parts == ['traffic']:
            n = min(int((query.get('n') or ['500'])[0]), 2000)
            proto = (query.get('proto') or [None])[0]
            return ok(traffic_rows(g.storage.windows(limit=n), proto_filter=proto)[-n:])

        if method == 'GET' and parts == ['network-load']:
            n = min(int((query.get('n') or ['120'])[0]), 500)
            return ok(network_load(g, limit=n))

        if method == 'GET' and parts == ['topology']:
            ctx_q = (query.get('observation_context') or query.get('mode') or [''])[0]
            return ok(topology(
                g, server.topology, server,
                observation_context=(ctx_q or '').strip() or None))

        if method == 'GET' and parts == ['audit-log']:
            if principal and principal['role'] == 'viewer':
                return err('Forbidden — admin or operator role required', 403)
            n = min(int((query.get('n') or ['200'])[0]), 1000)
            # Pull a filtered set so window/policy_applied noise cannot crowd out
            # tier/enforcement/operator actions (json_extract path in storage.events).
            wanted = (
                'tier_changed', 'enforcement_failed', 'quarantine_release_requested',
                'registered', 'deleted', 'device_updated', 'rebaseline',
                'detection_failed', 'baseline_learning_complete',
                'attack_simulation_started', 'attack_simulation_stopped',
                'policy_applied', 'device_ip_rebound', 'device_rebinding_enrolled',
            )
            names = {ip: d.get('name', ip) for ip, d in g.storage.devices().items()}
            events = g.storage.events(actions=wanted, limit=max(n * 2, 200))
            enforcement_rows = g.storage.enforcement(limit=500)
            rows = build_audit_log_rows(
                events, device_names=names, enforcement_rows=enforcement_rows)[:n]
            return ok(rows)

        if method == 'GET' and parts == ['enforcement']:
            n = min(int((query.get('n') or ['100'])[0]), 500)
            ip = (query.get('ip') or [None])[0]
            return ok(g.storage.enforcement(ip=ip, limit=n))

        if method == 'GET' and parts == ['diagnostics']:
            # Local observability only — no Tailscale / cloud probes.
            diag = g.storage.diagnostics()
            status = g.status()
            return ok({
                'database': diag,
                'api': {
                    'ready': status.get('ready'),
                    'error': status.get('error'),
                    'mode': server.mode,
                    'detection_errors': status.get('detection_errors') or {},
                },
                'firewall': {
                    'ready': bool(status.get('ready')),
                    'error': status.get('error'),
                    'last_health': diag.get('last_firewall_health'),
                },
            })

        if method == 'GET' and parts[:1] == ['cloud']:
            return ok(
                [] if parts[-1] == 'alerts' else {
                    'enabled': False,
                    'uploads': 0,
                    'message': (
                        'Cloud telemetry is disabled. TrustEdge Phase A is local-only; '
                        'detection, trust, database and firewall enforcement do not phone home.'
                    ),
                },
                msg='cloud telemetry disabled (local-only Phase A)')

        if method == 'GET' and parts == ['users']:
            return ok(g.storage.list_users())

        if method == 'POST' and parts == ['users']:
            username = (body.get('username') or '').strip()
            password = body.get('password') or ''
            role = body.get('role', 'viewer')
            if not g.storage.create_user(username, phase1_auth.hash_password(password), role):
                return err(f"User '{username}' already exists", 409)
            return ok({'username': username, 'role': role}, msg='User created', code=201)

        if method == 'DELETE' and len(parts) == 2 and parts[0] == 'users':
            username = parts[1]
            if username == 'admin':
                return err('Cannot delete the default admin account', 403)
            if not g.storage.delete_user(username):
                return err(f"User '{username}' not found", 404)
            return ok(msg=f"User '{username}' deleted")

        if method == 'PATCH' and len(parts) == 2 and parts[0] == 'users':
            username = parts[1]
            role = body.get('role')
            if not role:
                return err('role is required', 400)
            if not g.storage.update_user_role(username, role):
                return err(f"User '{username}' not found", 404)
            return ok({'username': username, 'role': role}, msg=f"User '{username}' updated")

        # ---- Administrator management API (auth required; admin role for mutations) ----
        if method == 'GET' and parts == ['admin', 'overview']:
            devices = [d for d in g.storage.devices().values() if not d.get('deleting')]
            tiers = {'TRUSTED': 0, 'CAUTIOUS': 0, 'QUARANTINE': 0}
            for d in devices:
                t = d.get('desired_tier') or 'CAUTIOUS'
                tiers[t] = tiers.get(t, 0) + 1
            diag = g.storage.diagnostics()
            status = g.status()
            enf = g.storage.enforcement(limit=20)
            failures = [e for e in enf if e.get('result') == 'failed'][:5]
            events = g.storage.events(
                actions=('tier_changed', 'enforcement_failed', 'detection_failed'), limit=10)
            db_health = diag.get('database_health') or {
                'ok': diag.get('integrity') == 'ok',
                'backend': diag.get('backend') or 'sqlite',
                'server_version': None,
            }
            return ok({
                'gateway': {'ready': status.get('ready'), 'error': status.get('error'),
                            'mode': server.mode},
                'database': {
                    'backend': diag.get('backend') or 'sqlite',
                    'schema_version': diag.get('schema_version'),
                    'integrity': diag.get('integrity'),
                    'counts': diag.get('counts'),
                    'health': db_health,
                },
                'database_health': db_health,
                'firewall': {
                    'ready': bool(status.get('ready')),
                    'error': status.get('error'),
                    'last_health': diag.get('last_firewall_health'),
                },
                'devices_total': len(devices),
                'tiers': tiers,
                'recent_enforcement_failures': failures,
                'recent_security_events': events,
                'last_backup': g.storage.last_backup() if hasattr(g.storage, 'last_backup') else None,
            })

        if method == 'GET' and parts == ['admin', 'profile']:
            if principal is None:
                return err('authentication required', 401)
            user = g.storage.get_user(principal['username'])
            sessions = (g.storage.list_auth_sessions(principal['username'])
                        if hasattr(g.storage, 'list_auth_sessions') else [])
            return ok({
                'username': principal['username'],
                'role': principal['role'],
                'created_at': (user or {}).get('created_at'),
                'sessions': sessions,
            })

        if method == 'POST' and parts == ['admin', 'password']:
            from . import admin_auth
            if principal is None:
                return err('authentication required', 401)
            current = body.get('current_password') or ''
            new = body.get('new_password') or ''
            user = g.storage.get_user(principal['username'])
            if not user or not phase1_auth.verify_password_hash(current, user['password_hash']):
                return err('current password incorrect', 401)
            if not admin_auth.strong_password_ok(new):
                return err('new password must be ≥12 chars with upper, lower, digit', 400)
            g.storage.update_password_hash(principal['username'], admin_auth.hash_password(new))
            if hasattr(g.storage, 'revoke_all_sessions'):
                with g.storage.transaction():
                    g.storage.revoke_all_sessions(principal['username'])
                    if hasattr(g.storage, 'record_admin_audit'):
                        g.storage.record_admin_audit(
                            principal['username'], 'password_change', result='ok')
            return ok(msg='password updated; sessions revoked')

        if method == 'POST' and parts == ['admin', 'sessions', 'revoke-all']:
            if principal is None or principal['role'] != 'admin':
                return err('admin role required', 403)
            if hasattr(g.storage, 'revoke_all_sessions'):
                with g.storage.transaction():
                    g.storage.revoke_all_sessions(principal['username'])
            return ok(msg='all sessions revoked')

        if method == 'GET' and parts == ['admin', 'audit']:
            if principal is None or principal['role'] != 'admin':
                return err('admin role required', 403)
            n = min(int((query.get('n') or ['100'])[0]), 500)
            if hasattr(g.storage, 'admin_audit'):
                return ok(g.storage.admin_audit(limit=n))
            return ok([])

        if method == 'GET' and parts == ['admin', 'trust-history']:
            n = min(int((query.get('n') or ['100'])[0]), 500)
            ip = (query.get('ip') or [None])[0]
            rows = g.storage.events(actions=('tier_changed',), limit=n)
            if ip:
                rows = [r for r in rows if r.get('ip') == ip]
            return ok(rows)

        return err('unknown Phase 1 compatibility endpoint', 404)
    except DetectionError as exc:
        return err(str(exc), 503)
    except PolicyError as exc:
        return err(str(exc), 503)
    except KeyError:
        return err('missing device or required field', 404)
    except (ValueError, TypeError) as exc:
        return err(str(exc), 400)
