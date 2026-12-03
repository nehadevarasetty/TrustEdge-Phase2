"""Isolated Soft-Anomaly Demonstration — TRUSTED → CAUTIOUS via real Gateway.window.

Uses a private in-memory simulation database + SimulationPolicy only.
Never opens physical SQLite, physical state JSON, eth1, or enforcement APIs.
Scores come from Phase1Detector (IF/AE); never hardcoded.
"""
from __future__ import annotations

import copy
import itertools
import threading
import time
from typing import Any

from .detection import ANOMALY_THRESHOLD, BASELINE_WINDOWS
from .features import Packet
from .policy import SimulationPolicy
from .service import Gateway
from .simulation import soft_anomaly_burst
from .storage import Storage
from .trust import DOWNGRADE_WINDOWS, UPGRADE_WINDOWS

# Dedicated demo identity — Docker lab range; never the Windows laptop.
DEMO_IP = '172.20.0.99'
DEMO_NAME = 'Soft-Anomaly Demo Device'
DEMO_PROFILE = 'laptop'
DEMO_DESTINATIONS = ['192.0.2.10']
DEMO_MAC = '02:00:00:00:00:99'

# Hard denylist — refuse if ever confused with physical assets.
FORBIDDEN_IPS = frozenset({
    '192.168.10.79',  # Windows test laptop
    '192.168.10.1',   # physical gateway
})
FORBIDDEN_MACS = frozenset({
    '84:2a:fd:92:ae:91',
})
FORBIDDEN_PATH_FRAGMENTS = (
    'physical-phase1.sqlite',
    'physical-phase1-state.json',
    '/var/lib/trustedge/physical',
)

_PHASE_IDLE = 'idle'
_PHASE_PREPARING = 'preparing'
_PHASE_TRUSTED = 'trusted_ready'
_PHASE_INJECTING = 'injecting_soft_anomalies'
_PHASE_COMPLETE = 'complete'
_PHASE_FAILED = 'failed'

_ACTIVE_PHASES = frozenset({_PHASE_PREPARING, _PHASE_TRUSTED, _PHASE_INJECTING})


def _empty_status(**overrides: Any) -> dict:
    base = {
        'feature': 'soft_anomaly_demonstration',
        'observation_context': 'docker_simulation',
        'simulated': True,
        'physical_isolation': True,
        'label': 'SIMULATION ONLY — not physical observation',
        'phase': _PHASE_IDLE,
        'running': False,
        'device': {
            'ip': DEMO_IP,
            'name': DEMO_NAME,
            'mac': DEMO_MAC,
            'profile': DEMO_PROFILE,
        },
        'initial_tier': None,
        'current_tier': None,
        'final_tier': None,
        'trust_score': None,
        'anomaly_streak': 0,
        'anomaly_streak_required': DOWNGRADE_WINDOWS,
        'windows': [],
        'transition': None,
        'error': None,
        'success': False,
        'detector': 'phase1_isolation_forest_autoencoder',
        'pipeline': 'Gateway.window → extract → Phase1Detector → trust.evaluate',
        'storage_mode': 'simulation',
        'storage_path': ':memory:',
        'policy': 'SimulationPolicy',
        'started_at': None,
        'finished_at': None,
        'actor': None,
    }
    base.update(overrides)
    return base


def _demo_fixture(ip, vary=False, seq=None):
    """Local fixture copy — does not mutate trustedge.simulation._SEQ."""
    if not vary:
        return [Packet(ip, '192.0.2.10', 460, 'tcp', 443, False,
                       timestamp=i * 2.8, sport=12343, tcp_flags='PA')
                for i in range(20)]
    n = next(seq) if seq is not None else 0
    count = 18 + (n % 5)
    return [Packet(ip, '192.0.2.10', 420 + ((n + i) % 90), 'tcp', 443, False,
                   timestamp=i * 2.8 + (n % 11) * 0.05, sport=12340 + (n % 7),
                   tcp_flags='PA')
            for i in range(count)]


class SoftAnomalyDemoController:
    """Process-local runner; one demonstration at a time."""

    def __init__(self):
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._status = _empty_status()
        self._gateway: Gateway | None = None
        self._store: Storage | None = None

    def status(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._status)

    def start(self, actor: str | None = None, *, pace_sec: float = 0.45) -> dict:
        with self._lock:
            if self._status.get('phase') in _ACTIVE_PHASES or (
                    self._thread is not None and self._thread.is_alive()):
                raise RuntimeError(
                    'soft-anomaly demonstration already running; wait for completion')
            self._cleanup_unlocked()
            self._stop.clear()
            self._status = _empty_status(
                phase=_PHASE_PREPARING,
                running=True,
                success=False,
                started_at=time.time(),
                actor=actor,
            )
            thread = threading.Thread(
                target=self._run,
                kwargs={'pace_sec': float(pace_sec)},
                name='trustedge-soft-anomaly-demo',
                daemon=True,
            )
            self._thread = thread
            thread.start()
            return copy.deepcopy(self._status)

    def reset(self) -> dict:
        with self._lock:
            if self._status.get('phase') in _ACTIVE_PHASES or (
                    self._thread is not None and self._thread.is_alive()):
                raise RuntimeError(
                    'cannot reset while soft-anomaly demonstration is running')
            self._cleanup_unlocked()
            self._status = _empty_status()
            return copy.deepcopy(self._status)

    def _cleanup_unlocked(self) -> None:
        if self._store is not None:
            try:
                self._store.close()
            except Exception:
                pass
        self._store = None
        self._gateway = None
        self._thread = None

    def _set(self, **fields: Any) -> None:
        with self._lock:
            self._status.update(fields)

    def _snapshot_device(self, gateway: Gateway) -> dict:
        d = gateway.storage.devices()[DEMO_IP]
        return {
            'tier': d.get('desired_tier'),
            'trust': d.get('trust'),
            'anomaly_streak': int(d.get('anomaly_streak') or 0),
            'normal_streak': int(d.get('normal_streak') or 0),
            'learning': bool(d.get('learning')),
        }

    def _assert_isolation(self, store: Storage, gateway: Gateway) -> None:
        if DEMO_IP in FORBIDDEN_IPS:
            raise RuntimeError('demo IP collides with forbidden physical identity')
        if DEMO_MAC.lower() in FORBIDDEN_MACS:
            raise RuntimeError('demo MAC collides with forbidden physical identity')
        path = str(store.path)
        for frag in FORBIDDEN_PATH_FRAGMENTS:
            if frag in path:
                raise RuntimeError(f'refused physical storage path fragment: {frag}')
        mode_row = store.db.execute(
            "SELECT value FROM metadata WHERE key='mode'").fetchone()
        if not mode_row or mode_row[0] != 'simulation':
            raise RuntimeError('soft-anomaly demo requires simulation storage mode')
        if path != ':memory:':
            raise RuntimeError('soft-anomaly demo requires :memory: simulation storage')
        if not isinstance(gateway.policy, SimulationPolicy):
            raise RuntimeError('soft-anomaly demo requires SimulationPolicy')

    def _run(self, pace_sec: float = 0.45) -> None:
        store = None
        try:
            # Isolated vary-sequence — never mutates trustedge.simulation._SEQ.
            demo_seq = itertools.count(0)

            store = Storage(':memory:', 'simulation')
            gateway = Gateway(store, SimulationPolicy())
            self._assert_isolation(store, gateway)
            with self._lock:
                self._store = store
                self._gateway = gateway

            gateway.reconcile()
            gateway.register(DEMO_IP, DEMO_NAME, list(DEMO_DESTINATIONS), DEMO_PROFILE)
            # Tag identity for dashboard clarity (storage device JSON).
            with gateway.lock:
                d = gateway.storage.devices()[DEMO_IP]
                d['mac'] = DEMO_MAC
                d['simulated'] = True
                d['observation_context'] = 'docker_simulation'
                d['demo_feature'] = 'soft_anomaly_demonstration'
                gateway.storage.save(d)

            self._set(phase=_PHASE_PREPARING, current_tier='CAUTIOUS', success=False)

            # 1) Baseline learning (real detector training).
            for _ in range(BASELINE_WINDOWS):
                if self._stop.is_set():
                    raise RuntimeError('demonstration stopped')
                gateway.window(
                    DEMO_IP, _demo_fixture(DEMO_IP, vary=True, seq=demo_seq), 60)

            # 2) Clean windows → TRUSTED (real trust.evaluate upgrades).
            guard = 0
            while True:
                if self._stop.is_set():
                    raise RuntimeError('demonstration stopped')
                snap = self._snapshot_device(gateway)
                if snap['tier'] == 'TRUSTED' and not snap['learning']:
                    break
                gateway.window(
                    DEMO_IP, _demo_fixture(DEMO_IP, vary=False, seq=demo_seq), 60)
                guard += 1
                if guard > max(UPGRADE_WINDOWS, 15) + 40:
                    raise RuntimeError(
                        'could not reach TRUSTED via clean fixtures before soft demo')

            snap = self._snapshot_device(gateway)
            self._set(
                phase=_PHASE_TRUSTED,
                initial_tier='TRUSTED',
                current_tier='TRUSTED',
                trust_score=snap['trust'],
                anomaly_streak=0,
                success=False,
            )
            time.sleep(max(0.05, min(pace_sec, 2.0)))

            # 3) Three consecutive soft-anomaly windows (real IF scores).
            self._set(phase=_PHASE_INJECTING, success=False)
            windows: list[dict] = []
            transition = None
            prior_tier = 'TRUSTED'

            for i in range(DOWNGRADE_WINDOWS):
                if self._stop.is_set():
                    raise RuntimeError('demonstration stopped')
                gateway.window(DEMO_IP, soft_anomaly_burst(DEMO_IP), 60)
                w = gateway.storage.windows(DEMO_IP, 1)[0]
                snap = self._snapshot_device(gateway)
                score = w.get('score')
                hard = bool(w.get('hard'))
                if hard:
                    raise RuntimeError(
                        'soft-anomaly demonstration produced a hard-rule window; aborting')
                if score is None or float(score) < ANOMALY_THRESHOLD:
                    raise RuntimeError(
                        f'window {i + 1} score {score!r} below soft threshold '
                        f'{ANOMALY_THRESHOLD}; refusing to fabricate a score')
                # Production evaluate() resets anomaly_streak to 0 when the
                # downgrade fires; expose qualifying_count so the UI can show 1/3→3/3.
                qualifying = i + 1
                row = {
                    'index': qualifying,
                    'of': DOWNGRADE_WINDOWS,
                    'score': float(score),
                    'hard': False,
                    'reason': w.get('reason'),
                    'detection': 'soft_anomaly',
                    'trust': snap['trust'],
                    'tier': snap['tier'],
                    'anomaly_streak': snap['anomaly_streak'],
                    'qualifying_count': qualifying,
                    'anomaly_streak_display': f'{qualifying}/{DOWNGRADE_WINDOWS}',
                    'timestamp': w.get('timestamp') or w.get('ts'),
                    'simulated': True,
                    'observation_context': 'docker_simulation',
                }
                windows.append(row)
                if prior_tier == 'TRUSTED' and snap['tier'] == 'CAUTIOUS':
                    transition = {
                        'old_tier': 'TRUSTED',
                        'new_tier': 'CAUTIOUS',
                        'timestamp': row['timestamp'],
                        'trust_score': snap['trust'],
                        'anomaly_score': float(score),
                        'reason': 'soft_anomaly_streak',
                        'simulated': True,
                        'observation_context': 'docker_simulation',
                        'device_ip': DEMO_IP,
                        'device_name': DEMO_NAME,
                    }
                prior_tier = snap['tier']
                self._set(
                    windows=list(windows),
                    current_tier=snap['tier'],
                    trust_score=snap['trust'],
                    anomaly_streak=qualifying,
                    transition=transition,
                    success=False,
                )
                if i < DOWNGRADE_WINDOWS - 1:
                    time.sleep(max(0.05, min(pace_sec, 2.0)))

            snap = self._snapshot_device(gateway)
            if snap['tier'] != 'CAUTIOUS':
                raise RuntimeError(
                    f'expected TRUSTED→CAUTIOUS after {DOWNGRADE_WINDOWS} soft windows; '
                    f'got {snap["tier"]!r}')
            if transition is None:
                raise RuntimeError(
                    'TRUSTED→CAUTIOUS tier change was not observed during soft windows')
            # Preserve qualifying 3/3 for UI; trust.evaluate still resets internal streak.
            self._set(
                phase=_PHASE_COMPLETE,
                running=False,
                success=True,
                final_tier='CAUTIOUS',
                current_tier='CAUTIOUS',
                trust_score=snap['trust'],
                anomaly_streak=DOWNGRADE_WINDOWS,
                windows=windows,
                transition=transition,
                finished_at=time.time(),
                error=None,
            )
        except Exception as exc:
            # Clear success markers so a failed run cannot look completed.
            self._set(
                phase=_PHASE_FAILED,
                running=False,
                success=False,
                final_tier=None,
                transition=None,
                error=f'FAILED: {type(exc).__name__}: {exc}',
                finished_at=time.time(),
            )
        finally:
            # Keep last store until reset so status remains inspectable; close on reset.
            with self._lock:
                if self._thread is threading.current_thread():
                    self._thread = None


# Process singleton — attached per LocalServer via get_controller(server).
_GLOBAL = SoftAnomalyDemoController()


def get_controller(server=None) -> SoftAnomalyDemoController:
    """Return the demo controller bound to ``server`` when possible."""
    if server is None:
        return _GLOBAL
    ctrl = getattr(server, 'soft_anomaly_demo', None)
    if ctrl is None:
        ctrl = SoftAnomalyDemoController()
        server.soft_anomaly_demo = ctrl
    return ctrl


def assert_not_physical_identity(ip: str | None = None, mac: str | None = None) -> None:
    if ip and str(ip).strip() in FORBIDDEN_IPS:
        raise ValueError('physical laptop IP is forbidden in soft-anomaly demo')
    if mac and str(mac).strip().lower() in FORBIDDEN_MACS:
        raise ValueError('physical laptop MAC is forbidden in soft-anomaly demo')
