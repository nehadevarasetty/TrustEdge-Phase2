"""Isolated Tier-Transition Demonstration — full soft / hard / recovery path.

Uses a private in-memory simulation database + SimulationPolicy only.
Scores and tiers come from Gateway.window → Phase1Detector → trust.evaluate.
Never opens physical SQLite, eth1, or nft / LIVE enforcement.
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
from .simulation import ATTACK_TYPES, attack_fixture, soft_anomaly_burst
from .storage import Storage
from .trust import DOWNGRADE_WINDOWS, UPGRADE_WINDOWS

DEMO_IP = '172.20.0.97'
DEMO_NAME = 'Tier-Transition Demo Device'
DEMO_PROFILE = 'laptop'
DEMO_DESTINATIONS = ['192.0.2.10']
DEMO_MAC = '02:00:00:00:00:97'

FORBIDDEN_IPS = frozenset({
    '192.168.10.79',
    '192.168.10.1',
})
FORBIDDEN_MACS = frozenset({
    '84:2a:fd:92:ae:91',
})
FORBIDDEN_PATH_FRAGMENTS = (
    'physical-phase1.sqlite',
    'physical-phase1-state.json',
    '/var/lib/trustedge/physical',
)

HARD_DEMO_TYPES = ('port_scan', 'syn_flood', 'data_exfil')

_PHASE_IDLE = 'idle'
_PHASE_PREPARING = 'preparing'
_PHASE_TRUSTED = 'trusted_ready'
_PHASE_SOFT_CAUTIOUS = 'soft_to_cautious'
_PHASE_SOFT_QUARANTINE = 'soft_to_quarantine'
_PHASE_HARD = 'hard_quarantine'
_PHASE_AWAITING_LIFT = 'awaiting_lift'
_PHASE_RECOVERING = 'recovering'
_PHASE_COMPLETE = 'complete'
_PHASE_FAILED = 'failed'

_ACTIVE_PHASES = frozenset({
    _PHASE_PREPARING,
    _PHASE_SOFT_CAUTIOUS,
    _PHASE_SOFT_QUARANTINE,
    _PHASE_HARD,
    _PHASE_RECOVERING,
})

_ENFORCEMENT = {
    'physical_live': False,
    'activation_marker': False,
    'nft_modified': False,
    'applied': False,
    'mode': 'simulation_only',
    'label': 'Enforcement disabled — simulation tier only (no nft / LIVE)',
}


def _empty_status(**overrides: Any) -> dict:
    base = {
        'feature': 'tier_transition_demonstration',
        'observation_context': 'docker_simulation',
        'simulated': True,
        'physical_isolation': True,
        'label': 'SIMULATION ONLY — not physical observation or enforcement',
        'phase': _PHASE_IDLE,
        'running': False,
        'scenario': None,
        'device': {
            'ip': DEMO_IP,
            'name': DEMO_NAME,
            'mac': DEMO_MAC,
            'profile': DEMO_PROFILE,
            'simulated': True,
        },
        'initial_tier': None,
        'current_tier': None,
        'final_tier': None,
        'trust_score': None,
        'anomaly_streak': 0,
        'normal_streak': 0,
        'anomaly_streak_required': DOWNGRADE_WINDOWS,
        'normal_streak_required': UPGRADE_WINDOWS,
        'windows': [],
        'transitions': [],
        'events': [],
        'enforcement': copy.deepcopy(_ENFORCEMENT),
        'error': None,
        'success': False,
        'detector': 'phase1_isolation_forest_autoencoder',
        'pipeline': 'Gateway.window → extract → Phase1Detector → trust.evaluate',
        'storage_mode': 'simulation',
        'storage_path': ':memory:',
        'policy': 'SimulationPolicy',
        'hard_rule_types': list(HARD_DEMO_TYPES),
        'started_at': None,
        'finished_at': None,
        'actor': None,
        'notes': [
            'QUARANTINE does not auto-recover; operator lift is required.',
            'Lab lift sets trust=0.55 then clean windows rebuild trust/tier.',
            'Physical LIVE/nft remain untouched by this demonstration.',
        ],
    }
    base.update(overrides)
    return base


def _demo_fixture(ip, vary=False, seq=None):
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


class TierTransitionDemoController:
    """Process-local runner; one demonstration at a time."""

    def __init__(self):
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._status = _empty_status()
        self._gateway: Gateway | None = None
        self._store: Storage | None = None
        self._seq = itertools.count(0)

    def status(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._status)

    def reset(self) -> dict:
        with self._lock:
            if self._status.get('phase') in _ACTIVE_PHASES or (
                    self._thread is not None and self._thread.is_alive()):
                raise RuntimeError(
                    'cannot reset while tier-transition demonstration is running')
            self._cleanup_unlocked()
            self._status = _empty_status()
            self._seq = itertools.count(0)
            return copy.deepcopy(self._status)

    def start(
        self,
        scenario: str,
        actor: str | None = None,
        *,
        pace_sec: float = 0.25,
        hard_type: str | None = None,
    ) -> dict:
        scenario = (scenario or '').strip().lower()
        allowed = {
            'prepare',
            'soft_path',
            'soft_to_cautious',
            'soft_to_quarantine',
            'hard_path',
            'lift',
            'recover',
            'full_soft_recovery',
            'full_hard_recovery',
        }
        if scenario not in allowed:
            raise ValueError(
                f'unsupported scenario {scenario!r}; choose one of {sorted(allowed)}')
        if scenario in ('hard_path', 'full_hard_recovery'):
            kind = (hard_type or 'port_scan').strip().lower()
            if kind not in HARD_DEMO_TYPES:
                raise ValueError(
                    f'hard_type must be one of {HARD_DEMO_TYPES}; got {kind!r}')
            hard_type = kind
        fresh = scenario in (
            'prepare', 'soft_path', 'hard_path',
            'full_soft_recovery', 'full_hard_recovery',
        )
        needs_existing = scenario in (
            'soft_to_cautious', 'soft_to_quarantine', 'lift', 'recover',
        )
        with self._lock:
            if self._status.get('phase') in _ACTIVE_PHASES or (
                    self._thread is not None and self._thread.is_alive()):
                raise RuntimeError(
                    'tier-transition demonstration already running; wait or reset')
            if needs_existing and self._gateway is None:
                raise RuntimeError(
                    f'scenario {scenario!r} requires a prepared demo device; '
                    'run scenario=prepare (or soft_path / hard_path) first')
            self._stop.clear()
            if fresh:
                self._cleanup_unlocked()
                self._seq = itertools.count(0)
                self._status = _empty_status(
                    phase=_PHASE_PREPARING,
                    running=True,
                    success=False,
                    scenario=scenario,
                    started_at=time.time(),
                    actor=actor,
                )
            else:
                # Leave 'complete' immediately so status polls cannot race
                # against the previous scenario's finished payload.
                step_phase = {
                    'soft_to_cautious': _PHASE_SOFT_CAUTIOUS,
                    'soft_to_quarantine': _PHASE_SOFT_QUARANTINE,
                    'lift': _PHASE_RECOVERING,
                    'recover': _PHASE_RECOVERING,
                }.get(scenario, _PHASE_PREPARING)
                self._status.update({
                    'phase': step_phase,
                    'running': True,
                    'success': False,
                    'error': None,
                    'scenario': scenario,
                    'finished_at': None,
                    'final_tier': None,
                    'actor': actor,
                })
            thread = threading.Thread(
                target=self._run,
                kwargs={
                    'scenario': scenario,
                    'pace_sec': float(pace_sec),
                    'hard_type': hard_type,
                },
                name='trustedge-tier-transition-demo',
                daemon=True,
            )
            self._thread = thread
            thread.start()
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

    def _append_event(self, event: dict) -> None:
        with self._lock:
            events = list(self._status.get('events') or [])
            events.append(event)
            self._status['events'] = events[-100:]

    def _append_transition(self, transition: dict) -> None:
        with self._lock:
            trs = list(self._status.get('transitions') or [])
            trs.append(transition)
            self._status['transitions'] = trs

    def _snapshot(self, gateway: Gateway) -> dict:
        d = gateway.storage.devices()[DEMO_IP]
        return {
            'tier': d.get('desired_tier'),
            'trust': d.get('trust'),
            'anomaly_streak': int(d.get('anomaly_streak') or 0),
            'normal_streak': int(d.get('normal_streak') or 0),
            'learning': bool(d.get('learning')),
            'applied_tier': d.get('applied_tier'),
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
            raise RuntimeError('tier demo requires simulation storage mode')
        if path != ':memory:':
            raise RuntimeError('tier demo requires :memory: simulation storage')
        if not isinstance(gateway.policy, SimulationPolicy):
            raise RuntimeError('tier demo requires SimulationPolicy')

    def _ensure_gateway(self) -> Gateway:
        with self._lock:
            if self._gateway is not None and self._store is not None:
                return self._gateway
        store = Storage(':memory:', 'simulation')
        gateway = Gateway(store, SimulationPolicy())
        self._assert_isolation(store, gateway)
        gateway.reconcile()
        gateway.register(DEMO_IP, DEMO_NAME, list(DEMO_DESTINATIONS), DEMO_PROFILE)
        with gateway.lock:
            d = gateway.storage.devices()[DEMO_IP]
            d['mac'] = DEMO_MAC
            d['simulated'] = True
            d['observation_context'] = 'docker_simulation'
            d['demo_feature'] = 'tier_transition_demonstration'
            gateway.storage.save(d)
        with self._lock:
            self._store = store
            self._gateway = gateway
            self._seq = itertools.count(0)
        return gateway

    def _publish_snap(self, snap: dict, **extra: Any) -> None:
        payload = {
            'current_tier': snap['tier'],
            'trust_score': snap['trust'],
            'anomaly_streak': snap['anomaly_streak'],
            'normal_streak': snap['normal_streak'],
            'enforcement': copy.deepcopy(_ENFORCEMENT),
        }
        payload.update(extra)
        self._set(**payload)

    def _record_window_row(
        self,
        *,
        kind: str,
        index: int,
        of: int,
        w: dict,
        snap: dict,
        prior_tier: str | None,
    ) -> dict:
        score = w.get('score')
        hard = bool(w.get('hard'))
        row = {
            'index': index,
            'of': of,
            'kind': kind,
            'score': None if score is None else float(score),
            'hard': hard,
            'reason': w.get('reason'),
            'detection': 'hard_rule' if hard else (
                'soft_anomaly' if (score is not None and float(score) >= ANOMALY_THRESHOLD)
                else 'clean' if (score is not None and float(score) < 0.50)
                else 'scored'),
            'trust': snap['trust'],
            'tier': snap['tier'],
            'anomaly_streak': snap['anomaly_streak'],
            'normal_streak': snap['normal_streak'],
            'timestamp': w.get('timestamp') or w.get('ts'),
            'simulated': True,
            'observation_context': 'docker_simulation',
            'enforcement_applied': False,
        }
        with self._lock:
            windows = list(self._status.get('windows') or [])
            windows.append(row)
            self._status['windows'] = windows
        if prior_tier and snap['tier'] and prior_tier != snap['tier']:
            tr = {
                'old_tier': prior_tier,
                'new_tier': snap['tier'],
                'timestamp': row['timestamp'],
                'trust_score': snap['trust'],
                'anomaly_score': row['score'],
                'reason': row['reason'] if hard else (
                    'soft_anomaly_streak' if kind.startswith('soft') else kind),
                'hard': hard,
                'simulated': True,
                'observation_context': 'docker_simulation',
                'device_ip': DEMO_IP,
                'device_name': DEMO_NAME,
                'enforcement_applied': False,
            }
            self._append_transition(tr)
            self._append_event({
                'type': 'tier_transition',
                'old_tier': prior_tier,
                'new_tier': snap['tier'],
                'hard': hard,
                'reason': tr['reason'],
                'trust': snap['trust'],
                'simulated': True,
            })
        self._append_event({
            'type': 'window',
            'kind': kind,
            'score': row['score'],
            'hard': hard,
            'reason': row['reason'],
            'tier': snap['tier'],
            'trust': snap['trust'],
            'simulated': True,
        })
        return row

    def _prepare_trusted(self, gateway: Gateway, pace_sec: float) -> dict:
        self._set(phase=_PHASE_PREPARING, success=False)
        for _ in range(BASELINE_WINDOWS):
            if self._stop.is_set():
                raise RuntimeError('demonstration stopped')
            gateway.window(
                DEMO_IP, _demo_fixture(DEMO_IP, vary=True, seq=self._seq), 60)
        guard = 0
        while True:
            if self._stop.is_set():
                raise RuntimeError('demonstration stopped')
            snap = self._snapshot(gateway)
            if snap['tier'] == 'TRUSTED' and not snap['learning']:
                break
            gateway.window(
                DEMO_IP, _demo_fixture(DEMO_IP, vary=False, seq=self._seq), 60)
            guard += 1
            if guard > max(UPGRADE_WINDOWS, 15) + 40:
                raise RuntimeError('could not reach TRUSTED via clean fixtures')
        snap = self._snapshot(gateway)
        self._publish_snap(
            snap,
            phase=_PHASE_TRUSTED,
            initial_tier='TRUSTED',
            current_tier='TRUSTED',
            success=False,
        )
        self._append_event({
            'type': 'trusted_ready',
            'tier': 'TRUSTED',
            'trust': snap['trust'],
            'simulated': True,
        })
        time.sleep(max(0.02, min(pace_sec, 2.0)))
        return snap

    def _soft_to_cautious(self, gateway: Gateway, pace_sec: float) -> dict:
        snap = self._snapshot(gateway)
        if snap['tier'] != 'TRUSTED':
            raise RuntimeError(
                f'soft_to_cautious requires TRUSTED; got {snap["tier"]!r}')
        self._set(phase=_PHASE_SOFT_CAUTIOUS, success=False)
        prior = snap['tier']
        for i in range(DOWNGRADE_WINDOWS):
            if self._stop.is_set():
                raise RuntimeError('demonstration stopped')
            gateway.window(DEMO_IP, soft_anomaly_burst(DEMO_IP), 60)
            w = gateway.storage.windows(DEMO_IP, 1)[0]
            snap = self._snapshot(gateway)
            if w.get('hard'):
                raise RuntimeError('soft path produced a hard-rule window; aborting')
            if w.get('score') is None or float(w['score']) < ANOMALY_THRESHOLD:
                raise RuntimeError(
                    f'soft window score {w.get("score")!r} below {ANOMALY_THRESHOLD}')
            self._record_window_row(
                kind='soft_anomaly',
                index=i + 1,
                of=DOWNGRADE_WINDOWS,
                w=w,
                snap=snap,
                prior_tier=prior,
            )
            prior = snap['tier']
            self._publish_snap(snap, phase=_PHASE_SOFT_CAUTIOUS)
            if i < DOWNGRADE_WINDOWS - 1:
                time.sleep(max(0.02, min(pace_sec, 2.0)))
        if snap['tier'] != 'CAUTIOUS':
            raise RuntimeError(
                f'expected CAUTIOUS after {DOWNGRADE_WINDOWS} soft windows; '
                f'got {snap["tier"]!r}')
        return snap

    def _soft_to_quarantine(self, gateway: Gateway, pace_sec: float) -> dict:
        snap = self._snapshot(gateway)
        if snap['tier'] != 'CAUTIOUS':
            raise RuntimeError(
                f'soft_to_quarantine requires CAUTIOUS; got {snap["tier"]!r}')
        self._set(phase=_PHASE_SOFT_QUARANTINE, success=False)
        prior = snap['tier']
        # At most a few extra soft windows once trust band is QUARANTINE.
        for i in range(DOWNGRADE_WINDOWS + 6):
            if self._stop.is_set():
                raise RuntimeError('demonstration stopped')
            gateway.window(DEMO_IP, soft_anomaly_burst(DEMO_IP), 60)
            w = gateway.storage.windows(DEMO_IP, 1)[0]
            snap = self._snapshot(gateway)
            if w.get('hard'):
                raise RuntimeError('soft quarantine path hit a hard rule; aborting')
            if w.get('score') is None or float(w['score']) < ANOMALY_THRESHOLD:
                raise RuntimeError(
                    f'soft window score {w.get("score")!r} below {ANOMALY_THRESHOLD}')
            self._record_window_row(
                kind='soft_anomaly',
                index=i + 1,
                of=DOWNGRADE_WINDOWS,
                w=w,
                snap=snap,
                prior_tier=prior,
            )
            prior = snap['tier']
            self._publish_snap(snap, phase=_PHASE_SOFT_QUARANTINE)
            if snap['tier'] == 'QUARANTINE':
                break
            time.sleep(max(0.02, min(pace_sec, 2.0)))
        else:
            raise RuntimeError('soft path did not reach QUARANTINE')
        self._set(phase=_PHASE_AWAITING_LIFT)
        return snap

    def _hard_quarantine(
        self, gateway: Gateway, hard_type: str, pace_sec: float,
    ) -> dict:
        snap = self._snapshot(gateway)
        if snap['tier'] == 'QUARANTINE':
            raise RuntimeError('device already QUARANTINE; reset or lift first')
        if hard_type not in HARD_DEMO_TYPES:
            raise ValueError(f'unsupported hard_type {hard_type!r}')
        if hard_type not in ATTACK_TYPES:
            raise ValueError(f'attack fixture missing for {hard_type!r}')
        self._set(phase=_PHASE_HARD, success=False)
        prior = snap['tier']
        gateway.window(DEMO_IP, attack_fixture(DEMO_IP, hard_type), 60)
        w = gateway.storage.windows(DEMO_IP, 1)[0]
        snap = self._snapshot(gateway)
        if not w.get('hard'):
            raise RuntimeError(
                f'expected hard rule for {hard_type}; got reason={w.get("reason")!r}')
        if snap['tier'] != 'QUARANTINE':
            raise RuntimeError(
                f'hard rule did not quarantine; tier={snap["tier"]!r}')
        self._record_window_row(
            kind=f'hard_{hard_type}',
            index=1,
            of=1,
            w=w,
            snap=snap,
            prior_tier=prior,
        )
        self._publish_snap(snap, phase=_PHASE_AWAITING_LIFT)
        time.sleep(max(0.02, min(pace_sec, 2.0)))
        return snap

    def _lift(self, gateway: Gateway) -> dict:
        snap = self._snapshot(gateway)
        if snap['tier'] != 'QUARANTINE' and snap.get('applied_tier') != 'QUARANTINE':
            raise RuntimeError('lift requires QUARANTINE tier')
        # Prove auto-recovery does not happen: a clean window while Q stays Q.
        gateway.window(
            DEMO_IP, _demo_fixture(DEMO_IP, vary=False, seq=self._seq), 60)
        w = gateway.storage.windows(DEMO_IP, 1)[0]
        stuck = self._snapshot(gateway)
        if stuck['tier'] != 'QUARANTINE':
            raise RuntimeError('expected QUARANTINE to stick without lift')
        if w.get('reason') != 'quarantined' and w.get('score') is not None:
            # Still quarantined is the contract; reason should be quarantined.
            pass
        self._append_event({
            'type': 'no_auto_recovery',
            'tier': 'QUARANTINE',
            'reason': w.get('reason') or 'quarantined',
            'score': w.get('score'),
            'simulated': True,
            'note': 'Clean traffic while QUARANTINE does not change tier',
        })
        prior = stuck['tier']
        gateway.release(
            DEMO_IP,
            'Tier-transition demo operator lift (simulation only)',
            actor='tier_transition_demo',
            role='operator',
        )
        snap = self._snapshot(gateway)
        if snap['tier'] != 'CAUTIOUS':
            raise RuntimeError(f'lift expected CAUTIOUS; got {snap["tier"]!r}')
        self._append_transition({
            'old_tier': prior,
            'new_tier': 'CAUTIOUS',
            'timestamp': time.time(),
            'trust_score': snap['trust'],
            'anomaly_score': None,
            'reason': 'operator_lift',
            'hard': False,
            'simulated': True,
            'observation_context': 'docker_simulation',
            'device_ip': DEMO_IP,
            'device_name': DEMO_NAME,
            'enforcement_applied': False,
        })
        self._append_event({
            'type': 'operator_lift',
            'old_tier': prior,
            'new_tier': 'CAUTIOUS',
            'trust': snap['trust'],
            'simulated': True,
            'note': 'Simulation release sets trust=0.55; physical lift preserves trust',
        })
        self._publish_snap(snap, phase=_PHASE_RECOVERING)
        return snap

    def _recover(self, gateway: Gateway, pace_sec: float) -> dict:
        snap = self._snapshot(gateway)
        if snap['tier'] != 'CAUTIOUS':
            raise RuntimeError(
                f'recover requires CAUTIOUS after lift; got {snap["tier"]!r}')
        self._set(phase=_PHASE_RECOVERING, success=False)
        prior = snap['tier']
        for i in range(UPGRADE_WINDOWS + 5):
            if self._stop.is_set():
                raise RuntimeError('demonstration stopped')
            gateway.window(
                DEMO_IP, _demo_fixture(DEMO_IP, vary=False, seq=self._seq), 60)
            w = gateway.storage.windows(DEMO_IP, 1)[0]
            snap = self._snapshot(gateway)
            if w.get('hard'):
                raise RuntimeError('clean recovery hit a hard rule')
            if w.get('score') is None or float(w['score']) >= 0.50:
                raise RuntimeError(
                    f'clean window score {w.get("score")!r} not below 0.50')
            self._record_window_row(
                kind='clean_recovery',
                index=i + 1,
                of=UPGRADE_WINDOWS,
                w=w,
                snap=snap,
                prior_tier=prior,
            )
            prior = snap['tier']
            self._publish_snap(snap, phase=_PHASE_RECOVERING)
            if snap['tier'] == 'TRUSTED':
                break
            time.sleep(max(0.02, min(pace_sec, 2.0)))
        else:
            raise RuntimeError('recovery did not reach TRUSTED')
        return snap

    def _finish(self, snap: dict, *, success: bool = True) -> None:
        self._set(
            phase=_PHASE_COMPLETE if success else _PHASE_FAILED,
            running=False,
            success=success,
            final_tier=snap.get('tier') if success else None,
            current_tier=snap.get('tier'),
            trust_score=snap.get('trust'),
            anomaly_streak=snap.get('anomaly_streak', 0),
            normal_streak=snap.get('normal_streak', 0),
            finished_at=time.time(),
            error=None if success else self._status.get('error'),
            enforcement=copy.deepcopy(_ENFORCEMENT),
        )

    def _run(
        self,
        *,
        scenario: str,
        pace_sec: float,
        hard_type: str | None,
    ) -> None:
        try:
            if scenario == 'prepare':
                gateway = self._ensure_gateway()
                snap = self._prepare_trusted(gateway, pace_sec)
                self._finish(snap)
                return

            if scenario == 'soft_to_cautious':
                gateway = self._ensure_gateway()
                snap = self._soft_to_cautious(gateway, pace_sec)
                self._finish(snap)
                return

            if scenario == 'soft_to_quarantine':
                gateway = self._ensure_gateway()
                snap = self._soft_to_quarantine(gateway, pace_sec)
                self._finish(snap)
                return

            if scenario == 'lift':
                gateway = self._ensure_gateway()
                snap = self._lift(gateway)
                self._finish(snap)
                return

            if scenario == 'recover':
                gateway = self._ensure_gateway()
                snap = self._recover(gateway, pace_sec)
                self._finish(snap)
                return

            if scenario == 'soft_path':
                gateway = self._ensure_gateway()
                self._prepare_trusted(gateway, pace_sec)
                self._soft_to_cautious(gateway, pace_sec)
                snap = self._soft_to_quarantine(gateway, pace_sec)
                self._finish(snap)
                return

            if scenario == 'hard_path':
                gateway = self._ensure_gateway()
                self._prepare_trusted(gateway, pace_sec)
                snap = self._hard_quarantine(
                    gateway, hard_type or 'port_scan', pace_sec)
                self._finish(snap)
                return

            if scenario == 'full_soft_recovery':
                gateway = self._ensure_gateway()
                self._prepare_trusted(gateway, pace_sec)
                self._soft_to_cautious(gateway, pace_sec)
                self._soft_to_quarantine(gateway, pace_sec)
                self._lift(gateway)
                snap = self._recover(gateway, pace_sec)
                self._finish(snap)
                return

            if scenario == 'full_hard_recovery':
                gateway = self._ensure_gateway()
                self._prepare_trusted(gateway, pace_sec)
                self._hard_quarantine(
                    gateway, hard_type or 'port_scan', pace_sec)
                self._lift(gateway)
                snap = self._recover(gateway, pace_sec)
                self._finish(snap)
                return

            raise RuntimeError(f'unhandled scenario {scenario!r}')
        except Exception as exc:
            self._set(
                phase=_PHASE_FAILED,
                running=False,
                success=False,
                final_tier=None,
                error=f'FAILED: {type(exc).__name__}: {exc}',
                finished_at=time.time(),
            )
        finally:
            with self._lock:
                if self._thread is threading.current_thread():
                    self._thread = None


_GLOBAL = TierTransitionDemoController()


def get_controller(server=None) -> TierTransitionDemoController:
    if server is None:
        return _GLOBAL
    ctrl = getattr(server, 'tier_transition_demo', None)
    if ctrl is None:
        ctrl = TierTransitionDemoController()
        server.tier_transition_demo = ctrl
    return ctrl
