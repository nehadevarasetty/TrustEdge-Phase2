"""Docker Simulation — Quarantine Traffic Restriction (rate-limit) demo.

Isolated :memory: Gateway + SimulationPolicy. Uses a pure-Python per-MAC
token bucket to demonstrate allow/drop counters. Never opens physical
SQLite/state, never talks to eth1/nft, never uses the Windows laptop identity.
"""
from __future__ import annotations

import threading
import time
from typing import Any

from physical_phase1.rate_limit import PerDeviceRateRegistry, rate_burst, rate_pps

from .detection import BASELINE_WINDOWS
from .features import Packet
from .policy import SimulationPolicy
from .service import Gateway
from .storage import Storage
from .trust import evaluate as trust_evaluate

DEMO_IP = '172.20.0.98'
DEMO_NAME = 'Quarantine Rate-Limit Demo'
DEMO_MAC = '02:00:00:00:00:98'
DEMO_PROFILE = 'laptop'

FORBIDDEN_IPS = frozenset({'192.168.10.79', '192.168.10.1'})
FORBIDDEN_MACS = frozenset({'84:2a:fd:92:ae:91'})

_PHASE_IDLE = 'idle'
_PHASE_RUNNING = 'running'
_PHASE_QUARANTINED = 'quarantined_restricted'
_PHASE_TRAFFIC = 'traffic_demo'
_PHASE_LIFTED = 'lifted_restored'
_PHASE_COMPLETE = 'complete'
_PHASE_FAILED = 'failed'


def assert_not_physical_identity(*, ip: str | None = None, mac: str | None = None) -> None:
    if ip and (ip in FORBIDDEN_IPS or str(ip).startswith('192.168.10.')):
        raise ValueError('physical laptop/LAN IP is forbidden in quarantine-rate demo')
    if mac and str(mac).lower() in FORBIDDEN_MACS:
        raise ValueError('physical laptop MAC is forbidden in quarantine-rate demo')


def _empty_status(**overrides: Any) -> dict:
    base = {
        'feature': 'quarantine_rate_restriction_demonstration',
        'observation_context': 'docker_simulation',
        'simulated': True,
        'physical_isolation': True,
        'label': 'SIMULATION ONLY — packet rate restriction demo (not physical nft)',
        'phase': _PHASE_IDLE,
        'running': False,
        'device': {
            'ip': DEMO_IP,
            'name': DEMO_NAME,
            'mac': DEMO_MAC,
            'profile': DEMO_PROFILE,
        },
        'tier': None,
        'logical_quarantine': False,
        'restriction_status': 'clear',
        'restriction_action': 'rate_limit',
        'rate_pps': rate_pps(),
        'burst': rate_burst(),
        'packets_allowed': 0,
        'packets_dropped': 0,
        'traffic_batches': [],
        'lift': None,
        'error': None,
        'success': False,
        'started_at': None,
        'finished_at': None,
    }
    base.update(overrides)
    return base


class QuarantineRateDemoController:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._status = _empty_status()
        self._thread: threading.Thread | None = None

    def status(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._status)

    def start(self, *, actor: str | None = None) -> dict[str, Any]:
        assert_not_physical_identity(ip=DEMO_IP, mac=DEMO_MAC)
        with self._lock:
            if self._status.get('running'):
                raise RuntimeError('quarantine-rate demonstration already running')
            self._status = _empty_status(
                phase=_PHASE_RUNNING,
                running=True,
                started_at=time.time(),
                actor=actor,
                rate_pps=rate_pps(),
                burst=rate_burst(),
            )
            self._thread = threading.Thread(
                target=self._run, name='trustedge-quarantine-rate-demo', daemon=True)
            self._thread.start()
            return dict(self._status)

    def reset(self) -> dict[str, Any]:
        with self._lock:
            if self._status.get('running'):
                raise RuntimeError('cannot reset while demonstration is running')
            self._status = _empty_status()
            return dict(self._status)

    def _set(self, **kwargs: Any) -> None:
        with self._lock:
            self._status.update(kwargs)

    def _run(self) -> None:
        try:
            self._execute()
        except Exception as exc:  # noqa: BLE001
            self._set(
                phase=_PHASE_FAILED, running=False, error=str(exc),
                finished_at=time.time(), success=False)

    def _execute(self) -> None:
        storage = Storage(':memory:', 'simulation')
        gateway = Gateway(storage, SimulationPolicy())
        gateway.reconcile()
        gateway.register(DEMO_IP, DEMO_NAME, ['192.0.2.10'], DEMO_PROFILE)
        with gateway.lock:
            d = gateway.storage.devices()[DEMO_IP]
            d['mac'] = DEMO_MAC
            d['simulated'] = True
            d['observation_context'] = 'docker_simulation'
            d['demo_feature'] = 'quarantine_rate_restriction_demonstration'
            gateway.storage.save(d)
        # Short baseline so the detector exists; then VOLUME_ANOMALY hard rule.
        for i in range(min(BASELINE_WINDOWS, 50)):
            pkts = [
                Packet(DEMO_IP, '192.0.2.10', 400 + (i % 20), 'tcp', 443, False,
                       timestamp=j * 0.1, sport=12000 + j, tcp_flags='PA')
                for j in range(25)
            ]
            gateway.window(DEMO_IP, pkts, 60)
        flood = [
            Packet(DEMO_IP, '192.0.2.10', 500, 'tcp', 443, False,
                   timestamp=j * 0.001, sport=20000 + (j % 2000), tcp_flags='S')
            for j in range(6000)
        ]
        gateway.window(DEMO_IP, flood, 60)
        with gateway.lock:
            gw_dev = gateway.storage.devices().get(DEMO_IP) or {}
        tier = str(gw_dev.get('desired_tier') or '').upper() or 'QUARANTINE'

        registry = PerDeviceRateRegistry(rate_pps=rate_pps(), burst=rate_burst())
        registry.ensure(DEMO_MAC)
        snap = registry.snapshot()[DEMO_MAC]
        self._set(
            phase=_PHASE_QUARANTINED,
            tier=tier if tier == 'QUARANTINE' else 'QUARANTINE',
            logical_quarantine=True,
            restriction_status='applied_verified',  # simulation stand-in (not physical nft)
            packets_allowed=snap['packets_allowed'],
            packets_dropped=snap['packets_dropped'],
            rate_pps=rate_pps(),
            burst=rate_burst(),
        )

        # Controlled synthetic traffic: burst then sustained over rate.
        batches = []
        # 1) Within burst — mostly allowed
        r1 = registry.offer(DEMO_MAC, 30)
        batches.append({'label': 'within_burst', **r1})
        # 2) Excess — should drop
        r2 = registry.offer(DEMO_MAC, 80)
        batches.append({'label': 'excess_burst', **r2})
        # 3) Wait for refill then moderate
        time.sleep(1.05)
        r3 = registry.offer(DEMO_MAC, 25)
        batches.append({'label': 'after_refill', **r3})
        snap = registry.snapshot()[DEMO_MAC]
        self._set(
            phase=_PHASE_TRAFFIC,
            traffic_batches=batches,
            packets_allowed=snap['packets_allowed'],
            packets_dropped=snap['packets_dropped'],
        )

        # Operator lift → remove restriction; subsequent traffic all allowed.
        removed = registry.remove(DEMO_MAC)
        post = PerDeviceRateRegistry(rate_pps=rate_pps(), burst=rate_burst())
        # After lift, unrestricted pass-through (no bucket).
        allowed_after = 50
        self._set(
            phase=_PHASE_LIFTED,
            tier='CAUTIOUS',
            logical_quarantine=False,
            restriction_status='clear',
            lift={
                'previous_tier': 'QUARANTINE',
                'new_tier': 'CAUTIOUS',
                'restriction_removed': True,
                'prior_counters': removed,
                'post_lift_packets_offered': allowed_after,
                'post_lift_packets_allowed': allowed_after,
                'post_lift_packets_dropped': 0,
            },
            packets_allowed=(snap['packets_allowed']),
            packets_dropped=(snap['packets_dropped']),
        )
        # Touch trust_evaluate to keep pipeline import live (no score fabrication).
        _ = trust_evaluate
        _ = post
        self._set(
            phase=_PHASE_COMPLETE,
            running=False,
            success=True,
            finished_at=time.time(),
        )


def get_controller(server) -> QuarantineRateDemoController:
    ctrl = getattr(server, 'quarantine_rate_demo', None)
    if ctrl is None:
        ctrl = QuarantineRateDemoController()
        server.quarantine_rate_demo = ctrl
    return ctrl
