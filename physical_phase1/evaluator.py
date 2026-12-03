"""Physical Phase 1 evaluator process — isolated scoring plane."""
from __future__ import annotations

import json
import os
import pickle
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .adapter import AdapterError, AdaptedPacket, adapt_envelope, FLAG_FIDELITY, PACKET_SIZE_SEMANTICS
from .enforcement import build_plan, persist_plan, reconcile_quarantine_set
from .infrastructure import (
    infrastructure_macs,
    load_registry,
    normalize_mac as infra_normalize_mac,
    role_key,
)
from .model_compat import ModelCompatError, load_validated_physical_bundle
from .pin import PinVerificationError, ReleasePin
from .state import publish_state
from .storage import PhysicalStorage
from .windows import (
    DeviceWindows,
    MIN_PACKETS,
    WINDOW_SECONDS,
    Window,
)

BASELINE_REQUIRED = 50
_DEFAULT_OPERATOR_INBOX = '/var/lib/trustedge/physical-operator-inbox'
_DEFAULT_DEVICES = '/etc/trustedge/devices.json'
_ENFORCEMENT_PLAN_PATH = '/var/lib/trustedge/physical-enforcement-plan.json'


@dataclass
class EvaluatorHealth:
    status: str = 'starting'  # starting|running|degraded|unavailable
    export_epoch: int = 0
    last_seq: int = 0
    watermark_seq: int = -1
    expected_next_seq: int = 1
    phase1_queue_drops: int = 0
    ipc_failures: int = 0
    loss_channel_healthy: bool = True
    release_pin_ok: bool = False
    sklearn_version: str | None = None
    fatal_reason: str | None = None


class PhysicalEvaluator:
    """Consume packet/control events; maintain MAC windows; score with frozen algos."""

    def __init__(
        self,
        release_root: str | Path,
        db_path: str | Path,
        state_path: str | Path,
        *,
        state_publish_interval: float = 1.0,
        devices_path: str | Path | None = None,
    ) -> None:
        self.release_root = Path(release_root)
        self.db_path = Path(db_path)
        self.state_path = Path(state_path)
        self.state_publish_interval = state_publish_interval
        devices_env = (os.environ.get('TRUSTEDGE_PHYSICAL_DEVICES_PATH') or '').strip()
        self.devices_path = Path(devices_path) if devices_path else Path(
            devices_env or _DEFAULT_DEVICES)
        self.health = EvaluatorHealth()
        self.devices: dict[str, DeviceWindows] = {}
        self.storage = PhysicalStorage(self.db_path)
        self.pin = ReleasePin(self.release_root)
        self._mods: dict[str, Any] = {}
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._device_runtime: dict[str, dict] = {}  # trust/learning state
        self._accounted_seqs: set[int] = set()  # packet or loss seqs in current epoch
        # MACs whose stored model failed compat — block score path until replaced.
        self._model_rejected: dict[str, str] = {}
        self._registry: dict[str, dict] = {}
        self._infrastructure_macs: set[str] = set()
        self._last_enforcement_plan: dict[str, Any] | None = None
        inbox = (os.environ.get('TRUSTEDGE_PHYSICAL_OPERATOR_INBOX') or '').strip()
        self.operator_inbox = Path(inbox) if inbox else Path(_DEFAULT_OPERATOR_INBOX)

    def bootstrap(self) -> None:
        try:
            manifest = self.pin.verify()
            self._mods = self.pin.load_scoring_stack()
            self.health.release_pin_ok = True
            self.health.sklearn_version = self.pin.sklearn_version
            self.storage.set_meta('release_pin', self.pin.to_state())
            self.storage.set_meta('release_manifest', manifest)
            self._reload_infrastructure_registry()
            self._promote_infrastructure_devices()
            self.health.status = 'running'
        except PinVerificationError as exc:
            self.health.release_pin_ok = False
            self.health.status = 'unavailable'
            self.health.fatal_reason = f'release_pin_mismatch:{exc}'
            self._publish()
            raise

    def _reload_infrastructure_registry(self) -> None:
        self._registry = load_registry(self.devices_path)
        self._infrastructure_macs = infrastructure_macs(self._registry)

    def _is_infrastructure_mac(self, mac: str | None) -> bool:
        if not mac:
            return False
        return mac in self._infrastructure_macs

    def _promote_infrastructure_devices(self) -> None:
        """Mark gateway/infra MACs as INFRASTRUCTURE; stop endpoint learning.

        Preserves baseline_count, windows history, and registry identity.
        Does not invent trust scores or delete rows.
        """
        for mac in sorted(self._infrastructure_macs):
            row = self.storage.get_device(mac) or {}
            # Drop in-memory windowing so packets no longer accumulate baselines.
            self.devices.pop(mac, None)
            prior_lifecycle = row.get('lifecycle')
            prior_learning = row.get('learning')
            self.storage.upsert_device(
                mac,
                name=(self._registry.get(mac) or {}).get('name') or row.get('name') or 'Gateway',
                device_type=(self._registry.get(mac) or {}).get('device_type')
                or row.get('device_type') or 'iot-gateway',
                lifecycle='INFRASTRUCTURE',
                learning=0,
                model_ready=0,
                # Preserve baseline_count — do not zero the 14/50 evidence.
                desired_tier=None,
                trust=None,
                anomaly_streak=0,
                normal_streak=0,
                last_window_reason='infrastructure_exempt',
                enforcement_available=0,
                degraded=0,
            )
            self._device_runtime[mac] = {
                'name': (self._registry.get(mac) or {}).get('name') or 'Gateway',
                'device_type': 'iot-gateway',
                'mac': mac,
                'trust': None,
                'desired_tier': None,
                'anomaly_streak': 0,
                'normal_streak': 0,
                'learning': False,
                'baseline': [],
                'rolling': [],
                'detection_windows': 0,
                'epoch': int(row.get('epoch') or 0),
                'generation': int(row.get('generation') or 0),
                'rate': 5,
                'lifecycle': 'INFRASTRUCTURE',
                'infrastructure': True,
                'prior_lifecycle': prior_lifecycle,
                'prior_learning': prior_learning,
            }
            audit = self.storage.get_meta('infrastructure_promotion_audit') or []
            if not isinstance(audit, list):
                audit = []
            audit.append({
                'mac': mac,
                'ts': time.time(),
                'preserved_baseline_count': row.get('baseline_count'),
                'prior_lifecycle': prior_lifecycle,
                'prior_learning': prior_learning,
                'reason': 'gateway_role_infrastructure_exempt',
            })
            self.storage.set_meta('infrastructure_promotion_audit', audit[-50:])

    def _touch_infrastructure(self, mac: str, *, last_ip: str | None, ts: float) -> None:
        """Update presence for infra MAC without opening endpoint windows."""
        reg = self._registry.get(mac) or {}
        self.storage.upsert_device(
            mac,
            last_ip=last_ip or reg.get('ip'),
            lifecycle='INFRASTRUCTURE',
            learning=0,
            model_ready=0,
            last_seen=ts,
            last_window_reason='infrastructure_exempt',
            flag_fidelity=FLAG_FIDELITY,
            packet_size_semantics=PACKET_SIZE_SEMANTICS,
            enforcement_available=0,
            name=reg.get('name') or 'Gateway',
            device_type=reg.get('device_type') or 'iot-gateway',
        )
        rt = self._device_runtime.setdefault(mac, {
            'mac': mac, 'lifecycle': 'INFRASTRUCTURE', 'learning': False,
            'infrastructure': True, 'trust': None, 'desired_tier': None,
            'baseline': [], 'rolling': [], 'detection_windows': 0,
            'anomaly_streak': 0, 'normal_streak': 0, 'epoch': 0, 'generation': 0,
            'rate': 5, 'name': reg.get('name') or 'Gateway',
            'device_type': 'iot-gateway',
        })
        rt['lifecycle'] = 'INFRASTRUCTURE'
        rt['learning'] = False
        rt['infrastructure'] = True
        rt['trust'] = None
        rt['desired_tier'] = None

    def stop(self) -> None:
        self._stop.set()
        self._publish()
        self.storage.close()

    # ------------------------------------------------------------------ events
    def handle_packet(self, envelope: dict[str, Any]) -> None:
        with self._lock:
            if not self.health.release_pin_ok:
                return
            epoch = int(envelope.get('export_epoch', 0))
            seq = int(envelope.get('seq', 0))
            self._note_seq(epoch, seq, envelope)
            # Packet socket is ordered; a jump past expected_next_seq without a
            # prior loss record is a real gap. (Watermarks travel on a separate
            # control socket and must not be used for the same check — they can
            # arrive before in-flight packets.)
            if seq > self.health.expected_next_seq:
                self._invalidate_all('sequence_gap')
                # Consume the hole so expected_next_seq cannot stick forever and
                # mark every subsequent packet as sequence_gap.
                for missing in range(self.health.expected_next_seq, seq):
                    self._accounted_seqs.add(missing)
            self._account_seq(seq)
            try:
                adapted = adapt_envelope(envelope)
            except AdapterError:
                mac = infra_normalize_mac(envelope.get('source_mac')) or str(
                    envelope.get('source_mac') or '').lower()
                if mac and self._is_infrastructure_mac(mac):
                    # Seq already accounted; do not open endpoint windows.
                    self._touch_infrastructure(
                        mac, last_ip=None, ts=float(envelope.get('ts') or time.time()))
                    return
                if mac:
                    dw = self._device(mac)
                    w = dw.ensure_open(float(envelope.get('ts') or time.time()), epoch)
                    if w is not None and w.state == 'OPEN':
                        w.mark_incomplete('invalid_packet')
                return
            # Infrastructure / gateway: keep global sequence continuity, never
            # attribute forwarded eth1 traffic as endpoint-originated learning.
            if self._is_infrastructure_mac(adapted.source_mac):
                self._touch_infrastructure(
                    adapted.source_mac, last_ip=adapted.src, ts=adapted.timestamp)
                return
            dw = self._device(adapted.source_mac)
            dw.last_seen = adapted.timestamp
            dw.last_ip = adapted.src
            w = dw.ensure_open(adapted.timestamp, epoch)
            # Boundary/epoch closes inside ensure_open must be persisted/admitted.
            self._drain_pending_closed(dw)
            if w is None:
                return  # late packet for terminal window — ignored
            w.add_packet(adapted, seq)
            self._touch_device_row(adapted)

    def handle_control(self, event: dict[str, Any]) -> None:
        with self._lock:
            et = event.get('type')
            if et == 'epoch':
                self._on_epoch(int(event.get('export_epoch', 0)),
                               str(event.get('reason') or 'exporter_restart'))
            elif et == 'watermark':
                self._on_watermark(
                    int(event.get('export_epoch', 0)),
                    int(event.get('seq', 0)),
                    float(event.get('ts') or time.time()),
                )
            elif et == 'loss':
                self._on_loss(event)
            elif et == 'fatal':
                self.health.status = 'degraded'
                self.health.fatal_reason = str(event.get('reason'))
                self._invalidate_all(str(event.get('reason') or 'ipc_disconnect'))

    def tick(self, now: float | None = None) -> None:
        """Advance window completion using watermarks; publish state."""
        now = time.time() if now is None else now
        with self._lock:
            self._drain_operator_inbox()
            self._try_complete_all(now)
            self._mark_stale(now)
        self._publish()

    # ----------------------------------------------------------------- internals
    def _normalize_mac(self, value: Any) -> str | None:
        if not value:
            return None
        text = str(value).strip().lower().replace('-', ':')
        parts = text.split(':')
        if len(parts) != 6:
            return None
        try:
            return ':'.join(f'{int(p, 16):02x}' for p in parts)
        except ValueError:
            return None

    def _drain_operator_inbox(self) -> None:
        """Apply operator lift commands without touching frozen scoring modules."""
        inbox = self.operator_inbox
        try:
            inbox.mkdir(parents=True, exist_ok=True)
            os.chmod(inbox, 0o777)
        except OSError:
            pass
        try:
            paths = sorted(inbox.glob('*.json'))
        except OSError:
            return
        for path in paths:
            if path.name.startswith('.') or path.name.endswith('.result.json'):
                continue
            try:
                # Firewall may write as root; normalize mode so trustedge can read.
                try:
                    os.chmod(path, 0o666)
                except OSError:
                    pass
                cmd = json.loads(path.read_text(encoding='utf-8'))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._write_operator_result(path, {
                    'status': 'error', 'message': f'invalid command file: {exc}',
                })
                try:
                    path.unlink()
                except OSError:
                    pass
                continue
            try:
                result = self._apply_operator_command(cmd)
            except Exception as exc:  # noqa: BLE001 — ack operator; keep evaluator alive
                result = {'status': 'error', 'message': str(exc)}
            self._write_operator_result(path, result)
            try:
                path.unlink()
            except OSError:
                pass

    def _write_operator_result(self, cmd_path: Path, result: dict) -> None:
        cmd_id = cmd_path.stem
        out = cmd_path.parent / f'{cmd_id}.result.json'
        tmp = cmd_path.parent / f'.{cmd_id}.result.tmp'
        payload = {'id': cmd_id, **result, 'acked_at': time.time()}
        try:
            tmp.write_text(json.dumps(payload, separators=(',', ':'), sort_keys=True),
                           encoding='utf-8')
            try:
                os.chmod(tmp, 0o666)
            except OSError:
                pass
            os.replace(tmp, out)
            try:
                os.chmod(out, 0o666)
            except OSError:
                pass
        except OSError:
            pass

    def _apply_operator_command(self, cmd: dict) -> dict:
        if not isinstance(cmd, dict):
            return {'status': 'error', 'message': 'command must be an object'}
        ctype = cmd.get('type')
        mac = self._normalize_mac(cmd.get('mac'))
        if not mac:
            return {'status': 'error', 'message': 'mac is required'}
        reason = str(cmd.get('reason') or '').strip()
        if not 5 <= len(reason) <= 300:
            return {'status': 'error', 'message': 'provide a release reason of 5..300 characters'}

        if self._is_infrastructure_mac(mac):
            return {
                'status': 'error',
                'message': 'infrastructure/gateway device is exempt from endpoint '
                           'learning, lift, and relearn commands',
            }

        # Ensure runtime exists and is hydrated from SQLite before mutating.
        self._device(mac)
        rt = self._device_runtime[mac]
        row = self.storage.get_device(mac) or {}
        if (row.get('lifecycle') == 'INFRASTRUCTURE'
                or rt.get('lifecycle') == 'INFRASTRUCTURE'):
            return {
                'status': 'error',
                'message': 'infrastructure/gateway device is exempt from endpoint '
                           'learning, lift, and relearn commands',
            }

        if ctype == 'lift_quarantine':
            current = rt.get('desired_tier') or row.get('desired_tier')
            if current != 'QUARANTINE':
                return {'status': 'error', 'message': 'device is not quarantined'}

            # Operator lift only: clear sticky QUARANTINE → CAUTIOUS. Preserve trust
            # score and detection/baseline history (no artificial trust raise/lower).
            rt['desired_tier'] = 'CAUTIOUS'
            rt['anomaly_streak'] = 0
            rt['normal_streak'] = 0
            rt['last_lift_id'] = cmd.get('id')
            rt['tier_change_reason'] = 'manual_lift'
            rt['last_lift_at'] = time.time()
            rt['last_lift_reason'] = reason
            if cmd.get('actor'):
                rt['last_lift_actor'] = cmd.get('actor')

            self.storage.upsert_device(
                mac,
                desired_tier='CAUTIOUS',
                anomaly_streak=0,
                normal_streak=0,
                last_window_reason='manual_lift',
                enforcement_available=0,
            )
            audit = self.storage.get_meta('operator_lift_audit') or []
            if not isinstance(audit, list):
                audit = []
            audit.append({
                'id': cmd.get('id'),
                'mac': mac,
                'ip': cmd.get('ip') or row.get('last_ip'),
                'reason': reason,
                'actor': cmd.get('actor'),
                'role': cmd.get('role'),
                'trust': rt.get('trust'),
                'previous_tier': 'QUARANTINE',
                'new_tier': 'CAUTIOUS',
                'ts': time.time(),
            })
            self.storage.set_meta('operator_lift_audit', audit[-200:])
            # Immediately re-publish so live reconcile removes the MAC from
            # quarantine_mac (rollback) without waiting for the next window.
            enforcement_sync = None
            try:
                self._publish()
                enforcement_sync = (self._last_enforcement_plan or {}).get('sync')
            except Exception as exc:  # noqa: BLE001
                enforcement_sync = {'ok': False, 'error': str(exc)}
            return {
                'status': 'ok',
                'mac': mac,
                'ip': cmd.get('ip') or row.get('last_ip'),
                'desired_tier': 'CAUTIOUS',
                'trust': rt.get('trust'),
                'message': 'released to CAUTIOUS',
                'enforcement_sync': enforcement_sync,
            }

        if ctype == 'relearn_baseline':
            # Authorized operator relearn: clear model+baseline vectors, keep
            # historical windows rows. Does not enable enforcement.
            cleared = self.storage.clear_baseline_and_model(mac)
            rt['learning'] = True
            rt['baseline'] = []
            rt['rolling'] = []
            rt['detection_windows'] = 0
            rt['anomaly_streak'] = 0
            rt['normal_streak'] = 0
            rt['trust'] = 0.75
            rt['desired_tier'] = 'CAUTIOUS'
            rt['lifecycle'] = 'LEARNING'
            rt['generation'] = int(rt.get('generation') or 0) + 1
            rt['tier_change_reason'] = 'relearn_baseline'
            rt['last_relearn_id'] = cmd.get('id')
            rt['last_relearn_at'] = time.time()
            rt['last_relearn_reason'] = reason
            self._model_rejected.pop(mac, None)
            self.storage.upsert_device(
                mac,
                learning=1,
                model_ready=0,
                baseline_count=0,
                lifecycle='LEARNING',
                trust=0.75,
                desired_tier='CAUTIOUS',
                anomaly_streak=0,
                normal_streak=0,
                last_window_reason='relearn_baseline',
                enforcement_available=0,
                generation=rt['generation'],
            )
            audit = self.storage.get_meta('operator_relearn_audit') or []
            if not isinstance(audit, list):
                audit = []
            audit.append({
                'id': cmd.get('id'),
                'mac': mac,
                'ip': cmd.get('ip') or row.get('last_ip'),
                'reason': reason,
                'actor': cmd.get('actor'),
                'role': cmd.get('role'),
                'cleared': cleared,
                'generation': rt['generation'],
                'ts': time.time(),
            })
            self.storage.set_meta('operator_relearn_audit', audit[-200:])
            return {
                'status': 'ok',
                'mac': mac,
                'ip': cmd.get('ip') or row.get('last_ip'),
                'lifecycle': 'LEARNING',
                'baseline_progress': 0,
                'baseline_required': BASELINE_REQUIRED,
                'cleared': cleared,
                'message': 'relearn started; collecting new baseline windows',
            }

        return {'status': 'error', 'message': f'unsupported command type {ctype!r}'}

    def _device(self, mac: str) -> DeviceWindows:
        if self._is_infrastructure_mac(mac):
            raise RuntimeError(
                f'refused endpoint windowing for infrastructure MAC {mac}')
        if mac not in self.devices:
            self.devices[mac] = DeviceWindows(mac=mac)
            if mac not in self._device_runtime:
                # Provenance-preserving restart: reload validated baseline vectors,
                # trust/tier/streaks, and model readiness from SQLite.
                prior = self.storage.baseline_vectors(mac)
                model_row = self.storage.load_model_record(mac)
                row = self.storage.get_device(mac) or {}
                if row.get('lifecycle') == 'INFRASTRUCTURE':
                    raise RuntimeError(
                        f'refused endpoint windowing for INFRASTRUCTURE MAC {mac}')
                learning = model_row is None
                if row.get('learning') is not None:
                    learning = bool(row.get('learning'))
                trust = row.get('trust')
                if trust is None:
                    trust = 0.75
                desired = row.get('desired_tier') or 'CAUTIOUS'
                lifecycle = row.get('lifecycle') or (
                    'LEARNING' if learning else 'TRUST_EVALUATED')
                self._device_runtime[mac] = {
                    'name': row.get('name') or mac,
                    'device_type': row.get('device_type') or 'custom',
                    'mac': mac,
                    'trust': float(trust),
                    'desired_tier': desired,
                    'anomaly_streak': int(row.get('anomaly_streak') or 0),
                    'normal_streak': int(row.get('normal_streak') or 0),
                    'learning': learning,
                    'baseline': list(prior),
                    'rolling': [],
                    'detection_windows': 0,
                    'epoch': int(row.get('epoch') or 0),
                    'generation': int(row.get('generation') or 0),
                    'rate': 5,
                    'lifecycle': lifecycle,
                }
        return self.devices[mac]

    def _touch_device_row(self, pkt: AdaptedPacket) -> None:
        rt = self._device_runtime[pkt.source_mac]
        lifecycle = rt.get('lifecycle') or 'OBSERVED'
        if lifecycle == 'OBSERVED':
            lifecycle = 'FEATURED'
            rt['lifecycle'] = lifecycle
        self.storage.upsert_device(
            pkt.source_mac,
            last_ip=pkt.src,
            lifecycle=lifecycle,
            last_seen=pkt.timestamp,
            flag_fidelity=FLAG_FIDELITY,
            packet_size_semantics=PACKET_SIZE_SEMANTICS,
            enforcement_available=0,
        )

    def _account_seq(self, seq: int) -> None:
        self._accounted_seqs.add(seq)
        if seq > self.health.last_seq:
            self.health.last_seq = seq
        # expected_next_seq = smallest unaccounted positive integer
        nxt = self.health.expected_next_seq
        while nxt in self._accounted_seqs:
            nxt += 1
        self.health.expected_next_seq = nxt

    def _note_seq(self, epoch: int, seq: int, envelope: dict) -> None:
        if epoch != self.health.export_epoch:
            if self.health.export_epoch != 0 and epoch != self.health.export_epoch:
                self._invalidate_all('epoch_change')
            self.health.export_epoch = epoch
            self.health.expected_next_seq = 1
            self.health.watermark_seq = -1
            self._accounted_seqs = set()

    def _on_epoch(self, epoch: int, reason: str) -> None:
        if self.health.export_epoch and epoch != self.health.export_epoch:
            self._invalidate_all('exporter_restart' if reason == 'exporter_restart' else 'epoch_change')
        self.health.export_epoch = epoch
        self.health.expected_next_seq = 1
        self.health.watermark_seq = -1
        self.health.last_seq = 0
        self._accounted_seqs = set()

    def _on_watermark(self, epoch: int, seq: int, ts: float) -> None:
        if epoch != self.health.export_epoch:
            self._invalidate_all('epoch_change')
            self.health.export_epoch = epoch
            self._accounted_seqs = set()
        self.health.watermark_seq = max(self.health.watermark_seq, seq)
        # Watermark proves the exporter has advanced its seq cursor; it does NOT
        # mean every packet ≤ seq has already been read on the packet socket.
        # Gap detection belongs on the ordered packet path (handle_packet) and
        # explicit loss events — not here.
        for dw in self.devices.values():
            if dw.open_window and dw.open_window.export_epoch == epoch:
                dw.open_window.note_watermark(seq)
            for parked in dw.awaiting_watermark:
                if parked.export_epoch == epoch:
                    parked.note_watermark(seq)
        self._try_complete_all(ts)

    def _on_loss(self, event: dict) -> None:
        reason = str(event.get('reason') or 'socket_send_failed')
        if reason == 'loss_channel_overflow':
            self.health.loss_channel_healthy = False
            self.health.status = 'degraded'
            self.health.fatal_reason = 'loss_channel_overflow'
            self._invalidate_all('loss_channel_overflow')
            return
        if reason in ('ipc_disconnect', 'exporter_restart', 'export_thread_dead'):
            self.health.ipc_failures += 1
            self.health.status = 'degraded'
            self._invalidate_all(reason)
            return
        if reason == 'phase1_queue_full':
            self.health.phase1_queue_drops += 1
        epoch = int(event.get('export_epoch', 0))
        seq = int(event.get('seq', 0))
        mac = infra_normalize_mac(event.get('source_mac')) or str(
            event.get('source_mac') or '').lower()
        ts = float(event.get('ts') or time.time())
        if epoch == self.health.export_epoch:
            self._account_seq(seq)
        if mac:
            if self._is_infrastructure_mac(mac):
                # Loss accounted above; infrastructure has no endpoint windows.
                return
            dw = self._device(mac)
            w = dw.ensure_open(ts, epoch)
            if w is not None:
                w.add_loss(seq, reason)
        else:
            self._invalidate_all(reason)

    def _invalidate_all(self, reason: str) -> None:
        for dw in self.devices.values():
            dw.invalidate_open(reason)
            if dw.open_window and dw.open_window.state == 'INCOMPLETE':
                dw._close_open()
            for parked in list(dw.awaiting_watermark):
                if parked.state == 'OPEN':
                    parked.mark_incomplete(reason)
                dw.closed_keys.add((parked.start, parked.export_epoch))
                if parked.state == 'INCOMPLETE':
                    dw.incomplete_count += 1
                    dw.last_reason = parked.reason
                dw.completed.append(parked)
                dw.pending_closed.append(parked)
            dw.awaiting_watermark = []
            self._drain_pending_closed(dw)

    def _drain_pending_closed(self, dw: DeviceWindows) -> None:
        """Persist/admit windows closed by ensure_open or try_complete."""
        while dw.pending_closed:
            closed = dw.pending_closed.pop(0)
            self._persist_window_closed(dw, closed)
            if closed.state == 'COMPLETE':
                self._admit_complete(dw, closed)

    def _try_complete_all(self, now: float) -> None:
        wm = self.health.watermark_seq if self.health.watermark_seq >= 0 else None
        for dw in list(self.devices.values()):
            self._drain_pending_closed(dw)
            # Complete past-due windows parked at boundary for watermark catch-up.
            still_waiting: list[Window] = []
            for parked in dw.awaiting_watermark:
                if parked.state != 'OPEN':
                    dw.pending_closed.append(parked)
                    dw.completed.append(parked)
                    continue
                if parked.try_complete(now=now, global_watermark=wm):
                    dw.closed_keys.add((parked.start, parked.export_epoch))
                    if parked.state == 'INCOMPLETE':
                        dw.incomplete_count += 1
                        dw.last_reason = parked.reason
                    elif parked.state == 'COMPLETE':
                        dw.last_reason = parked.reason
                    dw.completed.append(parked)
                    dw.pending_closed.append(parked)
                else:
                    # Give watermarks a bounded grace after end; then fail closed.
                    if now > parked.end + WINDOW_SECONDS:
                        parked.mark_incomplete('watermark_incomplete')
                        dw.closed_keys.add((parked.start, parked.export_epoch))
                        dw.incomplete_count += 1
                        dw.last_reason = parked.reason
                        dw.completed.append(parked)
                        dw.pending_closed.append(parked)
                    else:
                        still_waiting.append(parked)
            dw.awaiting_watermark = still_waiting
            self._drain_pending_closed(dw)

            w = dw.open_window
            if w is None or w.state != 'OPEN':
                if w and w.state == 'INCOMPLETE':
                    dw._close_open()
                    self._drain_pending_closed(dw)
                continue
            if w.try_complete(now=now, global_watermark=wm):
                closed = dw.open_window
                dw._close_open()
                if closed:
                    self._drain_pending_closed(dw)

    def _persist_window_closed(self, dw: DeviceWindows, w: Window | None = None) -> None:
        # Prefer explicit window; else last completed.
        win = w or (dw.completed[-1] if dw.completed else None)
        if win is None:
            return
        self.storage.record_window(
            dw.mac, win.start, win.end, win.export_epoch,
            win.state, win.reason, len(win.packets),
        )
        if win.state == 'INCOMPLETE':
            self.storage.upsert_device(
                dw.mac,
                incomplete_windows=dw.incomplete_count,
                last_window_reason=win.reason,
            )

    def _admit_complete(self, dw: DeviceWindows, w: Window) -> None:
        """Baseline / score only COMPLETE valid windows with ≥5 packets."""
        if w.state != 'COMPLETE':
            return
        if len(w.packets) < MIN_PACKETS:
            return
        if not self.health.release_pin_ok:
            w.state = 'INCOMPLETE'
            w.reason = 'release_pin_mismatch'
            dw.incomplete_count += 1
            return

        features_mod = self._mods['features']
        detection = self._mods['detection']
        trust_mod = self._mods['trust']

        Packet = features_mod.Packet
        packets = [Packet(**p.as_phase1_kwargs()) for p in w.packets]
        try:
            features = features_mod.extract(packets, WINDOW_SECONDS)
        except Exception:
            w.state = 'INCOMPLETE'
            w.reason = 'invalid_packet'
            dw.incomplete_count += 1
            return
        if features is None:
            return

        rt = self._device_runtime[dw.mac]
        rt['lifecycle'] = 'LEARNING' if rt.get('learning') else rt.get('lifecycle', 'SCORED')
        self.storage.upsert_device(dw.mac, lifecycle=rt['lifecycle'])

        # Use Phase1Detector.process semantics without Phase1Detector storage coupling.
        try:
            score_val, hard, suppressed, reason = self._process_device(
                rt, features, packets, detection)
        except ModelCompatError as exc:
            # Fail closed: no trust/score/tier/streak/history mutation.
            self._model_rejected[dw.mac] = str(exc)
            self.storage.upsert_device(
                dw.mac,
                degraded=1,
                last_window_reason=f'model_compat:{exc}',
                model_ready=0,
            )
            self.health.status = 'degraded'
            return

        if reason == 'learning':
            # Baseline advanced inside _process_device
            self.storage.append_baseline(
                dw.mac, w.start, w.end, w.export_epoch, features)
            count = len(rt['baseline'])
            self.storage.upsert_device(
                dw.mac,
                baseline_count=count,
                learning=1 if rt['learning'] else 0,
                lifecycle='LEARNING' if rt['learning'] else 'SCORED',
                last_window_reason='learning',
                model_ready=0 if rt['learning'] else 1,
            )
            return

        if reason == 'model_compat_rejected':
            return

        if score_val is None:
            # insufficient / quarantined — do not mutate trust for insufficient
            if reason == 'insufficient_packets':
                return
            return

        # Hard rules can fire while still learning (frozen detection order).
        # Record the observation but do not claim model_ready or end learning.
        if rt.get('learning') and hard:
            self.storage.record_window(
                dw.mac, w.start, w.end, w.export_epoch, 'COMPLETE',
                str(reason or 'hard_rule'), len(w.packets), score_val,
            )
            self.storage.upsert_device(
                dw.mac,
                learning=1,
                lifecycle='LEARNING',
                last_window_reason=str(reason or 'hard_rule'),
                model_ready=0,
                enforcement_available=0,
            )
            return

        # Trust evaluation only on scored windows after baseline training.
        prior_tier = rt.get('desired_tier')
        trust_mod.evaluate(rt, score_val, hard, suppressed)
        rt['lifecycle'] = 'TRUST_EVALUATED'
        # Persist evidence label in windows.reason only (thresholds/score/trust unchanged).
        # Hard → named rule; soft anomaly ≥0.70 → isolation_forest; else scored.
        if hard:
            window_reason = str(reason or 'hard_rule')
        elif score_val is not None and float(score_val) >= 0.70:
            window_reason = 'isolation_forest'
        else:
            window_reason = 'scored'
        self.storage.record_window(
            dw.mac, w.start, w.end, w.export_epoch, 'COMPLETE', window_reason,
            len(w.packets), score_val,
        )
        # Additive trust timeline snapshot (actual post-eval trust only).
        try:
            self.storage.record_trust_snapshot(
                dw.mac,
                trust=float(rt['trust']),
                tier=rt.get('desired_tier'),
                anomaly_score=float(score_val) if score_val is not None else None,
                reason='scored',
                window_start=w.start,
                window_end=w.end,
                export_epoch=w.export_epoch,
                source='scored_window',
                ts=float(w.end or time.time()),
            )
            if prior_tier and rt.get('desired_tier') and prior_tier != rt.get('desired_tier'):
                self.storage.record_trust_snapshot(
                    dw.mac,
                    trust=float(rt['trust']),
                    tier=rt.get('desired_tier'),
                    anomaly_score=float(score_val) if score_val is not None else None,
                    reason=f'tier:{prior_tier}->{rt.get("desired_tier")}',
                    window_start=w.start,
                    window_end=w.end,
                    export_epoch=w.export_epoch,
                    source='tier_transition',
                    ts=float(w.end or time.time()),
                )
        except Exception:
            # Timeline persistence must never break scoring / observation.
            pass
        self.storage.upsert_device(
            dw.mac,
            trust=rt['trust'],
            desired_tier=rt['desired_tier'],
            anomaly_streak=rt['anomaly_streak'],
            normal_streak=rt['normal_streak'],
            learning=1 if rt['learning'] else 0,
            lifecycle='TRUST_EVALUATED',
            last_window_reason='scored',
            model_ready=1,
            enforcement_available=0,
        )

    def _process_device(self, device: dict, features, packets, detection):
        """Mirror frozen Phase1Detector.process without policy/enforcement coupling."""
        rule = detection.hard_rule_check(features, packets)
        if rule:
            return 1., True, False, rule
        if len(packets) < MIN_PACKETS:
            return None, False, False, 'insufficient_packets'
        if device.get('desired_tier') == 'QUARANTINE':
            # Observation-only: still score but do not claim enforcement.
            pass
        mac = device['mac']
        if mac in self._model_rejected and not device['learning']:
            # Rejected models cannot be silently re-scored on an unvalidated path.
            return None, False, False, 'model_compat_rejected'
        if device['learning']:
            device['baseline'].append(features)
            if len(device['baseline']) >= BASELINE_REQUIRED:
                bundle = detection.train_if(device['baseline'], device)
                runtime_sk = self.health.sklearn_version
                if bundle.get('sklearn_version') != runtime_sk:
                    raise ModelCompatError(
                        'trained bundle sklearn_version does not match runtime')
                blob = pickle.dumps(bundle, protocol=5)
                self.storage.save_model(
                    mac, blob,
                    sklearn_version=str(bundle.get('sklearn_version') or ''),
                    release_pin=self.pin.to_state(),
                )
                self._model_rejected.pop(mac, None)
                device['learning'] = False
                device['lifecycle'] = 'SCORED'
            return None, False, False, 'learning'
        record = self.storage.load_model_record(mac)
        if record is None:
            raise ModelCompatError('trained model missing')
        bundle = load_validated_physical_bundle(
            record['blob'],
            metadata_sklearn_version=record.get('sklearn_version'),
            runtime_sklearn_version=self.health.sklearn_version,
            detection_mod=detection,
            context=f'physical_model:{mac}',
        )
        value, suppressed = detection.score(bundle, features)
        device['detection_windows'] = device.get('detection_windows', 0) + 1
        if value < detection.ANOMALY_THRESHOLD:
            device['rolling'] = (device.get('rolling') or []) + [features]
            device['rolling'] = device['rolling'][-50:]
        buf = device.get('rolling') or []
        if 'ae_model' not in bundle and len(buf) >= 15:
            detection.train_ae(bundle, buf)
            if bundle.get('sklearn_version') != self.health.sklearn_version:
                raise ModelCompatError(
                    'AE-updated bundle sklearn_version does not match runtime')
            self.storage.save_model(
                mac, pickle.dumps(bundle, protocol=5),
                sklearn_version=str(bundle.get('sklearn_version') or ''),
                release_pin=self.pin.to_state(),
            )
        return value, False, suppressed, 'ml'

    def _mark_stale(self, now: float) -> None:
        for dw in self.devices.values():
            stale = dw.is_stale(now)
            self.storage.upsert_device(dw.mac, stale=1 if stale else 0, last_seen=dw.last_seen)

    def _window_count_fields(self, mac: str) -> dict:
        """Cumulative normal/bad from SQLite history (independent of streaks)."""
        try:
            counts = self.storage.window_classification_counts(mac)
        except Exception:
            counts = {'normal_windows': 0, 'bad_windows': 0}
        normal = int(counts.get('normal_windows') or 0)
        bad = int(counts.get('bad_windows') or 0)
        return {
            'normal_windows': normal,
            'bad_windows': bad,
            'normal_windows_total': normal,
            'bad_windows_total': bad,
        }

    def _timeline_fields(self, mac: str, limit: int = 120) -> dict:
        """Publish recent trust snapshots + scored window observations for the dashboard.

        Dashboard containers intentionally cannot open physical SQLite; state JSON
        is the read path. Never fabricates trust for pre-snapshot windows.
        """
        trust_rows = []
        try:
            for row in self.storage.trust_history_for_mac(mac, limit=limit):
                trust_rows.append({
                    'ts': row.get('ts'),
                    'trust': row.get('trust'),
                    'tier': row.get('tier'),
                    'anomaly': row.get('anomaly_score'),
                    'reason': row.get('reason'),
                    'source': row.get('source') or 'scored_window',
                    'value_kind': 'trust',
                })
        except Exception:
            trust_rows = []
        window_rows = []
        try:
            for row in self.storage.windows_for_mac(mac, limit=limit):
                if row.get('state') and str(row.get('state')).upper() != 'COMPLETE':
                    continue
                window_rows.append({
                    'ts': row.get('window_end') or row.get('window_start'),
                    'window_start': row.get('window_start'),
                    'window_end': row.get('window_end'),
                    'anomaly': row.get('score'),
                    'packets': row.get('packet_count'),
                    'reason': row.get('reason'),
                    'state': row.get('state'),
                    # Explicit: anomaly is not trust.
                    'trust': None,
                    'value_kind': 'anomaly_score',
                })
        except Exception:
            window_rows = []
        return {
            'trust_history': trust_rows,
            'window_observations': window_rows,
        }

    def _publish(self) -> None:
        # Refresh registry occasionally so role edits apply without restart.
        try:
            self._reload_infrastructure_registry()
        except Exception:
            pass
        devices_out = []
        for row in self.storage.all_devices():
            mac = row['mac']
            dw = self.devices.get(mac)
            rt = self._device_runtime.get(mac, {})
            reg = self._registry.get(mac) or {}
            is_infra = (
                row.get('lifecycle') == 'INFRASTRUCTURE'
                or self._is_infrastructure_mac(mac)
                or bool(rt.get('infrastructure'))
            )
            hist = {} if is_infra else self._timeline_fields(mac)
            devices_out.append({
                'mac': mac,
                'last_seen_ip': row.get('last_ip') or reg.get('ip'),
                'lifecycle': 'INFRASTRUCTURE' if is_infra else (row.get('lifecycle') or 'OBSERVED'),
                'baseline_progress': row.get('baseline_count') or 0,
                'baseline_required': 0 if is_infra else BASELINE_REQUIRED,
                'model_ready': False if is_infra else bool(row.get('model_ready')),
                'learning': False if is_infra else bool(row.get('learning')),
                'trust': None if is_infra else row.get('trust'),
                'desired_tier': None if is_infra else (
                    rt.get('desired_tier') or row.get('desired_tier')),
                'last_score': None,
                'incomplete_window_count': (
                    0 if is_infra else (
                        dw.incomplete_count if dw else row.get('incomplete_windows') or 0)),
                'last_window_reason': (
                    'infrastructure_exempt' if is_infra else row.get('last_window_reason')),
                'stale': bool(row.get('stale')),
                'degraded': bool(row.get('degraded')) or self.health.status == 'degraded',
                'flag_fidelity': FLAG_FIDELITY,
                'packet_size_semantics': PACKET_SIZE_SEMANTICS,
                'enforcement_available': False,
                'enforcement_eligible': False if is_infra else True,
                'infrastructure': is_infra,
                'role': role_key(reg) or None,
                'anomaly_streak': None if is_infra else row.get('anomaly_streak'),
                'normal_streak': None if is_infra else row.get('normal_streak'),
                'last_lift_id': rt.get('last_lift_id'),
                'tier_change_reason': rt.get('tier_change_reason') or row.get('last_window_reason'),
                'last_lift_at': rt.get('last_lift_at'),
                'last_lift_reason': rt.get('last_lift_reason'),
                **({} if is_infra else self._window_count_fields(mac)),
                **hist,
            })
        # Plan always; live nft mutation only via reconcile_quarantine_set gates.
        # Evaluator never invokes nft subprocess directly (AST safety).
        sync_result = None
        try:
            plan = build_plan(devices_out, registry=self._registry)
            self._last_enforcement_plan = plan.as_dict()
            persist_plan(plan, _ENFORCEMENT_PLAN_PATH)
            sync_result = reconcile_quarantine_set(plan, device_rows=devices_out)
            self._last_enforcement_plan['sync'] = sync_result.as_dict()
            per_dev = sync_result.per_device()
            for row in devices_out:
                mac = row.get('mac')
                if not mac or mac not in per_dev:
                    # Clear stale success markers when not enforced.
                    if not row.get('infrastructure'):
                        row['enforcement_kernel_verified'] = False
                        row['enforcement_status'] = (
                            'desired_not_enforced'
                            if row.get('desired_tier') == 'QUARANTINE'
                            else 'clear')
                    continue
                st = per_dev[mac]
                row['enforcement_kernel_verified'] = bool(st.get('enforced'))
                row['enforcement_status'] = st.get('enforcement_status')
                row['enforcement_verified_at'] = st.get('verified_at')
                row['enforcement_last_detail'] = st.get('last_detail')
                row['enforcement_sync_ok'] = st.get('sync_ok')
                row['logical_quarantine'] = bool(st.get('logical_quarantine'))
                row['restriction_status'] = st.get('restriction_status')
                row['restriction_action'] = st.get('restriction_action')
                row['restriction_rate_pps'] = st.get('restriction_rate_pps')
                row['restriction_burst'] = st.get('restriction_burst')
                row['restriction_packets_allowed'] = st.get('packets_allowed')
                row['restriction_packets_dropped'] = st.get('packets_dropped')
                # Never claim available/success unless kernel-verified.
                if st.get('enforced'):
                    row['enforcement_available'] = True
                else:
                    row['enforcement_available'] = False
        except Exception as exc:
            self._last_enforcement_plan = {
                'mode': 'disabled',
                'error': str(exc),
                'enforcement_available': False,
                'live_enabled': False,
            }
            sync_result = None
        payload = {
            'evaluator_status': self.health.status,
            'release_pin': self.pin.to_state(),
            'sklearn_version': self.health.sklearn_version,
            'export_epoch': self.health.export_epoch,
            'sequence_watermark_health': {
                'last_seq': self.health.last_seq,
                'watermark_seq': self.health.watermark_seq,
                'expected_next_seq': self.health.expected_next_seq,
            },
            'queue_drop_counters': {
                'phase1_queue_full': self.health.phase1_queue_drops,
            },
            'ipc_failure_counters': {
                'ipc_failures': self.health.ipc_failures,
            },
            'loss_channel_health': self.health.loss_channel_healthy,
            'fatal_reason': self.health.fatal_reason,
            'flag_fidelity': FLAG_FIDELITY,
            'packet_size_semantics': PACKET_SIZE_SEMANTICS,
            'enforcement_available': bool(
                (self._last_enforcement_plan or {}).get('enforcement_available')),
            'enforcement_mode': (self._last_enforcement_plan or {}).get('mode') or 'disabled',
            'enforcement_live': bool(
                (self._last_enforcement_plan or {}).get('live_enabled')),
            'enforcement_plan': self._last_enforcement_plan,
            'enforcement_sync': (
                None if sync_result is None else sync_result.as_dict()),
            'devices': devices_out,
            'updated_at': time.time(),
        }
        # Top-level available only when live AND at least one MAC kernel-verified.
        if sync_result is not None and sync_result.verified_quarantine_macs:
            payload['enforcement_available'] = bool(
                (self._last_enforcement_plan or {}).get('live_enabled'))
        else:
            # Armed/disabled or live-but-empty/refused: never advertise success.
            if not (self._last_enforcement_plan or {}).get('live_enabled'):
                payload['enforcement_available'] = False
        publish_state(self.state_path, payload)
