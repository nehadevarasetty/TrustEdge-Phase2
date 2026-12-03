"""Deterministic physical evaluator lifecycle (observation-only).

States: DISABLED → STARTING → RUNNING → DEGRADED → STOPPING → STOPPED | FAILED

The host Phase 2 runtime must not depend on this lifecycle. Export OFF means
DISABLED and no process/thread is started.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from host_capture.ipc import (
    bind_server,
    decode_stream_messages,
    is_connection_oriented,
    select_production_socket_type,
    tune_unix_socket,
    uses_length_prefix,
)


class EvaluatorState(str, Enum):
    DISABLED = 'DISABLED'
    STARTING = 'STARTING'
    RUNNING = 'RUNNING'
    DEGRADED = 'DEGRADED'
    STOPPING = 'STOPPING'
    STOPPED = 'STOPPED'
    FAILED = 'FAILED'


@dataclass
class LifecycleStatus:
    state: EvaluatorState = EvaluatorState.DISABLED
    detail: str = ''
    pid: int | None = None
    export_epoch_hint: int | None = None
    updated_at: float = field(default_factory=time.time)

    def as_dict(self) -> dict[str, Any]:
        return {
            'state': self.state.value,
            'detail': self.detail,
            'pid': self.pid,
            'export_epoch_hint': self.export_epoch_hint,
            'updated_at': self.updated_at,
            'enforcement_available': False,
        }


class InProcessEvaluatorLifecycle:
    """Run PhysicalEvaluator in-process with IPC servers (local tests / harness).

    Does not manage a separate OS process. Suitable for unit/integration tests.
    """

    def __init__(
        self,
        *,
        release_root: str | Path,
        db_path: str | Path,
        state_path: str | Path,
        packet_sock: str,
        control_sock: str,
        enabled: bool = False,
    ) -> None:
        self.release_root = Path(release_root)
        self.db_path = Path(db_path)
        self.state_path = Path(state_path)
        self.packet_sock = packet_sock
        self.control_sock = control_sock
        self.enabled = enabled
        self.status = LifecycleStatus(
            state=EvaluatorState.DISABLED if not enabled else EvaluatorState.STOPPED,
        )
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._socks: list[socket.socket] = []
        self._evaluator = None
        self._lock = threading.RLock()

    def start(self) -> LifecycleStatus:
        with self._lock:
            if not self.enabled:
                self.status = LifecycleStatus(
                    state=EvaluatorState.DISABLED,
                    detail='TRUSTEDGE_PHASE1_EXPORT disabled',
                )
                return self.status
            if self.status.state == EvaluatorState.RUNNING:
                return self.status
            self.status = LifecycleStatus(state=EvaluatorState.STARTING, detail='bootstrap')
        try:
            from physical_phase1.evaluator import PhysicalEvaluator
            ev = PhysicalEvaluator(self.release_root, self.db_path, self.state_path)
            ev.bootstrap()
            sock_type = select_production_socket_type()
            pkt = bind_server(self.packet_sock, sock_type=sock_type)
            ctl = bind_server(self.control_sock, sock_type=sock_type)
            self._socks = [pkt, ctl]
            self._stop.clear()
            self._evaluator = ev
            self._threads = [
                threading.Thread(
                    target=_recv_loop,
                    args=(pkt, sock_type, ev.handle_packet, self._stop),
                    daemon=True, name='p1-eval-pkt'),
                threading.Thread(
                    target=_recv_loop,
                    args=(ctl, sock_type, ev.handle_control, self._stop),
                    daemon=True, name='p1-eval-ctl'),
                threading.Thread(
                    target=self._tick_loop, daemon=True, name='p1-eval-tick'),
            ]
            for t in self._threads:
                t.start()
            with self._lock:
                self.status = LifecycleStatus(
                    state=EvaluatorState.RUNNING,
                    detail='in-process evaluator',
                    pid=os.getpid(),
                )
            return self.status
        except Exception as exc:
            self._cleanup_sockets()
            with self._lock:
                self.status = LifecycleStatus(
                    state=EvaluatorState.FAILED, detail=str(exc))
            return self.status

    def mark_degraded(self, reason: str) -> None:
        with self._lock:
            if self.status.state == EvaluatorState.RUNNING:
                self.status = LifecycleStatus(
                    state=EvaluatorState.DEGRADED,
                    detail=reason,
                    pid=self.status.pid,
                )

    def stop(self, timeout: float = 5.0) -> LifecycleStatus:
        with self._lock:
            if self.status.state in (
                EvaluatorState.DISABLED, EvaluatorState.STOPPED, EvaluatorState.FAILED,
            ):
                if self.status.state != EvaluatorState.DISABLED:
                    self.status = LifecycleStatus(
                        state=EvaluatorState.STOPPED, detail=self.status.detail)
                return self.status
            self.status = LifecycleStatus(
                state=EvaluatorState.STOPPING, detail='stopping', pid=self.status.pid)
        self._stop.set()
        deadline = time.time() + max(0.1, timeout)
        for t in self._threads:
            remaining = max(0.01, deadline - time.time())
            t.join(remaining)
        if self._evaluator is not None:
            try:
                self._evaluator.stop()
            except Exception:
                pass
            self._evaluator = None
        self._cleanup_sockets()
        self._threads = []
        with self._lock:
            self.status = LifecycleStatus(state=EvaluatorState.STOPPED, detail='stopped')
        return self.status

    def _tick_loop(self) -> None:
        while not self._stop.is_set():
            try:
                if self._evaluator is not None:
                    self._evaluator.tick()
            except Exception as exc:
                self.mark_degraded(f'tick:{exc}')
            self._stop.wait(0.5)

    def _cleanup_sockets(self) -> None:
        for s in self._socks:
            try:
                s.close()
            except OSError:
                pass
        self._socks = []
        for path in (self.packet_sock, self.control_sock):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError:
                pass


class SubprocessEvaluatorLifecycle:
    """Launch ``python -m physical_phase1`` as a subprocess (host-runtime option).

    Phase 2 must not await this. Duplicate starts are refused while RUNNING.
    """

    def __init__(
        self,
        *,
        integration_root: str | Path,
        release_root: str | Path,
        db_path: str | Path,
        state_path: str | Path,
        packet_sock: str,
        control_sock: str,
        enabled: bool = False,
        python_executable: str | None = None,
    ) -> None:
        self.integration_root = Path(integration_root)
        self.release_root = Path(release_root)
        self.db_path = Path(db_path)
        self.state_path = Path(state_path)
        self.packet_sock = packet_sock
        self.control_sock = control_sock
        self.enabled = enabled
        self.python = python_executable or sys.executable
        self.status = LifecycleStatus(
            state=EvaluatorState.DISABLED if not enabled else EvaluatorState.STOPPED)
        self._proc: subprocess.Popen | None = None
        self._lock = threading.RLock()

    def start(self) -> LifecycleStatus:
        with self._lock:
            if not self.enabled:
                self.status = LifecycleStatus(
                    state=EvaluatorState.DISABLED, detail='export disabled')
                return self.status
            if self._proc is not None and self._proc.poll() is None:
                return self.status  # already running — no duplicate
            self.status = LifecycleStatus(state=EvaluatorState.STARTING, detail='spawn')
        env = os.environ.copy()
        env['PYTHONPATH'] = (
            str(self.integration_root) + os.pathsep + env.get('PYTHONPATH', '')
        )
        cmd = [
            self.python, '-m', 'physical_phase1',
            '--release-root', str(self.release_root),
            '--db', str(self.db_path),
            '--state', str(self.state_path),
            '--packet-sock', self.packet_sock,
            '--control-sock', self.control_sock,
        ]
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            Path(self.packet_sock).parent.mkdir(parents=True, exist_ok=True)
            proc = subprocess.Popen(
                cmd,
                cwd=str(self.integration_root),
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            time.sleep(0.2)
            if proc.poll() is not None:
                err = (proc.stderr.read() if proc.stderr else b'')[:500]
                with self._lock:
                    self._proc = None
                    self.status = LifecycleStatus(
                        state=EvaluatorState.FAILED,
                        detail=f'exited early: {err!r}',
                    )
                return self.status
            self._proc = proc
            with self._lock:
                self.status = LifecycleStatus(
                    state=EvaluatorState.RUNNING,
                    detail='subprocess evaluator',
                    pid=proc.pid,
                )
            return self.status
        except Exception as exc:
            with self._lock:
                self.status = LifecycleStatus(
                    state=EvaluatorState.FAILED, detail=str(exc))
            return self.status

    def stop(self, timeout: float = 5.0) -> LifecycleStatus:
        with self._lock:
            if self.status.state == EvaluatorState.DISABLED:
                return self.status
            self.status = LifecycleStatus(
                state=EvaluatorState.STOPPING,
                detail='stopping subprocess',
                pid=self.status.pid,
            )
            proc = self._proc
            self._proc = None
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
        with self._lock:
            self.status = LifecycleStatus(state=EvaluatorState.STOPPED, detail='stopped')
        return self.status

    def poll(self) -> LifecycleStatus:
        with self._lock:
            if self._proc is not None and self._proc.poll() is not None:
                code = self._proc.returncode
                self._proc = None
                self.status = LifecycleStatus(
                    state=EvaluatorState.FAILED,
                    detail=f'process exited code={code}',
                )
            return self.status


def _recv_loop(sock: socket.socket, sock_type: int, handler, stop: threading.Event) -> None:
    clients: list[tuple[socket.socket, bytearray]] = []
    framed = uses_length_prefix(sock_type)
    conn = is_connection_oriented(sock_type)
    while not stop.is_set():
        progressed = False
        try:
            if conn:
                try:
                    c, _ = sock.accept()
                    tune_unix_socket(c)
                    c.setblocking(False)
                    # Prefer single live exporter client (match __main__).
                    for old_c, _old_buf in clients:
                        try:
                            old_c.close()
                        except Exception:
                            pass
                    clients = [(c, bytearray())]
                    progressed = True
                except BlockingIOError:
                    pass
                for item in list(clients):
                    c, buf = item
                    while True:
                        try:
                            data = c.recv(65536)
                            if not data:
                                clients.remove(item)
                                c.close()
                                progressed = True
                                break
                            progressed = True
                            if framed:
                                buf.extend(data)
                                for msg in decode_stream_messages(buf):
                                    handler(msg)
                            else:
                                handler(json.loads(data.decode('utf-8')))
                        except BlockingIOError:
                            break
                        except Exception:
                            try:
                                clients.remove(item)
                                c.close()
                            except Exception:
                                pass
                            break
            else:
                try:
                    data, _ = sock.recvfrom(65536)
                    handler(json.loads(data.decode('utf-8')))
                    progressed = True
                except BlockingIOError:
                    pass
                except Exception:
                    pass
        except Exception:
            pass
        if not progressed:
            time.sleep(0.001)
