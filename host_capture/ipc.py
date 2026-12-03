"""AF_UNIX IPC for Phase 1 packet/control export.

Production transports (ordered, message-framed):
  1. SOCK_SEQPACKET when the runtime supports it (preferred on Linux).
  2. SOCK_STREAM with 4-byte big-endian length prefix (portable fallback).

SOCK_DGRAM is **not** a production transport: it does not provide connection
semantics, can drop/reorder datagrams under pressure, and cannot carry a
reliable disconnect signal equivalent to SEQPACKET/STREAM. It is rejected by
``select_production_socket_type``.

Never blocks the Phase 2 path — callers must use non-blocking sends.
"""
from __future__ import annotations

import errno
import json
import os
import socket
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


DEFAULT_PACKET_SOCK = '/run/trustedge/phase1-packets.sock'
DEFAULT_CONTROL_SOCK = '/run/trustedge/phase1-control.sock'
MAX_MESSAGE_BYTES = 65536
# Large AF_UNIX buffers absorb short bursts (e.g. laptop page loads) so the
# non-blocking exporter does not declare socket_eagain loss on every spike.
UNIX_SOCKET_BUF_BYTES = 4 * 1024 * 1024
_LEN_HDR = struct.Struct('!I')


def tune_unix_socket(sock: socket.socket, *, buf_bytes: int = UNIX_SOCKET_BUF_BYTES) -> None:
    """Best-effort enlarge SO_SNDBUF/SO_RCVBUF on an AF_UNIX socket."""
    for opt in (socket.SO_SNDBUF, socket.SO_RCVBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, int(buf_bytes))
        except OSError:
            pass


def select_socket_type() -> int:
    """Deprecated alias — use ``select_production_socket_type``."""
    return select_production_socket_type()


def select_production_socket_type() -> int:
    """Return SOCK_SEQPACKET or length-prefixed SOCK_STREAM. Never SOCK_DGRAM."""
    if hasattr(socket, 'SOCK_SEQPACKET'):
        try:
            a = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            b = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            try:
                path = f'\0trustedge-seqpacket-probe-{os.getpid()}'
                try:
                    a.bind(path)
                    a.listen(1)
                    b.connect(path)
                    c, _ = a.accept()
                    c.send(b'ok')
                    got = b.recv(16)
                    c.close()
                    if got == b'ok':
                        return socket.SOCK_SEQPACKET
                except OSError:
                    pass
            finally:
                a.close()
                b.close()
        except OSError:
            pass
    return socket.SOCK_STREAM


def is_connection_oriented(sock_type: int) -> bool:
    return sock_type in (
        socket.SOCK_STREAM,
        getattr(socket, 'SOCK_SEQPACKET', -1),
    )


def uses_length_prefix(sock_type: int) -> bool:
    return sock_type == socket.SOCK_STREAM


@dataclass
class IpcCounters:
    sends_ok: int = 0
    socket_eagain: int = 0
    socket_send_failed: int = 0
    reconnects: int = 0
    disconnects: int = 0


def _encode_message(payload: dict[str, Any], sock_type: int, max_bytes: int) -> bytes:
    raw = json.dumps(payload, separators=(',', ':'), sort_keys=True).encode('utf-8')
    if len(raw) > max_bytes:
        raise ValueError('message too large')
    if uses_length_prefix(sock_type):
        return _LEN_HDR.pack(len(raw)) + raw
    return raw


def decode_stream_messages(buffer: bytearray) -> list[dict[str, Any]]:
    """Parse zero or more length-prefixed JSON messages from a STREAM buffer."""
    out: list[dict[str, Any]] = []
    while True:
        if len(buffer) < _LEN_HDR.size:
            break
        (n,) = _LEN_HDR.unpack_from(buffer, 0)
        if n > MAX_MESSAGE_BYTES:
            raise ValueError(f'framed message too large: {n}')
        if len(buffer) < _LEN_HDR.size + n:
            break
        raw = bytes(buffer[_LEN_HDR.size:_LEN_HDR.size + n])
        del buffer[:_LEN_HDR.size + n]
        out.append(json.loads(raw.decode('utf-8')))
    return out


@dataclass
class UnixExporter:
    """Client that connects to a Phase 1 AF_UNIX listening socket.

    ``blocking_sends`` defaults True for the Phase 1 export *thread*: that
    thread may wait on AF_UNIX backpressure. Phase 2 capture stays
    non-blocking via the tee queue (put_nowait). Set ``blocking_sends=False``
    only for tests that intentionally exercise EAGAIN loss paths.
    """

    path: str
    sock_type: int = field(default_factory=select_production_socket_type)
    max_message_bytes: int = MAX_MESSAGE_BYTES
    counters: IpcCounters = field(default_factory=IpcCounters)
    blocking_sends: bool = True
    _sock: socket.socket | None = field(default=None, init=False, repr=False)
    _backoff: float = field(default=0.05, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.sock_type == socket.SOCK_DGRAM:
            raise ValueError(
                'SOCK_DGRAM is not permitted for Phase 1 production IPC; '
                'use SOCK_SEQPACKET or length-prefixed SOCK_STREAM')

    def connect(self) -> bool:
        self.close()
        try:
            s = socket.socket(socket.AF_UNIX, self.sock_type)
            tune_unix_socket(s)
            if self.blocking_sends:
                # Bound blocking connect/send so a dead peer cannot hang forever.
                s.settimeout(2.0)
                s.connect(self.path)
            else:
                s.setblocking(False)
                try:
                    s.connect(self.path)
                except BlockingIOError:
                    pass
                except OSError as exc:
                    if exc.errno not in (errno.EINPROGRESS, errno.EALREADY):
                        s.close()
                        raise
            self._sock = s
            self._backoff = 0.05
            self.counters.reconnects += 1
            return True
        except OSError:
            self._sock = None
            return False

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def ensure_connected(self) -> bool:
        if self._sock is not None:
            return True
        ok = self.connect()
        if not ok:
            time.sleep(min(self._backoff, 2.0))
            self._backoff = min(self._backoff * 2.0, 2.0)
        return ok

    def send_json(
        self,
        payload: dict[str, Any],
        *,
        eagain_retries: int = 40,
        eagain_sleep_s: float = 0.002,
    ) -> str | None:
        """Send one message. Returns None on success, else a loss reason code.

        Transient AF_UNIX backpressure (EAGAIN) is retried briefly so short
        consumer stalls do not discard ordered packet identity. Exhausted
        retries still return ``socket_eagain`` (honest loss).
        """
        try:
            framed = _encode_message(payload, self.sock_type, self.max_message_bytes)
        except ValueError:
            self.counters.socket_send_failed += 1
            return 'socket_send_failed'
        if not self.ensure_connected():
            self.counters.disconnects += 1
            return 'ipc_disconnect'
        assert self._sock is not None
        attempts = 0
        while True:
            try:
                # Partial sends: loop until all framed bytes are written.
                view = memoryview(framed)
                sent = 0
                while sent < len(framed):
                    n = self._sock.send(view[sent:])
                    if n == 0:
                        raise OSError('send returned 0')
                    sent += n
                self.counters.sends_ok += 1
                return None
            except BlockingIOError:
                attempts += 1
                if attempts > max(0, int(eagain_retries)):
                    self.counters.socket_eagain += 1
                    return 'socket_eagain'
                time.sleep(max(0.0, float(eagain_sleep_s)))
                continue
            except OSError:
                self.counters.socket_send_failed += 1
                self.close()
                self.counters.disconnects += 1
                return 'socket_send_failed'


def ensure_runtime_dir(path: str | Path, *, mode: int = 0o750) -> Path:
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p, mode)
    except OSError:
        pass
    return p


def bind_server(
    path: str,
    *,
    sock_type: int | None = None,
    mode: int = 0o660,
    backlog: int = 8,
) -> socket.socket:
    """Create a listening AF_UNIX socket with explicit permissions."""
    st = sock_type if sock_type is not None else select_production_socket_type()
    if st == socket.SOCK_DGRAM:
        raise ValueError('SOCK_DGRAM bind rejected for Phase 1 production IPC')
    ensure_runtime_dir(Path(path).parent)
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    s = socket.socket(socket.AF_UNIX, st)
    tune_unix_socket(s)
    s.bind(path)
    try:
        os.chmod(path, mode)
    except OSError:
        pass
    if is_connection_oriented(st):
        s.listen(backlog)
    s.setblocking(False)
    return s
