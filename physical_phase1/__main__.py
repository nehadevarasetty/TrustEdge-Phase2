"""Run physical Phase 1 evaluator (local / non-Pi). Does not start system services."""
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
import threading
import time
from pathlib import Path

from host_capture.ipc import (
    bind_server,
    decode_stream_messages,
    is_connection_oriented,
    select_production_socket_type,
    tune_unix_socket,
    uses_length_prefix,
)
from physical_phase1.evaluator import PhysicalEvaluator


def _recv_loop(sock: socket.socket, sock_type: int, handler, stop: threading.Event) -> None:
    """Accept IPC clients.

    Only one live client is retained. A new accept closes prior clients so a
    restarted exporter cannot interleave two sequence streams on SEQPACKET.

    Drains available messages in a tight loop; sleeps only when idle so short
    bursts (laptop page loads) do not back-pressure the Phase 2 exporter.
    """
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
                    # Single-client: drop any previous exporter connection.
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
                # Production path never uses DGRAM; keep defensive decode.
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


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description='TrustEdge physical Phase 1 evaluator')
    p.add_argument('--release-root', default=os.environ.get(
        'TRUSTEDGE_PHASE1_RELEASE_ROOT',
        str(Path(__file__).resolve().parents[1] / 'artifacts' / 'phase1-release-pin'),
    ))
    p.add_argument('--db', default=os.environ.get(
        'TRUSTEDGE_PHYSICAL_DB',
        str(Path.cwd() / 'var' / 'physical-phase1.sqlite'),
    ))
    p.add_argument('--state', default=os.environ.get(
        'TRUSTEDGE_PHYSICAL_STATE',
        str(Path.cwd() / 'var' / 'physical-phase1-state.json'),
    ))
    p.add_argument('--packet-sock', default=os.environ.get(
        'TRUSTEDGE_PHASE1_PACKET_SOCK',
        str(Path.cwd() / 'var' / 'run' / 'phase1-packets.sock'),
    ))
    p.add_argument('--control-sock', default=os.environ.get(
        'TRUSTEDGE_PHASE1_CONTROL_SOCK',
        str(Path.cwd() / 'var' / 'run' / 'phase1-control.sock'),
    ))
    p.add_argument('--devices', default=os.environ.get(
        'TRUSTEDGE_PHYSICAL_DEVICES_PATH',
        '/etc/trustedge/devices.json',
    ), help='Registry JSON (gateway role → infrastructure exempt)')
    args = p.parse_args(argv)

    evaluator = PhysicalEvaluator(
        args.release_root, args.db, args.state, devices_path=args.devices)
    try:
        evaluator.bootstrap()
    except Exception as exc:
        print(f'bootstrap failed: {exc}', file=sys.stderr)
        return 2

    sock_type = select_production_socket_type()
    pkt_sock = bind_server(args.packet_sock, sock_type=sock_type)
    ctl_sock = bind_server(args.control_sock, sock_type=sock_type)
    stop = threading.Event()
    threads = [
        threading.Thread(
            target=_recv_loop, args=(pkt_sock, sock_type, evaluator.handle_packet, stop),
            daemon=True),
        threading.Thread(
            target=_recv_loop, args=(ctl_sock, sock_type, evaluator.handle_control, stop),
            daemon=True),
    ]
    for t in threads:
        t.start()

    def _stop_handler(signum, frame) -> None:  # noqa: ARG001
        stop.set()

    signal.signal(signal.SIGTERM, _stop_handler)
    signal.signal(signal.SIGINT, _stop_handler)
    print(
        f'physical evaluator running; transport={sock_type}; state={args.state} db={args.db}',
        flush=True,
    )
    try:
        while not stop.is_set():
            evaluator.tick()
            time.sleep(0.5)
    finally:
        stop.set()
        evaluator.stop()
        try:
            pkt_sock.close()
        except Exception:
            pass
        try:
            ctl_sock.close()
        except Exception:
            pass
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
