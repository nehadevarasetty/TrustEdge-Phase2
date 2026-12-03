"""D2 / Stage 5.1: UNIX IPC — production transports only (SEQPACKET or framed STREAM)."""
from __future__ import annotations

import json
import queue
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from host_capture.exporter import Phase1Exporter
from host_capture.ipc import (
    UnixExporter,
    bind_server,
    decode_stream_messages,
    select_production_socket_type,
    uses_length_prefix,
)
from host_capture.metadata import PacketMetadata
from host_capture.tee import NonBlockingPhase1Tee


class IpcTests(unittest.TestCase):
    def test_socket_type_never_dgram(self):
        st = select_production_socket_type()
        self.assertNotEqual(st, socket.SOCK_DGRAM)
        self.assertIn(st, (
            socket.SOCK_STREAM,
            getattr(socket, 'SOCK_SEQPACKET', socket.SOCK_STREAM),
        ))

    def test_send_and_recv_packet_control(self):
        st = select_production_socket_type()
        with tempfile.TemporaryDirectory() as td:
            pkt_path = str(Path(td) / 'p.sock')
            ctl_path = str(Path(td) / 'c.sock')
            srv_p = bind_server(pkt_path, sock_type=st)
            srv_c = bind_server(ctl_path, sock_type=st)
            received = {'p': [], 'c': []}
            stop = threading.Event()
            framed = uses_length_prefix(st)

            def listen(srv, key):
                clients = []
                bufs = {}
                while not stop.is_set():
                    try:
                        try:
                            c, _ = srv.accept()
                            c.setblocking(False)
                            clients.append(c)
                            bufs[c] = bytearray()
                        except BlockingIOError:
                            pass
                        for c in list(clients):
                            try:
                                data = c.recv(65536)
                                if not data:
                                    clients.remove(c)
                                    continue
                                if framed:
                                    bufs[c].extend(data)
                                    for msg in decode_stream_messages(bufs[c]):
                                        received[key].append(msg)
                                else:
                                    received[key].append(json.loads(data.decode()))
                            except BlockingIOError:
                                pass
                    except Exception:
                        pass
                    time.sleep(0.01)

            t1 = threading.Thread(target=listen, args=(srv_p, 'p'), daemon=True)
            t2 = threading.Thread(target=listen, args=(srv_c, 'c'), daemon=True)
            t1.start()
            t2.start()

            src, p2 = queue.Queue(), queue.Queue(maxsize=64)
            p1, loss = queue.Queue(maxsize=64), queue.Queue(maxsize=64)
            tee = NonBlockingPhase1Tee(src, p2, p1, loss, watermark_every=2)
            exp = Phase1Exporter(
                tee, UnixExporter(pkt_path, sock_type=st),
                UnixExporter(ctl_path, sock_type=st))
            tee.start()
            exp.start()
            src.put(PacketMetadata(
                timestamp=1.0, source_mac='aa:bb:cc:dd:ee:01',
                source_ip='192.168.10.10', destination_ip='1.1.1.1',
                protocol=6, source_port=1, destination_port=2, length=40, tcp_syn=False,
            ))
            src.put(PacketMetadata(
                timestamp=2.0, source_mac='aa:bb:cc:dd:ee:01',
                source_ip='192.168.10.10', destination_ip='1.1.1.1',
                protocol=6, source_port=1, destination_port=2, length=40, tcp_syn=False,
            ))
            deadline = time.time() + 3
            while time.time() < deadline and len(received['p']) < 2:
                time.sleep(0.05)
            stop.set()
            exp.stop()
            tee.stop()
            srv_p.close()
            srv_c.close()
            self.assertGreaterEqual(len(received['p']), 2)
            self.assertEqual(received['p'][0]['seq'], 1)
            types = {e.get('type') for e in received['c']}
            self.assertTrue(types & {'epoch', 'watermark', 'loss'} or len(received['c']) >= 1)

    def test_send_failure_when_no_server(self):
        with tempfile.TemporaryDirectory() as td:
            path = str(Path(td) / 'missing.sock')
            ex = UnixExporter(path)
            reason = ex.send_json({'v': 1, 'type': 'packet', 'seq': 1})
            self.assertEqual(reason, 'ipc_disconnect')
            self.assertGreaterEqual(ex.counters.disconnects, 1)


if __name__ == '__main__':
    unittest.main()
