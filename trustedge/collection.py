"""Live Scapy metadata capture matching Phase 1. Never falls back to simulation."""
import threading
import time
from collections import defaultdict

from .features import Packet
from .policy import PolicyError
from .detection import DetectionError

# Phase 1 detector rejects <5 packets as insufficient_packets. Recording those
# leftovers (delayed FIN/ACK after a quiet period) creates noise windows without
# advancing trust. Skip at the collector — do not lower the detector floor.
_MIN_SCORED_PACKETS = 5


def packet_metadata(packet):
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.l2 import Ether
    # Some Docker/veth paths deliver ETH_P_ALL frames as unbound Raw (no Ether/IP
    # layers). Re-dissect as Ethernet so Phase 1 feature extraction still runs.
    if not packet.haslayer(IP):
        try:
            packet = Ether(bytes(packet))
        except Exception:
            return None
    if not packet.haslayer(IP):
        return None
    ip = packet[IP]
    transport = packet[TCP] if packet.haslayer(TCP) else packet[UDP] if packet.haslayer(UDP) else None
    flags = str(packet[TCP].flags) if packet.haslayer(TCP) else ''
    return Packet(ip.src, ip.dst, len(packet), {6: 'tcp', 17: 'udp', 1: 'icmp'}.get(ip.proto, 'other'),
                  transport.dport if transport else 0, 'S' in flags,
                  timestamp=time.time(), sport=transport.sport if transport else 0, tcp_flags=flags)


class LiveCollector:
    def __init__(self, gateway, interface, seconds=60):
        self.gateway, self.interface, self.seconds = gateway, interface, seconds
        self.stop_event = threading.Event()
        self.sniffer = None
        self.error = None
        self.buffers = defaultdict(list)
        self.buffer_lock = threading.Lock()
        self.dropped = 0
        # Enrollment cache — NEVER query Postgres from the Scapy receive path.
        # A thread-local Session opened there is never released and permanently
        # occupies a QueuePool checkout (pool_size=3), starving window flush + API.
        self._enrollment = {}
        self._enrollment_lock = threading.Lock()
        self._enrollment_refreshed_at = 0.0
        # Observability (dashboard / diagnostics — not Phase 1 detection inputs).
        self.last_packet_at = None
        self.last_packet_src = None
        self.last_window_at = None
        self.last_window_ip = None
        self.last_db_write_at = None
        self.last_flush_at = None
        self.flush_count = 0
        self.windows_scored = 0
        self.sparse_skipped = 0
        self.flush_errors = 0
        self.last_flush_error = None
        self.worker_restarts = 0

    @property
    def running(self):
        return bool(self.sniffer and self.sniffer.running and
                    getattr(self, 'worker', None) and self.worker.is_alive())

    def health(self):
        """Capture-pipeline health distinct from container healthchecks."""
        with self.buffer_lock:
            buffered = sum(len(v) for v in self.buffers.values())
            keys = len(self.buffers)
        with self._enrollment_lock:
            enrolled = len(self._enrollment)
        return {
            'running': self.running,
            'error': self.error,
            'dropped': self.dropped,
            'buffered_packets': buffered,
            'buffered_flows': keys,
            'enrolled_devices': enrolled,
            'enrollment_age_sec': (
                None if not self._enrollment_refreshed_at else
                round(time.time() - self._enrollment_refreshed_at, 1)),
            'last_packet_at': self.last_packet_at,
            'last_packet_src': self.last_packet_src,
            'last_window_at': self.last_window_at,
            'last_window_ip': self.last_window_ip,
            'last_db_write_at': self.last_db_write_at,
            'last_flush_at': self.last_flush_at,
            'flush_count': self.flush_count,
            'windows_scored': self.windows_scored,
            'sparse_skipped': self.sparse_skipped,
            'flush_errors': self.flush_errors,
            'last_flush_error': self.last_flush_error,
            'worker_alive': bool(getattr(self, 'worker', None) and self.worker.is_alive()),
            'sniffer_running': bool(self.sniffer and self.sniffer.running),
            'window_seconds': self.seconds,
        }

    def start(self):
        from scapy.sendrecv import AsyncSniffer
        started = threading.Event()
        self._refresh_enrollment(force=True)
        # Prefer an explicit L4 filter: bare BPF 'ip' matches nothing on some
        # Docker Desktop / veth setups, while 'tcp or udp or icmp' captures traffic.
        self.sniffer = AsyncSniffer(iface=self.interface, filter='tcp or udp or icmp', store=False,
                                    prn=self._packet, started_callback=started.set)
        self.sniffer.start()
        if not started.wait(5):
            self.error = str(getattr(self.sniffer, 'exception', 'capture failed to start'))
            raise RuntimeError(self.error)
        self.worker = threading.Thread(target=self._windows, daemon=True, name='trustedge-windows')
        self.worker.start()

    def _refresh_enrollment(self, force=False):
        """Load src-IP → (epoch, generation) for enrolled devices. Safe on worker thread only."""
        now = time.time()
        if not force and (now - self._enrollment_refreshed_at) < 5.0:
            return
        release = getattr(self.gateway.storage, 'release_thread', None)
        try:
            with self.gateway.lock:
                devices = self.gateway.storage.devices()
            mapping = {}
            for ip, device in devices.items():
                if device.get('deleting'):
                    continue
                mapping[ip] = (device.get('epoch'), device.get('generation'))
            with self._enrollment_lock:
                self._enrollment = mapping
                self._enrollment_refreshed_at = now
        finally:
            if callable(release):
                try:
                    release()
                except Exception:
                    pass

    def _packet(self, raw):
        packet = packet_metadata(raw)
        if packet is None:
            return
        with self._enrollment_lock:
            identity = self._enrollment.get(packet.src)
        if identity is None:
            return
        key = (packet.src, identity)
        self.last_packet_at = time.time()
        self.last_packet_src = packet.src
        with self.buffer_lock:
            if len(self.buffers[key]) < 100000:
                self.buffers[key].append(packet)
            else:
                self.dropped += 1

    def _windows(self):
        while not self.stop_event.wait(self.seconds):
            if not self.sniffer.running:
                self.error = 'capture stopped; live detection unavailable'
                return
            try:
                self._refresh_enrollment(force=False)
            except Exception as exc:
                self.last_flush_error = f'enrollment_refresh:{exc}'
                self.flush_errors += 1
                # Continue — stale enrollment is better than stopping observation.
            with self.buffer_lock:
                batch, self.buffers = self.buffers, defaultdict(list)
            self.last_flush_at = time.time()
            self.flush_count += 1
            release = getattr(self.gateway.storage, 'release_thread', None)
            try:
                for (ip, identity), packets in batch.items():
                    if len(packets) < _MIN_SCORED_PACKETS:
                        self.sparse_skipped += 1
                        continue
                    try:
                        self.gateway.window(ip, packets, self.seconds, identity)
                        self.windows_scored += 1
                        self.last_window_at = time.time()
                        self.last_window_ip = ip
                        self.last_db_write_at = self.last_window_at
                        if self.error == 'capture stopped; live detection unavailable':
                            pass
                        elif self.error:
                            # Recovered from a prior soft error.
                            self.error = None
                    except (PolicyError, DetectionError, KeyError):
                        continue  # Service records failures; deleted windows cannot re-enroll.
                    except Exception as exc:
                        self.flush_errors += 1
                        self.last_flush_error = f'{ip}:{exc}'
                        continue
            except Exception as exc:
                # Soft-fail: keep the worker alive so observation can resume.
                self.flush_errors += 1
                self.last_flush_error = str(exc)
                msg = str(exc)
                # QueuePool / transient DB blips must not permanently paint capture
                # as failed — next successful flush clears via the per-window path.
                if 'QueuePool' in msg or 'connection timed out' in msg.lower():
                    self.error = f'window_flush_transient:{msg[:160]}'
                else:
                    self.error = f'window_flush:{msg}'
            finally:
                if callable(release):
                    try:
                        release()
                    except Exception:
                        pass
                # If a prior soft error was pool-related and we still hold no
                # session, allow the next cycle to clear the banner after success.


    def stop(self):
        self.stop_event.set()
        if self.sniffer and self.sniffer.running:
            self.sniffer.stop()
        worker = getattr(self, 'worker', None)
        if worker:
            worker.join(timeout=15)
