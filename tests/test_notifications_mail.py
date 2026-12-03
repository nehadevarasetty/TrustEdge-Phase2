"""Mail notifications → SMTP (MailHog-compatible) with isolation guarantees."""
from __future__ import annotations

import json
import socket
import threading
import time
import unittest
from email import message_from_bytes
from pathlib import Path

from trustedge import notifications as mail
from trustedge.physical_notify_watch import (
    poll_physical_notifications,
    reset_watch_state_for_tests,
)
from trustedge.storage import Storage


class _TinySMTPServer:
    """Minimal SMTP acceptor for tests (stdlib smtpd removed in 3.12+)."""

    def __init__(self, host='127.0.0.1', port=0):
        self.mailbox = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self._sock.listen(5)
        self._sock.settimeout(0.5)
        self.port = self._sock.getsockname()[1]
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def close(self):
        self._stop = True
        try:
            self._sock.close()
        except Exception:
            pass
        self._thread.join(timeout=2)

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        try:
            conn.sendall(b'220 localhost ESMTP test\r\n')
            data_mode = False
            buf = b''
            mailfrom = ''
            rcpttos = []
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while True:
                    if data_mode:
                        if b'\r\n.\r\n' in buf:
                            raw, buf = buf.split(b'\r\n.\r\n', 1)
                            self.mailbox.append({
                                'mailfrom': mailfrom,
                                'rcpttos': list(rcpttos),
                                'data': raw,
                            })
                            data_mode = False
                            conn.sendall(b'250 OK\r\n')
                        break
                    if b'\r\n' not in buf:
                        break
                    line, buf = buf.split(b'\r\n', 1)
                    cmd = line.decode('utf-8', errors='replace').upper()
                    if cmd.startswith('EHLO') or cmd.startswith('HELO'):
                        conn.sendall(b'250 localhost\r\n')
                    elif cmd.startswith('MAIL FROM:'):
                        mailfrom = line.decode('utf-8', errors='replace')[10:].strip()
                        conn.sendall(b'250 OK\r\n')
                    elif cmd.startswith('RCPT TO:'):
                        rcpttos.append(line.decode('utf-8', errors='replace')[8:].strip())
                        conn.sendall(b'250 OK\r\n')
                    elif cmd == 'DATA':
                        data_mode = True
                        conn.sendall(b'354 End data with <CR><LF>.<CR><LF>\r\n')
                    elif cmd == 'QUIT':
                        conn.sendall(b'221 bye\r\n')
                        return
                    else:
                        conn.sendall(b'250 OK\r\n')
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass


class NotificationMailTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = _TinySMTPServer()

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    def setUp(self):
        mail.reset_notify_state_for_tests()
        reset_watch_state_for_tests()
        self.server.mailbox.clear()
        self.env = {
            'TRUSTEDGE_EMAIL_BACKEND': 'mailhog',
            'TRUSTEDGE_SMTP_HOST': '127.0.0.1',
            'TRUSTEDGE_SMTP_PORT': str(self.server.port),
            'TRUSTEDGE_SMTP_FROM': 'trustedge@test.local',
            'TRUSTEDGE_SMTP_TO': 'operator@test.local',
            'TRUSTEDGE_EMAIL_FROM': 'trustedge@test.local',
            'TRUSTEDGE_EMAIL_TO': 'operator@test.local',
            'TRUSTEDGE_MAIL_ENABLED': '1',
            'TRUSTEDGE_SMTP_TIMEOUT': '2',
            'TRUSTEDGE_SMTP_USE_TLS': '0',
            'TRUSTEDGE_SMTP_USE_SSL': '0',
            'TRUSTEDGE_SMTP_USERNAME': '',
            'TRUSTEDGE_ANOMALY_EMAIL_COOLDOWN_SEC': '900',
        }
        self._old = {}
        import os
        for k, v in self.env.items():
            self._old[k] = os.environ.get(k)
            os.environ[k] = v
        # Ensure no leaked password from other tests.
        self._old.setdefault('TRUSTEDGE_SMTP_PASSWORD', os.environ.get('TRUSTEDGE_SMTP_PASSWORD'))
        os.environ.pop('TRUSTEDGE_SMTP_PASSWORD', None)

    def tearDown(self):
        import os
        for k, prev in self._old.items():
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev

    def _wait_mail(self, n=1, timeout=3.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if len(self.server.mailbox) >= n:
                return self.server.mailbox
            time.sleep(0.05)
        self.fail(f'expected {n} mail(s), got {len(self.server.mailbox)}')

    def test_tier_changed_delivers_with_device_and_context(self):
        ok = mail.notify_event(
            action='tier_changed',
            ip='172.20.0.12',
            previous='CAUTIOUS',
            tier='TRUSTED',
            trust=0.91,
            reason='policy_reconcile',
        )
        self.assertTrue(ok)
        box = self._wait_mail(1)
        msg = message_from_bytes(box[0]['data'])
        self.assertIn('tier_changed', msg['Subject'])
        self.assertIn('docker_simulation', msg['Subject'])
        self.assertEqual(msg['To'], 'operator@test.local')
        self.assertEqual(msg['From'], 'trustedge@test.local')
        self.assertEqual(msg['X-TrustEdge-Device-IP'], '172.20.0.12')
        self.assertEqual(msg['X-TrustEdge-Observation-Context'], 'docker_simulation')
        body = msg.get_payload()
        self.assertIn('172.20.0.12', body)
        self.assertIn('TRUSTED', body)

    def test_dedupe_suppresses_identical_event(self):
        kwargs = dict(
            action='tier_changed', ip='172.20.0.10', previous='TRUSTED',
            tier='CAUTIOUS', trust=0.5, reason='ml',
        )
        self.assertTrue(mail.notify_event(**kwargs))
        self._wait_mail(1)
        self.assertFalse(mail.notify_event(**kwargs))
        time.sleep(0.3)
        self.assertEqual(len(self.server.mailbox), 1)
        self.assertGreaterEqual(mail.notify_stats()['suppressed_dedupe'], 1)

    def test_smtp_unavailable_does_not_raise(self):
        import os
        os.environ['TRUSTEDGE_SMTP_PORT'] = '1'
        mail.reset_notify_state_for_tests()
        # Queue accepts the job; worker records the error asynchronously.
        ok = mail.notify_event(
            action='enforcement_failed', ip='172.20.0.11', error='nft boom')
        self.assertTrue(ok)  # queued
        deadline = time.time() + 3.0
        while time.time() < deadline and mail.notify_stats()['errors'] < 1:
            time.sleep(0.05)
        self.assertGreaterEqual(mail.notify_stats()['errors'], 1)

    def test_mail_disabled_without_host(self):
        import os
        os.environ.pop('TRUSTEDGE_SMTP_HOST', None)
        os.environ['TRUSTEDGE_MAIL_ENABLED'] = '1'
        mail.reset_notify_state_for_tests()
        self.assertFalse(mail.mail_config()['enabled'])
        self.assertFalse(mail.notify_event(
            action='tier_changed', ip='172.20.0.12', tier='TRUSTED', previous='CAUTIOUS'))
        self.assertEqual(len(self.server.mailbox), 0)

    def test_no_notify_on_window_spam(self):
        self.assertFalse(mail.should_notify('window', {'ip': '172.20.0.10'}))
        self.assertFalse(mail.notify_event(action='window', ip='172.20.0.10', score=0.1))
        self.assertEqual(len(self.server.mailbox), 0)

    def test_no_external_host_by_default_in_message(self):
        """Messages must target configured lab recipient only."""
        mail.notify_event(
            action='attack_simulation_started', ip='172.20.0.11',
            attack_type='syn_flood')
        box = self._wait_mail(1)
        msg = message_from_bytes(box[0]['data'])
        # Recipient is lab-local; never a public MX domain from defaults.
        self.assertEqual(str(msg['To']), 'operator@test.local')
        self.assertNotIn('gmail.com', str(msg['To']).lower())
        self.assertNotIn('outlook.com', str(msg['To']).lower())

    def test_physical_and_docker_contexts_separated(self):
        mail.notify_event(
            action='tier_changed', ip='192.168.10.79', previous='CAUTIOUS',
            tier='TRUSTED', trust=0.8, reason='scored')
        mail.notify_event(
            action='tier_changed', ip='172.20.0.13', previous='CAUTIOUS',
            tier='QUARANTINE', trust=0.1, reason='hard_rule')
        box = self._wait_mail(2)
        contexts = set()
        for item in box:
            msg = message_from_bytes(item['data'])
            contexts.add(msg['X-TrustEdge-Observation-Context'])
        self.assertEqual(contexts, {'physical_observation', 'docker_simulation'})

    def test_storage_event_hook_sends_mail(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            store = Storage(str(Path(td) / 't.sqlite'), 'simulation')
            store.event(
                action='tier_changed', ip='172.20.0.14', previous='CAUTIOUS',
                tier='TRUSTED', trust=0.99, reason='policy_reconcile')
            box = self._wait_mail(1)
            msg = message_from_bytes(box[0]['data'])
            self.assertEqual(msg['X-TrustEdge-Device-IP'], '172.20.0.14')
            store.close()

    def test_physical_health_watch_notifies_without_blocking(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'state.json'
            path.write_text(json.dumps({
                'evaluator_status': 'running',
                'devices': [{
                    'mac': '84:2a:fd:92:ae:91',
                    'last_seen_ip': '192.168.10.79',
                    'desired_tier': 'TRUSTED',
                    'trust': 0.9,
                }],
            }), encoding='utf-8')
            poll_physical_notifications(state_path=path)
            self.assertEqual(len(self.server.mailbox), 0)
            path.write_text(json.dumps({
                'evaluator_status': 'degraded',
                'fatal_reason': None,
                'ipc_failure_counters': {'ipc_failures': 2},
                'loss_channel_health': True,
                'updated_at': time.time(),
                'devices': [{
                    'mac': '84:2a:fd:92:ae:91',
                    'last_seen_ip': '192.168.10.79',
                    'desired_tier': 'CAUTIOUS',
                    'trust': 0.5,
                    'tier_change_reason': 'scored',
                }],
            }), encoding='utf-8')
            t0 = time.time()
            poll_physical_notifications(state_path=path)
            elapsed = time.time() - t0
            self.assertLess(elapsed, 2.0)
            box = self._wait_mail(1)
            subjects = [message_from_bytes(m['data'])['Subject'] for m in box]
            self.assertTrue(any(
                'evaluator_health' in s or 'physical_tier' in s for s in subjects))


    def test_ml_anomaly_cooldown_allows_hard_rule(self):
        import os
        os.environ['TRUSTEDGE_ANOMALY_EMAIL_COOLDOWN_SEC'] = '60'
        mail.reset_notify_state_for_tests()
        self.assertTrue(mail.notify_event(
            action='physical_anomaly',
            observation_context='physical_observation',
            ip='192.168.10.79', mac='84:2a:fd:92:ae:91',
            event_type='ml_anomaly_observation', window_id=100,
            event_id='phys-win-100', reason='scored'))
        self._wait_mail(1)
        # Same MAC ML anomaly within cooldown → suppressed.
        self.assertFalse(mail.notify_event(
            action='physical_anomaly',
            observation_context='physical_observation',
            ip='192.168.10.79', mac='84:2a:fd:92:ae:91',
            event_type='ml_anomaly_observation', window_id=101,
            event_id='phys-win-101', reason='scored'))
        self.assertGreaterEqual(mail.notify_stats()['suppressed_cooldown'], 1)
        # Hard rule for same MAC still notifies.
        self.assertTrue(mail.notify_event(
            action='physical_anomaly',
            observation_context='physical_observation',
            ip='192.168.10.79', mac='84:2a:fd:92:ae:91',
            event_type='hard_rule', window_id=102,
            event_id='phys-win-102', reason='SYN_FLOOD'))
        self._wait_mail(2)

    def test_backend_header_mailhog(self):
        import os
        os.environ['TRUSTEDGE_EMAIL_BACKEND'] = 'mailhog'
        mail.reset_notify_state_for_tests()
        mail.notify_event(
            action='tier_changed', ip='172.20.0.10', previous='TRUSTED',
            tier='CAUTIOUS', trust=0.5, reason='ml')
        box = self._wait_mail(1)
        msg = message_from_bytes(box[0]['data'])
        self.assertEqual(msg['X-TrustEdge-Email-Backend'], 'mailhog')
        self.assertIn('mailhog', msg.get_payload().lower())

    def test_smtp_placeholder_recipient_refused(self):
        import os
        os.environ['TRUSTEDGE_EMAIL_BACKEND'] = 'smtp'
        os.environ['TRUSTEDGE_EMAIL_TO'] = 'REPLACE_WITH_OPERATOR_EMAIL@example.com'
        os.environ['TRUSTEDGE_SMTP_HOST'] = '127.0.0.1'
        os.environ['TRUSTEDGE_SMTP_PORT'] = str(self.server.port)
        os.environ['TRUSTEDGE_SMTP_USE_TLS'] = '0'
        mail.reset_notify_state_for_tests()
        ok = mail.notify_event(
            action='tier_changed', ip='172.20.0.10', previous='TRUSTED',
            tier='CAUTIOUS', reason='ml')
        self.assertFalse(ok)
        time.sleep(0.2)
        self.assertEqual(len(self.server.mailbox), 0)


if __name__ == '__main__':
    unittest.main()
