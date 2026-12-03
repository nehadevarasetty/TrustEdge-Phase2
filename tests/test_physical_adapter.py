"""Packet adapter compatibility contract (physical-only)."""
from __future__ import annotations

import unittest

from physical_phase1.adapter import (
    AdapterError,
    adapt_envelope,
    demonstrate_syn_ack_mismatch,
    FLAG_FIDELITY,
    PACKET_SIZE_SEMANTICS,
)


def _env(**kw):
    base = {
        'type': 'packet',
        'ts': 100.0,
        'source_mac': 'AA:BB:CC:DD:EE:FF',
        'source_ip': '192.168.10.20',
        'destination_ip': '8.8.8.8',
        'protocol': 6,
        'source_port': 50000,
        'destination_port': 443,
        'length': 40,
        'tcp_syn': False,
    }
    base.update(kw)
    return base


class AdapterTests(unittest.TestCase):
    def test_field_mapping(self):
        a = adapt_envelope(_env())
        self.assertEqual(a.src, '192.168.10.20')
        self.assertEqual(a.dst, '8.8.8.8')
        self.assertEqual(a.port, 443)
        self.assertEqual(a.sport, 50000)
        self.assertEqual(a.size, 40)
        self.assertEqual(a.timestamp, 100.0)
        self.assertEqual(a.source_mac, 'aa:bb:cc:dd:ee:ff')
        self.assertEqual(a.flag_fidelity, FLAG_FIDELITY)
        self.assertEqual(a.packet_size_semantics, PACKET_SIZE_SEMANTICS)

    def test_protocols(self):
        self.assertEqual(adapt_envelope(_env(protocol=6)).protocol, 'tcp')
        self.assertEqual(adapt_envelope(_env(protocol=17)).protocol, 'udp')
        self.assertEqual(adapt_envelope(_env(protocol=1)).protocol, 'icmp')
        self.assertEqual(adapt_envelope(_env(protocol=47)).protocol, 'other')

    def test_syn_only(self):
        a = adapt_envelope(_env(tcp_syn=True))
        self.assertTrue(a.syn)
        self.assertEqual(a.tcp_flags, 'S')

    def test_ack_fin_rst_no_invented_flags(self):
        # Host only exposes tcp_syn; ACK/FIN/RST are empty flags.
        a = adapt_envelope(_env(tcp_syn=False))
        self.assertFalse(a.syn)
        self.assertEqual(a.tcp_flags, '')

    def test_syn_ack_mismatch_demonstration(self):
        demo = demonstrate_syn_ack_mismatch()
        self.assertTrue(demo['scapy_S_in_flags'])
        self.assertFalse(demo['host_tcp_syn_syn_and_not_ack'])
        self.assertTrue(demo['mismatch'])
        self.assertEqual(demo['adapted_tcp_flags'], '')

    def test_missing_ports(self):
        a = adapt_envelope(_env(source_port=None, destination_port=None))
        self.assertEqual(a.port, 0)
        self.assertEqual(a.sport, 0)

    def test_ipv4_total_length_not_ethernet(self):
        # Adapter uses length as-is (ipv4_total_length semantics).
        a = adapt_envelope(_env(length=40))
        self.assertEqual(a.size, 40)
        self.assertNotEqual(a.size, 54)  # would be if +14 Ethernet added

    def test_invalid_timestamp(self):
        with self.assertRaises(AdapterError):
            adapt_envelope(_env(ts=float('nan')))
        with self.assertRaises(AdapterError):
            adapt_envelope(_env(ts=-1))

    def test_negative_length(self):
        with self.assertRaises(AdapterError):
            adapt_envelope(_env(length=-1))

    def test_malformed_mac(self):
        with self.assertRaises(AdapterError):
            adapt_envelope(_env(source_mac='not-a-mac'))

    def test_mac_identity_primary(self):
        a = adapt_envelope(_env())
        self.assertEqual(a.source_mac, 'aa:bb:cc:dd:ee:ff')


if __name__ == '__main__':
    unittest.main()
