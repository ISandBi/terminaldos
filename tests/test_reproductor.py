import os
import socket
import struct
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "demo", "reproductor"))

import reproducir  # noqa: E402


def _ipv4_tcp(src: str, dst: str) -> bytes:
    seg = struct.pack("!HHIIBBHHH", 50000, 443, 1, 0, 0x50, 0x02, 64240, 0, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(seg), 1, 0x4000, 64, 6, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    return ip + seg


class TestReproductor(unittest.TestCase):
    def test_rewrite_changes_destination_and_keeps_checksums_valid(self):
        pkt = reproducir.rewrite_ipv4(_ipv4_tcp("203.0.113.5", "192.168.10.50"), "172.28.0.10")
        self.assertIsNotNone(pkt)
        self.assertEqual(pkt[16:20], socket.inet_aton("172.28.0.10"))
        # Una cabecera con su suma bien calculada suma 0.
        self.assertEqual(reproducir.checksum(pkt[:20]), 0)
        # El segmento TCP con pseudo cabecera también.
        pseudo = pkt[12:16] + pkt[16:20] + struct.pack("!BBH", 0, 6, len(pkt) - 20)
        self.assertEqual(reproducir.checksum(pseudo + pkt[20:]), 0)

    def test_non_ipv4_is_skipped(self):
        self.assertIsNone(reproducir.rewrite_ipv4(b"\x60" + b"\x00" * 39, "172.28.0.10"))
        self.assertIsNone(reproducir.rewrite_ipv4(b"\x45\x00", "172.28.0.10"))

    def test_iter_pcap_reads_classic_file(self):
        frame = b"\x00" * 12 + b"\x08\x00" + _ipv4_tcp("198.51.100.1", "192.168.10.50")
        with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as fh:
            fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            fh.write(struct.pack("<IIII", 100, 500000, len(frame), len(frame)))
            fh.write(frame)
            name = fh.name
        try:
            records = list(reproducir.iter_pcap(name))
        finally:
            os.remove(name)
        self.assertEqual(len(records), 1)
        t, data = records[0]
        self.assertAlmostEqual(t, 100.5)
        self.assertEqual(data, frame)


if __name__ == "__main__":
    unittest.main()
