"""Unit tests for the pcap summariser (tier2/fakenet/pcap_summary.py) on pcap files built here: no VM, no capture tool.
python -m unittest tier2.tests.test_fakenet_pcap"""
import socket
import struct
import tempfile
import unittest
from pathlib import Path

from tier2.fakenet import pcap_summary as P

SRC, PEER = "192.168.100.65", "192.168.100.2"


def eth_ip(proto: int, src: str, dst: str, l4: bytes, ethertype: int = 0x0800, frag: int = 0) -> bytes:
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, frag, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return b"\x52\x54\x00\x00\x00\x01" * 2 + struct.pack("!H", ethertype) + ip + l4


def tcp(dport: int, flags: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHIIBBHHH", 40000, dport, 0, 0, 5 << 4, flags, 1024, 0, 0) + payload


def udp(dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", 40000, dport, 8 + len(payload), 0) + payload


def pcap(frames: list, endian: str = "<", link: int = 1, magic: bytes | None = None) -> bytes:
    head = (magic or (b"\xd4\xc3\xb2\xa1" if endian == "<" else b"\xa1\xb2\xc3\xd4")) + struct.pack(endian + "HHiIII", 2, 4, 0, 0, 65535, link)
    body = b"".join(struct.pack(endian + "IIII", 1000 + i, 0, len(f), len(f)) + f for i, f in enumerate(frames))
    return head + body


class Summary(unittest.TestCase):
    def run_pcap(self, data: bytes, own=(PEER,)) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp, "x.pcap")
            p.write_bytes(data)
            return P.summarize(p, set(own))

    def test_syn_udp_and_icmp_attempts_are_counted_per_target(self):
        frames = [eth_ip(6, SRC, "182.16.98.89", tcp(80, 0x02)), eth_ip(6, SRC, "182.16.98.89", tcp(80, 0x02)),
                  eth_ip(6, SRC, "10.0.0.5", tcp(22, 0x02)),
                  eth_ip(17, SRC, "8.8.8.8", udp(5353, b"abcd")),
                  eth_ip(1, SRC, "10.0.0.9", b"\x08\x00\x00\x00\x00\x01\x00\x01")]
        r = self.run_pcap(pcap(frames))
        self.assertTrue(r["ok"])
        self.assertEqual(r["tcp_targets"], {"182.16.98.89:80": 2, "10.0.0.5:22": 1})
        self.assertEqual(r["tcp_syn_total"], 3)
        self.assertEqual(r["udp_targets"], {"8.8.8.8:5353": {"packets": 1, "bytes": 4}})
        self.assertEqual(r["icmp_echo"], {"10.0.0.9": 1})
        self.assertEqual(r["packets"], 5)

    def test_the_peers_own_replies_and_non_syn_packets_are_not_attempts(self):
        frames = [eth_ip(6, PEER, SRC, tcp(40000, 0x12)),            # SYN+ACK from the peer
                  eth_ip(6, SRC, "1.2.3.4", tcp(80, 0x10)),           # a plain ACK
                  eth_ip(6, SRC, "1.2.3.4", tcp(80, 0x18, b"data")),  # data
                  eth_ip(1, PEER, SRC, b"\x00\x00\x00\x00\x00\x01\x00\x01")]   # echo REPLY from the peer
        r = self.run_pcap(pcap(frames))
        self.assertEqual((r["tcp_syn_total"], r["tcp_targets"], r["icmp_echo"]), (0, {}, {}))

    def test_big_endian_nanosecond_and_cooked_captures_are_read(self):
        self.assertEqual(self.run_pcap(pcap([eth_ip(6, SRC, "9.9.9.9", tcp(443, 2))], endian=">"))["tcp_targets"], {"9.9.9.9:443": 1})
        nano = pcap([eth_ip(6, SRC, "9.9.9.9", tcp(443, 2))], magic=b"\x4d\x3c\xb2\xa1")
        self.assertEqual(self.run_pcap(nano)["tcp_targets"], {"9.9.9.9:443": 1})
        cooked_frame = b"\x00\x00" + b"\x00" * 12 + struct.pack("!H", 0x0800) + eth_ip(6, SRC, "9.9.9.9", tcp(443, 2))[14:]
        self.assertEqual(self.run_pcap(pcap([cooked_frame], link=113))["tcp_targets"], {"9.9.9.9:443": 1})

    def test_non_ipv4_fragments_and_short_frames_are_skipped_not_fatal(self):
        frames = [eth_ip(6, SRC, "1.1.1.1", tcp(80, 2), ethertype=0x0806), eth_ip(6, SRC, "1.1.1.1", tcp(80, 2), frag=100),
                  b"\x00" * 10, eth_ip(6, SRC, "1.1.1.1", b"\x00" * 3)]
        r = self.run_pcap(pcap(frames))
        self.assertTrue(r["ok"])
        self.assertEqual(r["tcp_targets"], {})
        self.assertGreaterEqual(r["skipped_frames"], 3)

    def test_a_damaged_or_foreign_file_is_reported_not_raised(self):
        self.assertFalse(self.run_pcap(b"")["ok"])
        self.assertIn("not a classic pcap", self.run_pcap(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40)["error"])
        good = pcap([eth_ip(6, SRC, "1.1.1.1", tcp(80, 2)) for _ in range(3)])
        cut = self.run_pcap(good[:-20])
        self.assertTrue(cut["ok"] and cut["truncated_file"])
        self.assertEqual(cut["tcp_syn_total"], 2)
        liar = bytearray(pcap([eth_ip(6, SRC, "1.1.1.1", tcp(80, 2))]))
        liar[32:36] = struct.pack("<I", 0x7FFFFFFF)                    # a record claiming 2 GB
        self.assertTrue(self.run_pcap(bytes(liar))["truncated_file"])
        self.assertFalse(self.run_pcap(pcap([], link=999))["ok"])

    def test_distinct_targets_are_bounded(self):
        old = P.MAX_TARGETS
        P.MAX_TARGETS = 3
        try:
            frames = [eth_ip(6, SRC, f"10.0.0.{i}", tcp(22, 2)) for i in range(10)]
            r = self.run_pcap(pcap(frames))
        finally:
            P.MAX_TARGETS = old
        self.assertEqual(len(r["tcp_targets"]), 3)
        self.assertEqual(r["overflow"], 7)
        self.assertEqual(r["tcp_syn_total"], 10)


if __name__ == "__main__":
    unittest.main()
