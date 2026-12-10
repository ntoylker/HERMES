"""Unit tests for the peer's DNS responder (tier2/fakenet/peer/lab_dns.py), on loopback: no VM.
python -m unittest tier2.tests.test_fakenet_dns"""
import json
import socket
import struct
import tempfile
import time
import unittest
from pathlib import Path

from tier2.fakenet.peer import lab_dns as D


def query(name: str, qtype: int = 1, ident: int = 0x1234, flags: int = 0x0100) -> bytes:
    q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", ident, flags, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


def parse_answer(resp: bytes) -> dict:
    ident, flags, qd, an = struct.unpack("!HHHH", resp[:8])
    pos = 12
    while resp[pos]:
        pos += 1 + resp[pos]
    pos += 5
    out = {"id": ident, "flags": flags, "answers": an, "rcode": flags & 0xF, "rdata": None, "type": None}
    if an:
        assert resp[pos:pos + 2] == b"\xc0\x0c"
        rtype, _, _, rdlen = struct.unpack("!HHIH", resp[pos + 2:pos + 12])
        rd = resp[pos + 12:pos + 12 + rdlen]
        out.update(type=rtype, rdata=socket.inet_ntoa(rd) if rtype == 1 else rd)
    return out


class DnsCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dns = D.LabDns(self.tmp.name, "192.168.100.2", "127.0.0.1", 0, {"pinned.test": "10.9.9.9"})
        self.dns.start()
        self.addCleanup(self.dns.stop)

    def ask(self, pkt: bytes) -> bytes | None:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(s.close)
        s.settimeout(1.0)
        s.sendto(pkt, ("127.0.0.1", self.dns.bound_port))
        try:
            return s.recvfrom(4096)[0]
        except socket.timeout:
            return None

    def log(self) -> list:
        self.dns._events.flush()
        return [json.loads(l) for l in (Path(self.tmp.name) / D.EVENTS_NAME).read_text().splitlines() if l.strip()]


class Answers(DnsCase):
    def test_any_name_resolves_to_the_peer_and_the_id_and_question_are_echoed(self):
        r = parse_answer(self.ask(query("c2.evil-domain.example", 1, ident=0xBEEF)))
        self.assertEqual((r["id"], r["answers"], r["rdata"], r["rcode"]), (0xBEEF, 1, "192.168.100.2", 0))
        self.assertTrue(r["flags"] & 0x8000 and r["flags"] & 0x0400)          # response + authoritative

    def test_a_static_override_wins(self):
        self.assertEqual(parse_answer(self.ask(query("pinned.test")))["rdata"], "10.9.9.9")
        self.assertEqual(parse_answer(self.ask(query("PINNED.test")))["rdata"], "10.9.9.9")

    def test_aaaa_txt_and_ns_are_noerror_with_no_data_so_clients_fall_back(self):
        for qtype in (28, 16, 2, 6):
            r = parse_answer(self.ask(query("x.example", qtype)))
            self.assertEqual((r["rcode"], r["answers"]), (0, 0), qtype)

    def test_mx_and_ptr_get_an_answer(self):
        mx = parse_answer(self.ask(query("corp.example", 15)))
        self.assertEqual((mx["type"], mx["answers"]), (15, 1))
        self.assertIn(b"\x04mail\x04corp\x07example\x00", mx["rdata"])
        ptr = parse_answer(self.ask(query("1.2.3.4.in-addr.arpa", 12)))
        self.assertEqual(ptr["type"], 12)

    def test_nothing_is_ever_nxdomain(self):
        for name in ("does.not.exist.invalid", "a" * 60 + ".example"):
            self.assertEqual(parse_answer(self.ask(query(name)))["rcode"], 0)

    def test_tcp_is_answered_too(self):
        c = socket.create_connection(("127.0.0.1", self.dns.bound_port), timeout=3)
        self.addCleanup(c.close)
        pkt = query("tcp.example")
        c.sendall(struct.pack("!H", len(pkt)) + pkt)
        n = struct.unpack("!H", c.recv(2))[0]
        self.assertEqual(parse_answer(c.recv(n))["rdata"], "192.168.100.2")


class Logging(DnsCase):
    def test_every_query_is_logged_with_name_type_source_and_answer(self):
        self.ask(query("beacon.evil.example", 1))
        self.ask(query("beacon.evil.example", 28))
        rows = self.log()
        self.assertEqual([(r["qname"], r["qtype"], r["answer"]) for r in rows],
                         [("beacon.evil.example", "A", "192.168.100.2"), ("beacon.evil.example", "AAAA", "no data")])
        self.assertEqual(rows[0]["src"], "127.0.0.1")
        self.dns.write_summary()
        summary = json.loads((Path(self.tmp.name) / D.SUMMARY_NAME).read_text())
        self.assertEqual((summary["queries"], summary["distinct_names"], summary["by_type"]), (2, 1, {"A": 1, "AAAA": 1}))


class Hostile(DnsCase):
    def test_malformed_packets_are_ignored_and_the_responder_keeps_answering(self):
        evil = [b"", b"\x00" * 5, b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01",   # pointer in the question
                query("x.example")[:-3], b"\x12\x34\x81\x80" + b"\x00" * 20,                                     # a response, truncated query
                b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x3f" + b"a" * 63 * 5]
        for pkt in evil:
            self.ask(pkt)
        self.assertEqual(parse_answer(self.ask(query("still.alive.example")))["rdata"], "192.168.100.2")
        self.assertGreaterEqual(self.dns._malformed, 4)

    def test_parse_question_rejects_what_is_not_a_plain_query(self):
        self.assertIsNone(D.parse_question(query("a.example", flags=0x8100)))          # a response
        self.assertIsNone(D.parse_question(query("a.example", flags=0x2100)))          # opcode 4 (notify)
        self.assertEqual(D.parse_question(query("A.Example"))["name"], "a.example")


if __name__ == "__main__":
    unittest.main()
