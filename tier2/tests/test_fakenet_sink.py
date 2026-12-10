"""Unit tests for the peer's catch-all listener (tier2/fakenet/peer/lab_sink.py). It runs on loopback here: no VM.
python -m unittest tier2.tests.test_fakenet_sink"""
import base64
import hashlib
import hmac
import json
import socket
import struct
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from tier2.fakenet.peer import lab_sink as S


def client_hello(sni: str) -> bytes:
    name = sni.encode()
    ext_sni = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00"
            + struct.pack("!H", len(ext_sni)) + ext_sni)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


class SinkCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name)
        patches = [mock.patch.object(S, "FIRST_WAIT_S", 0.4), mock.patch.object(S, "IDLE_S", 0.4),
                   mock.patch.object(S, "FIN_WAIT_S", 0.8)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.secret = b"run-secret"
        self.sink = S.LabSink(str(self.out), self.secret, "127.0.0.1", 0)
        self.sink.start()
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self.sink.stop)

    def conn(self) -> socket.socket:
        c = socket.create_connection(("127.0.0.1", self.sink.bound_port), timeout=5)
        self.addCleanup(c.close)
        return c

    def events(self, kind="tcp", n=1, wait=4.0) -> list:
        deadline = time.time() + wait
        while time.time() < deadline:
            self.sink._events.flush()
            rows = [json.loads(l) for l in (self.out / S.EVENTS_NAME).read_text().splitlines() if l.strip()]
            rows = [r for r in rows if r.get("kind") == kind]
            if len(rows) >= n:
                return rows
            time.sleep(0.05)
        self.fail(f"expected {n} {kind} event(s), have {rows}")


class Protocols(SinkCase):
    def test_http_post_is_recorded_answered_and_the_body_is_kept(self):
        c = self.conn()
        c.sendall(b"POST /api/beacon HTTP/1.1\r\nHost: c2.example.test\r\nUser-Agent: probe/1\r\nContent-Length: 11\r\n\r\nhello world")
        reply = b""
        while True:
            chunk = c.recv(4096)
            if not chunk:
                break
            reply += chunk
        c.close()
        self.assertTrue(reply.startswith(b"HTTP/1.1 200 OK"))
        ev = self.events()[0]
        self.assertEqual(ev["protocol"], "http")
        self.assertEqual((ev["http"]["method"], ev["http"]["path"], ev["http"]["host"]), ("POST", "/api/beacon", "c2.example.test"))
        self.assertEqual(ev["http"]["body_bytes"], 11)
        self.assertEqual(ev["read_evidence"], "fin_after_reply")
        self.assertIn(b"hello world", base64.b64decode(ev["data_b64"]))
        self.assertIn(ev["dst_via"], ("SO_ORIGINAL_DST", "getsockname"))     # conntrack answers on a host that has it
        self.assertEqual((ev["dst"], ev["dport"]), ("127.0.0.1", self.sink.bound_port))

    def test_http_client_that_never_reads_the_answer_is_not_credited_with_reading_it(self):
        c = self.conn()
        c.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        time.sleep(0.3)             # the reply is now unread in our receive buffer
        c.close()                   # closing with unread data resets the connection
        ev = self.events()[0]
        self.assertEqual(ev["protocol"], "http")
        self.assertNotEqual(ev["read_evidence"], "fin_after_reply")

    def test_raw_client_that_reads_the_ok_and_closes(self):
        c = self.conn()
        c.sendall(b'{"id":1,"host":"victim"}')
        self.assertEqual(c.recv(16), b"OK\n")
        c.close()
        ev = self.events()[0]
        self.assertEqual((ev["protocol"], ev["bytes_in"], ev["bytes_out"], ev["replies"]), ("raw", 24, 3, 1))
        self.assertEqual(ev["read_evidence"], "fin_after_reply")
        self.assertEqual(ev["sha256"], hashlib.sha256(b'{"id":1,"host":"victim"}').hexdigest())

    def test_raw_client_that_keeps_talking_after_the_reply_continued_the_conversation(self):
        c = self.conn()
        c.sendall(b"beacon-1")
        c.recv(16)
        c.sendall(b"beacon-2")
        c.recv(16)
        c.close()
        ev = self.events()[0]
        self.assertEqual(ev["read_evidence"], "continued_after_reply")
        self.assertEqual(ev["bytes_in"], 16)
        self.assertEqual(ev["replies"], 2)

    def test_raw_client_that_sends_and_closes_without_reading_is_not_a_roundtrip(self):
        c = self.conn()
        c.sendall(b"fire-and-forget")
        time.sleep(0.3)
        c.close()
        ev = self.events()[0]
        self.assertIn(ev["read_evidence"], ("rst_after_reply", "reply_failed"))
        self.assertEqual(ev["bytes_in"], 15)

    def test_tls_hello_gives_the_sni_and_gets_no_reply(self):
        c = self.conn()
        c.sendall(client_hello("c2.example.test"))
        c.settimeout(1.5)
        got = b""
        try:
            got = c.recv(100)
        except (socket.timeout, ConnectionError):
            pass
        ev = self.events()[0]
        self.assertEqual((ev["protocol"], ev["tls_sni"], ev["replies"]), ("tls", "c2.example.test", 0))
        self.assertEqual(got, b"")

    def test_ssh_banner_is_recorded_and_not_answered(self):
        c = self.conn()
        c.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        time.sleep(0.8)
        c.close()
        ev = self.events()[0]
        self.assertEqual((ev["protocol"], ev["replies"], ev["bytes_out"]), ("ssh", 0, 0))

    def test_a_silent_connection_is_recorded_as_empty(self):
        c = self.conn()
        time.sleep(0.8)
        ev = self.events()[0]
        self.assertEqual((ev["protocol"], ev["bytes_in"], ev["close"]), ("empty", 0, "idle_timeout"))
        self.assertIsNone(ev["sha256"])
        self.assertIsNone(ev["data_b64"])


class Probe(SinkCase):
    def test_the_probe_is_answered_with_a_secret_derived_mac_and_logged_apart_from_traffic(self):
        c = self.conn()
        c.sendall(b"HERMES-PROBE abc123\n")
        ans = c.recv(200)
        expect = hmac.new(self.secret, b"abc123", hashlib.sha256).hexdigest()[:32]
        self.assertEqual(ans, b"HERMES-PEER " + expect.encode() + b"\n")
        self.assertEqual(self.events(kind="probe")[0]["kind"], "probe")
        self.assertEqual(self.sink._probes, 1)

    def test_a_different_secret_gives_a_different_answer(self):
        c = self.conn()
        c.sendall(b"HERMES-PROBE abc123\n")
        ans = c.recv(200)
        wrong = hmac.new(b"someone-else", b"abc123", hashlib.sha256).hexdigest()[:32]
        self.assertNotIn(wrong.encode(), ans)


class Limits(SinkCase):
    def test_payload_is_cut_at_the_per_connection_cap_but_still_counted_and_hashed(self):
        with mock.patch.object(S, "STORE_PER_CONN", 10):
            c = self.conn()
            c.sendall(b"0123456789ABCDEFGHIJ")
            c.recv(8)
            c.close()
            ev = self.events()[0]
        self.assertEqual(ev["bytes_in"], 20)
        self.assertTrue(ev["data_truncated"])
        self.assertEqual(base64.b64decode(ev["data_b64"]), b"0123456789")
        self.assertEqual(ev["sha256"], hashlib.sha256(b"0123456789ABCDEFGHIJ").hexdigest())

    def test_event_lines_are_capped_but_the_summary_keeps_counting(self):
        with mock.patch.object(S, "MAX_EVENTS", 2):
            for _ in range(4):
                c = self.conn()
                c.sendall(b"x")
                c.recv(8)
                c.close()
            deadline = time.time() + 4
            while time.time() < deadline and self.sink._n < 4:
                time.sleep(0.05)
            time.sleep(0.5)
            self.sink.write_summary()
        summary = json.loads((self.out / S.SUMMARY_NAME).read_text())
        self.assertEqual(summary["connections"], 4)
        self.assertTrue(summary["event_lines_capped"])
        lines = [l for l in (self.out / S.EVENTS_NAME).read_text().splitlines() if l.strip()]
        self.assertEqual(len(lines), 2)
        key = f"tcp:127.0.0.1:{self.sink.bound_port}"
        self.assertEqual(summary["by_destination"][key]["connections"], 4)

    def test_a_reply_loop_stops_after_the_reply_cap(self):
        with mock.patch.object(S, "MAX_REPLIES", 2):
            c = self.conn()
            for i in range(5):
                c.sendall(b"cmd%d" % i)
                time.sleep(0.05)
            time.sleep(0.2)
            c.close()
            ev = self.events()[0]
        self.assertEqual(ev["replies"], 2)
        self.assertEqual(ev["bytes_in"], 20)

    def test_garbage_does_not_take_the_listener_down(self):
        for blob in (b"\x00" * 100, b"GET " + b"A" * 5000, b"\x16\x03\x01\x00\x05\x01", b"POST / HTTP/1.1\r\nContent-Length: 99999\r\n\r\nshort"):
            c = self.conn()
            c.sendall(blob)
            time.sleep(0.1)
            c.close()
        c = self.conn()
        c.sendall(b"still alive")
        self.assertEqual(c.recv(8), b"OK\n")


class Udp(SinkCase):
    def test_a_datagram_is_recorded(self):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(u.close)
        u.sendto(b"\x01\x02beacon", ("127.0.0.1", self.sink.bound_port))
        ev = self.events(kind="udp")[0]
        self.assertEqual(ev["bytes_in"], 8)
        self.assertEqual(base64.b64decode(ev["data_b64"]), b"\x01\x02beacon")


class Parsers(unittest.TestCase):
    def test_sniff(self):
        self.assertEqual(S.sniff(b"GET / HTTP/1.1\r\n"), "http")
        self.assertEqual(S.sniff(b"POST /a HTTP/1.0\r\n"), "http")
        self.assertEqual(S.sniff(b"GET nothing"), "raw")
        self.assertEqual(S.sniff(client_hello("a.test")), "tls")
        self.assertEqual(S.sniff(b"SSH-2.0-x"), "ssh")
        self.assertEqual(S.sniff(b"HERMES-PROBE x\n"), "probe")
        self.assertEqual(S.sniff(b"\x00\x01"), "raw")

    def test_tls_sni_is_bounds_checked(self):
        hello = client_hello("c2.example.test")
        self.assertEqual(S.tls_sni(hello), "c2.example.test")
        for n in range(0, len(hello), 7):
            S.tls_sni(hello[:n])            # truncated hellos must never raise
        self.assertIsNone(S.tls_sni(b"\x16\x03\x01\x00\x05\x01\x00\x00\x00\x00"))

    def test_http_head_parser(self):
        h = S.parse_http_head(b"PUT /x y HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nrest")
        self.assertEqual((h["method"], h["path"], h["content_length"], h["chunked"], h["header_len"]), ("PUT", "/x y", 5, True, 77))
        self.assertIsNone(S.parse_http_head(b"GET / HTTP/1.1\r\nHost: h\r\n"))


if __name__ == "__main__":
    unittest.main()
