#!/usr/bin/env python3
"""Tier 2 fakenet: the peer VM's DNS responder (stdlib only; started as root to bind port 53, then drops to an unprivileged user).

Every name the sample resolves gets the same answer: the peer's own address (or a fixed `name=ip` override), so the
connection that follows lands on the peer. INetSim's own DNS service would do the same job, but it does not start with
Ubuntu 24.04's Net::DNS (its `main_loop` call is deprecated there and returns at once, leaving no listener), and a small
responder of our own also gives structured, bounded logs.

  A / ANY   -> the answer address       AAAA / TXT / NS / SOA / other -> NOERROR, no data (clients fall back to A)
  MX        -> 10 mail.<name>           PTR -> host.example.invalid
Nothing is ever NXDOMAIN, so "does this domain exist?" checks succeed. Queries are recorded one JSON line each in
dns_events.jsonl (name, type, source, answer); the question section is the only part of a packet that is parsed.
"""
import argparse
import json
import os
import pwd
import signal
import socket
import struct
import threading
import time

EVENTS_NAME = "dns_events.jsonl"
SUMMARY_NAME = "dns_summary.json"
MAX_EVENTS = 20000
TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 255: "ANY"}


def parse_question(pkt: bytes) -> dict | None:
    """The first question of a standard query, or None for anything that is not one. Compression pointers do not occur in a
    question; a packet that has one (or runs out of bytes) is not answered."""
    if len(pkt) < 17:
        return None
    ident, flags, qd = struct.unpack("!HHH", pkt[:6])
    if flags & 0x8000 or (flags >> 11) & 0xF != 0 or qd < 1:       # a response, or not opcode QUERY, or no question
        return None
    pos, labels, name_len = 12, [], 0
    while True:
        if pos >= len(pkt):
            return None
        n = pkt[pos]
        if n == 0:
            pos += 1
            break
        if n & 0xC0 or pos + 1 + n > len(pkt):
            return None
        labels.append(pkt[pos + 1:pos + 1 + n].decode("ascii", "replace"))
        name_len += n + 1
        if name_len > 255:
            return None
        pos += 1 + n
    if pos + 4 > len(pkt):
        return None
    qtype, qclass = struct.unpack("!HH", pkt[pos:pos + 4])
    return {"id": ident, "flags": flags, "name": ".".join(labels).lower(), "qtype": qtype, "qclass": qclass,
            "question": pkt[12:pos + 4]}


def build_response(q: dict, answer_ip: str, overrides: dict | None = None) -> tuple[bytes, str]:
    """(packet, human-readable answer). The question section is echoed back; every answer points at it (0xC00C)."""
    name, qtype = q["name"], q["qtype"]
    ip = (overrides or {}).get(name, answer_ip)
    rd = 0x0100 & q["flags"]                                        # copy the recursion-desired bit
    answers, shown = b"", "no data"
    if qtype in (1, 255):
        answers = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton(ip)
        shown = ip
    elif qtype == 15:
        host = b"\x04mail" + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".") if l) + b"\x00"
        answers = struct.pack("!HHHIHH", 0xC00C, 15, 1, 60, 2 + len(host), 10) + host
        shown = f"10 mail.{name}"
    elif qtype == 12:
        host = b"\x04host\x07example\x07invalid\x00"
        answers = struct.pack("!HHHIH", 0xC00C, 12, 1, 60, len(host)) + host
        shown = "host.example.invalid"
    flags = 0x8000 | 0x0400 | rd | 0x0080                           # response, authoritative, RD copied, RA
    head = struct.pack("!HHHHHH", q["id"], flags, 1, 1 if answers else 0, 0, 0)
    return head + q["question"] + answers, shown


class LabDns:
    def __init__(self, out_dir: str, answer_ip: str, host: str = "0.0.0.0", port: int = 53, overrides: dict | None = None):
        self.out_dir, self.answer_ip, self.host, self.port, self.overrides = out_dir, answer_ip, host, port, overrides or {}
        self.events_path = os.path.join(out_dir, EVENTS_NAME)
        self.summary_path = os.path.join(out_dir, SUMMARY_NAME)
        self._events = open(self.events_path, "a", buffering=1, encoding="utf-8")
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._written = self._queries = self._malformed = 0
        self._names: dict[str, int] = {}
        self._types: dict[str, int] = {}
        self._udp = self._tcp = None
        self._threads: list[threading.Thread] = []
        self.bound_port = port

    def bind(self) -> None:
        """Bind both sockets (needs root for port 53); serving starts with start()."""
        self._udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._udp.bind((self.host, self.port))
        self._udp.settimeout(0.5)
        self.bound_port = self._udp.getsockname()[1]
        self._tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._tcp.bind((self.host, self.bound_port))
        self._tcp.listen(64)
        self._tcp.settimeout(0.5)

    def start(self) -> None:
        if self._udp is None:
            self.bind()
        for fn in (self._udp_loop, self._tcp_loop, self._summary_loop):
            t = threading.Thread(target=fn, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        self._stop.set()
        for s in (self._udp, self._tcp):
            try:
                if s:
                    s.close()
            except OSError:
                pass
        for t in self._threads:
            t.join(timeout=3)
        self.write_summary()
        self._events.close()

    def _log(self, rec: dict) -> None:
        with self._lock:
            if self._written < MAX_EVENTS:
                self._written += 1
                try:
                    self._events.write(json.dumps(rec, ensure_ascii=True, separators=(",", ":")) + "\n")
                except (OSError, ValueError):
                    pass

    def write_summary(self) -> None:
        with self._lock:
            top = sorted(self._names.items(), key=lambda kv: -kv[1])[:200]
            doc = {"queries": self._queries, "malformed": self._malformed, "distinct_names": len(self._names),
                   "event_lines_capped": self._written >= MAX_EVENTS, "by_type": dict(self._types),
                   "top_names": dict(top), "answer_ip": self.answer_ip, "written": time.time()}
        tmp = self.summary_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=1)
        os.replace(tmp, self.summary_path)

    def _summary_loop(self) -> None:
        while not self._stop.wait(3.0):
            try:
                self.write_summary()
            except OSError:
                pass

    def _answer(self, pkt: bytes, src: str, sport: int, proto: str) -> bytes | None:
        q = parse_question(pkt)
        if q is None:
            with self._lock:
                self._malformed += 1
            return None
        resp, shown = build_response(q, self.answer_ip, self.overrides)
        tname = TYPES.get(q["qtype"], str(q["qtype"]))
        with self._lock:
            self._queries += 1
            self._names[q["name"]] = self._names.get(q["name"], 0) + 1
            if len(self._names) > 5000:                                # a tunnel's endless labels must not grow memory
                self._names.pop(next(iter(self._names)))
            self._types[tname] = self._types.get(tname, 0) + 1
        self._log({"t": round(time.time(), 3), "proto": proto, "src": src, "sport": sport, "qname": q["name"][:255],
                   "qtype": tname, "answer": shown})
        return resp

    def _udp_loop(self) -> None:
        while not self._stop.is_set():
            try:
                pkt, addr = self._udp.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                resp = self._answer(pkt, addr[0], addr[1], "udp")
                if resp:
                    self._udp.sendto(resp, addr)
            except Exception:
                continue

    def _tcp_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = self._tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._tcp_conn, args=(conn, addr), daemon=True).start()

    def _tcp_conn(self, conn: socket.socket, addr) -> None:
        try:
            conn.settimeout(3.0)
            for _ in range(16):                                         # a few queries per connection, then done
                head = self._recv_exact(conn, 2)
                if not head:
                    break
                n = struct.unpack("!H", head)[0]
                if n < 12 or n > 4096:
                    break
                pkt = self._recv_exact(conn, n)
                if not pkt:
                    break
                resp = self._answer(pkt, addr[0], addr[1], "tcp")
                if resp:
                    conn.sendall(struct.pack("!H", len(resp)) + resp)
        except (OSError, struct.error):
            pass
        finally:
            conn.close()

    @staticmethod
    def _recv_exact(conn: socket.socket, n: int) -> bytes | None:
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return None
            buf += chunk
        return buf


def drop_privileges(user: str) -> None:
    pw = pwd.getpwnam(user)
    os.setgroups([])
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)


def main() -> None:
    ap = argparse.ArgumentParser(description="Tier 2 peer: DNS responder (run inside the peer VM)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--answer-ip", required=True, help="the address every name resolves to (the peer's own)")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--static", action="append", default=[], help="name=ip override (repeatable)")
    ap.add_argument("--user", default=None, help="drop to this user after binding (when started as root)")
    a = ap.parse_args()
    over = dict(s.split("=", 1) for s in a.static if "=" in s)
    dns = LabDns(a.out, a.answer_ip, a.bind, a.port, {k.lower(): v for k, v in over.items()})
    dns.bind()
    if a.user and os.geteuid() == 0:
        pw = pwd.getpwnam(a.user)
        os.chown(dns.events_path, pw.pw_uid, pw.pw_gid)      # opened as root; the summary is written after the drop
        drop_privileges(a.user)
    dns.start()
    done = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: done.set())
    print(f"lab_dns answering {a.answer_ip} on {a.bind}:{dns.bound_port}", flush=True)
    done.wait()
    dns.stop()


if __name__ == "__main__":
    main()
