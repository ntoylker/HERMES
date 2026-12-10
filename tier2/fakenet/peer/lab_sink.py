#!/usr/bin/env python3
"""Tier 2 fakenet: the catch-all listener of the PEER VM (stdlib only; runs inside the peer as an unprivileged user).

The sample VM's default route points at the peer, and the peer's firewall redirects every TCP/UDP port that has no real
service of its own to this listener. So a sample that connects to 182.16.98.89:4444 reaches this program, which

  * records what arrived: who, which destination the sample thought it was talking to (SO_ORIGINAL_DST), how many bytes,
    the first bytes, a sha256 of everything, and the bytes themselves up to a cap (the host searches them for the
    decoy canary tokens afterwards -- this program never learns the tokens);
  * answers just enough for a client to carry on: an HTTP request gets a small 200 page, anything else a short "OK",
    a TLS hello is recorded (SNI) and closed. It never replies with anything shaped like a specific protocol it does not
    speak, so a custom-protocol implant stays honest (connect + send seen, no manufactured handshake);
  * notes what the client did after our reply: sent more (the conversation continued), closed cleanly (FIN: it consumed
    our bytes) or reset (RST: it closed with our reply unread). That is the evidence behind `peer.roundtrip`.

It executes nothing it receives and writes only inside --out. One JSON line per connection goes to sink_events.jsonl;
sink_summary.json (rewritten every few seconds and at exit) holds the totals, so a flood is counted even after the
per-connection lines hit their cap.

A first line `HERMES-PROBE <challenge>` is answered with `HERMES-PEER <hmac(secret, challenge)>`: the orchestrator's
per-run proof that the answer came from this peer and not from anything real. Probes are logged as kind="probe" and are
not the sample's traffic.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import signal
import socket
import struct
import sys
import threading
import time

SO_ORIGINAL_DST = 80
EVENTS_NAME = "sink_events.jsonl"
SUMMARY_NAME = "sink_summary.json"
PROBE_PREFIX = b"HERMES-PROBE "

FIRST_WAIT_S = 2.0           # a client that sends nothing for this long is recorded as silent and closed
IDLE_S = 3.0                 # after the first bytes: no more bytes for this long ends the conversation
CONN_MAX_S = 60.0            # hard cap on one connection's lifetime
CONN_MAX_BYTES = 4 << 20     # bytes read from one connection before it is cut
STORE_PER_CONN = 1 << 20     # payload bytes kept per connection (data_b64)
STORE_TOTAL = 32 << 20       # payload bytes kept for the whole run
MAX_EVENTS = 20000           # per-connection lines written; the summary keeps counting after that
MAX_CONCURRENT = 200
MAX_REPLIES = 8              # replies sent on one raw connection (a "command" loop must not run away)
HEAD_CAP = 64 << 10
FIN_WAIT_S = 2.0             # after our reply and half-close: how long to wait for the client's FIN/RST

HTTP_RX = re.compile(rb"^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|TRACE|CONNECT) [^\r\n ]{1,2048} HTTP/1\.[01]\r\n")
HTTP_BODY = b"<html><head><title>OK</title></head><body>OK</body></html>\n"
HTTP_REPLY = (b"HTTP/1.1 200 OK\r\nServer: lab-peer\r\nContent-Type: text/html\r\nConnection: close\r\n"
              b"Content-Length: " + str(len(HTTP_BODY)).encode() + b"\r\n\r\n" + HTTP_BODY)
RAW_REPLY = b"OK\n"


def sniff(first: bytes) -> str:
    """What the first bytes of a connection look like: probe, http, tls, ssh or raw."""
    if first.startswith(PROBE_PREFIX):
        return "probe"
    if HTTP_RX.match(first):
        return "http"
    if len(first) >= 3 and first[0] == 0x16 and first[1] == 0x03 and first[2] <= 0x04:
        return "tls"
    if first.startswith(b"SSH-"):
        return "ssh"
    return "raw"


def parse_http_head(buf: bytes) -> dict | None:
    """Request line and a few headers of an HTTP request, or None until the header block is complete."""
    end = buf.find(b"\r\n\r\n")
    if end < 0:
        return None
    lines = buf[:end].split(b"\r\n")
    parts = lines[0].split(b" ")
    info = {"method": parts[0].decode("latin-1", "replace")[:16], "path": b" ".join(parts[1:-1]).decode("latin-1", "replace")[:300],
            "header_len": end + 4, "content_length": 0, "chunked": False, "host": None, "user_agent": None}
    for ln in lines[1:60]:
        k, _, v = ln.partition(b":")
        k, v = k.strip().lower(), v.strip()
        if k == b"content-length" and v.isdigit():
            info["content_length"] = min(int(v), 1 << 30)
        elif k == b"transfer-encoding" and b"chunked" in v.lower():
            info["chunked"] = True
        elif k == b"host":
            info["host"] = v.decode("latin-1", "replace")[:200]
        elif k == b"user-agent":
            info["user_agent"] = v.decode("latin-1", "replace")[:200]
    return info


def tls_sni(hello: bytes) -> str | None:
    """Server name from a TLS ClientHello, or None. Bounds-checked everywhere: the bytes are the sample's."""
    try:
        if len(hello) < 48 or hello[0] != 0x16 or hello[5] != 0x01:
            return None
        pos = 5 + 4 + 2 + 32                       # record header, handshake header, version, random
        pos += 1 + hello[pos]                       # session id
        pos += 2 + struct.unpack("!H", hello[pos:pos + 2])[0]   # cipher suites
        pos += 1 + hello[pos]                       # compression methods
        end = pos + 2 + struct.unpack("!H", hello[pos:pos + 2])[0]
        pos += 2
        while pos + 4 <= min(end, len(hello)):
            etype, elen = struct.unpack("!HH", hello[pos:pos + 4])
            pos += 4
            if etype == 0 and elen >= 5:           # server_name: list length(2), name type(1), name length(2), name
                nlen = struct.unpack("!H", hello[pos + 3:pos + 5])[0]
                return hello[pos + 5:pos + 5 + nlen].decode("ascii", "replace")[:253]
            pos += elen
    except (IndexError, struct.error):
        return None
    return None


def original_dst(conn: socket.socket) -> tuple[str, int, str]:
    """(ip, port, how): where the sample was really connecting. The peer's firewall REDIRECTs the connection here, so the
    local address is the peer's own; the kernel remembers the original (SO_ORIGINAL_DST). Without a redirect (a connection
    straight to the listener's port) the local address is the destination."""
    try:
        raw = conn.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        return socket.inet_ntoa(raw[4:8]), struct.unpack("!H", raw[2:4])[0], "SO_ORIGINAL_DST"
    except OSError:
        name = conn.getsockname()
        return name[0], name[1], "getsockname"


class LabSink:
    def __init__(self, out_dir: str, secret: bytes, host: str = "0.0.0.0", port: int = 9999, udp: bool = True):
        self.out_dir, self.secret, self.host, self.port, self.udp = out_dir, secret, host, port, udp
        self.events_path = os.path.join(out_dir, EVENTS_NAME)
        self.summary_path = os.path.join(out_dir, SUMMARY_NAME)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._sem = threading.BoundedSemaphore(MAX_CONCURRENT)
        self._events = open(self.events_path, "a", buffering=1, encoding="utf-8")
        self._n = 0                      # connections seen
        self._written = 0                # event lines written
        self._stored = 0                 # payload bytes kept
        self._dropped = 0                # refused for the concurrency cap
        self._by_dst: dict[str, dict] = {}
        self._probes = 0
        self._udp_total = 0
        self._tcp_sock: socket.socket | None = None
        self._udp_sock: socket.socket | None = None
        self._threads: list[threading.Thread] = []
        self.bound_port = port

    # ---- plumbing -----------------------------------------------------------------------------------------
    def start(self) -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self.host, self.port))
        s.listen(512)
        s.settimeout(0.5)
        self._tcp_sock = s
        self.bound_port = s.getsockname()[1]
        self._spawn(self._accept_loop)
        if self.udp:
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            u.bind((self.host, self.bound_port))
            u.settimeout(0.5)
            self._udp_sock = u
            self._spawn(self._udp_loop)
        self._spawn(self._summary_loop)

    def _spawn(self, fn, *args) -> None:
        t = threading.Thread(target=fn, args=args, daemon=True)
        t.start()
        self._threads.append(t)

    def stop(self) -> None:
        self._stop.set()
        for sock in (self._tcp_sock, self._udp_sock):
            try:
                if sock:
                    sock.close()
            except OSError:
                pass
        for t in self._threads:
            t.join(timeout=3)
        self.write_summary()
        self._events.close()

    def _emit(self, rec: dict) -> None:
        with self._lock:
            if self._written < MAX_EVENTS:
                self._written += 1
                try:
                    self._events.write(json.dumps(rec, ensure_ascii=True, separators=(",", ":")) + "\n")
                except (OSError, ValueError):       # closed at shutdown while a connection was still finishing
                    pass

    def _store(self, data: bytes) -> bytes:
        """The part of `data` we may keep: within the per-connection and the whole-run budgets."""
        with self._lock:
            room = max(0, min(STORE_PER_CONN, STORE_TOTAL - self._stored))
            keep = data[:room]
            self._stored += len(keep)
        return keep

    def _count(self, dst: str, dport: int, proto: str, nbytes: int) -> None:
        with self._lock:
            d = self._by_dst.setdefault(f"{proto}:{dst}:{dport}", {"connections": 0, "bytes_in": 0})
            d["connections"] += 1
            d["bytes_in"] += nbytes

    def write_summary(self) -> None:
        with self._lock:
            top = sorted(self._by_dst.items(), key=lambda kv: -kv[1]["connections"])[:300]
            doc = {"connections": self._n, "probes": self._probes, "udp_datagrams": self._udp_total,
                   "event_lines": self._written, "event_lines_capped": self._written >= MAX_EVENTS,
                   "payload_bytes_kept": self._stored, "refused_over_limit": self._dropped,
                   "by_destination": {k: v for k, v in top}, "destinations_seen": len(self._by_dst), "written": time.time()}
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

    # ---- TCP ----------------------------------------------------------------------------------------------
    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = self._tcp_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            if not self._sem.acquire(blocking=False):
                with self._lock:
                    self._dropped += 1
                conn.close()
                continue
            self._spawn_conn(conn, addr)

    def _spawn_conn(self, conn, addr) -> None:
        def run():
            try:
                self._handle(conn, addr)
            except Exception as exc:                # one hostile connection must never take the listener down
                self._emit({"kind": "tcp", "error": f"{type(exc).__name__}: {exc}"[:200], "src": addr[0], "sport": addr[1],
                            "t": time.time()})
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
                self._sem.release()
        threading.Thread(target=run, daemon=True).start()

    def _read_more(self, conn: socket.socket, timeout: float) -> tuple[bytes, str | None]:
        """(data, end): end is None while the client is still there, else why it is gone."""
        conn.settimeout(timeout)
        try:
            chunk = conn.recv(65536)
        except socket.timeout:
            return b"", "idle_timeout"
        except ConnectionResetError:
            return b"", "rst"
        except OSError:
            return b"", "error"
        return (chunk, None) if chunk else (b"", "fin")

    def _client_end(self, conn: socket.socket, end: str) -> str:
        """The client's FIN may be read before the RST that answers a reply it never read has arrived: give that RST a
        moment, then ask the socket whether one came (SO_ERROR is ECONNRESET)."""
        if end != "fin":
            return end
        time.sleep(0.25)
        try:
            if conn.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 104:   # ECONNRESET
                return "rst"
        except OSError:
            pass
        return "fin"

    def _await_client_close(self, conn: socket.socket, st: dict) -> None:
        """We replied: half-close and wait for the client. One that read the reply and closed sends FIN; one that closed
        with our bytes unread sends RST; one that just sits there says nothing. Bytes it still sends are kept."""
        try:
            conn.shutdown(socket.SHUT_WR)
        except OSError:
            pass                                     # already reset by the client: the read below reports the RST
        deadline = time.monotonic() + FIN_WAIT_S
        while time.monotonic() < deadline:
            data, end = self._read_more(conn, max(0.1, deadline - time.monotonic()))
            if data:
                st["after"] += data
                st["sent_after_reply"] = True
                continue
            st["client_end"] = "timeout" if end == "idle_timeout" else self._client_end(conn, end)
            return
        st["client_end"] = "timeout"

    def _handle(self, conn: socket.socket, addr) -> None:
        t0 = time.time()
        dst, dport, how = original_dst(conn)
        with self._lock:
            self._n += 1
            cid = self._n
        rec = {"kind": "tcp", "id": cid, "t": round(t0, 3), "src": addr[0], "sport": addr[1], "dst": dst, "dport": dport,
               "dst_via": how}
        data, end = self._read_more(conn, FIRST_WAIT_S)
        proto = sniff(data) if data else "empty"
        rec["protocol"] = proto
        st = {"buf": bytearray(data), "total": len(data), "digest": hashlib.sha256(data), "replies": 0, "bytes_out": 0,
              "reply_failed": False, "sent_after_reply": False, "client_end": None, "after": bytearray(), "close": end}

        def take(more: bytes) -> None:
            st["buf"] += more
            st["total"] += len(more)
            st["digest"].update(more)

        def reply(payload: bytes) -> bool:
            try:
                conn.sendall(payload)
            except OSError:
                st["reply_failed"] = True
                return False
            st["replies"] += 1
            st["bytes_out"] += len(payload)
            return True

        if proto == "probe":
            line = data.split(b"\n", 1)[0][len(PROBE_PREFIX):].strip()[:128]
            mac = hmac.new(self.secret, line, hashlib.sha256).hexdigest()[:32]
            reply(b"HERMES-PEER " + mac.encode() + b"\n")
            with self._lock:
                self._probes += 1
            rec["kind"] = "probe"
            self._emit(rec)
            return
        if proto == "tls":
            rec["tls_sni"] = tls_sni(bytes(st["buf"]))
            st["close"] = "sink_closed"                 # no handshake is attempted: record, then close
        elif proto == "http":
            head = None
            while head is None and end is None and len(st["buf"]) < HEAD_CAP and st["total"] < CONN_MAX_BYTES:
                head = parse_http_head(bytes(st["buf"]))
                if head is None:
                    more, end = self._read_more(conn, IDLE_S)
                    take(more)
            head = head or parse_http_head(bytes(st["buf"]))
            if head:
                rec["http"] = {k: head[k] for k in ("method", "path", "host", "user_agent", "content_length", "chunked")}
                want = head["header_len"] + head["content_length"]

                def body_done() -> bool:
                    return bytes(st["buf"]).endswith(b"0\r\n\r\n") if head["chunked"] else len(st["buf"]) >= want
                while end is None and not body_done() and st["total"] < CONN_MAX_BYTES and time.time() - t0 < CONN_MAX_S:
                    more, end = self._read_more(conn, IDLE_S)
                    take(more)
                rec["http"]["body_bytes"] = max(0, len(st["buf"]) - head["header_len"])
                if reply(HTTP_REPLY):
                    self._await_client_close(conn, st)
                    st["close"] = "sink_closed"
            else:
                st["close"] = end or "malformed_http"
        elif proto in ("raw", "ssh"):
            while True:
                if data and proto == "raw" and st["replies"] < MAX_REPLIES:
                    reply(RAW_REPLY)
                data, end = self._read_more(conn, IDLE_S)
                if end:
                    st["close"] = end
                    break
                if st["replies"]:
                    st["sent_after_reply"] = True
                take(data)
                if st["total"] >= CONN_MAX_BYTES or time.time() - t0 > CONN_MAX_S:
                    st["close"] = "cap"
                    break
            if st["replies"] and st["close"] in ("idle_timeout", "cap"):
                self._await_client_close(conn, st)
            elif end in ("fin", "rst"):
                st["client_end"] = self._client_end(conn, end)
        if st["after"]:
            take(bytes(st["after"]))
        # what the evidence says about whether our reply was consumed
        if st["reply_failed"] and not st["replies"]:
            read_evidence = "reply_failed"
        elif not st["replies"]:
            read_evidence = "no_reply_sent"
        elif st["sent_after_reply"]:
            read_evidence = "continued_after_reply"
        elif st["client_end"] == "fin":
            read_evidence = "fin_after_reply"
        elif st["client_end"] == "rst":
            read_evidence = "rst_after_reply"
        else:
            read_evidence = "unknown"
        buf = st["buf"]
        keep = self._store(bytes(buf)) if buf else b""
        rec.update(bytes_in=st["total"], bytes_out=st["bytes_out"], replies=st["replies"], close=st["close"],
                   client_end=st["client_end"], read_evidence=read_evidence, duration_ms=int((time.time() - t0) * 1000),
                   sha256=st["digest"].hexdigest() if st["total"] else None, first_hex=bytes(buf[:32]).hex(),
                   data_b64=base64.b64encode(keep).decode() if keep else None, data_truncated=len(keep) < len(buf))
        self._count(dst, dport, "tcp", st["total"])
        self._emit(rec)

    # ---- UDP ----------------------------------------------------------------------------------------------
    def _udp_loop(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self._udp_sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            with self._lock:
                self._udp_total += 1
            keep = self._store(data)
            self._count("*", self.bound_port, "udp", len(data))
            self._emit({"kind": "udp", "t": round(time.time(), 3), "src": addr[0], "sport": addr[1], "bytes_in": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(), "first_hex": data[:32].hex(),
                        "data_b64": base64.b64encode(keep).decode() if keep else None,
                        "note": "destination not recorded for UDP (see peer.pcap)"})


def main() -> None:
    ap = argparse.ArgumentParser(description="Tier 2 peer: catch-all listener (run inside the peer VM)")
    ap.add_argument("--out", required=True, help="directory for sink_events.jsonl / sink_summary.json (must exist)")
    ap.add_argument("--secret-file", required=True, help="file holding the run secret for the HERMES-PROBE answer")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=9999)
    ap.add_argument("--no-udp", action="store_true")
    a = ap.parse_args()
    with open(a.secret_file, "rb") as f:
        secret = f.read().strip()
    sink = LabSink(a.out, secret, a.bind, a.port, udp=not a.no_udp)
    sink.start()
    done = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: done.set())
    print(f"lab_sink listening on {a.bind}:{sink.bound_port}", flush=True)
    done.wait()
    sink.stop()


if __name__ == "__main__":
    main()
