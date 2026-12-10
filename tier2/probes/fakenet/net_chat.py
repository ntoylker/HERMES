"""Fakenet probe (benign): one long connection, several messages, each answered. Expect: a round trip in which the conversation
CONTINUED after the peer's reply (the strongest form of the check)."""
import socket

s = socket.create_connection(("203.0.113.51", 9001), timeout=5)
for i in range(3):
    s.sendall(f"hello-{i}".encode())
    print(f"LEDGER reply-{i}={s.recv(64)!r}", flush=True)
s.close()
