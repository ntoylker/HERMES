"""Fakenet probe (benign): a C2-shaped beacon. Three short connections to an address nobody owns (RFC 5737 TEST-NET-3, so it can
only be answered by the lab peer): each sends one JSON message and READS the reply before closing. Expect from a fakenet run:
the peer received the messages and reports the exchange as WEAK evidence of a round trip (the client read the reply and closed), which the
check does not count: a client can read a generic reply and reject it, so only a conversation (see net_chat) is a round trip."""
import json, socket, time

for i in range(3):
    s = socket.create_connection(("203.0.113.50", 4444), timeout=5)
    s.sendall(json.dumps({"id": "probe-1", "seq": i, "host": socket.gethostname()}).encode())
    reply = s.recv(256)
    print(f"LEDGER {json.dumps({'op': 'beacon', 'seq': i, 'reply': reply.decode(errors='replace')})}", flush=True)
    s.close()
    time.sleep(1)
