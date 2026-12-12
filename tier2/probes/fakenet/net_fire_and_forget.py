"""Fakenet probe (benign): sends a message and closes at once, never reading what comes back. Expect: the peer RECEIVED data, but
there is NO round trip -- the reply went unread (the connection is reset). This is the control for 'any chatty client trips it'."""
import socket, time

for i in range(3):
    s = socket.create_connection(("203.0.113.52", 9002), timeout=5)
    s.sendall(b"fire-and-forget " + str(i).encode())
    time.sleep(0.4)             # the peer's reply is now sitting unread in our receive buffer
    s.close()
    print(f"LEDGER {{\"op\": \"fire_and_forget\", \"seq\": {i}}}", flush=True)
