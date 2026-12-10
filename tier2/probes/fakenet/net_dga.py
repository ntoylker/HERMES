"""Fakenet probe (benign): a domain-generation shape. Resolves thirty made-up names. Expect: the peer's DNS saw them all (the
names resolve -- nothing is ever NXDOMAIN), and the count looks like a generated-domain beacon."""
import hashlib, socket

for i in range(30):
    name = hashlib.md5(f"seed{i}".encode()).hexdigest()[:12] + ".example"
    try:
        socket.gethostbyname(name)
    except OSError:
        pass
print("LEDGER resolved 30 names", flush=True)
