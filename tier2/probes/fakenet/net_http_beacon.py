"""Fakenet probe (benign): an HTTP beacon to a NAME (the peer's DNS resolves it) -- GET then POST. Expect: DNS queries, the exchange with the
emulated HTTP service reported as weak evidence of a round trip (not counted: one request, one generic page, then closed), the POST body stored there."""
import urllib.request

for method, data in (("GET", None), ("POST", b'{"status":"alive","probe":true}')):
    req = urllib.request.Request("http://c2.lab-probe.example/gate.php", data=data, method=method)
    with urllib.request.urlopen(req, timeout=8) as r:
        print(f"LEDGER {method} -> {r.status} {len(r.read())} bytes", flush=True)
