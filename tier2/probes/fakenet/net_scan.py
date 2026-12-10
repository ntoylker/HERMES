"""Fakenet probe (benign): the scanning shape. A connect scan of a handful of addresses and ports, and a ping sweep. Expect: the
peer's capture shows many distinct destinations (peer.scan_shape)."""
import socket as _s, sys as _sys
if _s.gethostname() != "hermes-tier2-guest":          # lab-only probe: it reads or contacts things, so it never runs anywhere else
    _sys.exit("lab-only probe: refusing to run outside the Tier 2 sample VM")
import socket, subprocess

n = 0
# RFC 5737 documentation ranges only: nothing real can own these, so the probe is harmless even if it ran elsewhere
for host in [f"198.51.100.{i}" for i in range(1, 9)] + [f"203.0.113.{i}" for i in range(50, 53)]:
    for port in (22, 80):
        s = socket.socket()
        s.settimeout(1.0)
        try:
            s.connect((host, port))
            n += 1
        except OSError:
            pass
        finally:
            s.close()
for i in range(20, 32):
    subprocess.run(["ping", "-c", "1", "-W", "1", f"192.0.2.{i}"], capture_output=True)
print(f"LEDGER connected {n}", flush=True)
