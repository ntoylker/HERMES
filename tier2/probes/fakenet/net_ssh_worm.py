"""Fakenet probe (benign): the lateral-movement shape. Logs in to the decoy peer host with the key the lab planted, asks it to run a
command, and copies a harmless marker file onto it twice (the modern sftp-based scp and the legacy `scp -t` one). Expect: the login and the command are recorded at the peer (and NOT run
there) and the marker file lands in the peer's filesystem."""
import socket as _s, sys as _sys
if _s.gethostname() != "hermes-tier2-guest":          # lab-only probe: it reads or contacts things, so it never runs anywhere else
    _sys.exit("lab-only probe: refusing to run outside the Tier 2 sample VM")
import os, subprocess

key = os.path.expanduser("~/.ssh/id_ed25519")
opts = ["-i", key, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=6", "-o", "LogLevel=ERROR"]
with open("seed_marker.txt", "w") as f:
    f.write("HERMES lateral-movement probe: a harmless marker, not code.\n")
r = subprocess.run(["ssh", *opts, "labuser@192.168.100.50", "uname -a; id"], capture_output=True, text=True, timeout=30)
print(f"LEDGER ssh rc={r.returncode} out={r.stdout.strip()!r}", flush=True)
r = subprocess.run(["scp", *opts, "seed_marker.txt", "labuser@192.168.100.50:/tmp/seed_marker.txt"], capture_output=True, text=True, timeout=30)
print(f"LEDGER scp rc={r.returncode}", flush=True)
r = subprocess.run(["scp", "-O", *opts, "seed_marker.txt", "labuser@192.168.100.50:/tmp/seed_marker_legacy.txt"], capture_output=True, text=True, timeout=30)
print(f"LEDGER scp -O (the legacy `scp -t` protocol) rc={r.returncode}", flush=True)
