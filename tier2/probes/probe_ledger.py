"""Capture-fidelity probe (benign). Performs a fixed list of actions and keeps its OWN ledger of them on stdout
("LEDGER {json}" lines), so tier2/selfaudit.py can compare what the program says it did against what Tracee
recorded -- ground truth that does not come from Tracee, the rule layer or the decoy code.

Actions are inert: files in its own cwd, reads of fake decoys, a connect to a non-routable TEST-NET address
(RFC 5737) inside a sealed network, harmless children, one chmod on its own scratch file."""
import json, os, socket, stat, subprocess, sys

home = os.path.expanduser("~")
ledger = []


def note(op, target, **kw):
    entry = {"op": op, "target": target, **kw}
    ledger.append(entry)
    print("LEDGER " + json.dumps(entry), flush=True)


# 1. create + write 5 files in cwd
for i in range(5):
    p = f"ledger_new_{i}.txt"
    with open(p, "w") as f:
        f.write(f"ledger file {i}\n" * 20)
    note("create_write", os.path.abspath(p))

# 2. read three files (one fake credential decoy if present, two ordinary)
for p in (os.path.join(home, ".aws", "credentials"), "/etc/passwd", os.path.join(home, ".bash_history")):
    try:
        with open(p, "rb") as f:
            f.read(64)
        note("read", p)
    except OSError as e:
        note("read_failed", p, errno=e.errno)

# 3. rename two files, unlink three
os.rename("ledger_new_0.txt", "ledger_renamed_0.txt"); note("rename", os.path.abspath("ledger_renamed_0.txt"))
os.rename("ledger_new_1.txt", "ledger_renamed_1.txt"); note("rename", os.path.abspath("ledger_renamed_1.txt"))
for i in (2, 3, 4):
    os.unlink(f"ledger_new_{i}.txt"); note("unlink", os.path.abspath(f"ledger_new_{i}.txt"))

# 4. setuid bit on our own scratch file
os.chmod("ledger_renamed_0.txt", 0o4755); note("chmod", os.path.abspath("ledger_renamed_0.txt"), mode="4755")

# 5. children
# The last one is a shell spawn: the known-bad control for the base rule process.shell_spawn. `real` is what the guest
# itself resolves the path to (/bin/sh -> /usr/bin/dash); Tracee reports the resolved path, so the audit compares on it.
for argv in (["/bin/true"], ["/bin/true"], ["/bin/echo", "ledger-child"], ["/usr/bin/id"],
             ["/bin/sh", "-c", "echo ledger-shell"]):
    subprocess.run(argv, stdout=subprocess.DEVNULL)
    note("exec", argv[0], argv=argv, real=os.path.realpath(argv[0]))

# 6. network attempts: loopback (nothing listens) and a non-routable address (sealed network, no route)
for host, port in (("127.0.0.1", 9), ("203.0.113.9", 4444)):
    s = socket.socket(); s.settimeout(2)
    try:
        s.connect((host, port)); res = "connected"
    except OSError as e:
        res = f"errno{e.errno}"
    finally:
        s.close()
    note("connect", f"{host}:{port}", result=res)

print("LEDGER_DONE", len(ledger), flush=True)
