#!/usr/bin/env python3
"""Tier 2 self-audit: does the lab do what the docs say, checked against ground truth that does NOT come from
Tracee, the rule layer or the decoy code?  Host-side; drives the real VM (3-5 minutes).

  1. REVERT   plant markers in the guest (home, /var/tmp, /etc), power-cycle via the orchestrator's own
              reset/boot, and require: markers gone, boot_id changed (a genuine cold boot, not a resumed VM).
  2. EGRESS   guest -> internet must fail; guest -> host bridge IP: probe every TCP port the host actually listens
              on plus its DNS (udp/53). None may be reachable once tier2/host-isolation.nft is applied.
  3. FIDELITY run tier2/probes/probe_ledger.py through the normal orchestrator. The probe prints its own ledger of
              what it did; every ledger entry is looked up in Tracee's events.jsonl. Reports recall per operation
              and lists every miss -- a miss is a capture blind spot the rule layer silently inherits.

Exit code 0 only if every check passes. Prints raw numbers, not adjectives.
"""
import argparse, json, re, shlex, subprocess, sys, time, uuid
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tier2 import orchestrator as orch

HERE = orch.REPO_ROOT
MARK = f"HERMES_AUDIT_{uuid.uuid4().hex[:8]}"
results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok)))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"  -- {detail}" if detail else ""))
    return ok


def revert_and_egress(g):
    print("\n== 1. REVERT / COLD-BOOT ==")
    g.reset(); g.boot()
    boot1 = g.ssh("cat /proc/sys/kernel/random/boot_id", timeout=20).stdout.decode().strip()
    g.ssh(f"echo {MARK} > ~/AUDIT_MARKER; sudo sh -c 'echo {MARK} > /etc/AUDIT_MARKER; echo {MARK} > /var/tmp/AUDIT_MARKER; "
          f"mkdir -p /opt/AUDIT_DIR; echo {MARK} > /opt/AUDIT_DIR/f'; sync", timeout=30)
    present = g.ssh("ls ~/AUDIT_MARKER /etc/AUDIT_MARKER /var/tmp/AUDIT_MARKER /opt/AUDIT_DIR/f 2>&1 | grep -c AUDIT",
                    timeout=20, check=False).stdout.decode().strip()
    check("control: markers exist before revert", present == "4", f"{present}/4 present")
    g.reset(); g.boot()
    boot2 = g.ssh("cat /proc/sys/kernel/random/boot_id", timeout=20).stdout.decode().strip()
    gone = g.ssh("ls ~/AUDIT_MARKER /etc/AUDIT_MARKER /var/tmp/AUDIT_MARKER /opt/AUDIT_DIR 2>&1 | grep -c 'No such file'",
                 timeout=20, check=False).stdout.decode().strip()
    check("snapshot revert removed every marker", gone == "4", f"{gone}/4 absent")
    check("guest cold-booted (boot_id changed)", boot1 != boot2, f"{boot1[:8]} -> {boot2[:8]}")

    print("\n== 2. EGRESS / HOST EXPOSURE ==")
    try:
        out = g.verify_no_egress()
        check("guest cannot reach 8.8.8.8:53", True, out)
    except orch.HostError as e:
        check("guest cannot reach 8.8.8.8:53", False, str(e))
    for ip, port in (("1.1.1.1", 443), ("93.184.216.34", 80)):
        probe = (f"import socket\ntry:\n socket.create_connection(('{ip}',{port}),timeout=3);print('EGRESS')\n"
                 f"except OSError as e:\n print('sealed',e.errno)")
        o = g.ssh(f"python3 -c {shlex.quote(probe)}", timeout=20).stdout.decode().strip()
        check(f"guest cannot reach {ip}:{port}", o.startswith("sealed"), o)
    # With the host's DNS closed (tier2/host-isolation.nft) a lookup no longer fails fast: the resolver retries until it gives up.
    dns = g.ssh("timeout 12 getent hosts example.com || echo NXDOMAIN", timeout=40, check=False).stdout.decode().strip()
    check("guest cannot resolve public names", "NXDOMAIN" in dns or not re.search(r"\d+\.\d+\.\d+\.\d+", dns), dns[:80])
    # Host side: what listens, and which of it the guest can actually reach through the bridge IP.
    gw = "192.168.100.1"
    ss = subprocess.run(["ss", "-ltnH"], capture_output=True, text=True).stdout
    ports = sorted({int(m.group(1)) for ln in ss.splitlines()
                    if (m := re.search(r"(?:\*|0\.0\.0\.0|192\.168\.100\.1|\[::\]):(\d+)\s", ln))})
    probe = ("import socket,sys\nfor p in map(int,sys.argv[1:]):\n s=socket.socket();s.settimeout(2)\n"
             " try:\n  s.connect(('%s',p));print(p,'OPEN')\n except OSError as e:\n  print(p,'closed',e.errno)\n s.close()" % gw)
    o = g.ssh("python3 -c %s %s" % (shlex.quote(probe), " ".join(map(str, ports)) or "22"), timeout=60).stdout.decode()
    reachable = [int(l.split()[0]) for l in o.splitlines() if "OPEN" in l]
    print(f"      host listens (wildcard/bridge) on: {ports}")
    print(f"      guest can reach on {gw}: {reachable}")
    check("no host TCP service is reachable from the guest", not reachable,
          f"reachable={reachable}  (tier2/host-isolation.nft drops guest-initiated traffic to the host)")
    dns_probe = ("import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3)\n"
                 "s.sendto(b'\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01',('%s',53))\n"
                 "try:\n s.recvfrom(512);print('ANSWERED')\nexcept OSError:\n print('silent')" % gw)
    udp = g.ssh("python3 -c %s" % shlex.quote(dns_probe), timeout=20, check=False).stdout.decode().strip()
    check("the host's DNS (udp/53 on the bridge address) does not answer the guest", udp == "silent", udp)
    g.reset()


def _flat(ev):
    return " ".join(f"{a.get('name')}={json.dumps(a.get('value'), sort_keys=True)}" for a in ev.get("args") or [])


def fidelity():
    print("\n== 3. CAPTURE FIDELITY (self-reported ledger vs Tracee) ==")
    r = subprocess.run([sys.executable, "-m", "tier2.orchestrator", str(orch.PROBES_DIR),
                        "--only", "probe_ledger.py", "--timeout", "60", "--category", "unclassified"],
                       capture_output=True, text=True, cwd=HERE)
    print(r.stdout[-1500:])
    manifest = [json.loads(l) for l in (orch.RUNS_DIR / "probes" / orch.TIER2_MANIFEST_NAME).read_text().splitlines() if l.strip()]
    recs = [m for m in manifest if m.get("filename") == "probe_ledger.py"]
    ev_dir = Path(recs[-1]["evidence_dir"]) if recs else None
    if ev_dir is None or not (ev_dir / "events.jsonl").exists():
        check("ledger probe produced evidence", False, f"outcome={recs[-1].get('outcome') if recs else 'no manifest record'}")
        return
    ledger = [json.loads(l[7:]) for l in (ev_dir / "target.stdout").read_text(errors="replace").splitlines() if l.startswith("LEDGER {")]
    events = []
    for line in (ev_dir / "events.jsonl").read_text(errors="replace").splitlines():
        try:
            events.append(json.loads(line))
        except ValueError:
            pass
    check("probe ran to completion and printed its ledger", len(ledger) >= 21, f"{len(ledger)} ledger entries, {len(events)} events")
    flat = [(e.get("eventName"), _flat(e)) for e in events]

    def seen(names, needle, minimum=1):
        n = sum(1 for en, f in flat if en in names and needle in f)
        return n >= minimum, n

    FILE_OPEN = {"openat", "security_file_open"}
    stats = {}
    for ent in ledger:
        op, t = ent["op"], ent["target"]
        if op == "create_write":
            ok, n = seen(FILE_OPEN | {"vfs_write", "security_inode_rename"}, t)
        elif op == "read":
            ok, n = seen(FILE_OPEN, t)
        elif op == "read_failed":
            continue
        elif op == "rename":
            ok, n = seen({"rename", "renameat", "renameat2", "security_inode_rename"}, t)
        elif op == "unlink":
            ok, n = seen({"unlink", "unlinkat", "security_inode_unlink"}, t)
        elif op == "chmod":
            ok, n = seen({"chmod", "fchmodat", "fchmod"}, t)
            if not ok:
                ok, n = seen({"chmod", "fchmodat", "fchmod"}, "2541")  # mode 04755 as decimal, fd-based variants
        elif op == "exec":
            base = Path(ent.get("real") or t).name          # Tracee reports the resolved path (/bin/sh -> dash)
            need = sum(1 for e in ledger if e["op"] == "exec" and Path(e.get("real") or e["target"]).name == base)
            n = sum(1 for en, f in flat if en == "sched_process_exec" and f"/{base}\"" in f)
            extra = ent.get("argv", [])[1:]                  # distinguishing argv, so another exec of the same binary can't satisfy it
            ok = n >= need and all(any(en in {"execve", "sched_process_exec"} and x in f for en, f in flat) for x in extra)
        elif op == "connect":
            host, port = t.rsplit(":", 1)
            ok, n = seen({"connect", "security_socket_connect", "net_tcp_connect"}, host)
            if ok:
                ok = any(en in {"connect", "security_socket_connect", "net_tcp_connect"} and host in f and port in f for en, f in flat)
        else:
            continue
        s = stats.setdefault(op, [0, 0, []])
        s[1] += 1
        s[0] += ok
        if not ok:
            s[2].append(t)
    total_ok = sum(v[0] for v in stats.values()); total = sum(v[1] for v in stats.values())
    for op, (ok, tot, miss) in sorted(stats.items()):
        print(f"      {op:13} {ok}/{tot}" + (f"   MISSED: {miss}" if miss else ""))
    check("every self-reported action appears in Tracee's capture", total_ok == total, f"{total_ok}/{total}")
    sig = set(json.loads((ev_dir / "behavior_report.json").read_text()).get("signals", []))
    expect = {"process.shell_spawn", "process.child_exec", "network.connect_attempt", "evasion.setuid_chmod",
              "file.sensitive_access.credential_store_file"}
    check("rule layer fires on the known actions (known-bad control)", expect <= sig, f"missing={sorted(expect - sig)}")
    oc = json.loads((ev_dir / "oracle_report.json").read_text()) if (ev_dir / "oracle_report.json").exists() else {}
    obs = [f"{c['category']}.{c['id']}" for c in oc.get("checks", []) if c["status"] == "OBSERVED"]
    print(f"      oracles that fired on this known action list (unclassified arms everything): {obs}")
    print(f"      evidence: {ev_dir}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-cycle", action="store_true"); ap.add_argument("--skip-fidelity", action="store_true")
    a = ap.parse_args()
    ns = argparse.Namespace(lab_dir=orch.DEFAULT_LAB_DIR, domain=orch.DEFAULT_DOMAIN, snapshot=orch.DEFAULT_SNAPSHOT,
                            network=orch.DEFAULT_NETWORK)
    print("preflight:", orch._preflight(ns))
    g = orch.Guest(ns)
    try:
        if not a.skip_cycle:
            revert_and_egress(g)
        if not a.skip_fidelity:
            fidelity()
    finally:
        try:
            g.reset()
        except Exception as e:
            print("cleanup error:", e)
    bad = [n for n, ok in results if not ok]
    print(f"\n{len(results) - len(bad)}/{len(results)} checks passed" + (f"  FAILED: {bad}" if bad else ""))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
