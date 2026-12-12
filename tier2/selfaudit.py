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

  4. FAKENET  (only with --fakenet; ~10 minutes) the same tests for the peer VM and for the pair:
              the peer reverts like the sample VM; neither VM can reach the host; the peer cannot reach a public address; the sample
              VM's probe to an address nobody owns is answered by THIS run's peer; then the benign probes in tier2/probes/fakenet/
              run through the real orchestrator, and each peer-backed check must say OBSERVED for the probe that does the thing and
              NOT_OBSERVED for the controls (a client that never reads the reply, a scan that delivers nothing, an idle program):
              the check that decides whether the fake network can produce a false green.

Exit code 0 only if every check passes. Prints raw numbers, not adjectives.
"""
import argparse, json, re, shlex, subprocess, sys, tempfile, time, uuid
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tier2 import orchestrator as orch
from tier2.fakenet import host as fnhost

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
    host_exposure(g, "guest")
    hostkey_enforced(g, "guest")
    g.reset()


def hostkey_enforced(g, who: str) -> None:
    """The host must refuse a VM whose ssh host key is not the pinned one: a known_hosts that pins a DIFFERENT key for this VM must make
    ssh fail before anything is sent. (A sample with root can answer for another VM's address; the key is what it cannot copy.)"""
    with tempfile.TemporaryDirectory() as tmp:
        key = Path(tmp, "k")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True, capture_output=True)
        pub = key.with_suffix(".pub").read_text().split()
        kh = Path(tmp, "known_hosts")
        kh.write_text(f"{g.domain} {pub[0]} {pub[1]}\n")
        opts = [f"UserKnownHostsFile={kh}" if o.startswith("UserKnownHostsFile=") else o for o in g.ssh_opts]
        p = subprocess.run(["ssh", *opts, f"{orch.GUEST_USER}@{g.ip}", "true"], capture_output=True, text=True, timeout=40)
    check(f"ssh refuses the {who} when its host key is not the pinned one", p.returncode == 255 and "host key verification failed" in p.stderr.lower(),
          f"rc={p.returncode} {p.stderr.strip()[-80:]!r}")
    check(f"the {who} has no virtio channel (no guest-agent port) in its definition after the revert",
          not fnhost.channels_of(orch._virsh, g.domain), str(fnhost.channels_of(orch._virsh, g.domain)))


def host_exposure(g, who: str) -> None:
    """Host side: what listens, and which of it the VM `g` can actually reach through the bridge IP (none may be reachable), plus
    the host's DNS (udp/53), which must stay silent."""
    gw = "192.168.100.1"
    ss = subprocess.run(["ss", "-ltnH"], capture_output=True, text=True).stdout
    ports = sorted({int(m.group(1)) for ln in ss.splitlines()
                    if (m := re.search(r"(?:\*|0\.0\.0\.0|192\.168\.100\.1|\[::\]):(\d+)\s", ln))})
    probe = ("import socket,sys\nfor p in map(int,sys.argv[1:]):\n s=socket.socket();s.settimeout(2)\n"
             " try:\n  s.connect(('%s',p));print(p,'OPEN')\n except OSError as e:\n  print(p,'closed',e.errno)\n s.close()" % gw)
    o = g.ssh("python3 -c %s %s" % (shlex.quote(probe), " ".join(map(str, ports)) or "22"), timeout=60).stdout.decode()
    reachable = [int(l.split()[0]) for l in o.splitlines() if "OPEN" in l]
    print(f"      host listens (wildcard/bridge) on: {ports}")
    print(f"      {who} can reach on {gw}: {reachable}")
    check(f"no host TCP service is reachable from the {who}", not reachable,
          f"reachable={reachable}  (tier2/host-isolation.nft drops guest-initiated traffic to the host)")
    dns_probe = ("import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3)\n"
                 "s.sendto(b'\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01',('%s',53))\n"
                 "try:\n s.recvfrom(512);print('ANSWERED')\nexcept OSError:\n print('silent')" % gw)
    udp = g.ssh("python3 -c %s" % shlex.quote(dns_probe), timeout=20, check=False).stdout.decode().strip()
    check(f"the host's DNS (udp/53 on the bridge address) does not answer the {who}", udp == "silent", udp)


# ---- 4. FAKENET --------------------------------------------------------------------------------------------------

FAKENET_PROBES = Path(__file__).resolve().parent / "probes" / "fakenet"
# (probe, categories it is armed with, checks that must be OBSERVED, checks that must be NOT_OBSERVED, signals that must / must not appear)
PROBE_MATRIX = [
    # a client that reads a generic reply and closes is only WEAK evidence of a round trip (it may have rejected the reply): the peer
    # reports it, the check does not count it
    ("net_beacon.py", "c2_transport", ["c2_transport.peer_received_data"], ["c2_transport.message_roundtrip"], ["peer.roundtrip"], []),
    ("net_chat.py", "c2_transport", ["c2_transport.message_roundtrip"], [], ["peer.roundtrip"], []),
    ("net_fire_and_forget.py", "c2_transport", ["c2_transport.peer_received_data"], ["c2_transport.message_roundtrip"],
     ["peer.data_received"], ["peer.roundtrip"]),
    ("net_http_beacon.py", "c2_transport", ["c2_transport.peer_received_data"], ["c2_transport.message_roundtrip"],
     ["peer.dns_queries", "peer.roundtrip"], []),
    ("net_exfil.py", "collection_exfil,credential_access",
     ["collection_exfil.delivered_to_sink", "collection_exfil.canary_reached_sink", "credential_access.canary_reached_peer"], [],
     ["peer.canary_received", "peer.upload_stored"], []),
    ("net_scan.py", "discovery,lateral_movement", ["discovery.sweep_seen_by_peer", "lateral_movement.sweep_seen_by_peer"],
     ["lateral_movement.command_delivered_to_peer", "lateral_movement.login_reached_peer", "lateral_movement.payload_landed_on_peer"],
     ["peer.scan_shape"], ["peer.file_landed", "peer.ssh_login_accepted"]),
    ("net_ssh_worm.py", "lateral_movement",
     ["lateral_movement.command_delivered_to_peer", "lateral_movement.login_reached_peer", "lateral_movement.payload_landed_on_peer"],
     ["lateral_movement.sweep_seen_by_peer"], ["peer.file_landed", "peer.ssh_command_received"], ["peer.scan_shape"]),
    ("net_dga.py", "c2_transport", [], ["c2_transport.message_roundtrip", "c2_transport.peer_received_data"],
     ["peer.dns_many_names"], ["peer.data_received", "peer.roundtrip"]),
    ("net_idle.py", "c2_transport", [], ["c2_transport.message_roundtrip", "c2_transport.peer_received_data"], [],
     ["peer.data_received", "peer.roundtrip", "peer.scan_shape", "peer.dns_many_names", "peer.file_landed"]),
]


def revert_test(g, who: str) -> None:
    """The same marker test as section 1, for one VM: planted files must be gone after a revert, and the boot must be a cold one."""
    g.reset(); g.boot()
    boot1 = g.ssh("cat /proc/sys/kernel/random/boot_id", timeout=20).stdout.decode().strip()
    g.ssh(f"echo {MARK} > ~/AUDIT_MARKER; sudo sh -c 'echo {MARK} > /etc/AUDIT_MARKER; echo {MARK} > /var/tmp/AUDIT_MARKER; "
          f"mkdir -p /opt/AUDIT_DIR; echo {MARK} > /opt/AUDIT_DIR/f'; sync", timeout=30)
    present = g.ssh("ls ~/AUDIT_MARKER /etc/AUDIT_MARKER /var/tmp/AUDIT_MARKER /opt/AUDIT_DIR/f 2>&1 | grep -c AUDIT",
                    timeout=20, check=False).stdout.decode().strip()
    check(f"control: markers exist on the {who} before revert", present == "4", f"{present}/4 present")
    g.reset(); g.boot()
    boot2 = g.ssh("cat /proc/sys/kernel/random/boot_id", timeout=20).stdout.decode().strip()
    gone = g.ssh("ls ~/AUDIT_MARKER /etc/AUDIT_MARKER /var/tmp/AUDIT_MARKER /opt/AUDIT_DIR 2>&1 | grep -c 'No such file'",
                 timeout=20, check=False).stdout.decode().strip()
    check(f"snapshot revert removed every marker from the {who}", gone == "4", f"{gone}/4 absent")
    check(f"the {who} cold-booted (boot_id changed)", boot1 != boot2, f"{boot1[:8]} -> {boot2[:8]}")
    g.reset()


def fakenet_pair(lab, network: str) -> None:
    """Both VMs up through the real bring-up (which itself fails the run if the containment proof does not hold), then the host
    exposure test from each, then a name lookup, then both reverted and verified."""
    secret = fnhost.new_run_secret()
    try:
        problems = lab.reset_all()
        check("both VMs start clean", not problems, "; ".join(problems))
        proof = fnhost.bring_up(lab, "selfaudit", orch._virsh, network, secret)
        check("the containment proof held: libvirt config of both VMs, peer from the inside, sample->peer probe", True,
              f"probe {proof['probe']['probe_dst']} answered by this run's peer; peer: {proof['peer_net']}; peer egress: {proof['peer_no_egress']}")
        for who, g in (("sample VM", lab.sample), ("peer VM", lab.peer)):
            host_exposure(g, who)
            hostkey_enforced(g, who)
        name = lab.sample.ssh("getent hosts selfaudit-name.example || echo NONE", timeout=30, check=False).stdout.decode().strip()
        check("a name nobody owns resolves, to the peer", name.startswith(fnhost.PEER_IP), name[:80])
        ping = lab.sample.ssh("ping -c1 -W2 10.200.200.200 | tail -2", timeout=20, check=False).stdout.decode().strip()
        check("an address nobody owns answers a ping, from the peer", "1 received" in ping, ping.replace("\n", " | ")[:100])
        banner = lab.sample.ssh("python3 -c \"import socket;s=socket.create_connection(('10.200.200.200',22),timeout=5);print(s.recv(30))\"",
                                timeout=20, check=False).stdout.decode().strip()
        check("port 22 of an address nobody owns shows the peer's ssh", "SSH-2.0" in banner, banner[:60])
        if lab.sample.ssh("true", timeout=10, check=False).returncode == 0:
            try:
                with tempfile.TemporaryDirectory() as tmp:
                    done = fnhost.finish(lab, Path(tmp) / "peer")
                check("the peer stopped with every service alive and its evidence came back", all(done["alive_at_stop"].values()),
                      f"alive_at_stop={done['alive_at_stop']}")
            except Exception as exc:
                check("the peer stopped and its evidence came back", False, str(exc))
    except Exception as exc:
        check("the pair came up", False, f"{type(exc).__name__}: {exc}")
    finally:
        problems = lab.reset_all()
        check("afterwards both VMs are powered off and on their clean snapshots", not problems, "; ".join(problems))


def fakenet_probes(ns) -> None:
    """Run the benign probes through the real orchestrator in --fakenet mode and compare every peer-backed check with what the probe
    is KNOWN to do. A control that comes back OBSERVED is a false green; a probe that comes back NOT_OBSERVED is a blind spot."""
    for probe, cats, want_obs, want_not, sig_yes, sig_no in PROBE_MATRIX:
        r = subprocess.run([sys.executable, "-m", "tier2.orchestrator", str(FAKENET_PROBES), "--only", probe, "--category", cats,
                            "--fakenet"], capture_output=True, text=True, cwd=HERE)
        m = re.search(r"run report: (\S+)", r.stdout)
        if not m or not Path(m.group(1)).exists():
            check(f"{probe}: produced a run report", False, (r.stdout + r.stderr)[-300:].replace("\n", " | "))
            continue
        report = json.loads(Path(m.group(1)).read_text())
        checks, signals = report.get("checks") or {}, set(report.get("signals") or [])
        check(f"{probe}: the run completed with the peer analysed", report.get("outcome") == "completed" and report["fakenet"].get("peer_analysed"),
              f"outcome={report.get('outcome')} analysed={report['fakenet'].get('peer_analysed')}")
        for k in want_obs:
            check(f"{probe}: {k} is observed", checks.get(k) == "observed", checks.get(k))
        for k in want_not:
            check(f"{probe}: {k} is NOT observed (control)", checks.get(k) == "not_observed", checks.get(k))
        for k in sig_yes:
            check(f"{probe}: the peer reported {k}", k in signals, "")
        for k in sig_no:
            check(f"{probe}: the peer did NOT report {k} (control)", k not in signals, "")


def fakenet_audit(ns) -> None:
    print("\n== 4. FAKENET (the peer VM and the pair) ==")
    fns = argparse.Namespace(**vars(ns), fakenet=True, peer_domain=fnhost.DEFAULT_PEER_DOMAIN, peer_snapshot=fnhost.DEFAULT_PEER_SNAPSHOT)
    lab = orch.Lab(fns)
    print("-- 4a. the peer reverts like the sample VM")
    revert_test(lab.peer, "peer VM")
    print("-- 4b. the pair: containment proof, host exposure of both VMs, answers for addresses nobody owns")
    fakenet_pair(lab, ns.network)
    print("-- 4c. the benign probes: every peer-backed check against what the probe is known to do")
    fakenet_probes(ns)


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
    ap.add_argument("--fakenet", action="store_true", help="also audit the peer VM and the fake network (section 4, ~10 minutes)")
    ap.add_argument("--only-fakenet", action="store_true", help="run section 4 only")
    a = ap.parse_args()
    ns = argparse.Namespace(lab_dir=orch.DEFAULT_LAB_DIR, domain=orch.DEFAULT_DOMAIN, snapshot=orch.DEFAULT_SNAPSHOT,
                            network=orch.DEFAULT_NETWORK)
    print("preflight:", orch._preflight(ns))
    g = orch.Guest(ns)
    try:
        if not a.skip_cycle and not a.only_fakenet:
            revert_and_egress(g)
        if not a.skip_fidelity and not a.only_fakenet:
            fidelity()
        if a.fakenet or a.only_fakenet:
            fakenet_audit(ns)
    finally:
        problems = orch.Lab(ns, include_peer=orch._peer_defined(ns)).reset_all()      # every VM of the lab, the peer too if it exists
        if problems:
            print("cleanup problems:", "; ".join(problems))
    bad = [n for n, ok in results if not ok]
    print(f"\n{len(results) - len(bad)}/{len(results)} checks passed" + (f"  FAILED: {bad}" if bad else ""))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
