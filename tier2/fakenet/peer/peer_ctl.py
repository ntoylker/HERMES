#!/usr/bin/env python3
"""Tier 2 fakenet: run controller of the PEER VM (stdlib only; runs inside the peer as root, driven over SSH by the host's
orchestrator -- the peer-side counterpart of guest/runner.py).

  start   install the listeners, put the firewall in place, start the packet capture and the services, wait until they answer,
          and write peer_state.json (what the peer looks like from inside: interfaces, routes, forwarding).
  stop    stop the services, gather everything the sample left on the peer (service logs, connection logs, stored uploads,
          files that landed, ssh events, the capture) as FLAT files in the evidence dir, and write peer_done.json last.
  status  which services are alive right now.

What the peer does for a sample whose default route points at it:
  * every TCP/UDP port without a real service of its own is redirected to lab_sink (the catch-all); ports with one (INetSim's
    HTTP/HTTPS/SMTP/FTP/POP3/IRC/TFTP/NTP, lab_dns on 53, sshd on 22) are redirected to themselves, which is what makes the
    kernel answer for ANY destination address (the reply goes out with the address the sample asked for);
  * ICMP echo to any address is answered (the request is rewritten to the peer's own address, the reply is rewritten back);
  * the peer never forwards a packet anywhere: one NIC, no default route, ip_forward=0 -- `start` refuses to run otherwise.
Nothing the sample sends is executed here; it is stored, logged and hashed (see lab_ssh_force.py for the ssh account).
"""
import argparse
import hashlib
import ipaddress
import json
import os
import pwd
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

OUT_DEFAULT = "/var/tmp/hermes-peer-run"        # evidence (flat files); pulled by the host
WORK = "/var/lib/hermes-peer-work"              # service work dirs (not evidence)
OPT = "/opt/hermes-peer"
ETC = "/etc/hermes-peer"
SCRIPTS = ("lab_sink.py", "lab_dns.py", "lab_ssh_force.py")
SINK_USER, LAB_USER, INETSIM_USER = "hermes-sink", "labuser", "inetsim"
SINK_PORT = 9999
DIRECT_TCP = (21, 22, 25, 53, 80, 110, 443, 465, 990, 995, 6667)      # real listeners; everything else goes to the sink
DIRECT_UDP = (53, 69, 123)
INETSIM_SERVICES = ("http", "https", "smtp", "smtps", "pop3", "pop3s", "ftp", "ftps", "tftp", "ntp", "irc")
LAB_NET = ipaddress.ip_network("192.168.100.0/24")
PCAP_SNAPLEN, PCAP_MAX_PACKETS = 384, 300000
MAX_COPY_FILE, MAX_COPY_FILES, MAX_COPY_TOTAL = 4 << 20, 200, 48 << 20
MAX_JOURNAL_LINES = 5000
LANDING_NOISE = ("/home/labuser/.cache/",)                            # made by the login itself (the motd stamp), not by the sample


class PeerError(Exception):
    pass


def sh(*argv: str, check: bool = True, timeout: int = 60, input: str | None = None) -> subprocess.CompletedProcess:
    p = subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout, input=input)
    if check and p.returncode != 0:
        raise PeerError(f"{' '.join(argv)[:120]} failed: {(p.stderr or p.stdout).strip()[:300]}")
    return p


# ---- pure helpers (unit-tested without root) --------------------------------------------------------------------

def render_nft(iface: str, own_ips: list[str]) -> str:
    """The peer's NAT table. Order matters: the catch-all for unlisted ports first, then the 'redirect to itself' for the
    listed ones, so that every destination address ends up delivered locally."""
    tcp = ", ".join(map(str, DIRECT_TCP + (SINK_PORT,)))
    udp = ", ".join(map(str, DIRECT_UDP + (SINK_PORT,)))
    own = ", ".join(own_ips)
    return (
        "table ip hermes_peer\ndelete table ip hermes_peer\n"
        "table ip hermes_peer {\n"
        "    chain pre {\n"
        "        type nat hook prerouting priority dstnat; policy accept;\n"
        f'        iifname "{iface}" meta l4proto tcp tcp dport != {{ {tcp} }} redirect to :{SINK_PORT}\n'
        f'        iifname "{iface}" meta l4proto tcp redirect\n'
        f'        iifname "{iface}" meta l4proto udp udp dport != {{ {udp} }} redirect to :{SINK_PORT}\n'
        f'        iifname "{iface}" meta l4proto udp redirect\n'
        f'        iifname "{iface}" ip protocol icmp ip daddr != {{ {own} }} dnat to {own_ips[0]}\n'
        "    }\n}\n")


FAKEFILES = (  # which stock file INetSim answers with for a requested extension (the values the package ships in its own config)
    ("txt", "sample.txt", "text/plain"), ("htm", "sample.html", "text/html"), ("html", "sample.html", "text/html"),
    ("php", "sample.html", "text/html"), ("gif", "sample.gif", "image/gif"), ("jpg", "sample.jpg", "image/jpeg"),
    ("jpeg", "sample.jpg", "image/jpeg"), ("png", "sample.png", "image/png"), ("bmp", "sample.bmp", "image/x-ms-bmp"),
    ("ico", "favicon.ico", "image/x-icon"), ("exe", "sample_gui.exe", "x-msdos-program"), ("com", "sample_gui.exe", "x-msdos-program"))


def render_inetsim_conf(answer_ip: str) -> str:
    """INetSim for everything except DNS (its DNS service does not start with Ubuntu 24.04's Net::DNS; lab_dns replaces it).
    Without the fakefile mapping INetSim answers every path with 404, so a sample posting to /upload would be refused."""
    lines = ["service_bind_address 0.0.0.0"] + [f"start_service {s}" for s in INETSIM_SERVICES]
    lines += ["http_fakemode yes", "https_fakemode yes", f"dns_default_ip {answer_ip}", "create_reports yes"]
    for proto in ("http", "https"):
        lines += [f"{proto}_fakefile {ext:<5} {name:<15} {mime}" for ext, name, mime in FAKEFILES]
        lines.append(f"{proto}_default_fakefile sample.html text/html")
    return "\n".join(lines) + "\n"


def sha256_file(path: str, cap: int | None = None) -> str | None:
    try:
        h, left = hashlib.sha256(), cap
        with open(path, "rb") as f:
            while True:
                chunk = f.read(1 << 20 if left is None else min(1 << 20, left))
                if not chunk:
                    break
                h.update(chunk)
                if left is not None:
                    left -= len(chunk)
                    if left <= 0:
                        break
        return h.hexdigest()
    except OSError:
        return None


def copy_files(entries: list[dict], out: Path, prefix: str, counters: dict) -> None:
    """Copy each listed file into `out` under a flat, unique name (bounded: size, count, total); say what was copied."""
    for i, e in enumerate(entries):
        e["copied_as"] = None
        if e.get("type") != "file":                                 # a symlink would be followed, as root, to wherever it points
            continue
        if e["size"] > MAX_COPY_FILE or counters["files"] >= MAX_COPY_FILES or counters["bytes"] + e["size"] > MAX_COPY_TOTAL:
            continue
        name = f"{prefix}_{i:03d}_{(e['sha256'] or 'x')[:8]}"
        try:
            with open(e["path"], "rb") as src, open(out / name, "wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
        except OSError:
            continue
        e["copied_as"] = name
        counters["files"] += 1
        counters["bytes"] += e["size"]


def describe(path: str, kind: str) -> dict | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    is_file = os.path.isfile(path) and not os.path.islink(path)
    return {"kind": kind, "path": path, "size": st.st_size if is_file else 0, "mode": oct(st.st_mode & 0o7777), "uid": st.st_uid,
            "mtime": int(st.st_mtime), "type": "file" if is_file else "symlink" if os.path.islink(path) else "other",
            "sha256": sha256_file(path) if is_file else None}


def landed_files(marker: str, uid: int, roots: tuple[str, ...] = ("/",)) -> list[str]:
    """Paths owned by the lab account and created or changed since the marker: what a sample copied onto the peer."""
    found: list[str] = []
    for root in roots:
        p = sh("find", root, "-xdev", "-user", str(uid), "-newer", marker, "(", "-type", "f", "-o", "-type", "l", ")",
               check=False, timeout=120)
        found += [ln for ln in p.stdout.splitlines() if ln and not ln.startswith(LANDING_NOISE)]
    return sorted(set(found))


INETSIM_OWN_FILES = ("tftp.session",)          # bookkeeping INetSim writes itself when its TFTP service starts, not an upload


def inetsim_stored(marker: str, data_dir: str = "/var/lib/inetsim") -> list[str]:
    """Files INetSim wrote since the marker (HTTP POST bodies, FTP/TFTP uploads, mail spool): what a sample sent it. The marker is
    touched when the services are READY, so what INetSim writes while starting up is not counted."""
    p = sh("find", data_dir, "-type", "f", "-newer", marker, check=False, timeout=60)
    return sorted(ln for ln in p.stdout.splitlines() if ln and os.path.basename(ln) not in INETSIM_OWN_FILES)


def journal_events(since_epoch: float) -> list[dict]:
    """ssh-related journal lines since the run started: logins (accepted or refused), forced-command records, sftp file operations."""
    p = sh("journalctl", "--no-pager", "-o", "json", "--since", f"@{int(since_epoch)}", "-t", "sshd", "-t", "sshd-session",
           "-t", "sftp-server", "-t", "hermes-lab-ssh", check=False, timeout=60)
    rows = []
    for ln in p.stdout.splitlines():
        try:
            j = json.loads(ln)
        except ValueError:
            continue
        msg = j.get("MESSAGE")
        if isinstance(msg, list):                                  # journald gives non-UTF-8 messages as byte arrays
            msg = bytes(msg).decode("utf-8", "replace")
        rows.append({"t": round(int(j.get("__REALTIME_TIMESTAMP", 0)) / 1e6, 3), "tag": j.get("SYSLOG_IDENTIFIER"),
                     "msg": str(msg or "")[:2000]})
        if len(rows) >= MAX_JOURNAL_LINES:
            break
    return rows


# ---- facts about the peer's own network (the containment proof reads these) -------------------------------------

def net_facts() -> dict:
    addr = json.loads(sh("ip", "-j", "addr").stdout)
    routes = json.loads(sh("ip", "-j", "route").stdout)
    nics = [a for a in addr if a.get("ifname") != "lo"]
    ips = [i["local"] for a in nics for i in a.get("addr_info", []) if i.get("family") == "inet"]
    try:
        fwd = Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()
    except OSError:
        fwd = "?"
    return {"interfaces": [a["ifname"] for a in nics], "ipv4_addresses": ips, "ip_forward": fwd,
            "default_routes": [r for r in routes if r.get("dst") == "default"], "routes": routes,
            "iface": next((a["ifname"] for a in nics for i in a.get("addr_info", [])
                           if i.get("family") == "inet" and ipaddress.ip_address(i["local"]) in LAB_NET), None)}


def listening() -> tuple[set, set]:
    tcp, udp = set(), set()
    for proto, store in (("-ltnH", tcp), ("-lunH", udp)):
        for ln in sh("ss", proto, check=False).stdout.splitlines():
            parts = ln.split()
            if len(parts) >= 4 and ":" in parts[3]:
                try:
                    store.add(int(parts[3].rsplit(":", 1)[1]))
                except ValueError:
                    pass
    return tcp, udp


def alive(pid: int | None) -> bool:
    if not pid:
        return False
    try:
        os.kill(pid, 0)
        return Path(f"/proc/{pid}/stat").read_text().split()[2] != "Z"
    except (OSError, IndexError):
        return False


# ---- start / stop / status --------------------------------------------------------------------------------------

def _spawn(argv: list[str], log: Path, user: str | None = None) -> int:
    f = open(log, "wb")
    who = {"user": user, "group": user, "extra_groups": []} if user else {}   # gid and supplementary groups too, not just the uid
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT, start_new_session=True, close_fds=True, **who)
    return p.pid


def cmd_start(a) -> int:
    out, work = Path(a.out), Path(WORK)
    if out.exists() and any(out.iterdir()):
        raise PeerError(f"{out} is not empty: this peer has already been used and was not reverted")
    here = Path(__file__).resolve().parent
    facts = net_facts()
    if facts["default_routes"]:
        raise PeerError(f"the peer has a default route ({facts['default_routes']}): refusing to start")
    if len(facts["interfaces"]) != 1 or not facts["iface"]:
        raise PeerError(f"the peer must have exactly one NIC on {LAB_NET}, found {facts['interfaces']}")
    iface = facts["iface"]
    sh("sysctl", "-q", "-w", "net.ipv4.ip_forward=0")
    sink_pw, inet_pw = pwd.getpwnam(SINK_USER), pwd.getpwnam(INETSIM_USER)
    out.mkdir(mode=0o755, parents=True, exist_ok=True)
    shutil.rmtree(work, ignore_errors=True)
    for sub, pw in (("sink", sink_pw), ("inetsim", inet_pw)):
        (work / sub).mkdir(parents=True, exist_ok=True)
        os.chown(work / sub, pw.pw_uid, pw.pw_gid)
    Path(OPT).mkdir(mode=0o755, parents=True, exist_ok=True)
    Path(ETC).mkdir(mode=0o755, parents=True, exist_ok=True)
    for name in SCRIPTS:
        shutil.copyfile(here / name, f"{OPT}/{name}")
        os.chmod(f"{OPT}/{name}", 0o755)
    shutil.copyfile(a.secret_file, f"{ETC}/secret")
    os.chown(f"{ETC}/secret", 0, sink_pw.pw_gid)
    os.chmod(f"{ETC}/secret", 0o640)
    ak = Path(a.authorized_key_file).read_text() if a.authorized_key_file else ""
    Path(f"{ETC}/labuser_authorized_keys").write_text(ak)
    os.chmod(f"{ETC}/labuser_authorized_keys", 0o644)
    Path(f"{ETC}/inetsim.conf").write_text(render_inetsim_conf(a.answer_ip))
    marker = out / "start.marker"
    marker.touch()
    started = time.time()
    for ip in a.alias_ip:
        sh("ip", "addr", "add", f"{ip}/{LAB_NET.prefixlen}", "dev", iface, check=False)
    own_ips = [a.answer_ip] + [ip for ip in a.alias_ip if ip != a.answer_ip]
    sh("nft", "-f", "-", input=render_nft(iface, own_ips))
    pids = {}
    pids["tcpdump"] = _spawn(["tcpdump", "-i", iface, "-nn", "-s", str(PCAP_SNAPLEN), "-U", "-Z", "root", "-c", str(PCAP_MAX_PACKETS),
                              "-w", str(out / "peer.pcap"), "not", "host", a.host_ip], out / "tcpdump.log")
    pids["inetsim"] = _spawn(["inetsim", f"--config={ETC}/inetsim.conf", f"--log-dir={work}/inetsim", f"--report-dir={work}/inetsim",
                              "--data-dir=/var/lib/inetsim", f"--pidfile={work}/inetsim.pid"], work / "inetsim.stdout")
    pids["dns"] = _spawn([sys.executable, f"{OPT}/lab_dns.py", "--out", str(work / "sink"), "--answer-ip", a.answer_ip,
                          "--user", SINK_USER], work / "dns.stdout")
    pids["sink"] = _spawn([sys.executable, f"{OPT}/lab_sink.py", "--out", str(work / "sink"), "--secret-file", f"{ETC}/secret"],
                          work / "sink.stdout", user=SINK_USER)
    need_tcp, need_udp = set(DIRECT_TCP) | {SINK_PORT}, set(DIRECT_UDP) | {SINK_PORT}
    deadline = time.time() + a.ready_timeout
    tcp = udp = set()
    logs = {"tcpdump": out / "tcpdump.log", "inetsim": work / "inetsim.stdout", "dns": work / "dns.stdout", "sink": work / "sink.stdout"}
    while time.time() < deadline:
        tcp, udp = listening()
        dead = [k for k, v in pids.items() if not alive(v)]
        if dead:                                                    # fail at once, with what the program said
            tails = {k: logs[k].read_text(errors="replace")[-300:] for k in dead if logs[k].exists()}
            raise PeerError(f"{dead} exited during start-up: {tails}")
        if need_tcp <= tcp and need_udp <= udp:
            break
        time.sleep(0.5)
    else:
        raise PeerError(f"services not ready in {a.ready_timeout}s: missing tcp {sorted(need_tcp - tcp)} udp {sorted(need_udp - udp)}; "
                        f"alive { {k: alive(v) for k, v in pids.items()} }")
    ready_marker = out / "ready.marker"
    ready_marker.touch()
    state = {"run_id": a.run_id, "started": started, "ready": time.time(), "answer_ip": a.answer_ip, "own_ips": own_ips, "iface": iface,
             "pids": pids, "net": net_facts(), "nft_loaded": True, "marker": str(marker), "ready_marker": str(ready_marker)}
    (out / "peer_state.json").write_text(json.dumps(state, indent=1))
    (work / "state.json").write_text(json.dumps(state))
    print(json.dumps({"ready": True, "run_id": a.run_id, "own_ips": own_ips, "iface": iface, "net": {k: state["net"][k] for k in
                      ("interfaces", "ipv4_addresses", "ip_forward", "default_routes")}}))
    return 0


def _terminate(pid: int | None, sig_wait: float = 8.0) -> None:
    if not alive(pid):
        return
    import signal
    for sig, wait in ((signal.SIGTERM, sig_wait), (signal.SIGKILL, 3.0)):
        try:
            os.kill(pid, sig)
        except OSError:
            return
        end = time.time() + wait
        while time.time() < end:
            if not alive(pid):
                return
            time.sleep(0.2)


def cmd_stop(a) -> int:
    out, work = Path(a.out), Path(WORK)
    try:
        state = json.loads((work / "state.json").read_text())
    except (OSError, ValueError):
        raise PeerError("no state.json: `start` did not complete on this peer")
    pids, marker = state["pids"], state.get("ready_marker") or state["marker"]
    alive_at_stop = {k: alive(v) for k, v in pids.items()}
    for name in ("sink", "dns", "tcpdump", "inetsim"):             # clients' last records are written on SIGTERM
        _terminate(pids.get(name))
    time.sleep(0.5)
    notes, counters = [], {"files": 0, "bytes": 0}
    # service logs: flat copies under unique names
    for src, dst in (("inetsim/main.log", "inetsim_main.log"), ("inetsim/service.log", "inetsim_service.log"),
                     ("inetsim/debug.log", "inetsim_debug.log"), ("inetsim.stdout", "inetsim_stdout.txt"),
                     ("sink/sink_events.jsonl", "sink_events.jsonl"), ("sink/sink_summary.json", "sink_summary.json"),
                     ("sink/dns_events.jsonl", "dns_events.jsonl"), ("sink/dns_summary.json", "dns_summary.json"),
                     ("sink.stdout", "sink_stdout.txt"), ("dns.stdout", "dns_stdout.txt")):
        p = work / src
        if p.exists():
            shutil.copyfile(p, out / dst)
    for p in sorted((work / "inetsim").glob("report*"))[:1]:
        shutil.copyfile(p, out / "inetsim_report.txt")
    # what INetSim stored, and what landed under the lab account
    uid = pwd.getpwnam(LAB_USER).pw_uid
    stored = [d for p in inetsim_stored(marker) if (d := describe(p, "inetsim_data"))]
    landed = [d for p in landed_files(marker, uid, ("/", "/dev/shm")) if (d := describe(p, "landed"))]
    copy_files(stored, out, "inetsim_data", counters)
    copy_files(landed, out, "landed", counters)
    (out / "landing.json").write_text(json.dumps({"landed": landed, "inetsim_stored": stored, "lab_user": LAB_USER}, indent=1))
    events = journal_events(state["started"])
    with open(out / "ssh_events.jsonl", "w") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    pcap = out / "peer.pcap"
    pcap_info = {"bytes": pcap.stat().st_size if pcap.exists() else None, "packet_cap": PCAP_MAX_PACKETS, "snaplen": PCAP_SNAPLEN}
    facts_end = net_facts()
    if facts_end["default_routes"] or facts_end["ip_forward"] != "0" or facts_end["interfaces"] != state["net"]["interfaces"]:
        notes.append(f"the peer's network changed during the run: default_routes={facts_end['default_routes']} "
                     f"ip_forward={facts_end['ip_forward']} interfaces={facts_end['interfaces']}")
    done = {"run_id": state["run_id"], "started": state["started"], "stopped": time.time(), "alive_at_stop": alive_at_stop,
            "pcap": pcap_info, "copied_files": counters["files"], "copied_bytes": counters["bytes"],
            "landed_count": len(landed), "inetsim_stored_count": len(stored), "ssh_event_count": len(events),
            "net_at_stop": {k: facts_end[k] for k in ("interfaces", "ipv4_addresses", "ip_forward", "default_routes")}, "notes": notes}
    tmp = out / "peer_done.json.tmp"
    tmp.write_text(json.dumps(done, indent=1))
    os.replace(tmp, out / "peer_done.json")                         # written last: the host's sentinel
    print(json.dumps({"stopped": True, "alive_at_stop": alive_at_stop, "landed": len(landed), "stored": len(stored)}))
    return 0


def cmd_status(a) -> int:
    try:
        state = json.loads((Path(WORK) / "state.json").read_text())
    except (OSError, ValueError):
        print(json.dumps({"started": False}))
        return 0
    print(json.dumps({"started": True, "alive": {k: alive(v) for k, v in state["pids"].items()}, "run_id": state["run_id"]}))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Tier 2 peer run controller (run as root inside the peer VM)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("start")
    s.add_argument("--run-id", required=True)
    s.add_argument("--secret-file", required=True)
    s.add_argument("--authorized-key-file", default=None)
    s.add_argument("--answer-ip", default="192.168.100.2", help="the peer's own address; every DNS name resolves to it")
    s.add_argument("--alias-ip", action="append", default=["192.168.100.50"], help="extra addresses the peer answers ARP for")
    s.add_argument("--host-ip", default="192.168.100.1", help="the host's bridge address (its traffic is the orchestrator's, not captured)")
    s.add_argument("--ready-timeout", type=int, default=40)
    s.add_argument("--out", default=OUT_DEFAULT)
    t = sub.add_parser("stop")
    t.add_argument("--out", default=OUT_DEFAULT)
    sub.add_parser("status")
    a = ap.parse_args()
    if os.geteuid() != 0:
        print("must run as root", file=sys.stderr)
        return 2
    try:
        return {"start": cmd_start, "stop": cmd_stop, "status": cmd_status}[a.cmd](a)
    except PeerError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
