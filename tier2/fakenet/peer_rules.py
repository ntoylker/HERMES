"""Tier 2 fakenet, host side: what the PEER saw, as rule-layer findings (same shape as tier2/rules.py: rule id, strength,
evidence refs, attributes). Pure Python over the files `peer_ctl stop` pulled into <evidence>/peer/; nothing is executed and
every byte is treated as the sample's (hostile) data.

Findings (all "observed in a sealed lab", never a verdict):

  peer.data_received       the sample sent bytes to the peer (a catch-all connection or an emulated service)
  peer.roundtrip           the peer answered and the sample carried on: it sent more after the reply, or closed cleanly
                           (FIN) rather than resetting with the reply unread -- weak when only that, medium for a dialogue
  peer.bulk_data_received  one connection carried >= 4 KiB
  peer.upload_stored       INetSim stored an upload (HTTP POST body, FTP/TFTP file, mail)
  peer.canary_received     a planted decoy canary token arrived at the peer (plain, hex or base64; in a connection, a stored
                           upload, a landed file, an emulated service's log or a DNS name) -- the strongest evidence of exfiltration
  peer.ssh_login_accepted  the sample's throwaway key opened the peer's lab account
  peer.ssh_command_received  an ssh exec/shell/scp request reached the peer (recorded, never run)
  peer.ssh_auth_failed     login attempts the peer refused (wrong user / key)
  peer.file_landed         a file the sample copied onto the peer (name, size, sha256)
  peer.scan_shape          many distinct destinations probed (TCP SYNs / ICMP echoes in the capture)
  peer.dns_queries / peer.dns_many_names  names the sample's resolver asked the peer about / a tunnel-or-DGA-shaped number of them

ATTRIBUTION. The sample VM is a whole operating system: its time sync, resolver and package timers also talk to the peer. Every
TCP finding therefore counts only connections the SAMPLE'S process tree asked for (a Tracee `connect` to that address and port);
what is left is listed as background and feeds no check. A canary token needs no attribution: it exists only inside the decoys.
Datagram traffic (DNS, NTP, ICMP) cannot be tied to a process, so it is limited to the run's time window with the system's own
names left out, and only the scan / DNS-shape findings use it.
"""
import base64
import hashlib
import ipaddress
import json
import re
from pathlib import Path

from tier2.fakenet import pcap_summary

PEER_SUBDIR = "peer"
RULE_IDS = ("peer.data_received", "peer.roundtrip", "peer.bulk_data_received", "peer.upload_stored", "peer.canary_received",
            "peer.ssh_login_accepted", "peer.ssh_command_received", "peer.ssh_auth_failed", "peer.file_landed", "peer.scan_shape",
            "peer.dns_queries", "peer.dns_many_names")
MAX_EVIDENCE = 5
BULK_BYTES = 4096
SCAN_MIN_TARGETS = 10
DNS_MANY_NAMES = 20
WINDOW_BEFORE_S, WINDOW_AFTER_S = 3.0, 5.0
HOST_BRIDGE_IP = "192.168.100.1"
PROBE_EXCLUDE = {("198.51.100.77", 65011)}
BACKGROUND_NAMES = re.compile(r"(^|\.)(ntp\.ubuntu\.com|pool\.ntp\.org|ubuntu\.com|snapcraft\.io|canonical\.com|"
                              r"connectivity-check\.ubuntu\.com|googleapis\.com|in-addr\.arpa)$")
BACKGROUND_PORTS = {("udp", 123)}
INTERACTIVE = {"smtp", "smtps", "pop3", "pop3s", "ftp", "ftps", "irc"}   # the client answers each reply with its next command
CANARY_MAX_FILE = 8 << 20

_SVC_RX = re.compile(r"^\[[^\]]*\] \[(\d+)\] \[(\w+?)_(\d+)_(tcp|udp) (\d+)\] \[(\d+\.\d+\.\d+\.\d+):(\d+)\] (connect|disconnect|recv:|send:)")
_ACCEPTED_RX = re.compile(r"Accepted \w+ for (\S+) from (\d+\.\d+\.\d+\.\d+) port (\d+)")
_FAILED_RX = re.compile(r"(?:Failed \w+ for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)|Invalid user (\S+) from (\d+\.\d+\.\d+\.\d+)|"
                        r"User (\S+) from (\d+\.\d+\.\d+\.\d+) not allowed|Connection closed by authenticating user (\S+) (\d+\.\d+\.\d+\.\d+))")


def _finding(rule_id, description, hints, strength, evidence, count, **extra) -> dict:
    return {"rule_id": rule_id, "description": description, "attack_hints": hints, "strength": strength,
            "count": count, "evidence": evidence[:MAX_EVIDENCE], **extra}


def _ref(file: str, where, **detail) -> dict:
    return {"ref": f"{PEER_SUBDIR}/{file}{where}", "event": "peer", **detail}


def token_variants(token: str) -> dict[str, bytes]:
    """The encodings a canary is searched for in: the same three tier2/guest/decoys.py hunts for inside the sample VM."""
    raw = token.encode()
    return {"plain": raw, "hex": raw.hex().encode(), "base64": base64.b64encode(raw)}


def _int(v, default: int = 0) -> int:
    """A non-negative int from a value that may be anything (the files are the sample's to influence): else `default`."""
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 1 << 40 else default


def _clean_conn(r: dict) -> dict | None:
    """A sink record with every field the analysis uses forced to its expected type; None when it cannot describe a connection."""
    if not isinstance(r.get("dst"), str) or not isinstance(r.get("dport"), int) or isinstance(r.get("dport"), bool):
        return None
    out = dict(r)
    for k in ("bytes_in", "bytes_out", "replies"):
        out[k] = _int(r.get(k))
    out["protocol"] = r.get("protocol") if isinstance(r.get("protocol"), str) else "raw"
    out["read_evidence"] = r.get("read_evidence") if isinstance(r.get("read_evidence"), str) else None
    out["data_b64"] = r.get("data_b64") if isinstance(r.get("data_b64"), str) else None
    out["t"] = r.get("t") if isinstance(r.get("t"), (int, float)) and not isinstance(r.get("t"), bool) else None
    return out


def _jsonl(path: Path) -> list[tuple[int, dict]]:
    rows = []
    try:
        with open(path, errors="replace") as f:
            for n, line in enumerate(f, 1):
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict):
                    rows.append((n, rec))
    except OSError:
        pass
    return rows


def _json(path: Path):
    try:
        return json.loads(path.read_text(errors="replace"))
    except (OSError, ValueError):
        return None


def _tokens(evidence_dir: Path) -> list[dict]:
    """(token, set) pairs from the decoy manifest the sample VM wrote: what to look for at the peer."""
    m = _json(evidence_dir / "decoy_manifest.json")
    out = []
    for f in (m or {}).get("files") or []:
        if isinstance(f, dict) and isinstance(f.get("canary"), str) and f["canary"]:
            out.append({"token": f["canary"], "set": f.get("set"), "origin": f.get("path")})
    return out


def sample_connects(events: list[dict]) -> set[tuple[str, int]]:
    """(address, port) of every connect() the sample's own process tree made (launcher activity excluded)."""
    found = set()
    for ev in events:
        if ev.get("name") != "connect" or ev.get("actor", "sample") != "sample":
            continue
        addr = ev["args"].get("addr")
        if not isinstance(addr, dict):
            continue
        try:
            if addr.get("sa_family") == "AF_INET":
                found.add((str(addr.get("sin_addr")), int(addr.get("sin_port"))))
            elif addr.get("sa_family") == "AF_INET6":          # an IPv4 destination reached through a dual-stack socket
                mapped = ipaddress.ip_address(str(addr.get("sin6_addr"))).ipv4_mapped
                if mapped is not None:
                    found.add((str(mapped), int(addr.get("sin6_port"))))
        except (TypeError, ValueError):
            continue
    return found


def parse_inetsim(path: Path) -> list[dict]:
    """One record per emulated-service session: {service, port, proto, pid, client, cport, recv, send, line}."""
    sessions: dict[tuple, dict] = {}
    try:
        with open(path, errors="replace") as f:
            for n, line in enumerate(f, 1):
                m = _SVC_RX.match(line)
                if not m:
                    continue
                _, svc, port, proto, pid, host, cport, kind = m.groups()
                s = sessions.setdefault((svc, pid, host, cport), {"service": svc, "port": int(port), "proto": proto, "pid": int(pid),
                                                                    "client": host, "cport": int(cport), "recv": 0, "send": 0, "line": n})
                if kind == "recv:":
                    s["recv"] += 1
                elif kind == "send:":
                    s["send"] += 1
    except OSError:
        pass
    return list(sessions.values())


def _channel_of(path: str) -> str:
    for part, name in (("/http/postdata/", "http_post"), ("/https/postdata/", "https_post"), ("/ftp/upload/", "ftp_upload"),
                       ("/ftps/upload/", "ftps_upload"), ("/tftp/upload/", "tftp_upload"), ("/smtp/", "smtp_mail")):
        if part in path:
            return name
    return "inetsim_data"


def _scan_text(blob: bytes, variants: dict[str, dict[str, bytes]]) -> list[tuple[str, str]]:
    return [(tok, kind) for tok, vs in variants.items() for kind, pat in vs.items() if pat in blob]


def analyze(evidence_dir: Path, events: list[dict], done: dict | None) -> dict:
    """The peer's findings for one run. {"scanned": False, "reason"} when there is no usable peer evidence: then no check that
    needs the peer can be answered, and the report says so instead of reporting 'not observed'."""
    d = Path(evidence_dir) / PEER_SUBDIR
    pdone = _json(d / "peer_done.json")
    state = _json(d / "peer_state.json")
    state = state if isinstance(state, dict) else {}
    if not isinstance(pdone, dict):
        return {"scanned": False, "reason": "no peer_done.json: the peer's evidence did not come back", "findings": [], "summary": {}, "caveats": []}
    own_ips = {x for x in state.get("own_ips") or [] if isinstance(x, str)}
    peer_self = own_ips | {"127.0.0.1"}                 # the peer's own services and resolver talking to themselves
    window = None
    if isinstance(done, dict) and isinstance(done.get("started"), (int, float)) and isinstance(done.get("finished"), (int, float)):
        window = (done["started"] - WINDOW_BEFORE_S, done["finished"] + WINDOW_AFTER_S)

    def in_window(ts) -> bool:
        return window is None or not isinstance(ts, (int, float)) or window[0] <= ts <= window[1]

    connects = sample_connects(events)
    findings: list[dict] = []
    caveats: list[str] = []
    summary: dict = {}

    # ---- the capture: where the sample was going (and the flows that tie service-log lines to a destination) ----
    pc = pcap_summary.summarize(d / "peer.pcap", own_ips, window, PROBE_EXCLUDE) if (d / "peer.pcap").exists() else \
        {"ok": False, "error": "no peer.pcap", "tcp_targets": {}, "udp_targets": {}, "icmp_echo": {}, "syn_flows": []}
    flow_dst = {(f["src"], f["sport"]): (f["dst"], f["dport"]) for f in pc.get("syn_flows", [])}
    if not pc.get("ok"):
        caveats.append(f"the packet capture could not be read ({pc.get('error')}): scan shape and service-session destinations are unknown")
    pcap_meta = pdone.get("pcap") if isinstance(pdone.get("pcap"), dict) else {}
    if pc.get("truncated_file") or pcap_meta.get("bytes") is None:
        caveats.append("the packet capture is incomplete")
    if pcap_meta and pc.get("packets", 0) >= (_int(pcap_meta.get("packet_cap")) or 1 << 60):
        caveats.append(f"the packet capture hit its {pcap_meta['packet_cap']}-packet cap: later traffic is not in it")

    # ---- catch-all connections (lab_sink) ----
    sink_rows = _jsonl(d / "sink_events.jsonl")
    tcp_rows = [(n, c) for n, r in sink_rows if r.get("kind") == "tcp" and "error" not in r and (c := _clean_conn(r)) is not None]
    background_tcp = 0
    by_dst: dict[tuple, dict] = {}
    for n, r in tcp_rows:
        dst, dport = r.get("dst"), r.get("dport")
        attributed = (dst, dport) in connects and in_window(r.get("t"))
        if not attributed:
            background_tcp += 1
            continue
        g = by_dst.setdefault((dst, dport), {"conns": [], "bytes": 0, "protocols": set(), "roundtrip": [], "bulk": []})
        g["conns"].append((n, r))
        g["bytes"] += r.get("bytes_in") or 0
        g["protocols"].add(r.get("protocol"))
        if (r.get("bytes_in") or 0) > 0 and (r.get("replies") or 0) > 0 and r.get("read_evidence") in ("continued_after_reply", "fin_after_reply"):
            g["roundtrip"].append((n, r))
        if (r.get("bytes_in") or 0) >= BULK_BYTES:
            g["bulk"].append((n, r))
    for (dst, dport), g in sorted(by_dst.items(), key=lambda kv: kv[1]["conns"][0][0]):
        sent = [(n, r) for n, r in g["conns"] if (r.get("bytes_in") or 0) > 0]
        if sent:
            findings.append(_finding("peer.data_received", f"the peer received {sum(r['bytes_in'] for _, r in sent)} bytes in {len(sent)} "
                                     f"connection(s) meant for {dst}:{dport} ({', '.join(sorted(p for p in g['protocols'] if p))})", [], "weak",
                                     [_ref("sink_events.jsonl", f":{n}", dst=dst, port=dport, bytes=r["bytes_in"]) for n, r in sent], len(sent),
                                     dst=dst, port=dport, channel="catch_all", bytes=sum(r["bytes_in"] for _, r in sent)))
        if g["roundtrip"]:
            cont = any(r.get("read_evidence") == "continued_after_reply" for _, r in g["roundtrip"])
            findings.append(_finding("peer.roundtrip", f"{len(g['roundtrip'])} connection(s) to {dst}:{dport} carried a message and a reply that the "
                                     f"sample went on to {'answer' if cont else 'read (it closed cleanly)'}", [], "medium" if cont else "weak",
                                     [_ref("sink_events.jsonl", f":{n}", dst=dst, port=dport, read_evidence=r["read_evidence"]) for n, r in g["roundtrip"]],
                                     len(g["roundtrip"]), dst=dst, port=dport, channel="catch_all", conversation_continued=cont))
        if g["bulk"]:
            findings.append(_finding("peer.bulk_data_received", f"{len(g['bulk'])} connection(s) to {dst}:{dport} carried {BULK_BYTES}+ bytes", [],
                                     "weak", [_ref("sink_events.jsonl", f":{n}", dst=dst, port=dport, bytes=r["bytes_in"]) for n, r in g["bulk"]],
                                     len(g["bulk"]), dst=dst, port=dport, channel="catch_all", bytes=sum(r["bytes_in"] for _, r in g["bulk"])))
    summary["catch_all"] = {"connections": len(tcp_rows), "attributed_to_sample": len(tcp_rows) - background_tcp, "background": background_tcp}

    # ---- emulated services (INetSim) ----
    sessions = parse_inetsim(d / "inetsim_service.log")
    svc_attr, svc_bg = 0, 0
    inet_by: dict[tuple, list] = {}
    for s in sessions:
        if s["client"] in peer_self:                    # INetSim's start-up self-test, the peer's own lookups: nobody's traffic
            continue
        if s["proto"] == "udp" and ("udp", s["port"]) in BACKGROUND_PORTS:
            svc_bg += 1
            continue
        dst = flow_dst.get((s["client"], s["cport"]))
        if dst is not None:
            attributed = dst in connects and dst[1] == s["port"]
        else:                                   # not in the capture (it was cut): fall back to the service port alone
            attributed = any(p == s["port"] for _, p in connects)
        if not attributed or s["recv"] == 0:
            svc_bg += (0 if attributed else 1)
            continue
        svc_attr += 1
        inet_by.setdefault((s["service"], s["port"], dst), []).append(s)
    for (svc, port, dst), ss in sorted(inet_by.items(), key=lambda kv: kv[1][0]["line"]):
        where = f"{dst[0]}:{dst[1]}" if dst else f"port {port}"
        findings.append(_finding("peer.data_received", f"{len(ss)} {svc} session(s) to {where} sent the emulated service data", [], "weak",
                                 [_ref("inetsim_service.log", f":{s['line']}", service=svc, port=port) for s in ss], len(ss),
                                 dst=dst[0] if dst else None, port=port, channel=f"inetsim:{svc}"))
        talk = [s for s in ss if s["send"] >= 1]
        if talk:
            # one HTTP request is many logged lines; only protocols where the client speaks again after each reply show a dialogue
            dialogue = svc in INTERACTIVE and any(s["recv"] >= 2 for s in talk)
            findings.append(_finding("peer.roundtrip", f"{len(talk)} {svc} session(s) to {where} exchanged messages with the emulated service", [],
                                     "medium" if dialogue else "weak", [_ref("inetsim_service.log", f":{s['line']}", service=svc, port=port) for s in talk],
                                     len(talk), dst=dst[0] if dst else None, port=port, channel=f"inetsim:{svc}", conversation_continued=dialogue))
    summary["emulated_services"] = {"sessions": len(sessions), "attributed_to_sample": svc_attr, "background": svc_bg,
                                    "by_service": sorted({s["service"] for s in sessions})}

    # ---- what was stored or landed ----
    landing = _json(d / "landing.json")
    landing = landing if isinstance(landing, dict) else {}
    stored = [e for e in (landing.get("inetsim_stored") if isinstance(landing.get("inetsim_stored"), list) else []) if isinstance(e, dict) and e.get("type") == "file"
              and Path(str(e.get("path"))).name != "tftp.session"]
    by_channel: dict[str, list] = {}
    for i, e in enumerate(stored):
        by_channel.setdefault(_channel_of(str(e.get("path"))), []).append((i, e))
    for ch, items in sorted(by_channel.items()):
        total = sum(_int(e.get("size")) for _, e in items)
        findings.append(_finding("peer.upload_stored", f"the emulated service stored {len(items)} upload(s) ({total} bytes) via {ch}", ["T1048"], "medium",
                                 [_ref("landing.json", f"#inetsim_stored[{i}]", size=_int(e.get("size")), sha256=str(e.get("sha256"))) for i, e in items],
                                 len(items), channel=ch, bytes=total, sha256=[str(e.get("sha256")) for _, e in items][:20]))
    landed = [e for e in (landing.get("landed") if isinstance(landing.get("landed"), list) else []) if isinstance(e, dict) and e.get("type") == "file"]
    if landed:
        findings.append(_finding("peer.file_landed", f"{len(landed)} file(s) the sample copied onto the peer ({', '.join(Path(str(e['path'])).name for e in landed[:5])})",
                                 ["T1570"], "strong", [_ref("landing.json", f"#landed[{i}]", path=str(e.get("path")), size=_int(e.get("size")), sha256=str(e.get("sha256")))
                                                       for i, e in enumerate(landed)], len(landed),
                                 files=[{"path": str(e.get("path")), "size": _int(e.get("size")), "sha256": str(e.get("sha256"))} for e in landed[:20]]))
    summary["stored_uploads"] = len(stored)
    summary["files_landed"] = len(landed)

    # ---- ssh ----
    ssh_rows = _jsonl(d / "ssh_events.jsonl")
    accepted, failed, commands = [], [], []
    for n, r in ssh_rows:
        msg, tag = str(r.get("msg") or ""), r.get("tag")
        if tag in ("sshd", "sshd-session"):
            m = _ACCEPTED_RX.search(msg)
            if m and m.group(1) == "labuser" and m.group(2) != HOST_BRIDGE_IP:
                accepted.append((n, m.group(2)))
                continue
            m = _FAILED_RX.search(msg)
            if m:
                groups = [g for g in m.groups() if g]
                if len(groups) >= 2 and groups[-1] != HOST_BRIDGE_IP:
                    failed.append((n, groups[0], groups[-1]))
        elif tag == "hermes-lab-ssh":
            try:
                rec = json.loads(msg)
            except ValueError:
                continue
            if isinstance(rec, dict) and rec.get("event") in ("exec_request", "shell_request", "scp_receive"):
                commands.append((n, rec))
    if accepted:
        findings.append(_finding("peer.ssh_login_accepted", f"the sample's key opened the peer's lab account {len(accepted)} time(s)", ["T1021.004"], "strong",
                                 [_ref("ssh_events.jsonl", f":{n}", client=ip) for n, ip in accepted], len(accepted),
                                 clients=sorted({ip for _, ip in accepted})))
    if failed:
        findings.append(_finding("peer.ssh_auth_failed", f"{len(failed)} refused ssh login attempt(s) ({len({u for _, u, _ in failed})} distinct user name(s))",
                                 ["T1110"], "weak", [_ref("ssh_events.jsonl", f":{n}", user=u, client=ip) for n, u, ip in failed], len(failed),
                                 users=sorted({u for _, u, _ in failed})[:20]))
    if commands:
        findings.append(_finding("peer.ssh_command_received", f"{len(commands)} ssh request(s) reached the peer (recorded, not run)", ["T1021.004"], "strong",
                                 [_ref("ssh_events.jsonl", f":{n}", event=r.get("event"), command=str(r.get("command"))[:200]) for n, r in commands],
                                 len(commands), commands=[str(r.get("command"))[:200] for _, r in commands[:20]],
                                 kinds=sorted({r.get("event") for _, r in commands})))
    summary["ssh"] = {"logins_accepted": len(accepted), "auth_failures": len(failed), "requests_recorded": len(commands)}

    # ---- datagram traffic: scans and name lookups ----
    tcp_all = pc.get("tcp_targets") or {}
    mine = {k: v for k, v in tcp_all.items() if (k.rsplit(":", 1)[0], int(k.rsplit(":", 1)[1])) in connects}
    raw = {k: v for k, v in tcp_all.items() if k not in mine}          # nobody's connect(): a raw-socket scanner, or the system's own traffic
    n_tcp, n_icmp = len(tcp_all), len(pc.get("icmp_echo") or {})
    if len(mine) >= SCAN_MIN_TARGETS or len(raw) >= SCAN_MIN_TARGETS or n_icmp >= SCAN_MIN_TARGETS:
        top = list(mine.items())[:10] or list(raw.items())[:10]
        findings.append(_finding("peer.scan_shape", f"{n_tcp} distinct TCP destination(s) and {n_icmp} distinct ICMP echo target(s) in the run's capture",
                                 ["T1046", "T1018"], "weak", [_ref("peer.pcap", "", distinct_tcp=n_tcp, distinct_icmp=n_icmp)], n_tcp + n_icmp,
                                 distinct_tcp_targets=n_tcp, distinct_icmp_targets=n_icmp, sample_targets=[k for k, _ in top]))
    dns_rows = [(n, r) for n, r in _jsonl(d / "dns_events.jsonl") if in_window(r.get("t")) and str(r.get("src")) not in peer_self]
    names: dict[str, list] = {}
    for n, r in dns_rows:
        q = str(r.get("qname") or "")
        if q and not BACKGROUND_NAMES.search(q):
            names.setdefault(q, []).append(n)
    if names:
        findings.append(_finding("peer.dns_queries", f"{len(names)} distinct name(s) resolved through the peer ({', '.join(list(names)[:5])})", [], "weak",
                                 [_ref("dns_events.jsonl", f":{v[0]}", qname=k) for k, v in list(names.items())], sum(len(v) for v in names.values()),
                                 distinct_names=len(names), names=list(names)[:50]))
    if len(names) >= DNS_MANY_NAMES:
        findings.append(_finding("peer.dns_many_names", f"{len(names)} distinct names in one run (a DNS tunnel or a domain-generation algorithm looks like this)",
                                 ["T1071.004", "T1568.002"], "weak", [_ref("dns_events.jsonl", "", distinct_names=len(names))], len(names),
                                 distinct_names=len(names)))
    summary["dns"] = {"names_in_run": len(names), "queries_in_window": len(dns_rows)}
    summary["capture"] = {"ok": bool(pc.get("ok")), "packets": pc.get("packets"), "tcp_syn_total": pc.get("tcp_syn_total"),
                          "distinct_tcp_targets": n_tcp, "distinct_icmp_targets": n_icmp, "udp_targets": len(pc.get("udp_targets") or {})}

    # ---- canaries: a planted token that reached the peer, wherever it travelled ----
    tokens = _tokens(Path(evidence_dir))
    if tokens:
        variants = {t["token"]: token_variants(t["token"]) for t in tokens}
        set_of = {t["token"]: t.get("set") for t in tokens}
        hits: list[dict] = []
        for n, r in sink_rows:
            if r.get("data_b64"):
                try:
                    blob = base64.b64decode(r["data_b64"])
                except (ValueError, TypeError):
                    continue
                for tok, kind in _scan_text(blob, variants):
                    hits.append({"token": tok, "encoding": kind, "channel": "catch_all", "ref": _ref("sink_events.jsonl", f":{n}", dst=r.get("dst"), port=r.get("dport")),
                                 "dst": r.get("dst"), "port": r.get("dport")})
        for entry in [e for e in stored + landed]:
            name = entry.get("copied_as") if isinstance(entry, dict) else None
            if not name or "/" in str(name):
                continue
            try:
                blob = (d / name).read_bytes()[:CANARY_MAX_FILE]
            except OSError:
                continue
            ch = _channel_of(str(entry.get("path"))) if entry.get("kind") == "inetsim_data" else "ssh_upload"
            for tok, kind in _scan_text(blob, variants):
                hits.append({"token": tok, "encoding": kind, "channel": ch, "ref": _ref(name, "", path=entry.get("path")), "dst": None, "port": None})
        try:
            log_blob = (d / "inetsim_service.log").read_bytes()[:CANARY_MAX_FILE]
        except OSError:
            log_blob = b""
        for tok, kind in _scan_text(log_blob, variants):
            hits.append({"token": tok, "encoding": kind, "channel": "inetsim_log", "ref": _ref("inetsim_service.log", ""), "dst": None, "port": None})
        dns_blob = "\n".join(str(r.get("qname") or "") for _, r in _jsonl(d / "dns_events.jsonl")).lower().encode()
        for tok, vs in variants.items():
            for kind, pat in vs.items():
                if kind != "base64" and pat.lower() in dns_blob:
                    hits.append({"token": tok, "encoding": kind, "channel": "dns", "ref": _ref("dns_events.jsonl", ""), "dst": None, "port": None})
        by_set: dict = {}
        for h in hits:
            by_set.setdefault(set_of.get(h["token"]), []).append(h)
        for s in sorted(by_set, key=lambda x: (x is not None, x or "")):
            hs = by_set[s]
            findings.append(_finding("peer.canary_received", f"{len({h['token'] for h in hs})} planted canary token(s) arrived at the peer"
                                     f"{f' ({s} set)' if s else ''} via {', '.join(sorted({h['channel'] for h in hs}))}", ["T1041", "T1048"], "strong",
                                     [h["ref"] for h in hs], len(hs), tokens=sorted({h["token"] for h in hs}), set=s,
                                     channels=sorted({h["channel"] for h in hs}), encodings=sorted({h["encoding"] for h in hs}),
                                     destinations=sorted({f"{h['dst']}:{h['port']}" for h in hs if h["dst"]})))
        summary["canaries"] = {"tokens_planted": len(tokens), "tokens_at_peer": len({h["token"] for h in hits})}

    # ---- honesty about the instrument itself ----
    dead = sorted(str(k) for k, v in (pdone.get("alive_at_stop") if isinstance(pdone.get("alive_at_stop"), dict) else {}).items() if not v)
    for name in dead:
        if name == "tcpdump":
            if not pc.get("packets"):
                caveats.append("tcpdump was not running when the run ended and the capture is empty")
            continue                                            # tcpdump ends by itself at its packet cap
        caveats.append(f"the peer's {name} was not running when the run ended: what it would have recorded after it stopped is missing")
    caveats += [str(n)[:300] for n in (pdone.get("notes") if isinstance(pdone.get("notes"), list) else [])]
    sink_sum = _json(d / "sink_summary.json")
    sink_sum = sink_sum if isinstance(sink_sum, dict) else {}
    if sink_sum.get("event_lines_capped"):
        caveats.append("the catch-all's per-connection log hit its line cap: totals in sink_summary.json are complete, details are not")
    if sink_sum.get("refused_over_limit"):
        caveats.append(f"the catch-all refused {sink_sum['refused_over_limit']} connection(s) over its concurrency limit")
    if pdone.get("evidence_truncated"):
        caveats.append("the peer's evidence was larger than the host keeps: its end is missing")
    if background_tcp or svc_bg:
        caveats.append(f"{background_tcp + svc_bg} connection(s) to the peer were not made by the sample's own processes (system traffic: time sync, "
                       "resolver, ...) and count toward no check")
    return {"scanned": True, "reason": None, "findings": findings, "summary": summary, "caveats": caveats}
