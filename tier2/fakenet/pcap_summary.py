"""Tier 2 fakenet, host side: summarise the peer's packet capture (peer.pcap) without any third-party library.

The capture is taken inside the peer on its only NIC, so it holds every packet the sample VM sent to or received from "the
network" -- including the ones no service answered. The bytes come from a run of untrusted code, so this reader is strictly
bounded: it never allocates by a length field it has not checked, never follows a pointer, and gives up on a damaged file
with the counts it has so far.

It reports what is needed to judge scanning and reachability (not payloads: those are the sink's and INetSim's records):
  tcp_targets   (destination, port) -> SYN count, for connection attempts from other hosts to the peer
  udp_targets   (destination, port) -> datagrams and bytes
  icmp_echo     destination -> echo requests
and the totals. Only IPv4 over Ethernet (the lab segment has nothing else); other frames are counted and skipped.
"""
import socket
import struct
from pathlib import Path

MAX_TARGETS = 5000          # distinct keys kept per table; more are counted in `overflow`
MAX_PACKET_LEN = 1 << 18
LINK_ETHERNET, LINK_SLL, LINK_SLL2 = 1, 113, 276


def _ip(b: bytes) -> str:
    return socket.inet_ntoa(b)


MAX_FLOWS = 20000           # (source port -> destination) pairs kept, so a service log line can be tied to where the sample was going


def summarize(path: Path, own_ips: set[str] | None = None, window: tuple[float, float] | None = None,
              exclude: set[tuple[str, int]] | None = None) -> dict:
    """Summary of a classic pcap file. `own_ips`: addresses of the peer itself; traffic FROM them is replies, not attempts.
    `window` = (start, end) epoch seconds: only packets in it count as attempts (the totals still cover the whole file).
    `exclude` = (address, port) pairs that are the orchestrator's own (its containment probe), never the sample's."""
    own = set(own_ips or ())
    excl = set(exclude or ())
    out = {"ok": False, "error": None, "packets": 0, "bytes": 0, "skipped_frames": 0, "linktype": None, "truncated_file": False,
           "tcp_syn_total": 0, "tcp_targets": {}, "udp_targets": {}, "icmp_echo": {}, "syn_flows": [], "overflow": 0,
           "first_ts": None, "last_ts": None}
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        out["error"] = f"cannot read the capture: {exc}"
        return out
    if len(data) < 24:
        out["error"] = "capture file is empty or shorter than a pcap header"
        return out
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian, nano = "<", magic == b"\x4d\x3c\xb2\xa1"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian, nano = ">", magic == b"\xa1\xb2\x3c\x4d"
    else:
        out["error"] = "not a classic pcap file"
        return out
    _, _, _, _, _, link = struct.unpack(endian + "HHiIII", data[4:24])
    out["linktype"] = link
    link_len = {LINK_ETHERNET: 14, LINK_SLL: 16, LINK_SLL2: 20}.get(link)
    if link_len is None:
        out["error"] = f"unsupported link type {link}"
        return out
    pos, n = 24, len(data)
    tcp, udp, icmp = {}, {}, {}

    def bump(table: dict, key, *vals) -> None:
        if key not in table and len(table) >= MAX_TARGETS:
            out["overflow"] += 1
            return
        row = table.setdefault(key, [0] * len(vals))
        for i, v in enumerate(vals):
            row[i] += v

    while pos + 16 <= n:
        ts_s, ts_f, caplen, origlen = struct.unpack(endian + "IIII", data[pos:pos + 16])
        pos += 16
        if caplen > MAX_PACKET_LEN or pos + caplen > n:
            out["truncated_file"] = True
            break
        pkt = data[pos:pos + caplen]
        pos += caplen
        out["packets"] += 1
        out["bytes"] += origlen
        ts = ts_s + ts_f / (1e9 if nano else 1e6)
        out["first_ts"] = ts if out["first_ts"] is None else out["first_ts"]
        out["last_ts"] = ts
        ip = _ipv4(pkt, link, link_len)
        if ip is None:
            out["skipped_frames"] += 1
            continue
        proto, src, dst, l4 = ip
        if src in own or (window and not window[0] <= ts <= window[1]):   # the peer's own replies / outside the run
            continue
        if proto == 6 and len(l4) >= 14:
            sport, dport = struct.unpack("!HH", l4[:4])
            flags = l4[13]
            if flags & 0x02 and not flags & 0x10 and (dst, dport) not in excl:   # SYN without ACK: a connection attempt
                out["tcp_syn_total"] += 1
                bump(tcp, (dst, dport), 1)
                if len(out["syn_flows"]) < MAX_FLOWS:
                    out["syn_flows"].append({"ts": round(ts, 3), "src": src, "sport": sport, "dst": dst, "dport": dport})
        elif proto == 17 and len(l4) >= 8:
            dport = struct.unpack("!H", l4[2:4])[0]
            if (dst, dport) not in excl:
                bump(udp, (dst, dport), 1, max(0, len(l4) - 8))
        elif proto == 1 and len(l4) >= 1 and l4[0] == 8 and (dst, 0) not in excl:   # echo request
            bump(icmp, dst, 1)
    out["tcp_targets"] = {f"{d}:{p}": v[0] for (d, p), v in sorted(tcp.items(), key=lambda kv: -kv[1][0])}
    out["udp_targets"] = {f"{d}:{p}": {"packets": v[0], "bytes": v[1]} for (d, p), v in sorted(udp.items(), key=lambda kv: -kv[1][0])}
    out["icmp_echo"] = {d: v[0] for d, v in sorted(icmp.items(), key=lambda kv: -kv[1][0])}
    out["ok"] = True
    return out


def _ipv4(pkt: bytes, link: int, link_len: int):
    """(protocol, src, dst, layer-4 bytes) of an IPv4 frame, or None."""
    if len(pkt) < link_len + 20:
        return None
    off = link_len
    if link == LINK_ETHERNET:
        ethertype = struct.unpack("!H", pkt[12:14])[0]
        if ethertype == 0x8100 and len(pkt) >= 18:        # one VLAN tag
            ethertype, off = struct.unpack("!H", pkt[16:18])[0], 18
        if ethertype != 0x0800:
            return None
    elif link == LINK_SLL:
        if struct.unpack("!H", pkt[14:16])[0] != 0x0800:
            return None
    elif link == LINK_SLL2:
        if struct.unpack("!H", pkt[0:2])[0] != 0x0800:
            return None
    if len(pkt) < off + 20 or pkt[off] >> 4 != 4:
        return None
    ihl = (pkt[off] & 0x0F) * 4
    if ihl < 20 or len(pkt) < off + ihl:
        return None
    if struct.unpack("!H", pkt[off + 6:off + 8])[0] & 0x1FFF:   # a later fragment: no transport header in it
        return None
    return pkt[off + 9], _ip(pkt[off + 12:off + 16]), _ip(pkt[off + 16:off + 20]), pkt[off + ihl:]
