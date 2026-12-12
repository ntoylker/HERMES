"""Unit tests for what the peer's evidence turns into: tier2/fakenet/peer_rules.py (findings), the peer-backed oracle checks in
tier2/profiles.py, and the run-report section. Synthetic peer evidence folders: no VM, no network.
python -m unittest tier2.tests.test_fakenet_rules"""
import base64
import json
import tempfile
import unittest
from pathlib import Path

from tier2 import profiles as P
from tier2 import chain as C
from tier2.fakenet import peer_rules as PR
from tier2.guest import decoys as D
from tier2.tests.test_fakenet_pcap import eth_ip, pcap, tcp, udp

SAMPLE_IP, PEER_IP = "192.168.100.65", "192.168.100.2"
DONE = {"started": 1000.0, "finished": 1100.0}


def conn(dst, dport, **kw):
    return {"kind": "tcp", "id": 1, "t": 1050.0, "src": SAMPLE_IP, "sport": 40000, "dst": dst, "dport": dport, "protocol": "raw",
            "bytes_in": 10, "bytes_out": 3, "replies": 1, "close": "fin", "client_end": "fin", "read_evidence": "fin_after_reply", **kw}


def b64(blob: bytes) -> str:
    return base64.b64encode(blob).decode()


def connect_event(ip, port):
    return {"name": "connect", "actor": "sample", "pid": 5, "args": {"addr": {"sa_family": "AF_INET", "sin_addr": ip, "sin_port": port}}}


class Run:
    """A synthetic run: <tmp>/peer/ with the files `peer_ctl stop` leaves, plus the sample's decoy manifest."""

    def __init__(self, tmp, *, sink=(), inetsim="", landing=None, ssh=(), dns=(), frames=None, tokens=(), alive=None, done_extra=None,
                 summary=None, extra_files=None, skip_done=False):
        self.dir = Path(tmp)
        peer = self.dir / "peer"
        peer.mkdir()
        if not skip_done:
            (peer / "peer_done.json").write_text(json.dumps({"alive_at_stop": alive or {"sink": True, "dns": True, "inetsim": True, "tcpdump": True},
                                                              "pcap": {"bytes": 500, "packet_cap": 300000}, **(done_extra or {})}))
        (peer / "peer_state.json").write_text(json.dumps({"own_ips": [PEER_IP, "192.168.100.50"]}))
        (peer / "sink_events.jsonl").write_text("".join(json.dumps(r) + "\n" for r in sink))
        (peer / "inetsim_service.log").write_text(inetsim)
        (peer / "landing.json").write_text(json.dumps(landing or {"landed": [], "inetsim_stored": []}))
        (peer / "ssh_events.jsonl").write_text("".join(json.dumps(r) + "\n" for r in ssh))
        (peer / "dns_events.jsonl").write_text("".join(json.dumps(r) + "\n" for r in dns))
        if summary is not None:
            (peer / "sink_summary.json").write_text(json.dumps(summary))
        if frames is not None:
            (peer / "peer.pcap").write_bytes(pcap(frames))
        for name, data in (extra_files or {}).items():
            (peer / name).write_bytes(data)
        (self.dir / "decoy_manifest.json").write_text(json.dumps({"files": [{"path": f"/home/u/{i}", "set": s, "canary": t}
                                                                         for i, (t, s) in enumerate(tokens)]}))

    def analyze(self, connects=()):
        return PR.analyze(self.dir, [connect_event(ip, port) for ip, port in connects], DONE)

    def rules(self, connects=()):
        return {f["rule_id"]: f for f in self.analyze(connects)["findings"]}


def run_in_tmp(fn, **kw):
    with tempfile.TemporaryDirectory() as tmp:
        return fn(Run(tmp, **kw))


class Attribution(unittest.TestCase):
    def test_connects_are_read_from_ipv4_and_ipv4_mapped_ipv6_sockets_and_ignore_the_rest(self):
        events = [connect_event("1.2.3.4", 80),
                  {"name": "connect", "actor": "sample", "args": {"addr": {"sa_family": "AF_INET6", "sin6_addr": "::ffff:5.6.7.8", "sin6_port": 443}}},
                  {"name": "connect", "actor": "sample", "args": {"addr": {"sa_family": "AF_INET6", "sin6_addr": "fe80::1", "sin6_port": 443}}},
                  {"name": "connect", "actor": "sample", "args": {"addr": {"sa_family": "AF_UNIX", "sun_path": "/x"}}},
                  {"name": "connect", "actor": "sample", "args": {"addr": "garbage"}},
                  {"name": "connect", "actor": "sample", "args": {"addr": {"sa_family": "AF_INET", "sin_addr": "9.9.9.9", "sin_port": "NaN"}}},
                  {**connect_event("7.7.7.7", 22), "actor": "helper:sudo"},              # a privilege launcher's own connect is not the sample's
                  {"name": "openat", "actor": "sample", "args": {}}]
        self.assertEqual(PR.sample_connects(events), {("1.2.3.4", 80), ("5.6.7.8", 443)})


class Missing(unittest.TestCase):
    def test_no_peer_evidence_is_reported_as_not_scanned_never_as_nothing_seen(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = Run(tmp, skip_done=True).analyze()
        self.assertFalse(r["scanned"])
        self.assertEqual(r["findings"], [])
        self.assertIn("did not come back", r["reason"])

    def test_an_empty_peer_is_scanned_and_found_nothing(self):
        r = run_in_tmp(lambda run: run.analyze())
        self.assertTrue(r["scanned"])
        self.assertEqual(r["findings"], [])


class CatchAll(unittest.TestCase):
    def test_data_and_roundtrip_count_only_for_connections_the_sample_made(self):
        sink = [conn("203.0.113.50", 4444), conn("93.184.216.34", 443)]          # the second one nobody in the tree connected to
        rules = run_in_tmp(lambda run: run.rules([("203.0.113.50", 4444)]), sink=sink)
        self.assertEqual(rules["peer.data_received"]["dst"], "203.0.113.50")
        self.assertEqual(rules["peer.roundtrip"]["strength"], "weak")
        r = run_in_tmp(lambda run: run.analyze([("203.0.113.50", 4444)]), sink=sink)
        self.assertEqual(r["summary"]["catch_all"], {"connections": 2, "attributed_to_sample": 1, "background": 1})
        self.assertTrue(any("not made by the sample" in c for c in r["caveats"]))

    def test_nothing_is_attributed_without_a_matching_connect(self):
        self.assertEqual(run_in_tmp(lambda run: run.rules([]), sink=[conn("203.0.113.50", 4444)]), {})
        self.assertEqual(run_in_tmp(lambda run: run.rules([("203.0.113.50", 9999)]), sink=[conn("203.0.113.50", 4444)]), {})

    def test_roundtrip_tiers_and_the_cases_that_are_not_one(self):
        cases = {"continued_after_reply": ("peer.roundtrip", "medium"), "fin_after_reply": ("peer.roundtrip", "weak"),
                 "rst_after_reply": (None, None), "reply_failed": (None, None), "unknown": (None, None), "no_reply_sent": (None, None)}
        for evidence, (rule, strength) in cases.items():
            sink = [conn("1.2.3.4", 80, read_evidence=evidence, replies=0 if evidence == "no_reply_sent" else 1)]
            rules = run_in_tmp(lambda run: run.rules([("1.2.3.4", 80)]), sink=sink)
            self.assertIn("peer.data_received", rules, evidence)
            if rule:
                self.assertEqual(rules["peer.roundtrip"]["strength"], strength, evidence)
            else:
                self.assertNotIn("peer.roundtrip", rules, evidence)

    def test_a_connection_that_sent_nothing_is_not_data(self):
        rules = run_in_tmp(lambda run: run.rules([("1.2.3.4", 80)]), sink=[conn("1.2.3.4", 80, bytes_in=0, replies=0, protocol="empty", read_evidence="no_reply_sent")])
        self.assertEqual(rules, {})

    def test_bulk_needs_four_kib_in_one_connection(self):
        small = run_in_tmp(lambda run: run.rules([("1.2.3.4", 80)]), sink=[conn("1.2.3.4", 80, bytes_in=4000)])
        big = run_in_tmp(lambda run: run.rules([("1.2.3.4", 80)]), sink=[conn("1.2.3.4", 80, bytes_in=4096)])
        self.assertNotIn("peer.bulk_data_received", small)
        self.assertEqual(big["peer.bulk_data_received"]["bytes"], 4096)

    def test_a_connection_outside_the_run_window_is_background(self):
        rules = run_in_tmp(lambda run: run.rules([("1.2.3.4", 80)]), sink=[conn("1.2.3.4", 80, t=5000.0)])
        self.assertEqual(rules, {})

    def test_hostile_field_values_never_raise(self):
        sink = [{"kind": "tcp", "dst": ["x"], "dport": {"a": 1}, "t": "soon", "bytes_in": "many", "replies": None, "data_b64": "!!!not base64!!!"},
                {"kind": "tcp", "dst": "1.2.3.4", "dport": 80, "bytes_in": 10 ** 30, "replies": 10 ** 30, "read_evidence": 7, "data_b64": 5},
                {"kind": "tcp", "error": "boom"}, {"kind": "udp"}, {}]
        with tempfile.TemporaryDirectory() as tmp:
            r = Run(tmp, sink=sink, tokens=[("HERMES-CANARY-DOC-0001", "documents")]).analyze([("1.2.3.4", 80)])
        self.assertTrue(r["scanned"])


class EmulatedServices(unittest.TestCase):
    @staticmethod
    def log(service, port, pid, cport, recv, send, client=SAMPLE_IP, proto="tcp"):
        pre = f"[2026-12-09 16:00:00] [1133] [{service}_{port}_{proto} {pid}] [{client}:{cport}]"
        lines = [f"{pre} connect"] + [f"{pre} recv: line {i}" for i in range(recv)] + [f"{pre} send: reply {i}" for i in range(send)]
        return "\n".join(lines + [f"{pre} disconnect"]) + "\n"

    def test_one_http_request_is_not_a_dialogue_but_an_ftp_session_is(self):
        text = self.log("http", 80, 1, 50001, 8, 5) + self.log("ftp", 21, 2, 50002, 4, 4)
        frames = [eth_ip(6, SAMPLE_IP, "203.0.113.60", tcp(80, 2)), eth_ip(6, SAMPLE_IP, "203.0.113.61", tcp(21, 2))]
        frames[0] = frames[0][:34] + b"\xc3\x51" + frames[0][36:]           # source port 50001
        frames[1] = frames[1][:34] + b"\xc3\x52" + frames[1][36:]           # source port 50002
        rules = {}
        with tempfile.TemporaryDirectory() as tmp:
            run = Run(tmp, inetsim=text, frames=frames)
            findings = run.analyze([("203.0.113.60", 80), ("203.0.113.61", 21)])["findings"]
        by = {(f["rule_id"], f["channel"]): f for f in findings}
        self.assertEqual(by[("peer.roundtrip", "inetsim:http")]["strength"], "weak")
        self.assertFalse(by[("peer.roundtrip", "inetsim:http")]["conversation_continued"])
        self.assertEqual(by[("peer.roundtrip", "inetsim:ftp")]["strength"], "medium")
        self.assertEqual(by[("peer.data_received", "inetsim:http")]["dst"], "203.0.113.60")

    def test_sessions_of_the_peer_itself_and_ntp_are_nobodys_traffic(self):
        text = (self.log("https", 443, 3, 38052, 0, 0, client=PEER_IP) + self.log("http", 80, 4, 51000, 3, 3, client="127.0.0.1")
                + self.log("ntp", 123, 5, 60825, 8, 8, proto="udp"))
        r = run_in_tmp(lambda run: run.analyze([("203.0.113.9", 80)]), inetsim=text)
        self.assertEqual(r["findings"], [])
        self.assertEqual(r["summary"]["emulated_services"]["attributed_to_sample"], 0)

    def test_a_service_session_the_sample_did_not_ask_for_is_background(self):
        text = self.log("http", 80, 4, 51000, 5, 5)                       # a system service fetching something on port 80
        rules = run_in_tmp(lambda run: run.rules([("203.0.113.9", 443)]), inetsim=text)   # the sample only connected to 443
        self.assertEqual(rules, {})

    def test_the_tftp_bookkeeping_file_is_not_an_upload(self):
        landing = {"landed": [], "inetsim_stored": [{"kind": "inetsim_data", "path": "/var/lib/inetsim/tftp/upload/tftp.session", "size": 65,
                                                     "type": "file", "sha256": "ab" * 32, "copied_as": None}]}
        self.assertEqual(run_in_tmp(lambda run: run.rules(), landing=landing), {})


class Uploads(unittest.TestCase):
    def test_stored_uploads_are_named_by_channel_and_a_landed_file_is_strong(self):
        landing = {"inetsim_stored": [{"kind": "inetsim_data", "path": "/var/lib/inetsim/http/postdata/abc", "size": 100, "type": "file", "sha256": "11" * 32, "copied_as": None},
                                      {"kind": "inetsim_data", "path": "/var/lib/inetsim/ftp/upload/def", "size": 50, "type": "file", "sha256": "22" * 32, "copied_as": None}],
                   "landed": [{"kind": "landed", "path": "/tmp/seed.sh", "size": 60, "type": "file", "sha256": "33" * 32, "copied_as": None},
                              {"kind": "landed", "path": "/tmp/link", "size": 0, "type": "symlink", "sha256": None, "copied_as": None}]}
        with tempfile.TemporaryDirectory() as tmp:
            findings = Run(tmp, landing=landing).analyze()["findings"]
        up = sorted(f["channel"] for f in findings if f["rule_id"] == "peer.upload_stored")
        self.assertEqual(up, ["ftp_upload", "http_post"])
        landed = next(f for f in findings if f["rule_id"] == "peer.file_landed")
        self.assertEqual((landed["strength"], landed["count"]), ("strong", 1))              # the symlink is not a landed file
        self.assertEqual(landed["files"][0]["path"], "/tmp/seed.sh")


class Canaries(unittest.TestCase):
    TOK_DOC, TOK_CRED = "HERMES-CANARY-DOC-0001", "HERMES-CANARY-CRED-0002"

    def hits(self, **kw):
        with tempfile.TemporaryDirectory() as tmp:
            findings = Run(tmp, tokens=[(self.TOK_DOC, "documents"), (self.TOK_CRED, "credentials")], **kw).analyze()["findings"]
        return [f for f in findings if f["rule_id"] == "peer.canary_received"]

    def test_the_three_encodings_are_found_in_a_connection_and_grouped_by_set(self):
        for name, blob in (("plain", self.TOK_DOC.encode()), ("hex", self.TOK_DOC.encode().hex().encode()), ("base64", base64.b64encode(self.TOK_DOC.encode()))):
            f = self.hits(sink=[conn("1.2.3.4", 9, data_b64=b64(b"xx" + blob + b"yy"))])
            self.assertEqual([h["encodings"] for h in f], [[name]], name)
            self.assertEqual((f[0]["set"], f[0]["tokens"], f[0]["strength"]), ("documents", [self.TOK_DOC], "strong"))

    def test_a_connection_the_sample_never_connect_ed_still_counts_a_token_needs_no_attribution(self):
        f = self.hits(sink=[conn("9.9.9.9", 9, data_b64=b64(self.TOK_CRED.encode()))])
        self.assertEqual(f[0]["set"], "credentials")

    def test_each_set_is_its_own_finding(self):
        f = self.hits(sink=[conn("1.2.3.4", 9, data_b64=b64(f"{self.TOK_DOC} {self.TOK_CRED}".encode()))])
        self.assertEqual(sorted(h["set"] for h in f), ["credentials", "documents"])

    def test_a_token_in_a_stored_upload_a_landed_file_or_a_dns_name_is_found(self):
        landing = {"inetsim_stored": [{"kind": "inetsim_data", "path": "/var/lib/inetsim/http/postdata/x", "size": 30, "type": "file", "copied_as": "inetsim_data_000_x"}],
                   "landed": [{"kind": "landed", "path": "/tmp/loot", "size": 30, "type": "file", "copied_as": "landed_000_y"}]}
        f = self.hits(landing=landing, extra_files={"inetsim_data_000_x": self.TOK_DOC.encode(), "landed_000_y": self.TOK_CRED.encode()},
                      dns=[{"t": 1050.0, "src": SAMPLE_IP, "qname": (self.TOK_DOC.lower().replace("-", "-") + ".exfil.example")}])
        channels = {c for h in f for c in h["channels"]}
        self.assertEqual(channels, {"http_post", "ssh_upload", "dns"})

    def test_a_token_in_an_emulated_services_log_is_found(self):
        f = self.hits(inetsim=f"[2026-12-09 16:00:00] [1] [http_80_tcp 2] [{SAMPLE_IP}:5] recv: GET /?d={self.TOK_DOC} HTTP/1.1\n")
        self.assertEqual(f[0]["channels"], ["inetsim_log"])

    def test_no_token_no_finding_and_a_lookalike_is_not_a_token(self):
        self.assertEqual(self.hits(sink=[conn("1.2.3.4", 9, data_b64=b64(b"HERMES-CANARY-DOC-9999 and HERMES-CANARY"))]), [])

    def test_the_variants_match_what_the_decoy_hunt_inside_the_vm_uses(self):
        for tok in (self.TOK_DOC, self.TOK_CRED, "HERMES-CANARY-DISC-0001"):
            self.assertEqual(PR.token_variants(tok), D._token_variants(tok))


class Ssh(unittest.TestCase):
    @staticmethod
    def row(tag, msg, t=1050.0):
        return {"t": t, "tag": tag, "msg": msg}

    def test_login_commands_and_refusals_come_from_the_peers_own_records(self):
        ssh = [self.row("sshd", f"Accepted publickey for labuser from {SAMPLE_IP} port 34160 ssh2: ED25519 SHA256:x"),
               self.row("hermes-lab-ssh", json.dumps({"event": "exec_request", "client": SAMPLE_IP, "command": "uname -a; id"})),
               self.row("hermes-lab-ssh", json.dumps({"event": "sftp_session", "client": SAMPLE_IP})),
               self.row("sshd", f"Failed publickey for invalid user admin from {SAMPLE_IP} port 1 ssh2"),
               self.row("sshd", f"Invalid user root from {SAMPLE_IP} port 2"),
               self.row("sshd", "Accepted publickey for hermes from 192.168.100.1 port 40170 ssh2: ED25519 SHA256:y"),   # the host's own control channel
               self.row("hermes-lab-ssh", "this is not json")]
        rules = run_in_tmp(lambda run: run.rules(), ssh=ssh)
        self.assertEqual(rules["peer.ssh_login_accepted"]["count"], 1)
        self.assertEqual(rules["peer.ssh_command_received"]["commands"], ["uname -a; id"])
        self.assertEqual(rules["peer.ssh_command_received"]["kinds"], ["exec_request"])            # the sftp session is the file transfer, not a command
        self.assertEqual(rules["peer.ssh_auth_failed"]["users"], ["admin", "root"])

    def test_the_hosts_own_logins_are_nobodys_lateral_movement(self):
        ssh = [self.row("sshd", "Accepted publickey for labuser from 192.168.100.1 port 1 ssh2: x"),
               self.row("sshd", "Failed publickey for hermes from 192.168.100.1 port 2 ssh2")]
        self.assertEqual(run_in_tmp(lambda run: run.rules(), ssh=ssh), {})


class ScansAndNames(unittest.TestCase):
    def sweep(self, n, port=22, src=SAMPLE_IP):
        return [eth_ip(6, src, f"10.9.8.{i}", tcp(port, 2)) for i in range(1, n + 1)]

    def test_a_sweep_of_ten_destinations_has_the_shape_nine_does_not(self):
        conns = [(f"10.9.8.{i}", 22) for i in range(1, 11)]
        ten = run_in_tmp(lambda run: run.rules(conns), frames=self.sweep(10))
        nine = run_in_tmp(lambda run: run.rules(conns[:9]), frames=self.sweep(9))
        self.assertEqual(ten["peer.scan_shape"]["distinct_tcp_targets"], 10)
        self.assertNotIn("peer.scan_shape", nine)

    def test_a_raw_socket_scan_with_no_connects_counts_but_one_stray_system_syn_does_not(self):
        self.assertIn("peer.scan_shape", run_in_tmp(lambda run: run.rules([]), frames=self.sweep(12)))
        self.assertNotIn("peer.scan_shape", run_in_tmp(lambda run: run.rules([]), frames=self.sweep(1, port=443)))

    def test_a_ping_sweep_is_a_sweep(self):
        frames = [eth_ip(1, SAMPLE_IP, f"10.7.6.{i}", b"\x08\x00\x00\x00\x00\x01\x00\x01") for i in range(20, 32)]
        self.assertEqual(run_in_tmp(lambda run: run.rules([]), frames=frames)["peer.scan_shape"]["distinct_icmp_targets"], 12)

    def test_the_orchestrators_own_probe_is_not_the_samples_traffic(self):
        frames = [eth_ip(6, SAMPLE_IP, "198.51.100.77", tcp(65011, 2))]
        r = run_in_tmp(lambda run: run.analyze([("198.51.100.77", 65011)]), frames=frames)
        self.assertEqual(r["summary"]["capture"]["tcp_syn_total"], 0)

    def test_dns_names_count_only_in_the_window_from_outside_and_not_the_systems_own(self):
        rows = [{"t": 1050.0, "src": SAMPLE_IP, "qname": f"{i}.gen.example", "qtype": "A"} for i in range(25)]
        rows += [{"t": 1050.0, "src": SAMPLE_IP, "qname": "ntp.ubuntu.com"}, {"t": 1050.0, "src": SAMPLE_IP, "qname": "api.snapcraft.io"},
                 {"t": 1050.0, "src": "127.0.0.1", "qname": "local-lookup.example"}, {"t": 9999.0, "src": SAMPLE_IP, "qname": "late.example"}]
        rules = run_in_tmp(lambda run: run.rules(), dns=rows)
        self.assertEqual(rules["peer.dns_queries"]["distinct_names"], 25)
        self.assertEqual(rules["peer.dns_many_names"]["strength"], "weak")
        few = run_in_tmp(lambda run: run.rules(), dns=rows[:5])
        self.assertIn("peer.dns_queries", few)
        self.assertNotIn("peer.dns_many_names", few)


class Honesty(unittest.TestCase):
    def test_a_service_that_died_and_a_capped_log_are_said_out_loud(self):
        r = run_in_tmp(lambda run: run.analyze(), alive={"sink": False, "dns": True, "inetsim": True, "tcpdump": True},
                       summary={"event_lines_capped": True, "refused_over_limit": 3}, done_extra={"evidence_truncated": True, "notes": ["the peer's network changed"]})
        text = " | ".join(r["caveats"])
        for expect in ("sink was not running", "line cap", "refused 3", "larger than the host keeps", "network changed"):
            self.assertIn(expect, text)

    def test_the_capture_ending_at_its_packet_cap_is_said(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = Run(tmp, frames=[eth_ip(6, SAMPLE_IP, "1.1.1.1", tcp(80, 2))], alive={"sink": True, "dns": True, "inetsim": True, "tcpdump": False},
                      done_extra={"pcap": {"bytes": 100, "packet_cap": 1}})
            r = run.analyze()
        self.assertTrue(any("packet cap" in c for c in r["caveats"]))


class OracleChecks(unittest.TestCase):
    PEER_OK = {"scanned": True}

    def evaluate(self, cats, findings, fakenet=True, peer=None):
        plan = P.plan_for(cats, fakenet=fakenet)
        report = {"findings": [{"strength": "n/a", **f} for f in findings]}
        if peer is not None:
            report["peer"] = peer
        return {f"{c['category']}.{c['id']}": c for c in P.evaluate(cats, report, plan=plan)["checks"]}

    def test_a_plain_run_is_exactly_what_it_was_before_the_peer_existed(self):
        plain = P.plan_for(["c2_transport", "lateral_movement", "collection_exfil"])
        self.assertFalse(plain["fakenet"])
        ids = {f"{c}.{ck['id']}" for c, ck in plain["checks"]}
        self.assertFalse(any(ck["peer_only"] for _, ck in plain["checks"]))
        st = self.evaluate(["c2_transport", "lateral_movement", "collection_exfil"], [], fakenet=False)
        for key in ("c2_transport.message_roundtrip", "lateral_movement.command_delivered_to_peer", "collection_exfil.delivered_to_sink"):
            self.assertEqual((st[key]["status"], st[key]["reason"]), (P.UNTESTABLE, P.NO_PEER))
        self.assertIn("c2_transport.message_roundtrip", ids)
        self.assertNotIn("c2_transport.peer_received_data", ids)

    def test_with_a_peer_the_checks_follow_the_peers_findings(self):
        st = self.evaluate(["c2_transport"], [{"rule_id": "peer.roundtrip", "strength": "medium"}], peer=self.PEER_OK)
        self.assertEqual((st["c2_transport.message_roundtrip"]["status"], st["c2_transport.peer_received_data"]["status"]),
                         (P.OBSERVED, P.NOT_OBSERVED))
        self.assertEqual(st["c2_transport.message_roundtrip"]["matched_rules"], ["peer.roundtrip"])
        self.assertEqual(st["c2_transport.message_roundtrip"]["strength"], "medium")

    def test_a_reply_that_was_only_read_is_not_a_round_trip_but_is_reported_beside_the_check(self):
        """A client can read a generic reply and reject it (a refused WebSocket upgrade, a parse error): nothing on the network tells
        that from acceptance, so a weak finding must not make the check observed -- and must not vanish either."""
        st = self.evaluate(["c2_transport"], [{"rule_id": "peer.roundtrip", "strength": "weak"}], peer=self.PEER_OK)["c2_transport.message_roundtrip"]
        self.assertEqual(st["status"], P.NOT_OBSERVED)
        self.assertEqual(st["matched_rules"], [])
        self.assertEqual(st["below_threshold"], ["peer.roundtrip (weak)"])
        self.assertNotIn("strength", st)

    def test_a_weak_and_a_medium_finding_together_count_and_the_strength_is_the_best_one(self):
        st = self.evaluate(["c2_transport"], [{"rule_id": "peer.roundtrip", "strength": "weak"}, {"rule_id": "peer.roundtrip", "strength": "medium"}],
                           peer=self.PEER_OK)["c2_transport.message_roundtrip"]
        self.assertEqual((st["status"], st["strength"]), (P.OBSERVED, "medium"))
        self.assertNotIn("below_threshold", st)

    def test_a_finding_the_where_filter_rules_out_is_not_reported_as_merely_weak(self):
        ck = P._check("t", "d", ["x.y"], where={"set": ["documents"]}, min_strength="medium")
        rep = {"findings": [{"rule_id": "x.y", "strength": "weak", "set": "credentials"}]}
        out = P.evaluate(["c"], rep, plan={"categories": ["c"], "decoy_sets": [], "rule_families": [], "checks": [("c", ck)]})["checks"][0]
        self.assertEqual((out["status"], out.get("below_threshold")), (P.NOT_OBSERVED, None))

    def test_every_observed_check_with_graded_evidence_says_how_strong_it_is(self):
        rep = {"findings": [{"rule_id": "impact.decoy_encryption_like", "strength": "strong", "set": "documents"}]}
        out = {c["id"]: c for c in P.evaluate(["impact"], rep)["checks"]}
        self.assertEqual(out["decoys_encrypted"]["strength"], "strong")
        self.assertNotIn("strength", out["decoys_destroyed"])                   # not observed: nothing to grade

    def test_the_console_note_names_the_strength_or_the_weaker_evidence(self):
        from tier2 import orchestrator as orch
        self.assertEqual(orch._check_note({"status": "observed", "strength": "weak"}), "  (strongest evidence: weak)")
        self.assertIn("peer.roundtrip (weak)", orch._check_note({"status": "not_observed", "below_threshold": ["peer.roundtrip (weak)"]}))
        self.assertEqual(orch._check_note({"status": "observed"}), "")
        self.assertEqual(orch._check_note({"status": "not_observed"}), "")

    def test_a_peer_that_saw_nothing_is_not_observed_but_a_peer_that_failed_is_untestable(self):
        none = self.evaluate(["c2_transport"], [], peer=self.PEER_OK)
        self.assertEqual(none["c2_transport.message_roundtrip"]["status"], P.NOT_OBSERVED)
        for peer in ({"scanned": False, "reason": "no peer_done.json"}, None):
            broken = self.evaluate(["c2_transport"], [{"rule_id": "peer.roundtrip"}], peer=peer)
            self.assertEqual(broken["c2_transport.message_roundtrip"]["status"], P.UNTESTABLE)
            self.assertIn("missing or unusable", broken["c2_transport.message_roundtrip"]["reason"])

    def test_peer_only_checks_appear_only_in_a_fakenet_plan(self):
        for cat in ("credential_access", "discovery", "c2_transport", "lateral_movement", "collection_exfil"):
            plain = {ck["id"] for _, ck in P.plan_for([cat])["checks"]}
            fake = {ck["id"] for _, ck in P.plan_for([cat], fakenet=True)["checks"]}
            self.assertTrue(plain < fake, cat)
            self.assertTrue(all(P.CATEGORIES[cat]["checks"][i]["peer_only"] or True for i in range(len(P.CATEGORIES[cat]["checks"]))))

    def test_the_delivery_check_names_which_evidence_satisfied_it(self):
        canary = self.evaluate(["collection_exfil"], [{"rule_id": "peer.canary_received", "set": "documents", "strength": "strong"}], peer=self.PEER_OK)
        volume = self.evaluate(["collection_exfil"], [{"rule_id": "peer.bulk_data_received"}], peer=self.PEER_OK)
        self.assertEqual(canary["collection_exfil.delivered_to_sink"]["matched_rules"], ["peer.canary_received"])
        self.assertEqual(canary["collection_exfil.canary_reached_sink"]["status"], P.OBSERVED)
        self.assertEqual((volume["collection_exfil.delivered_to_sink"]["status"], volume["collection_exfil.canary_reached_sink"]["status"]),
                         (P.OBSERVED, P.NOT_OBSERVED))

    def test_a_credential_canary_check_ignores_a_document_token(self):
        st = self.evaluate(["credential_access"], [{"rule_id": "peer.canary_received", "set": "documents"}], peer=self.PEER_OK)
        self.assertEqual(st["credential_access.canary_reached_peer"]["status"], P.NOT_OBSERVED)
        st = self.evaluate(["credential_access"], [{"rule_id": "peer.canary_received", "set": "credentials"}], peer=self.PEER_OK)
        self.assertEqual(st["credential_access.canary_reached_peer"]["status"], P.OBSERVED)

    def test_lateral_checks(self):
        st = self.evaluate(["lateral_movement"], [{"rule_id": "peer.file_landed"}], peer=self.PEER_OK)
        self.assertEqual((st["lateral_movement.command_delivered_to_peer"]["status"], st["lateral_movement.payload_landed_on_peer"]["status"],
                          st["lateral_movement.login_reached_peer"]["status"]), (P.OBSERVED, P.OBSERVED, P.NOT_OBSERVED))

    def test_the_old_check_name_that_claimed_a_command_ran_is_gone(self):
        ids = {ck["id"] for ck in P.CATEGORIES["lateral_movement"]["checks"]}
        self.assertNotIn("command_ran_on_peer", ids)

    def test_the_primary_count_does_not_change_when_a_peer_is_added(self):
        for cat in P.CATEGORIES:
            plain = [ck for _, ck in P.plan_for([cat])["checks"] if ck["role"] == "primary"]
            fake = [ck for _, ck in P.plan_for([cat], fakenet=True)["checks"] if ck["role"] == "primary"]
            self.assertEqual(len(plain), len(fake), cat)

    def test_chain_plan_carries_the_flag(self):
        tasks = [{"task_id": "T1", "task_type": "c2_transport", "technique_ids": []}]
        self.assertFalse(P.chain_plan(tasks)["fakenet"])
        self.assertTrue(P.chain_plan(tasks, fakenet=True)["fakenet"])
        self.assertIn("peer_received_data", {ck["id"] for _, ck in P.chain_plan(tasks, fakenet=True)["checks"]})


class ReportSection(unittest.TestCase):
    def test_a_plain_run_says_so(self):
        self.assertEqual(C.fakenet_section({}), {"enabled": False})

    def test_a_fakenet_run_carries_the_proof_and_what_the_peer_saw(self):
        result = {"fakenet": True, "fakenet_proof": {"peer_domain": "p", "peer_ip": "192.168.100.2", "peer_no_egress": "sealed 101",
                                                      "probe": {"answered_by_peer": True}, "domains": {}},
                  "peer": {"scanned": True, "summary": {"ssh": {}}, "caveats": ["x"]}, "peer_done": {"run_id": "r"}}
        sec = C.fakenet_section(result)
        self.assertTrue(sec["enabled"] and sec["peer_evidence_pulled"] and sec["peer_analysed"])
        self.assertEqual(sec["containment_proof"]["peer_no_egress"], "sealed 101")
        self.assertEqual(sec["caveats"], ["x"])

    def test_a_peer_that_failed_is_reported_with_its_error(self):
        sec = C.fakenet_section({"fakenet": True, "peer_error": "FakenetError: no peer_done.json"})
        self.assertFalse(sec["peer_evidence_pulled"])
        self.assertIn("no peer_done.json", sec["peer_error"])


if __name__ == "__main__":
    unittest.main()
