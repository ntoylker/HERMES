"""Unit tests for the peer-side helpers that need no root and no VM (tier2/fakenet/peer/peer_ctl.py, lab_ssh_force.py).
python -m unittest tier2.tests.test_fakenet_peer"""
import os
import re
import tempfile
import time
import unittest
from pathlib import Path

from tier2.fakenet.peer import lab_ssh_force as F
from tier2.fakenet.peer import peer_ctl as C


class Firewall(unittest.TestCase):
    def setUp(self):
        self.nft = C.render_nft("enp1s0", ["192.168.100.2", "192.168.100.50"])

    def test_unlisted_tcp_and_udp_go_to_the_sink_and_listed_ones_to_themselves(self):
        self.assertIn(f"tcp dport != {{ {', '.join(map(str, C.DIRECT_TCP + (C.SINK_PORT,)))} }} redirect to :{C.SINK_PORT}", self.nft)
        self.assertIn(f"udp dport != {{ {', '.join(map(str, C.DIRECT_UDP + (C.SINK_PORT,)))} }} redirect to :{C.SINK_PORT}", self.nft)
        self.assertEqual(len(re.findall(r"meta l4proto (tcp|udp) redirect\n", self.nft)), 2)

    def test_the_catch_all_rules_come_before_the_redirect_to_itself_rules(self):
        lines = [l.strip() for l in self.nft.splitlines() if "redirect" in l]
        self.assertIn("!=", lines[0])
        self.assertNotIn("!=", lines[1])

    def test_icmp_to_any_other_address_is_rewritten_to_the_peer(self):
        self.assertIn("ip protocol icmp ip daddr != { 192.168.100.2, 192.168.100.50 } dnat to 192.168.100.2", self.nft)

    def test_only_the_lab_nic_is_touched_and_nothing_is_forwarded_or_dropped_here(self):
        self.assertEqual(set(re.findall(r'iifname "([^"]+)"', self.nft)), {"enp1s0"})
        self.assertNotIn("forward", self.nft)
        self.assertNotIn("masquerade", self.nft)
        self.assertNotIn("snat", self.nft)

    def test_it_replaces_its_own_table_in_one_transaction(self):
        self.assertTrue(self.nft.startswith("table ip hermes_peer\ndelete table ip hermes_peer\n"))

    def test_every_direct_port_has_a_real_listener_configured(self):
        conf = C.render_inetsim_conf("192.168.100.2")
        services = set(re.findall(r"start_service (\w+)", conf))
        self.assertEqual(services, set(C.INETSIM_SERVICES))
        self.assertNotIn("dns", services)                          # lab_dns answers port 53
        self.assertTrue({"http", "https", "smtp", "ftp", "pop3", "irc"} <= services)
        self.assertIn("http_fakemode yes", conf)
        self.assertIn("http_default_fakefile sample.html text/html", conf)          # else every path is a 404
        self.assertIn("https_default_fakefile sample.html text/html", conf)
        self.assertIn("dns_default_ip 192.168.100.2", conf)
        for noisy in ("chargen", "echo", "discard", "daytime", "quotd"):  # services that stream or reflect data: never started
            self.assertNotIn(noisy, conf)


class Evidence(unittest.TestCase):
    def test_copy_files_is_flat_bounded_and_skips_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "src").mkdir()
            out = tmp / "out"
            out.mkdir()
            entries = []
            for i in range(5):
                p = tmp / "src" / f"f{i}"
                p.write_bytes(b"x" * (10 + i))
                entries.append(C.describe(str(p), "landed"))
            os.symlink("/etc/passwd", tmp / "src" / "link")
            entries.append(C.describe(str(tmp / "src" / "link"), "landed"))
            self.assertEqual(entries[-1]["type"], "symlink")
            counters = {"files": 0, "bytes": 0}
            old = C.MAX_COPY_FILES
            C.MAX_COPY_FILES = 3
            try:
                C.copy_files(entries, out, "landed", counters)
            finally:
                C.MAX_COPY_FILES = old
            copied = [e["copied_as"] for e in entries]
            self.assertEqual(sum(c is not None for c in copied), 3)
            self.assertIsNone(copied[-1])                              # the symlink is never followed
            self.assertTrue(all("/" not in c for c in copied if c))
            self.assertEqual(sorted(p.name for p in out.iterdir()), sorted(c for c in copied if c))

    def test_an_oversized_file_is_listed_but_not_copied(self):
        with tempfile.TemporaryDirectory() as tmp:
            big = Path(tmp, "big")
            big.write_bytes(b"y" * 100)
            e = C.describe(str(big), "landed")
            old = C.MAX_COPY_FILE
            C.MAX_COPY_FILE = 50
            try:
                C.copy_files([e], Path(tmp), "landed", {"files": 0, "bytes": 0})
            finally:
                C.MAX_COPY_FILE = old
            self.assertIsNone(e["copied_as"])
            self.assertEqual(e["size"], 100)
            self.assertEqual(len(e["sha256"]), 64)

    def test_landed_files_finds_only_new_files_of_that_user(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "old").write_text("before")
            marker = tmp / "marker"
            marker.touch()
            time.sleep(0.05)
            os.utime(tmp / "old", (1, 1))
            (tmp / "new").write_text("after")
            found = C.landed_files(str(marker), os.getuid(), (str(tmp),))
            self.assertIn(str(tmp / "new"), found)
            self.assertNotIn(str(tmp / "old"), found)
            self.assertEqual(C.landed_files(str(marker), os.getuid() + 12345, (str(tmp),)), [])

    def test_the_login_stamp_is_not_counted_as_a_landed_file(self):
        self.assertTrue("/home/labuser/.cache/motd.legal-displayed".startswith(C.LANDING_NOISE))


class SshForcedCommand(unittest.TestCase):
    def test_a_plain_upload_is_allowed(self):
        self.assertEqual(F.scp_sink_argv("scp -t /tmp/x"), ["/usr/bin/scp", "-t", "/tmp/x"])
        self.assertEqual(F.scp_sink_argv("scp -r -p -t /srv/dir"), ["/usr/bin/scp", "-r", "-p", "-t", "/srv/dir"])
        self.assertEqual(F.scp_sink_argv("/usr/bin/scp -d -t /tmp"), ["/usr/bin/scp", "-d", "-t", "/tmp"])

    def test_reading_files_back_or_anything_else_is_refused(self):
        for cmd in ("scp -f /etc/passwd", "scp -t /a /b", "scp -t", "scp -t -S /bin/sh /x", "scp -o ProxyCommand=sh -t /x",
                    "sh -c 'scp -t /x'", "uname -a", "cat /etc/shadow", "scp -t /x; id", "scp -t '/x", ""):
            self.assertIsNone(F.scp_sink_argv(cmd), cmd)

    def test_shell_metacharacters_in_the_path_are_a_path_not_a_command(self):
        argv = F.scp_sink_argv("scp -t '/tmp/a b;id'")
        self.assertEqual(argv, ["/usr/bin/scp", "-t", "/tmp/a b;id"])          # an argv element: no shell ever sees it


if __name__ == "__main__":
    unittest.main()
