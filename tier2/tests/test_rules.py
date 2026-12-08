"""Unit tests for tier2/rules.py on synthetic Tracee events (no VM, no execution). Run: python -m unittest tier2.tests.test_rules"""

import errno
import unittest

from tier2 import rules as R

ROOT = 100


def ev(name, pid=ROOT, ret=0, comm="python3", ppid=1, **args):
    return {"line": 0, "name": name, "ts": 0, "pid": pid, "ppid": ppid, "comm": comm, "uid": 1000, "ret": ret,
            "args": args}


def fopen(path, flags=0):
    return ev("security_file_open", pathname=path, flags=flags)


def sock(ip, port, ret, family="AF_INET"):
    key = "sin_addr" if family == "AF_INET" else "sin6_addr"
    return ev("connect", ret=ret, addr={"sa_family": family, key: ip, "sin_port": str(port)})


def signals(events):
    return R.analyze_events(events)["signals"]


class SensitiveFileAccess(unittest.TestCase):
    def test_shadow_read_is_strong_with_hint(self):
        r = R.analyze_events([fopen("/etc/shadow")])
        f = r["findings"][0]
        self.assertEqual(f["rule_id"], "file.sensitive_access.system_shadow")
        self.assertEqual((f["strength"], f["attack_hints"]), ("strong", ["T1003.008"]))

    def test_denied_open_is_reported_with_errno(self):
        r = R.analyze_events([ev("openat", ret=-errno.EACCES, pathname="/etc/shadow", flags=0)])
        self.assertEqual(r["findings"][0]["outcome"], "failed:EACCES")

    def test_successful_openat_not_double_counted(self):
        r = R.analyze_events([ev("openat", ret=3, pathname="creds.txt", flags=0), fopen("/w/credentials.txt")])
        self.assertEqual(sum(f["count"] for f in r["findings"]), 1)

    def test_private_key_and_pub_distinction(self):
        self.assertIn("file.sensitive_access.private_key", signals([fopen("/home/u/.ssh/id_ed25519")]))
        self.assertEqual(signals([fopen("/home/u/.ssh/id_ed25519.pub")]), [])

    def test_credential_store_files(self):
        self.assertIn("file.sensitive_access.credential_store_file", signals([fopen("/home/u/.aws/credentials")]))

    def test_write_vs_read_access(self):
        w = R.analyze_events([fopen("/w/fake_credentials.txt", flags=0o101)])["findings"][0]  # O_WRONLY|O_CREAT
        r = R.analyze_events([fopen("/w/fake_credentials.txt", flags=0)])["findings"][0]
        self.assertEqual((w["access"], r["access"]), ("write", "read"))

    def test_passwd_is_weak_not_credential_named(self):
        f = R.analyze_events([fopen("/etc/passwd")])["findings"][0]
        self.assertEqual((f["rule_id"], f["strength"]), ("file.sensitive_access.system_user_db", "weak"))

    def test_system_paths_with_credentialish_names_are_ignored(self):
        for p in ("/etc/pam.d/common-password", "/usr/lib/python3.12/getpass.py", "/etc/ssl/certs/ca-token.pem",
                  "/proc/self/status", "/usr/share/dict/words"):
            self.assertEqual(signals([fopen(p)]), [], p)

    def test_ordinary_python_startup_files_do_not_fire(self):
        paths = ["/etc/ld.so.cache", "/usr/bin/python3.12", "/usr/lib/python3.12/os.py", "/etc/localtime",
                 "/var/tmp/hermes-run/work/main.py", "/dev/null"]
        self.assertEqual(signals([fopen(p) for p in paths]), [])


class NetworkConnect(unittest.TestCase):
    def test_failed_connect_uses_real_errno_not_lsm_zero(self):
        # LSM/kprobe events report 0 for any observed attempt; only the syscall's -101 is the truth.
        events = [ev("security_socket_connect", ret=0), ev("net_tcp_connect", ret=0),
                  sock("192.0.2.1", 4444, -errno.ENETUNREACH)]
        r = R.analyze_events(events)
        self.assertEqual([f["outcome"] for f in r["findings"]], ["failed:ENETUNREACH"])

    def test_connected_and_in_progress_distinguished(self):
        r = R.analyze_events([sock("10.0.0.5", 80, 0), sock("10.0.0.6", 80, -errno.EINPROGRESS)])
        self.assertEqual([f["outcome"] for f in r["findings"]], ["connected", "in_progress"])

    def test_scope_classification(self):
        r = R.analyze_events([sock("127.0.0.1", 1, 0), sock("192.168.100.1", 1, 0), sock("8.8.8.8", 53, 0),
                              sock("192.0.2.1", 4444, 0), sock("169.254.1.1", 1, 0)])
        self.assertEqual([f["dst_scope"] for f in r["findings"]],
                         ["loopback", "private", "public", "reserved", "reserved"])

    def test_ipv6_and_dedup(self):
        r = R.analyze_events([sock("::1", 9, -errno.ECONNREFUSED, "AF_INET6")] + [sock("1.2.3.4", 5, -111)] * 3)
        self.assertEqual(sorted(f["count"] for f in r["findings"]), [1, 3])

    def test_unix_and_netlink_sockets_ignored(self):
        e = ev("connect", ret=0, addr={"sa_family": "AF_UNIX", "sun_path": "/run/x"})
        self.assertEqual(signals([e]), [])

    def test_no_hints_from_transport_alone(self):
        self.assertEqual(R.analyze_events([sock("8.8.8.8", 53, 0)])["findings"][0]["attack_hints"], [])


class ChildProcesses(unittest.TestCase):
    def exec_(self, path, argv, pid=200):
        return ev("sched_process_exec", pid=pid, comm=path.rsplit("/", 1)[-1], ppid=ROOT, pathname=path, argv=argv)

    def test_targets_own_exec_is_not_a_child(self):
        self.assertEqual(signals([ev("sched_process_exec", pathname="/usr/bin/python3.12", argv=["python3", "t.py"])]), [])

    def test_shell_spawn(self):
        r = R.analyze_events([ev("sched_process_exec", pathname="/usr/bin/python3.12"),
                              self.exec_("/usr/bin/dash", ["sh", "-c", "echo hi"])])
        self.assertEqual(r["signals"], ["process.child_exec", "process.shell_spawn"])
        self.assertEqual([f for f in r["findings"] if f["rule_id"] == "process.shell_spawn"][0]["attack_hints"],
                         ["T1059.004"])

    def test_python_child_is_interpreter_not_shell(self):
        s = signals([ev("sched_process_exec", pathname="/usr/bin/python3.12"),
                     self.exec_("/usr/bin/python3.12", ["python3", "-c", "1"])])
        self.assertIn("process.interpreter_spawn", s)
        self.assertNotIn("process.shell_spawn", s)

    def test_plain_utility_is_child_exec_only(self):
        self.assertEqual(signals([ev("sched_process_exec", pathname="/usr/bin/python3.12"),
                                  self.exec_("/usr/bin/id", ["id", "-u"])]), ["process.child_exec"])


class HelperAttribution(unittest.TestCase):
    """A privilege launcher (sudo) reads the account files and does name lookups on its own start-up. Those events are the
    launcher's: kept in `helpers`, out of the sample's findings. What the launcher starts is the sample's again."""

    DRIVER, CHILD, ROOTPY = 100, 107, 109
    SHADOW_READ = "file.sensitive_access.system_shadow"

    def e(self, line, name, pid, comm, ppid, ret=0, ts=None, **args):
        return {"line": line, "name": name, "ts": ts if ts is not None else line * 10, "pid": pid, "ppid": ppid, "comm": comm,
                "uid": 1000, "ret": ret, "args": args}

    def exec_(self, line, pid, comm, ppid, path, argv=None, **kw):
        return self.e(line, "sched_process_exec", pid, comm, ppid, pathname=path, argv=argv or [path], **kw)

    def sudo_run(self, extra=(), launcher="/usr/bin/sudo", argv=None):
        """driver -> forked child -> exec sudo -> sudo reads shadow/passwd, looks a name up -> forks a child -> exec python3 (root)."""
        d, c, r = self.DRIVER, self.CHILD, self.ROOTPY
        evs = [self.exec_(1, d, "python3", 99, "/usr/bin/python3.12"),
               self.e(2, "security_file_open", c, "python3", d, pathname="/var/tmp/work/TASK.py", flags=0),
               self.exec_(3, c, "sudo", d, launcher, argv or [launcher, "-E", "/usr/bin/python3", "/w/TASK.py"]),
               self.e(4, "security_file_open", c, "sudo", d, pathname="/etc/passwd", flags=0),
               self.e(5, "security_file_open", c, "sudo", d, pathname="/etc/shadow", flags=0),
               self.e(6, "connect", c, "sudo", d, ret=-111, addr={"sa_family": "AF_INET", "sin_addr": "127.0.0.53", "sin_port": "53"}),
               self.e(7, "sched_process_fork", c, "sudo", d),
               self.e(8, "execve", r, "sudo", c, pathname="/usr/bin/python3"),
               self.exec_(9, r, "python3", c, "/usr/bin/python3.12", ["/usr/bin/python3", "/w/TASK.py"]),
               self.e(10, "security_file_open", r, "python3", c, pathname="/w/data.txt", flags=0)]
        return evs + list(extra)

    def test_sudos_own_start_up_is_set_aside_and_the_samples_is_not(self):
        r = R.analyze_events(self.sudo_run(), families=R.ALL_FAMILIES)
        self.assertEqual(r["root_pid"], self.DRIVER)
        self.assertNotIn(self.SHADOW_READ, r["signals"])
        self.assertNotIn("file.sensitive_access.system_user_db", r["signals"])
        self.assertNotIn("network.connect_attempt", r["signals"])
        self.assertTrue({"privesc.exec", "process.child_exec", "process.interpreter_spawn"} <= set(r["signals"]))
        [h] = r["helpers"]
        self.assertEqual((h["actor"], h["program"], h["pids"]), ("helper:sudo", "sudo", [self.CHILD, self.ROOTPY]))
        self.assertEqual(sorted(h["signals"]), ["file.sensitive_access.system_shadow", "file.sensitive_access.system_user_db",
                                                "network.connect_attempt"])
        self.assertEqual(r["helper_signals"], h["signals"])

    def test_the_set_aside_events_are_still_in_the_report_with_their_evidence(self):
        r = R.analyze_events(self.sudo_run())
        shadow = [f for f in r["helper_findings"] if f["rule_id"] == self.SHADOW_READ][0]
        self.assertEqual((shadow["actor"], shadow["strength"]), ("helper:sudo", "strong"))
        self.assertEqual((shadow["evidence"][0]["comm"], shadow["evidence"][0]["pid"]), ("sudo", self.CHILD))
        self.assertTrue(all(f["actor"] == "sample" for f in r["findings"]))

    def test_what_sudo_started_is_the_samples_again(self):
        # the root python reads /etc/shadow itself: that one counts
        r = R.analyze_events(self.sudo_run([self.e(11, "security_file_open", self.ROOTPY, "python3", self.CHILD,
                                                   pathname="/etc/shadow", flags=0)]))
        [f] = [f for f in r["findings"] if f["rule_id"] == self.SHADOW_READ]
        self.assertEqual((f["count"], f["evidence"][0]["pid"]), (1, self.ROOTPY))
        self.assertEqual([h["events"] for h in r["helpers"]], [5])         # sudo's own four events and its child's pre-exec execve only

    def test_a_command_run_through_sudo_is_the_samples(self):
        d, c = self.DRIVER, self.CHILD
        evs = [self.exec_(1, d, "python3", 99, "/usr/bin/python3.12"),
               self.exec_(2, c, "sudo", d, "/usr/bin/sudo", ["sudo", "cat", "/etc/shadow"]),
               self.e(3, "security_file_open", c, "sudo", d, pathname="/etc/shadow", flags=0),
               self.exec_(4, 120, "cat", c, "/usr/bin/cat", ["cat", "/etc/shadow"]),
               self.e(5, "security_file_open", 120, "cat", c, pathname="/etc/shadow", flags=0)]
        r = R.analyze_events(evs)
        [f] = [f for f in r["findings"] if f["rule_id"] == self.SHADOW_READ]
        self.assertEqual(f["evidence"][0]["comm"], "cat")
        self.assertEqual(r["helpers"][0]["events"], 1)

    def test_sudoedit_is_sudo_doing_the_samples_file_work_so_it_counts(self):
        for argv in (["sudo", "-e", "/etc/shadow"], ["sudo", "--edit", "/etc/shadow"], ["sudo", "-Eu", "root", "-e", "/etc/shadow"],
                     ["sudo", "--user", "root", "-e", "/etc/shadow"]):
            evs = self.sudo_run(launcher="/usr/bin/sudo", argv=argv)
            r = R.analyze_events(evs)
            self.assertIn(self.SHADOW_READ, r["signals"], argv)
            self.assertEqual(r["helpers"], [], argv)

    def test_edit_detection_only_reads_sudos_own_options(self):
        for argv in (["sudo", "-E", "python3", "-e", "x"], ["sudo", "-u", "eve", "id"], ["sudo", "--", "ls", "-e"], ["sudo"],
                     ["sudo", "-n", "-H", "true"], []):
            self.assertFalse(R._sudo_edits(argv), argv)
        for argv in (["sudo", "-e", "f"], ["sudo", "-eH", "f"], ["sudo", "--edit", "f"], ["sudo", "-u", "root", "-e", "f"]):
            self.assertTrue(R._sudo_edits(argv), argv)

    def test_a_lost_exec_event_can_only_blame_the_sample_never_hide_it(self):
        evs = [e for e in self.sudo_run([self.e(11, "security_file_open", self.ROOTPY, "python3", self.CHILD,
                                                pathname="/etc/shadow", flags=0)])
               if not (e["name"] == "sched_process_exec" and e["pid"] == self.ROOTPY)]
        r = R.analyze_events(evs)
        self.assertIn(self.SHADOW_READ, r["signals"])                       # comm is python3, not sudo: stays the sample's
        # and a lost launcher exec leaves everything the sample's (the old behaviour), nothing is hidden
        r2 = R.analyze_events([e for e in self.sudo_run() if e["name"] != "sched_process_exec" or e["pid"] != self.CHILD])
        self.assertIn(self.SHADOW_READ, r2["signals"])
        self.assertEqual(r2["helpers"], [])

    def test_a_sample_cannot_hide_behind_the_name_sudo(self):
        d = self.DRIVER
        evs = [self.exec_(1, d, "python3", 99, "/usr/bin/python3.12"),
               self.e(2, "security_file_open", d, "sudo", 99, pathname="/etc/shadow", flags=0)]       # comm renamed by the sample
        self.assertIn(self.SHADOW_READ, R.analyze_events(evs)["signals"])
        evs = [self.exec_(1, d, "python3", 99, "/usr/bin/python3.12"),
               self.exec_(2, 120, "sudo", d, "/tmp/sudo"),                                              # a copy that is not the system's
               self.e(3, "security_file_open", 120, "sudo", d, pathname="/etc/shadow", flags=0)]
        r = R.analyze_events(evs)
        self.assertIn(self.SHADOW_READ, r["signals"])
        self.assertEqual(r["helpers"], [])

    def test_order_comes_from_kernel_timestamps_not_from_the_streams_line_order(self):
        evs = self.sudo_run()
        for e in evs:
            e["line"] = 100 - e["line"]                                    # the stream arrives reversed: lines no longer say what is first
        r = R.analyze_events(evs)
        self.assertNotIn(self.SHADOW_READ, r["signals"])
        self.assertIn(self.SHADOW_READ, r["helper_signals"])

    def test_password_check_helper_started_by_the_launcher_is_the_launchers(self):
        helper = [self.exec_(11, 130, "unix_chkpwd", self.CHILD, "/usr/sbin/unix_chkpwd", ["unix_chkpwd", "root", "nullok"]),
                  self.e(12, "security_file_open", 130, "unix_chkpwd", self.CHILD, pathname="/etc/shadow", flags=0)]
        r = R.analyze_events(self.sudo_run(helper), families=R.ALL_FAMILIES)
        self.assertNotIn("process.child_exec", [f["rule_id"] for f in r["findings"] if "unix_chkpwd" in f["description"]])
        self.assertEqual([(h["actor"], h["events"]) for h in r["helpers"]], [("helper:sudo", 7)])
        # the same binary started by the sample's own process is the sample's
        own = [self.exec_(11, 130, "unix_chkpwd", self.DRIVER, "/usr/sbin/unix_chkpwd", ["unix_chkpwd", "root"]),
               self.e(12, "security_file_open", 130, "unix_chkpwd", self.DRIVER, pathname="/etc/shadow", flags=0)]
        r = R.analyze_events([self.exec_(1, self.DRIVER, "python3", 99, "/usr/bin/python3.12")] + own)
        self.assertIn(self.SHADOW_READ, r["signals"])
        self.assertEqual(r["helpers"], [])

    def test_other_launchers_are_set_aside_the_same_way(self):
        for path in ("/usr/bin/su", "/usr/bin/pkexec", "/usr/bin/doas"):
            name = path.rsplit("/", 1)[1]
            evs = [self.exec_(1, self.DRIVER, "python3", 99, "/usr/bin/python3.12"),
                   self.exec_(2, 120, name, self.DRIVER, path, [name, "-c", "id"]),
                   self.e(3, "security_file_open", 120, name, self.DRIVER, pathname="/etc/shadow", flags=0)]
            r = R.analyze_events(evs)
            self.assertNotIn(self.SHADOW_READ, r["signals"], name)
            self.assertEqual(r["helpers"][0]["actor"], f"helper:{name}")

    def test_no_launcher_means_nothing_changes(self):
        r = R.analyze_events([fopen("/etc/shadow"), sock("1.2.3.4", 5, -111)])
        self.assertEqual((r["helpers"], r["helper_signals"], r["helper_findings"]), ([], [], []))
        self.assertTrue(all(f["actor"] == "sample" for f in r["findings"]))
        self.assertEqual(r["schema"], 3)

    def test_decoy_findings_stay_the_samples(self):
        r = R.analyze_events(self.sudo_run(), decoy={"decoy_total": 3, "decoy_missing": ["/home/u/Documents/a.txt"]})
        self.assertTrue([f for f in r["findings"] if f["rule_id"] == "decoy.files_missing"])
        self.assertTrue(all(f["actor"] == "sample" for f in r["findings"]))

    def test_attribution_tolerates_odd_input(self):
        evs = [self.e(1, "security_file_open", 5, None, None, pathname="/etc/shadow", flags=0),
               {**self.e(2, "sched_process_exec", 6, "x", 5), "args": {}},
               {**self.e(3, "sched_process_exec", 7, "x", 6, pathname="/usr/bin/sudo"), "ts": None}]
        evs[2]["args"]["argv"] = "sudo"                                        # argv as one string
        R.attribute_events(evs)
        self.assertEqual([e["actor"] for e in evs[:2]], ["sample", "sample"])


class Report(unittest.TestCase):
    def test_empty_capture_is_clean_and_deterministic(self):
        r = R.analyze_events([])
        self.assertEqual((r["signals"], r["findings"], r["event_total"]), ([], [], 0))

    def test_report_carries_boundary_note_and_no_verdict(self):
        r = R.analyze_events([fopen("/etc/shadow")])
        self.assertIn("not a capability label", r["note"])
        self.assertNotIn("verdict", r)

    def test_evidence_capped(self):
        r = R.analyze_events([sock("1.2.3.4", 5, -111)] * 50)
        self.assertEqual(len(r["findings"][0]["evidence"]), R.MAX_EVIDENCE)
        self.assertEqual(r["findings"][0]["count"], 50)


if __name__ == "__main__":
    unittest.main()
