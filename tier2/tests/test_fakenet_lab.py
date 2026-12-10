"""Unit tests for how the peer VM is wired into the orchestrator: resetting BOTH VMs, the dirty marker, --reset-lab, the preflight
for the pair, the containment proof, and the order of everything in a fakenet run -- all against fake libvirt / fake VMs, no VM.
python -m unittest tier2.tests.test_fakenet_lab"""
import argparse
import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tier2 import orchestrator as orch
from tier2 import profiles as P
from tier2.fakenet import host as H

NETWORK = "hermes-isolated"


def domain_xml(name, mac, disk, nics=1, net=NETWORK, extra=""):
    ifaces = "".join(f"<interface type='network'><mac address='{mac[:-1]}{i}'/><source network='{net}'/></interface>" for i in range(nics))
    return (f"<domain type='kvm'><name>{name}</name><devices><disk type='file' device='disk'><source file='{disk}'/></disk>"
            f"<disk type='file' device='cdrom'><source file='/x/seed.iso'/></disk>{ifaces}{extra}</devices></domain>")


class FakeLibvirt:
    """Just enough of `virsh` for the lab: domain state, current snapshot, XML, and failures on demand."""

    def __init__(self):
        self.state = {"s": "running", "p": "running"}
        self.current = {"s": "dirty-state", "p": "dirty-state"}
        self.snaps = {"s": ["clean-state"], "p": ["clean-state"]}
        self.xml = {"s": domain_xml("s", "52:54:00:00:00:00", "/img/s.qcow2"), "p": domain_xml("p", "52:54:00:00:00:10", "/img/p.qcow2")}
        self.fail = set()
        self.calls = []
        self.defined = []

    def __call__(self, *argv, timeout=60, check=True):
        self.calls.append(argv)
        cmd, dom = argv[0], (argv[1] if len(argv) > 1 else None)
        out, rc = "", 0
        if dom not in (None, "s", "p") and cmd not in ("net-dumpxml", "define"):
            rc = 1
        elif cmd == "domstate":
            out = self.state[dom] + "\n"
        elif cmd == "destroy":
            self.state[dom] = "shut off"
        elif cmd == "snapshot-revert":
            if (dom, "revert") in self.fail:
                raise orch.HostError(f"virsh snapshot-revert {dom} failed: boom")
            self.state[dom], self.current[dom] = "shut off", argv[2]
            if getattr(self, "snapshot_xml", None) and dom in self.snapshot_xml:
                self.xml[dom] = self.snapshot_xml[dom]
        elif cmd == "snapshot-current":
            out = self.current[dom] + "\n"
        elif cmd == "snapshot-list":
            out = "\n".join(self.snaps[dom]) + "\n"
        elif cmd == "dumpxml":
            out = self.xml[dom]
        elif cmd == "domiflist":
            import xml.etree.ElementTree as ET
            rows = [f" -           network   {i.find('source').get('network')}   virtio   {i.find('mac').get('address')}"
                    for i in ET.fromstring(self.xml[dom]).iter("interface")]
            out = " Interface   Type      Source            Model    MAC\n" + "-" * 60 + "\n" + "\n".join(rows) + "\n"
        elif cmd == "net-dumpxml":
            out = f"<network><name>{NETWORK}</name><bridge name='virbr-hermes'/></network>"
        elif cmd == "start":
            self.state[dom] = "running"
        elif cmd == "define":
            import xml.etree.ElementTree as ET
            text = Path(argv[1]).read_text()
            name = ET.fromstring(text).find("name").text
            self.xml[name] = text
            self.defined.append(name)
        proc = subprocess.CompletedProcess(argv, rc, out, "")
        if check and rc:
            raise orch.HostError(f"virsh {' '.join(argv)} failed")
        return proc

    def reverted(self, dom):
        return any(c[0] == "snapshot-revert" and c[1] == dom for c in self.calls)


PINNED = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFnF6J7MpcCVLSpBH4UALX8QN0Ps8qJFJMESjFQ+1jF"


def make_args(tmp, fakenet=True, pinned=("s", "p"), **kw):
    lab = Path(tmp)
    (lab / "guest_key").write_text("k")
    (lab / "known_hosts").write_text("".join(f"{d} {PINNED}\n" for d in pinned))
    return argparse.Namespace(lab_dir=lab, domain="s", snapshot="clean-state", network=NETWORK, fakenet=fakenet, peer_domain="p",
                              peer_snapshot="clean-state", no_decoys=False, perf_buffer_pages=8192, skip_target_host_check=False, **kw)


class LabCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.lv = FakeLibvirt()
        p = mock.patch.object(orch, "_virsh", self.lv)
        p.start()
        self.addCleanup(p.stop)
        self.args = make_args(self.tmp.name)


class ResetBoth(LabCase):
    def test_a_lab_without_the_peer_resets_only_the_sample_vm(self):
        lab = orch.Lab(make_args(self.tmp.name, fakenet=False))
        self.assertEqual(lab.reset_all(), [])
        self.assertTrue(self.lv.reverted("s"))
        self.assertFalse(self.lv.reverted("p"))

    def test_both_vms_are_powered_off_reverted_and_verified(self):
        lab = orch.Lab(self.args)
        self.assertEqual(lab.reset_all(), [])
        for dom in ("s", "p"):
            self.assertEqual((self.lv.state[dom], self.lv.current[dom]), ("shut off", "clean-state"))
        self.assertEqual([g.label for g in lab.guests], ["sample", "peer"])

    def test_one_failing_revert_does_not_stop_the_other_and_is_reported(self):
        self.lv.fail.add(("s", "revert"))
        problems = orch.Lab(self.args).reset_all()
        self.assertTrue(self.lv.reverted("p"))
        self.assertEqual(self.lv.current["p"], "clean-state")
        self.assertTrue(any("sample VM" in p and "reset failed" in p for p in problems))

    def test_a_vm_that_is_still_running_or_on_the_wrong_snapshot_is_not_clean(self):
        lab = orch.Lab(self.args)
        lab.reset_all()
        self.lv.state["p"] = "running"
        self.lv.current["s"] = "something-else"
        problems = [g.verify_clean() for g in lab.guests]
        self.assertIn("on snapshot 'something-else'", problems[0])
        self.assertIn("'running', not shut off", problems[1])

    def test_include_peer_adds_it_to_a_lab_that_is_not_using_it(self):
        self.assertIsNone(orch.Lab(make_args(self.tmp.name, fakenet=False)).peer)
        self.assertIsNotNone(orch.Lab(make_args(self.tmp.name, fakenet=False), include_peer=True).peer)

    def test_the_peer_guest_has_its_own_domain_snapshot_address_and_evidence_dir(self):
        peer = orch.Lab(self.args).peer
        self.assertEqual((peer.domain, peer.snapshot, peer.ip, peer.outdir), ("p", "clean-state", H.PEER_IP, H.PEER_OUTDIR))


class DirtyMarker(LabCase):
    path = property(lambda self: Path(self.tmp.name) / orch.DIRTY_FILENAME)

    def test_no_marker_means_nothing_is_touched(self):
        orch.ensure_lab_clean(self.args)
        self.assertEqual(self.lv.calls, [])

    def test_a_marker_makes_the_next_run_reset_every_vm_first_even_if_this_run_has_no_peer(self):
        orch._mark_dirty(self.args, "run in progress: x")
        orch.ensure_lab_clean(make_args(self.tmp.name, fakenet=False))
        self.assertTrue(self.lv.reverted("s") and self.lv.reverted("p"))
        self.assertFalse(self.path.exists())

    def test_a_marker_that_cannot_be_cleared_refuses_the_run_and_stays(self):
        orch._mark_dirty(self.args, "x")
        self.lv.fail.add(("p", "revert"))
        with self.assertRaises(orch.HostError) as cm:
            orch.ensure_lab_clean(self.args)
        self.assertIn("could not be reset", str(cm.exception))
        self.assertTrue(self.path.exists())

    def test_an_unreadable_marker_still_triggers_the_reset(self):
        self.path.write_text("not json")
        orch.ensure_lab_clean(self.args)
        self.assertTrue(self.lv.reverted("s"))
        self.assertFalse(self.path.exists())


class ResetLabCommand(LabCase):
    def run_cmd(self, **kw):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = orch.reset_lab(make_args(self.tmp.name, fakenet=False, **kw))
        return rc, out.getvalue(), err.getvalue()

    def test_it_cleans_both_vms_even_without_the_flag_prints_their_state_and_clears_the_marker(self):
        orch._mark_dirty(self.args, "x")
        rc, out, _ = self.run_cmd()
        self.assertEqual(rc, 0)
        self.assertIn("sample  s: shut off, on snapshot 'clean-state'", out)
        self.assertIn("peer    p: shut off, on snapshot 'clean-state'", out)
        self.assertIn("lab is clean", out)
        self.assertFalse((Path(self.tmp.name) / orch.DIRTY_FILENAME).exists())

    def test_a_failure_exits_non_zero_names_the_problem_and_keeps_the_marker(self):
        orch._mark_dirty(self.args, "x")
        self.lv.fail.add(("p", "revert"))
        rc, _, err = self.run_cmd()
        self.assertEqual(rc, 1)
        self.assertIn("peer VM (p): reset failed", err)
        self.assertTrue((Path(self.tmp.name) / orch.DIRTY_FILENAME).exists())

    def test_a_lab_without_a_peer_domain_just_resets_the_sample(self):
        self.lv.state.pop("p")
        with mock.patch.object(orch, "_peer_defined", return_value=False):
            rc, out, _ = self.run_cmd()
        self.assertEqual(rc, 0)
        self.assertNotIn("peer", out)

    def test_it_refuses_while_a_run_holds_the_lab(self):
        with mock.patch.object(orch, "_take_lock", side_effect=BlockingIOError):
            rc, _, err = self.run_cmd()
        self.assertEqual(rc, 1)
        self.assertIn("lock", err)
        self.assertEqual([c for c in self.lv.calls if c[0] == "snapshot-revert"], [])


class Preflight(LabCase):
    def setUp(self):
        super().setUp()
        self.lv.xml["s"] = domain_xml("s", "52:54:00:00:00:00", "/img/s.qcow2")

    def test_a_good_pair_passes_and_says_which_peer(self):
        info = orch._preflight(self.args)
        self.assertEqual(info["peer_domain"], "p")

    def test_a_plain_run_does_not_look_at_the_peer(self):
        orch._preflight(make_args(self.tmp.name, fakenet=False))
        self.assertFalse(any(c[1:2] == ("p",) for c in self.lv.calls))

    def test_the_peer_must_have_its_clean_snapshot(self):
        self.lv.snaps["p"] = []
        with self.assertRaises(orch.HostError) as cm:
            orch._preflight(self.args)
        self.assertIn("build it", str(cm.exception))

    def test_a_second_nic_on_either_vm_refuses_the_run(self):
        self.lv.xml["p"] = domain_xml("p", "52:54:00:00:00:10", "/img/p.qcow2", nics=2)
        with self.assertRaises(orch.HostError) as cm:
            orch._preflight(self.args)
        self.assertIn("peer VM", str(cm.exception))
        self.lv.xml["p"] = domain_xml("p", "52:54:00:00:00:10", "/img/p.qcow2")
        self.lv.xml["s"] = domain_xml("s", "52:54:00:00:00:00", "/img/s.qcow2", nics=2)
        with self.assertRaises(orch.HostError):
            orch._preflight(self.args)

    def test_a_peer_on_another_network_refuses_the_run(self):
        self.lv.xml["p"] = domain_xml("p", "52:54:00:00:00:10", "/img/p.qcow2", net="default")
        with self.assertRaises(orch.HostError) as cm:
            orch._preflight(self.args)
        self.assertIn("default", str(cm.exception))

    def test_host_devices_and_shared_folders_refuse_the_run_for_both_kinds_of_run(self):
        for extra in ("<hostdev mode='subsystem' type='usb'/>", "<filesystem type='mount'><source dir='/home'/></filesystem>"):
            self.lv.xml["s"] = domain_xml("s", "52:54:00:00:00:00", "/img/s.qcow2", extra=extra)
            for fakenet in (False, True):
                with self.assertRaises(orch.HostError, msg=extra):
                    orch._preflight(make_args(self.tmp.name, fakenet=fakenet))

    def test_the_two_vms_may_not_share_a_disk(self):
        self.lv.xml["p"] = domain_xml("p", "52:54:00:00:00:10", "/img/s.qcow2")
        with self.assertRaises(orch.HostError) as cm:
            orch._preflight(self.args)
        self.assertIn("share a disk", str(cm.exception))


CHANNEL = ("<channel type='unix'><target type='virtio' name='org.qemu.guest_agent.0'/></channel>"
           "<controller type='virtio-serial' index='0'/>")


class AgentChannel(LabCase):
    """The guest-agent channel is a host-facing parser the run never needs: it is stripped after every revert and a VM that still has one is
    not clean."""

    def with_channels(self):
        for d, mac, disk in (("s", "52:54:00:00:00:00", "/img/s.qcow2"), ("p", "52:54:00:00:00:10", "/img/p.qcow2")):
            self.lv.xml[d] = domain_xml(d, mac, disk, extra=CHANNEL)
        self.lv.snapshot_xml = dict(self.lv.xml)                 # what each snapshot recorded; libvirt restores it on revert

    def test_a_revert_that_brings_the_channel_back_is_undone_before_the_vm_can_start(self):
        self.with_channels()
        lab = orch.Lab(self.args)
        self.assertEqual(lab.reset_all(), [])
        self.assertEqual(sorted(self.lv.defined), ["p", "s"])
        for g in lab.guests:
            self.assertEqual(H.channels_of(self.lv, g.domain), [])
        order = [c[0] for c in self.lv.calls if c[0] in ("snapshot-revert", "define")]
        self.assertEqual(order, ["snapshot-revert", "define", "snapshot-revert", "define"])          # define comes AFTER each revert

    def test_a_definition_without_a_channel_is_not_redefined(self):
        lab = orch.Lab(self.args)
        lab.reset_all()
        self.assertEqual(self.lv.defined, [])

    def test_the_stripped_definition_keeps_everything_else(self):
        self.with_channels()
        H.strip_domain_channels(self.lv, "s")
        import xml.etree.ElementTree as ET
        root = ET.fromstring(self.lv.xml["s"])
        self.assertEqual(root.find("name").text, "s")
        self.assertEqual(len(root.findall("devices/interface")), 1)
        self.assertEqual(len(root.findall("devices/disk")), 2)
        self.assertEqual(root.findall("devices/channel"), [])
        self.assertEqual([c for c in root.findall("devices/controller") if c.get("type") == "virtio-serial"], [])      # the bus they hang on goes too
        self.assertEqual(H.channels_of(self.lv, "s"), [])

    def test_a_vm_that_still_has_a_channel_is_reported_not_clean(self):
        self.with_channels()
        g = orch.Lab(self.args).sample
        g.reset = lambda: None                                    # as if the strip step had failed or been skipped
        self.lv.state["s"], self.lv.current["s"] = "shut off", "clean-state"
        bad = g.verify_clean()
        self.assertIn("org.qemu.guest_agent.0", bad)
        self.assertIn("virtio-serial controller", bad)
        self.assertIn("host-facing", bad)

    def test_a_run_refuses_to_start_while_a_channel_is_present(self):
        self.with_channels()
        with mock.patch.object(orch.fnhost, "strip_domain_channels", lambda *a, **k: 0):
            problems = orch.Lab(self.args).reset_all()
        self.assertTrue(any("virtio-serial" in p for p in problems))


class HostKeyPinning(LabCase):
    def test_ssh_to_a_pinned_vm_checks_its_key_by_name_not_by_address(self):
        g = orch.Lab(self.args).sample
        o = " ".join(g.ssh_opts)
        self.assertIn("StrictHostKeyChecking=yes", o)
        self.assertIn(f"UserKnownHostsFile={Path(self.tmp.name) / 'known_hosts'}", o)
        self.assertIn("HostKeyAlias=s", o)
        self.assertIn("GlobalKnownHostsFile=/dev/null", o)
        self.assertNotIn("StrictHostKeyChecking=no", o)
        self.assertNotIn("/dev/null ", o.replace("GlobalKnownHostsFile=/dev/null", ""))              # no throw-away known_hosts any more

    def test_each_vm_is_pinned_under_its_own_alias(self):
        lab = orch.Lab(self.args)
        self.assertIn("HostKeyAlias=s", " ".join(lab.sample.ssh_opts))
        self.assertIn("HostKeyAlias=p", " ".join(lab.peer.ssh_opts))

    def test_the_unpinned_flavour_exists_only_for_building_and_pinning(self):
        g = orch.Guest(self.args, label="x", pin_host_keys=False)
        o = " ".join(g.ssh_opts)
        self.assertIn("StrictHostKeyChecking=no", o)
        self.assertNotIn("HostKeyAlias", o)

    def test_known_hosts_lines_are_keyed_by_alias_and_only_keys_are_taken(self):
        scan = "# 192.168.100.65:22 SSH-2.0-OpenSSH_9.6\n192.168.100.65 ssh-ed25519 AAAAED\n192.168.100.65 ecdsa-sha2-nistp256 AAAAEC\nnoise line\n"
        self.assertEqual(orch.known_hosts_lines("hermes-tier2-guest", scan),
                         ["hermes-tier2-guest ssh-ed25519 AAAAED", "hermes-tier2-guest ecdsa-sha2-nistp256 AAAAEC"])
        self.assertEqual(orch.known_hosts_lines("x", ""), [])

    def test_pinned_means_an_entry_for_that_alias_in_the_lab_known_hosts(self):
        lab = Path(self.tmp.name)
        self.assertTrue(orch.host_key_pinned(lab, "s"))
        self.assertFalse(orch.host_key_pinned(lab, "hermes-tier2-guest"))
        (lab / "known_hosts").unlink()
        self.assertFalse(orch.host_key_pinned(lab, "s"))

    def test_a_run_is_refused_until_every_vm_it_uses_is_pinned(self):
        args = make_args(self.tmp.name, pinned=("s",))
        with self.assertRaises(orch.HostError) as cm:
            orch._preflight(args)
        self.assertIn("--pin-host-keys", str(cm.exception))
        self.assertIn("p", str(cm.exception).split("pinned")[0])
        orch._preflight(make_args(self.tmp.name, fakenet=False, pinned=("s",)))          # a plain run needs only the sample VM's

    def test_pinning_records_what_the_vm_offers_and_replaces_an_older_pin(self):
        lab = Path(self.tmp.name)
        g = orch.Guest(self.args, domain="hermes-tier2-guest", label="sample", pin_host_keys=False)
        g.ip = "192.168.100.65"
        real_run = subprocess.run

        def fake_run(cmd, *a, **k):
            if cmd[0] == "ssh-keyscan":
                return subprocess.CompletedProcess(cmd, 0, "192.168.100.65 ssh-ed25519 " + PINNED.split()[1] + "\n", "")
            return real_run(cmd, *a, **k)
        with mock.patch.object(orch.subprocess, "run", fake_run):
            first = orch.pin_keys_for(g)
            second = orch.pin_keys_for(g)                         # pinning again must not leave two entries
        self.assertEqual(first, [f"hermes-tier2-guest {PINNED}"])
        self.assertEqual(second, first)
        text = (lab / "known_hosts").read_text()
        self.assertEqual(text.count("hermes-tier2-guest "), 1)
        self.assertTrue(orch.host_key_pinned(lab, "hermes-tier2-guest"))
        self.assertEqual(oct((lab / "known_hosts").stat().st_mode & 0o777), "0o600")
        self.assertFalse((lab / "known_hosts.old").exists())

    def test_a_vm_that_offers_no_key_is_not_pinned(self):
        g = orch.Guest(self.args, domain="x", label="sample", pin_host_keys=False)
        g.ip = "10.0.0.1"
        with mock.patch.object(orch.subprocess, "run", lambda cmd, *a, **k: subprocess.CompletedProcess(cmd, 0, "", "")):
            with self.assertRaises(orch.HostError):
                orch.pin_keys_for(g)


class FakeVm:
    """A VM as the proof functions see it: ssh() answers from a script."""

    def __init__(self, answers=None, domain="x"):
        self.answers, self.domain, self.cmds, self.pushed = answers or {}, domain, [], []
        self.ip = "10.0.0.1"

    def ssh(self, cmd, timeout, check=True):
        self.cmds.append(cmd)
        for key, (rc, out) in self.answers.items():
            if key in cmd:
                return subprocess.CompletedProcess(cmd, rc, out.encode(), b"")
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    def push(self, files, dest):
        self.pushed.append((list(map(Path, files)), dest))


class Proofs(unittest.TestCase):
    def test_the_probe_must_be_answered_with_this_runs_mac(self):
        import hashlib, hmac, re
        secret = "s3cret"

        def sample_for(answer_for):
            class V(FakeVm):
                def ssh(s, cmd, timeout, check=True):
                    challenge = re.search(r"HERMES-PROBE ([0-9a-f]+)", cmd).group(1)
                    return subprocess.CompletedProcess(cmd, 0, answer_for(challenge).encode(), b"")
            return V()
        good = sample_for(lambda c: "HERMES-PEER " + hmac.new(secret.encode(), c.encode(), hashlib.sha256).hexdigest()[:32])
        self.assertTrue(H.probe_from_sample(good, secret)["answered_by_peer"])
        for bad in (lambda c: "", lambda c: "HERMES-PEER " + "0" * 32, lambda c: "HTTP/1.1 200 OK",
                    lambda c: "HERMES-PEER " + hmac.new(b"other-run", c.encode(), hashlib.sha256).hexdigest()[:32]):
            with self.assertRaises(H.FakenetError):
                H.probe_from_sample(sample_for(bad), secret)

    def test_the_peer_must_fail_to_reach_a_public_address(self):
        self.assertTrue(H.peer_cannot_reach_out(FakeVm({"python3": (0, "sealed 101\n")})).startswith("sealed"))
        with self.assertRaises(H.FakenetError):
            H.peer_cannot_reach_out(FakeVm({"python3": (0, "EGRESS\n")}))

    def test_peer_ctl_start_output_is_checked_from_the_inside(self):
        ok = {"interfaces": ["enp1s0"], "ipv4_addresses": ["192.168.100.2"], "ip_forward": "0", "default_routes": []}
        out = H.start_peer(_PeerVm({"peer_ctl.py start": (0, json.dumps({"ready": True, "net": ok}) + "\n")}), "run", "sec", "ssh-ed25519 AAAA k")
        self.assertTrue(out["ready"])
        for bad in ({**ok, "default_routes": [{"dst": "default"}]}, {**ok, "ip_forward": "1"}, {**ok, "interfaces": ["a", "b"]}):
            with self.assertRaises(H.FakenetError):
                H.start_peer(_PeerVm({"peer_ctl.py start": (0, json.dumps({"ready": True, "net": bad}) + "\n")}), "run", "sec", None)
        with self.assertRaises(H.FakenetError):
            H.start_peer(_PeerVm({"peer_ctl.py start": (1, "")}), "run", "sec", None)

    def test_the_secret_is_pushed_then_removed_and_never_put_on_a_command_line(self):
        vm = _PeerVm({"peer_ctl.py start": (0, json.dumps({"ready": True, "net": {"interfaces": ["e"], "ipv4_addresses": [], "ip_forward": "0", "default_routes": []}}))})
        H.start_peer(vm, "run", "TOP-SECRET-VALUE", "ssh-ed25519 AAAA k")
        self.assertFalse(any("TOP-SECRET-VALUE" in c for c in vm.cmds))
        self.assertIn("rm -f", vm.cmds[0])
        names = {p.name for p in vm.pushed[0][0]}
        self.assertTrue({"peer_ctl.py", "lab_sink.py", "lab_dns.py", "lab_ssh_force.py", "secret", "labuser.pub"} <= names)

    def test_the_sample_vm_is_routed_through_the_peer_and_time_sync_is_stopped(self):
        vm = FakeVm({"ip route replace": (0, f"{H.PROBE_ADDR[0]} via {H.PEER_IP} dev enp1s0 src 192.168.100.65\n")})
        self.assertIn(f"via {H.PEER_IP}", H.configure_sample_network(vm))
        self.assertIn(f"default via {H.PEER_IP}", vm.cmds[0])
        self.assertIn("resolvectl dns", vm.cmds[0])
        self.assertIn("systemd-timesyncd", vm.cmds[0])
        with self.assertRaises(H.FakenetError):
            H.configure_sample_network(FakeVm({"ip route replace": (0, "198.51.100.77 dev enp1s0\n")}))

    def test_the_planted_key_is_private_to_the_user_and_each_run_gets_a_new_one(self):
        pub1, priv1 = H.make_sample_key()
        pub2, priv2 = H.make_sample_key()
        self.assertTrue(pub1.startswith("ssh-ed25519 ") and priv1.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----"))
        self.assertNotEqual(priv1, priv2)
        vm = FakeVm()
        H.plant_sample_key(vm, priv1)
        self.assertTrue(any("chmod 600 ~/.ssh/id_ed25519" in c for c in vm.cmds))
        self.assertEqual(vm.pushed[0][0][0].name, "id_ed25519")


class _PeerVm(FakeVm):
    def ssh(self, cmd, timeout, check=True):
        return super().ssh(cmd, timeout, check)


class RunFlow(LabCase):
    """The order of a run, with fake VMs: what happens when each step fails, and that every VM ends reverted."""

    def make(self, fakenet=True, fail=()):
        log = []
        parent = self

        class G:
            def __init__(s, label, domain):
                s.label, s.domain, s.ip = label, domain, "10.0.0.1"

            def reset(s):
                log.append(f"{s.label}.reset")
                if f"{s.label}.reset" in fail:
                    raise orch.HostError("revert broke")

            def verify_clean(s):
                return None if f"{s.label}.dirty" not in fail else f"{s.label} still dirty"

            def boot(s):
                log.append(f"{s.label}.boot")

            def push(s, files, dest):
                log.append(f"{s.label}.push")

            def verify_no_egress(s):
                log.append(f"{s.label}.no_egress")
                return "sealed 101"

            def ssh(s, cmd, timeout, check=True):
                log.append(f"{s.label}.run")
                if "sample.run" in fail:
                    raise orch.HostError("runner ssh broke")
                return subprocess.CompletedProcess(cmd, 0, b"", b"")

            def pull_evidence(s, dest):
                log.append(f"{s.label}.pull")
                dest.mkdir(parents=True, exist_ok=True)
                (dest / "events.jsonl").write_text("")
                (dest / "done.json").write_text(json.dumps({"status": "completed", "exit_code": 0, "timed_out": False, "target_runtime_s": 1,
                                                            "event_total": 0, "event_counts": {}, "events_lost": 0, "started": 100.0, "finished": 105.0}))
                return False

        lab = orch.Lab.__new__(orch.Lab)
        lab.args, lab.sample, lab.peer = self.args, G("sample", "s"), G("peer", "p") if fakenet else None

        def bring_up(l, run_id, virsh, network, secret):
            log.append("fakenet.bring_up")
            if "bring_up" in fail:
                raise H.FakenetError("peer would not start")
            return {"peer_domain": "p", "peer_ip": H.PEER_IP, "peer_no_egress": "sealed 101", "probe": {"probe_dst": "198.51.100.77:65011", "answered_by_peer": True}}

        def finish(l, dest):
            log.append("fakenet.finish")
            if "finish" in fail:
                raise H.FakenetError("no peer_done.json")
            dest.mkdir(parents=True, exist_ok=True)
            (dest / "peer_done.json").write_text(json.dumps({"alive_at_stop": {"sink": True}, "pcap": {"bytes": 1, "packet_cap": 9}}))
            (dest / "peer_state.json").write_text(json.dumps({"own_ips": [H.PEER_IP]}))
            return {"run_id": "r"}
        for name, fn in (("bring_up", bring_up), ("finish", finish)):
            p = mock.patch.object(orch.fnhost, name, fn)
            p.start()
            self.addCleanup(p.stop)
        return lab, log

    def run_vm(self, lab, categories=("c2_transport",)):
        profile = P.plan_for(list(categories), fakenet=bool(lab.peer))
        evidence = Path(self.tmp.name) / "ev"
        return orch._vm_run(self.args, lab, evidence=evidence, push_files=[], runner_target="t.py", profile=profile, timeout_s=30,
                            preflight={"network": NETWORK})

    def dirty(self):
        return (Path(self.tmp.name) / orch.DIRTY_FILENAME).exists()

    def test_a_fakenet_run_resets_brings_up_the_peer_runs_collects_and_resets_again_in_that_order(self):
        lab, log = self.make()
        r = self.run_vm(lab)
        self.assertEqual(r["outcome"], "completed")
        self.assertTrue(r["fakenet"])
        order = [e for e in log if e in ("sample.reset", "peer.reset", "fakenet.bring_up", "sample.push", "sample.run", "sample.pull", "fakenet.finish")]
        self.assertEqual(order, ["sample.reset", "peer.reset", "fakenet.bring_up", "sample.push", "sample.push", "sample.run", "sample.pull",
                                 "fakenet.finish", "sample.reset", "peer.reset"])
        self.assertNotIn("sample.boot", log)                       # bring_up boots both
        self.assertNotIn("sample.no_egress", log)                  # the plain egress check is replaced by the proof
        self.assertIn("answered by this run's peer", r["egress_check"])
        self.assertFalse(self.dirty())

    def test_the_peers_evidence_lands_next_to_the_samples_and_is_analysed(self):
        lab, _ = self.make()
        r = self.run_vm(lab)
        self.assertTrue((Path(self.tmp.name) / "ev" / "peer" / "peer_done.json").exists())
        self.assertTrue(r["peer"]["scanned"])
        self.assertEqual(r["oracle_checks"]["c2_transport.message_roundtrip"], P.NOT_OBSERVED)     # the peer saw nothing: not observed, not untestable
        self.assertIn("c2_transport.peer_received_data", r["oracle_checks"])

    def test_a_plain_run_is_the_old_flow_with_no_peer_calls(self):
        lab, log = self.make(fakenet=False)
        r = self.run_vm(lab)
        self.assertEqual(r["outcome"], "completed")
        self.assertFalse(r["fakenet"])
        self.assertEqual([e for e in log if e.startswith(("fakenet", "peer"))], [])
        self.assertIn("sample.boot", log)
        self.assertEqual(r["oracle_checks"]["c2_transport.message_roundtrip"], P.UNTESTABLE)
        self.assertNotIn("c2_transport.peer_received_data", r["oracle_checks"])
        self.assertFalse(self.dirty())

    def test_a_peer_that_will_not_come_up_fails_the_run_and_still_reverts_both_vms(self):
        lab, log = self.make(fail=("bring_up",))
        r = self.run_vm(lab)
        self.assertEqual(r["outcome"], "host_error")
        self.assertIn("peer would not start", r["message"])
        self.assertEqual(log[-2:], ["sample.reset", "peer.reset"])
        self.assertNotIn("sample.run", log)
        self.assertFalse(self.dirty())

    def test_a_runner_failure_still_collects_nothing_more_and_reverts_both_vms(self):
        lab, log = self.make(fail=("sample.run",))
        r = self.run_vm(lab)
        self.assertEqual(r["outcome"], "host_error")
        self.assertEqual(log[-2:], ["sample.reset", "peer.reset"])

    def test_a_peer_whose_evidence_never_came_back_makes_its_checks_untestable_not_not_observed(self):
        lab, _ = self.make(fail=("finish",))
        r = self.run_vm(lab)
        self.assertEqual(r["outcome"], "completed")                  # the sample's own capture is fine
        self.assertIn("no peer_done.json", r["peer_error"])
        self.assertEqual(r["oracle_checks"]["c2_transport.message_roundtrip"], P.UNTESTABLE)
        self.assertTrue(any("evidence did not come back" in n for n in r["notes"]))

    def test_a_revert_that_fails_at_the_end_keeps_the_marker_and_says_so(self):
        lab, _ = self.make()
        orig_reset = lab.peer.reset
        calls = []

        def reset():
            calls.append(1)
            if len(calls) == 2:                                      # the clean-up reset, not the one before the run
                raise orch.HostError("revert broke")
            orig_reset()
        lab.peer.reset = reset
        r = self.run_vm(lab)
        self.assertEqual(r["outcome"], "completed")
        self.assertIn("revert broke", r["cleanup_error"])
        self.assertTrue(self.dirty())

    def test_a_lab_that_is_not_clean_at_the_start_never_starts_the_run(self):
        lab, log = self.make(fail=("peer.dirty",))
        r = self.run_vm(lab)
        self.assertEqual(r["outcome"], "host_error")
        self.assertIn("could not start from a clean lab", r["message"])
        self.assertNotIn("fakenet.bring_up", log)

    def test_the_marker_exists_while_the_run_is_in_progress(self):
        lab, _ = self.make()
        seen = []
        real = orch.fnhost.bring_up
        with mock.patch.object(orch.fnhost, "bring_up", lambda *a, **k: (seen.append(self.dirty()), real(*a, **k))[1]):
            self.run_vm(lab)
        self.assertEqual(seen, [True])


if __name__ == "__main__":
    unittest.main()
