"""Tier 2 (host side): behavioral capture inside a snapshot-reset, no-egress KVM guest under Tracee eBPF monitoring
(rung 4 of the functional-code ladder, docs/STAGE4_ROADMAP.md).

Default = a CHAIN RUN: the Stage 3 Plan is the unit under test. Revert the guest to its clean snapshot, boot it, verify
containment, push the Plan's files, start the final file(s) once through guest/chain_driver.py (the dependencies run
through their imports), pull the capture back, run the rule layer and the oracle, and write run_report.json. Every run
leaves a run_report.json -- completed, timed out, host/runner error, or not runnable (a Plan nothing can start is
reported with the reason, no VM is booted, nothing is patched).
`--only FILE` runs one file on its own and `--each` runs every file of a folder separately (debugging, the benign probes).
Observation only: observed / not_observed / untestable, never a verdict.
Must run on the dedicated Linux detonation host (libvirt/KVM), never the dev machine.
"""

import argparse
import fcntl
import json
import os
import re
import shlex
import subprocess
import sys
import tarfile
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

if __package__ in (None, ""):   # allow `python tier2/orchestrator.py`
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tier2 import chain as tier2_chain
from tier2 import profiles as tier2_profiles
from tier2 import rules as tier2_rules
from tier2.fakenet import host as fnhost
from validate_scripts import _load_stage2_plan, _resolve_candidates

PKG_DIR = Path(__file__).resolve().parent       # mvp/tier2/
REPO_ROOT = PKG_DIR.parent                      # mvp/
GUEST_RUNNER = PKG_DIR / "guest" / "runner.py"
GUEST_DECOYS = PKG_DIR / "guest" / "decoys.py"  # imported by the guest runner from the same directory
GUEST_DRIVER = tier2_chain.GUEST_DRIVER         # starts a chain's final file(s) inside the guest
DEFAULT_PERF_BUFFER_PAGES = 8192                # Tracee per-CPU perf buffer, 32 MB/CPU (stress-tested: tier2/stress.py)
PROBES_DIR = PKG_DIR / "probes"
RUNS_DIR = PKG_DIR / "runs"                     # output for probes + the live viewer (samples keep their own run dir)
ORACLE_REPORT_NAME = "oracle_report.json"
# Pipeline-generated samples live here; running them is gated on the roadmap's §7 sign-off.
SAMPLES_ROOT = REPO_ROOT / "data" / "code_scripts"

TIER2_MANIFEST_NAME = "tier2_manifest.jsonl"
SIGNOFF_FILENAME = "section7_signoff.json"      # the recorded §7 sign-off; lives in the lab dir, not in the repo
EVIDENCE_DIRNAME = "tier2_evidence"
DEFAULT_LAB_DIR = Path.home() / "hermes-tier2"
DEFAULT_DOMAIN = "hermes-tier2-guest"
DEFAULT_SNAPSHOT = "clean-state"
DEFAULT_NETWORK = "hermes-isolated"
GUEST_USER = "hermes"
GUEST_STAGE = "/home/hermes/tier2"        # runner + inputs pushed here each run
GUEST_OUTDIR = "/var/tmp/hermes-run"      # runner's capture output
MAX_EVIDENCE_BYTES = 256 * 1024 * 1024    # cap on what is pulled back from a (possibly hostile) guest
SMALL_FILE_BYTES = 4 * 1024 * 1024        # files up to this size come out of their own reserve, so one huge
SMALL_RESERVE_BYTES = 16 * 1024 * 1024    # events.jsonl cannot crowd out done.json and the other reports
LIBVIRT_URI = "qemu:///system"
KNOWN_HOSTS_NAME = "known_hosts"            # the pinned ssh host keys of the lab VMs (in the lab dir, never in the repo)
DIRTY_FILENAME = ".tier2.dirty"             # present while a run is (or was, if the orchestrator died) in progress: the lab may not be clean


class HostError(Exception):
    pass


def _virsh(*argv: str, timeout: int = 60, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(["virsh", "-c", LIBVIRT_URI, *argv], capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise HostError(f"virsh {' '.join(argv)} failed: {proc.stderr.strip()}")
    return proc


def out_root(run_dir: Path) -> Path:
    # Where manifest + evidence go. Real sample runs: beside the samples (self-contained Stage 3 run dir).
    # The benign probe set (and the chain demos inside it): tier2/runs/probes/, so probe output never litters the source tree.
    r = run_dir.resolve()
    return RUNS_DIR / "probes" if r == PROBES_DIR.resolve() or PROBES_DIR.resolve() in r.parents else run_dir


def _recorded_signoff(lab_dir: Path) -> tuple[dict | None, str | None]:
    """(record, None) when the operator has recorded the §7 sign-off once for this lab; (None, None) when there is no
    record; (None, why) when there is a file that cannot be used. The record is an assertion by the operator, exactly
    like the flag: nothing here can verify the sign-off itself."""
    path = lab_dir / SIGNOFF_FILENAME
    try:
        rec = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None, None
    except (OSError, ValueError) as exc:
        return None, f"{path} exists but cannot be read: {exc}"
    if not isinstance(rec, dict) or rec.get("section7_signoff") is not True or not str(rec.get("obtained") or "").strip():
        return None, f'{path} exists but is not a valid record (it needs "section7_signoff": true and an "obtained" date)'
    return {**rec, "path": str(path)}, None


def _section7_guard(run_dir: Path, confirmed: bool, lab_dir: Path | None = None) -> dict:
    # Roadmap §7: real pipeline-generated samples need institutional sign-off before running here. Enforce
    # it in code rather than by convention: refuse anything that looks like a Stage 3 output unless the operator
    # asserts sign-off -- once, in a record in the lab dir (~/hermes-tier2/section7_signoff.json, never in the repo, so
    # a clone does not inherit it), or per run with --section7-signoff-confirmed. Benign probes (tier2/probes/) pass
    # untouched. Returns what the run rests on ({"required": False} or {"required": True, "basis": "record"|"flag", ...}),
    # which the run report and manifest keep as the audit trail.
    reasons = []
    if run_dir == SAMPLES_ROOT or SAMPLES_ROOT in run_dir.parents:
        reasons.append(f"{run_dir} is under data/code_scripts/ (pipeline-generated samples)")
    if (run_dir / "manifest.jsonl").exists():
        reasons.append("it contains a Stage 3 manifest.jsonl (looks like a generated-sample run dir)")
    if not reasons:
        return {"required": False}
    if confirmed:
        return {"required": True, "basis": "flag"}
    record, problem = _recorded_signoff(lab_dir) if lab_dir is not None else (None, None)
    if record:
        return {"required": True, "basis": "record", "obtained": str(record["obtained"]), "record": record["path"]}
    print("REFUSING to detonate: " + "; ".join(reasons) + ".\n"
          "Running real generated samples requires the §7 institutional sign-off (docs/STAGE4_ROADMAP.md). If it has been "
          f"obtained, record it once for this lab in {(lab_dir or DEFAULT_LAB_DIR) / SIGNOFF_FILENAME} "
          "(format: docs/STAGE4_TIER2_SETUP.md §8a), or pass --section7-signoff-confirmed for this run."
          + (f"\n{problem}" if problem else ""), file=sys.stderr)
    sys.exit(2)


def _preflight(args) -> dict:
    # Containment preconditions, checked from libvirt's own config every run (roadmap §7: "enforced in code").
    state = _virsh("domstate", args.domain).stdout.strip()
    if args.snapshot not in _virsh("snapshot-list", args.domain, "--name").stdout.split():
        raise HostError(f"snapshot '{args.snapshot}' does not exist on {args.domain}")
    ifaces = [ln.split() for ln in _virsh("domiflist", args.domain).stdout.splitlines()[2:] if ln.strip()]
    if not ifaces:
        raise HostError(f"{args.domain} has no network interface")
    for row in ifaces:
        if row[2] != args.network:
            raise HostError(f"{args.domain} interface is on '{row[2]}', expected sealed network '{args.network}'")
    net_xml = ET.fromstring(_virsh("net-dumpxml", args.network).stdout)
    if net_xml.find("forward") is not None:
        raise HostError(f"network '{args.network}' has a <forward> element: it can route off-host")
    if not Path(args.lab_dir / "guest_key").is_file():
        raise HostError(f"missing guest SSH key {args.lab_dir / 'guest_key'}")
    unpinned = [d for d in ([args.domain] + ([args.peer_domain] if getattr(args, "fakenet", False) else []))
                if not host_key_pinned(args.lab_dir, d)]
    if unpinned:
        raise HostError(f"the ssh host key of {', '.join(unpinned)} is not pinned: run `python -m tier2.orchestrator --pin-host-keys` "
                        f"(it reverts the VMs first, so the key it records is the clean image's)")
    forbidden = fnhost.domain_facts(_virsh, args.domain)["forbidden_devices"]
    if forbidden:
        raise HostError(f"{args.domain} has host-facing devices ({forbidden}): shared folders / passthrough would reach the host")
    info = {"domain_state_at_start": state, "network": args.network, "network_has_forward": False}
    if getattr(args, "fakenet", False):
        if args.peer_snapshot not in _virsh("snapshot-list", args.peer_domain, "--name").stdout.split():
            raise HostError(f"snapshot '{args.peer_snapshot}' does not exist on the peer {args.peer_domain} (build it: python -m tier2.fakenet.build_peer)")
        try:
            fnhost.check_pair(_virsh, args.domain, args.peer_domain, args.network)
        except fnhost.FakenetError as exc:
            raise HostError(str(exc))
        info.update(peer_domain=args.peer_domain, peer_domain_state_at_start=_virsh("domstate", args.peer_domain).stdout.strip())
    return info


class Guest:
    """One VM of the lab, driven over SSH. The sample VM (DHCP address found from libvirt's lease table) and, with
    --fakenet, the peer VM (fixed address, its own snapshot and its own evidence directory) are both Guests."""

    def __init__(self, args, *, domain: str | None = None, snapshot: str | None = None, static_ip: str | None = None,
                 outdir: str = GUEST_OUTDIR, label: str = "guest", pin_host_keys: bool = True):
        self.args = args
        self.domain = domain or args.domain
        self.snapshot = snapshot or getattr(args, "snapshot", None)
        self.static_ip = static_ip
        self.outdir = outdir
        self.label = label
        self.ip: str | None = static_ip
        self.known_hosts = args.lab_dir / KNOWN_HOSTS_NAME
        # The host trusts a VM by the SSH host key pinned for it (python -m tier2.orchestrator --pin-host-keys), not by its IP address: a
        # sample with root can answer for another VM's address, and would otherwise be handed that VM's commands and could forge its answers.
        # pin_host_keys=False is only for the moments the VM is being built or pinned.
        trust = (["-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={self.known_hosts}", "-o", "GlobalKnownHostsFile=/dev/null",
                  "-o", f"HostKeyAlias={self.domain}", "-o", "HashKnownHosts=no", "-o", "UpdateHostKeys=no", "-o", "CheckHostIP=no"]
                 if pin_host_keys else ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"])
        self.ssh_opts = ["-i", str(args.lab_dir / "guest_key"), *trust, "-o", "LogLevel=ERROR", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5"]

    def reset(self) -> None:
        # Hard power-off then revert to the clean snapshot (a shut-off snapshot: next boot is a cold boot).
        _virsh("destroy", self.domain, check=False)
        _virsh("snapshot-revert", self.domain, self.snapshot)
        fnhost.strip_domain_channels(_virsh, self.domain)       # a revert restores the snapshot's recorded XML, guest-agent channel included

    def verify_clean(self) -> str | None:
        """None when the VM is powered off, on its clean snapshot and without a guest-agent channel; else what is wrong. Checked from
        libvirt, after a reset."""
        state = _virsh("domstate", self.domain, check=False).stdout.strip()
        if state != "shut off":
            return f"{self.label} VM {self.domain} is '{state}', not shut off"
        current = _virsh("snapshot-current", self.domain, "--name", check=False).stdout.strip()
        if current != self.snapshot:
            return f"{self.label} VM {self.domain} is on snapshot '{current}', not '{self.snapshot}'"
        chans = fnhost.channels_of(_virsh, self.domain)
        if chans:
            return f"{self.label} VM {self.domain} still has virtio-serial ({', '.join(chans)}): a host-facing device the run must not have"
        return None

    def start(self) -> None:
        _virsh("start", self.domain)

    def wait_ready(self, wait_s: int = 120) -> None:
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            if self.static_ip:
                self.ip = self.static_ip
            else:
                out = _virsh("domifaddr", self.domain, "--source", "lease", check=False).stdout
                m = re.search(r"ipv4\s+(\d+\.\d+\.\d+\.\d+)/", out)
                self.ip = m.group(1) if m else None
            if self.ip and self.ssh("true", timeout=10, check=False).returncode == 0:
                return
            time.sleep(2)
        raise HostError(f"{self.label} VM did not become reachable over SSH within {wait_s}s")

    def boot(self, wait_s: int = 120) -> None:
        self.start()
        self.wait_ready(wait_s)

    def ssh(self, remote_cmd: str, *, timeout: int, check: bool = True) -> subprocess.CompletedProcess:
        proc = subprocess.run(["ssh", *self.ssh_opts, f"{GUEST_USER}@{self.ip}", remote_cmd],
                              capture_output=True, timeout=timeout)
        if check and proc.returncode != 0:
            raise HostError(f"ssh `{remote_cmd[:80]}` rc={proc.returncode}: {proc.stderr.decode(errors='replace')[:300]}")
        return proc

    def push(self, local_files: list[Path], remote_dir: str) -> None:
        self.ssh(f"mkdir -p {shlex.quote(remote_dir)}", timeout=20)
        subprocess.run(["scp", *self.ssh_opts, *map(str, local_files), f"{GUEST_USER}@{self.ip}:{remote_dir}/"],
                       capture_output=True, check=True, timeout=60)

    def verify_no_egress(self) -> str:
        # Empirical per-run proof, not just config: a connect from inside the guest must fail.
        probe = ("import socket\ntry:\n socket.create_connection(('8.8.8.8',53),timeout=3);print('EGRESS')\n"
                 "except OSError as e:\n print('sealed',e.errno)")
        out = self.ssh(f"python3 -c {shlex.quote(probe)}", timeout=20).stdout.decode().strip()
        if not out.startswith("sealed"):
            raise HostError(f"containment check FAILED: guest reached the internet ({out!r})")
        return out

    def pull_evidence(self, dest: Path) -> bool:
        # Tar over SSH from a guest that just ran untrusted code: take only flat regular files, cap total
        # bytes, never trust member paths. `work/` (the target's own cwd) is excluded; the runner's
        # work_listing.json already records what it left behind. A file over the cap is cut, not skipped
        # (a .jsonl at its last whole line), and the small reports still come through. True = something was cut.
        dest.mkdir(parents=True, exist_ok=True)
        cmd = ["ssh", *self.ssh_opts, f"{GUEST_USER}@{self.ip}",
               f"sudo tar -C {self.outdir} --exclude=./work -cf - ."]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        truncated, budget, reserve = False, MAX_EVIDENCE_BYTES, SMALL_RESERVE_BYTES
        try:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
                for m in tf:
                    name = Path(m.name).name
                    if not m.isfile() or name in ("", ".", ".."):
                        continue
                    if m.size <= SMALL_FILE_BYTES and m.size <= reserve:
                        reserve -= m.size
                        take = m.size
                    else:
                        take = min(m.size, budget)
                        budget -= take
                    truncated = truncated or take < m.size
                    if take == 0 and m.size:
                        continue
                    source, left, line_end = tf.extractfile(m), take, 0
                    with (dest / name).open("wb") as out:
                        while left:
                            chunk = source.read(min(left, 1 << 20))
                            if not chunk:
                                break
                            if b"\n" in chunk:
                                line_end = out.tell() + chunk.rfind(b"\n") + 1
                            out.write(chunk)
                            left -= len(chunk)
                        if take < m.size and name.endswith(".jsonl"):
                            out.truncate(line_end)
        finally:
            proc.kill()
            proc.wait()
        return truncated


def host_key_pinned(lab_dir: Path, alias: str) -> bool:
    return subprocess.run(["ssh-keygen", "-F", alias, "-f", str(lab_dir / KNOWN_HOSTS_NAME)], capture_output=True).returncode == 0


def known_hosts_lines(alias: str, scan_output: str) -> list[str]:
    """known_hosts lines (keyed by the VM's alias, not its address) from `ssh-keyscan` output."""
    lines = []
    for ln in scan_output.splitlines():
        parts = ln.split()
        if len(parts) >= 3 and not ln.startswith("#") and parts[1].startswith(("ssh-", "ecdsa-")):
            lines.append(f"{alias} {parts[1]} {parts[2]}")
    return lines


def pin_keys_for(guest: "Guest") -> list[str]:
    """Record the host keys the (booted, clean) VM offers as the only keys the host will accept for it from now on."""
    p = subprocess.run(["ssh-keyscan", "-T", "8", "-t", "ed25519,ecdsa,rsa", guest.ip], capture_output=True, text=True, timeout=60)
    lines = known_hosts_lines(guest.domain, p.stdout)
    if not lines:
        raise HostError(f"ssh-keyscan found no host key on {guest.domain} at {guest.ip}")
    kh = guest.known_hosts
    subprocess.run(["ssh-keygen", "-R", guest.domain, "-f", str(kh)], capture_output=True)      # drop what was pinned before
    Path(f"{kh}.old").unlink(missing_ok=True)
    with open(kh, "a", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(kh, 0o600)
    return lines


def pin_host_keys(args) -> int:
    """--pin-host-keys: revert every VM of the lab, boot it from its clean snapshot, record its ssh host keys, prove the host now
    connects with them enforced, and revert again. Run it once, and again after a VM image is rebuilt."""
    try:
        lock = _take_lock(args)
    except BlockingIOError:
        print("Another Tier 2 run holds the lab lock; nothing was changed.", file=sys.stderr)
        return 1
    lab = Lab(args, include_peer=_peer_defined(args))
    problems = lab.reset_all()
    if problems:
        print("could not start from a clean lab: " + "; ".join(problems), file=sys.stderr)
        return 1
    boot = [Guest(args, domain=g.domain, snapshot=g.snapshot, static_ip=g.static_ip, outdir=g.outdir, label=g.label, pin_host_keys=False)
            for g in lab.guests]
    ok = False
    try:
        for g in boot:
            g.start()
        for g in boot:
            g.wait_ready()
        for g in boot:
            for ln in pin_keys_for(g):
                print(f"  pinned {g.label:7} {g.domain}: {ln.split()[1]} {ln.split()[2][:24]}...")
        for g in boot:
            strict = Guest(args, domain=g.domain, snapshot=g.snapshot, static_ip=g.static_ip, outdir=g.outdir, label=g.label)
            strict.ip = g.ip
            strict.ssh("true", timeout=20)
            print(f"  {g.label:7} {g.domain}: ssh with the pinned key enforced works")
        ok = True
    finally:
        problems = lab.reset_all()
        for p in problems:
            print(f"  PROBLEM: {p}", file=sys.stderr)
    del lock
    return 0 if ok and not problems else 1


def _peer_defined(args) -> bool:
    return _virsh("domstate", getattr(args, "peer_domain", fnhost.DEFAULT_PEER_DOMAIN), check=False).returncode == 0


class Lab:
    """The VMs of one run: the sample VM and, with --fakenet, its peer. Reset and verification always act on the whole set, so a
    failure with one VM can never leave the other running or dirty. `include_peer` adds the peer to a lab that is not using it
    (the repair after a crash and --reset-lab clean both VMs whenever the peer exists)."""

    def __init__(self, args, include_peer: bool = False):
        self.args = args
        self.sample = Guest(args, label="sample")
        self.peer = None
        if getattr(args, "fakenet", False) or include_peer:
            self.peer = Guest(args, domain=getattr(args, "peer_domain", fnhost.DEFAULT_PEER_DOMAIN),
                              snapshot=getattr(args, "peer_snapshot", fnhost.DEFAULT_PEER_SNAPSHOT), static_ip=fnhost.PEER_IP,
                              outdir=fnhost.PEER_OUTDIR, label="peer")

    @property
    def guests(self) -> list[Guest]:
        return [g for g in (self.sample, self.peer) if g is not None]

    def reset_all(self) -> list[str]:
        """Power every VM off and revert it to its clean snapshot, each in its own try, then check from libvirt that it is
        shut off and on that snapshot. Returns the problems (empty = the whole lab is clean)."""
        problems = []
        for g in self.guests:
            try:
                g.reset()
            except Exception as exc:
                problems.append(f"{g.label} VM ({g.domain}): reset failed: {exc}")
        for g in self.guests:
            try:
                bad = g.verify_clean()
            except Exception as exc:
                bad = f"{g.label} VM ({g.domain}): could not verify the reset: {exc}"
            if bad:
                problems.append(bad)
        return problems


def _mark_dirty(args, why: str) -> None:
    try:
        (args.lab_dir / DIRTY_FILENAME).write_text(json.dumps({"since": datetime.now(timezone.utc).isoformat(), "why": why}))
    except OSError:
        pass


def _clear_dirty(args) -> None:
    try:
        (args.lab_dir / DIRTY_FILENAME).unlink()
    except FileNotFoundError:
        pass


def ensure_lab_clean(args) -> None:
    """A dirty marker means an earlier run did not finish its clean-up (the orchestrator was killed, a revert failed). Reset
    every VM of the lab -- the peer too, whenever it exists -- before anything else runs; refuse to run if that fails."""
    path = args.lab_dir / DIRTY_FILENAME
    if not path.exists():
        return
    try:
        why = json.loads(path.read_text()).get("why")
    except (OSError, ValueError):
        why = "unreadable marker"
    print(f"[lab] an earlier run left the lab marked dirty ({why}): resetting every VM first", file=sys.stderr)
    problems = Lab(args, include_peer=_peer_defined(args)).reset_all()
    if problems:
        raise HostError("the lab was left dirty by an earlier run and could not be reset: " + "; ".join(problems))
    _clear_dirty(args)


def reset_lab(args) -> int:
    """--reset-lab: power off and revert every VM (the peer too, if it exists), then verify, and clear the dirty marker."""
    try:
        lock = _take_lock(args)
    except BlockingIOError:
        print("Another Tier 2 run holds the lab lock; nothing was changed.", file=sys.stderr)
        return 1
    lab = Lab(args, include_peer=_peer_defined(args))
    problems = lab.reset_all()
    for g in lab.guests:
        state = _virsh("domstate", g.domain, check=False).stdout.strip()
        current = _virsh("snapshot-current", g.domain, "--name", check=False).stdout.strip()
        print(f"  {g.label:7} {g.domain}: {state}, on snapshot '{current}'")
    if problems:
        for p in problems:
            print(f"  PROBLEM: {p}", file=sys.stderr)
        return 1
    _clear_dirty(args)
    print("lab is clean: every VM is powered off and reverted to its clean snapshot.")
    del lock
    return 0


def run_notes(timed_out: bool, timeout_s: int, truncated: bool) -> dict:
    """What a reader of oracle_report.json must know before trusting a not_observed."""
    notes = []
    if timed_out:
        notes.append(f"Timed out: the sample was still running after {timeout_s} s, so not_observed may only mean not yet.")
    if truncated:
        notes.append("Evidence truncated: the capture was larger than the host keeps, so its end is missing.")
    return {"timed_out": timed_out, "timeout_s": timeout_s, "evidence_truncated": truncated, "notes": notes}


def _vm_run(args, lab: "Lab", *, evidence: Path, push_files: list[Path], runner_target: str, profile: dict,
            timeout_s: int, preflight: dict) -> dict:
    """The one in-VM run that single-file and chain runs share: revert, boot, containment check, push, runner, pull, rule
    layer, oracle, revert. With --fakenet the peer VM is brought up and proven contained first, and its evidence is pulled and
    analysed too. `profile` = what to arm (profiles.plan_for / chain_plan). Always returns a result dict; the full oracle rides
    along under "_oracle" for the caller to pop (it does not belong in the manifest line). Whatever happens, every VM of the lab
    is powered off and reverted at the end."""
    start = time.monotonic()
    guest = lab.sample
    result: dict = {"evidence_dir": str(evidence), **preflight}
    categories = profile["categories"]
    result.update(categories=categories, decoy_sets=None if args.no_decoys else profile["decoy_sets"],
                  rule_families=profile["rule_families"], timeout_s=timeout_s, perf_buffer_pages=args.perf_buffer_pages,
                  fakenet=bool(lab.peer))
    _mark_dirty(args, f"run in progress: {evidence.name}")
    try:
        problems = lab.reset_all()
        if problems:
            raise HostError("could not start from a clean lab: " + "; ".join(problems))
        if lab.peer:
            proof = fnhost.bring_up(lab, evidence.name, _virsh, args.network, fnhost.new_run_secret())
            result["fakenet_proof"] = proof
            result["egress_check"] = (f"nothing leaves: the sample VM's probe to {proof['probe']['probe_dst']} was answered by this run's peer, "
                                      f"and the peer itself could not reach a public address ({proof['peer_no_egress']})")
        else:
            guest.boot()
            result["egress_check"] = guest.verify_no_egress()
        guest.push([GUEST_RUNNER, GUEST_DECOYS], GUEST_STAGE)
        guest.push(push_files, f"{GUEST_STAGE}/in")  # target + importable siblings
        # Outer cap = runner's own ready-wait + target timeout + drain slack; overrun means a wedged runner.
        runner_cmd = (f"sudo python3 {GUEST_STAGE}/runner.py {shlex.quote(f'{GUEST_STAGE}/in/{runner_target}')} "
                      f"--outdir {GUEST_OUTDIR} --timeout {timeout_s} --perf-buffer-pages {args.perf_buffer_pages}")
        if not args.no_decoys:
            runner_cmd += f" --decoy-sets {shlex.quote(','.join(profile['decoy_sets']) or 'none')}"
        # Allow generated code that self-gates on target IP to bypass the check in this isolated environment.
        if getattr(args, "skip_target_host_check", False):
            runner_cmd += " --env HERMES_SKIP_TARGET_HOST_CHECK=1"
        run = guest.ssh(runner_cmd, timeout=timeout_s + 120, check=False)
        result["evidence_truncated"] = guest.pull_evidence(evidence)
        if lab.peer:                  # stop it and pull what it saw now, whatever became of the sample's own capture
            try:
                result["peer_done"] = fnhost.finish(lab, evidence / fnhost.PEER_EVIDENCE_SUBDIR)
            except Exception as exc:
                result["peer_error"] = f"{type(exc).__name__}: {exc}"
        done_path = evidence / "done.json"
        if not done_path.exists():
            raise HostError(f"no done.json sentinel (runner rc={run.returncode}): "
                            f"{run.stderr.decode(errors='replace')[:300]}")
        done = json.loads(done_path.read_text())
        result.update(outcome=done.get("status", "runner_error"), exit_code=done.get("exit_code"),
                      timed_out=done.get("timed_out"), target_runtime_s=done.get("target_runtime_s"),
                      event_total=done.get("event_total"), event_counts=done.get("event_counts"),
                      events_lost=done.get("events_lost"), runner_error=done.get("error"))
        # Rule layer: deterministic signals over the capture. Its failure must not void a good capture.
        try:
            report = tier2_rules.analyze_evidence(evidence, families=profile["rule_families"])
            oracle = tier2_profiles.evaluate(categories, report, plan=profile)
            oracle.update(run_notes(bool(done.get("timed_out")), timeout_s, bool(result.get("evidence_truncated"))))
            if lab.peer:
                oracle["notes"] = list(oracle["notes"]) + _peer_notes(result, report)
            (evidence / ORACLE_REPORT_NAME).write_text(json.dumps(oracle, indent=1, ensure_ascii=False))
            result.update(signals=report["signals"], helpers=report["helpers"], helper_signals=report["helper_signals"],
                          behavior_report=str(evidence / tier2_rules.REPORT_NAME), peer=report.get("peer"),
                          oracle_report=str(evidence / ORACLE_REPORT_NAME), oracle_counts=oracle["counts"], notes=oracle["notes"],
                          oracle_checks={f"{c['category']}.{c['id']}": c["status"] for c in oracle["checks"]}, _oracle=oracle)
        except Exception as exc:
            result.update(signals=None, rules_error=str(exc))
    except subprocess.TimeoutExpired as exc:
        result.update(outcome="host_error", message=f"timed out: {exc.cmd[:2]}")
    except Exception as exc:  # never let one file's VM plumbing abort the whole run
        result.update(outcome="host_error", message=str(exc))
    finally:
        problems = lab.reset_all()      # leave every VM powered off and clean, whatever happened
        if problems:
            result.setdefault("cleanup_error", "; ".join(problems))
        else:
            _clear_dirty(args)
    result["wall_time_s"] = time.monotonic() - start
    return result


def _peer_notes(result: dict, report: dict) -> list[str]:
    """What a reader of the oracle must know about the peer part of this run."""
    notes = []
    if result.get("peer_error"):
        notes.append(f"The peer's evidence did not come back ({result['peer_error']}): the checks that need the peer are untestable, "
                     "not 'not observed'.")
    peer = report.get("peer") or {}
    if peer.get("scanned") is False and not result.get("peer_error"):
        notes.append(f"The peer's evidence could not be used ({peer.get('reason')}): the checks that need the peer are untestable.")
    notes += [f"Peer: {c}" for c in peer.get("caveats") or []]
    return notes


def _evidence_dir(run_dir: Path, label: str) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return out_root(run_dir) / EVIDENCE_DIRNAME / f"{label}-{stamp}-{uuid.uuid4().hex[:6]}"


def _detonate(args, lab: Lab, candidate: dict, candidates: list[dict], run_dir: Path, preflight: dict) -> dict:
    """One file on its own (--only / --each), armed by its own category (or --category)."""
    profile = tier2_profiles.plan_for(candidate.get("categories") or [tier2_profiles.UNCLASSIFIED],
                                      fakenet=getattr(args, "fakenet", False))
    timeout_s = args.timeout if args.timeout is not None else profile["timeout_s"]
    return _vm_run(args, lab, evidence=_evidence_dir(run_dir, candidate["path"].stem),
                   push_files=[c["path"] for c in candidates], runner_target=candidate["path"].name,
                   profile=profile, timeout_s=timeout_s, preflight=preflight)


def _chain_run(args, lab: Lab, run_dir: Path, chain: dict, evidence: Path, preflight: dict) -> dict:
    """The whole Plan in one VM: every decoy set, every rule family, the checks of every category any task claims. The
    driver starts the final file(s); the dependencies run through their imports."""
    explicit = [c for part in args.category for c in part.split(",") if c]
    profile = tier2_profiles.chain_plan(chain["tasks"], explicit or None, fakenet=getattr(args, "fakenet", False))
    timeout_s = args.timeout if args.timeout is not None else profile["timeout_s"]
    evidence.mkdir(parents=True, exist_ok=True)
    plan_file = evidence / tier2_chain.PLAN_FILENAME
    plan_file.write_text(json.dumps(tier2_chain.driver_plan(chain), indent=1))
    files = [GUEST_DRIVER, plan_file] + [run_dir / t["file"] for t in chain["tasks"] if t["file"]]
    return _vm_run(args, lab, evidence=evidence, push_files=files, runner_target=GUEST_DRIVER.name,
                   profile=profile, timeout_s=timeout_s, preflight=preflight)


_REPORT_OUTCOME = {"completed": "completed", "timeout": "timed_out", "runner_error": "runner_error"}


def _report_outcome(result: dict) -> tuple[str, str | None, str | None]:
    """(run_report outcome, reason code, reason) from a _vm_run result."""
    outcome = _REPORT_OUTCOME.get(result.get("outcome"), "host_error")
    if outcome == "completed":
        return outcome, None, None
    if outcome == "timed_out":
        return outcome, "time_limit", f"the sample was still running after {result.get('timeout_s')} s and was killed"
    if outcome == "runner_error":
        return outcome, "runner_error", result.get("runner_error") or "the in-guest runner failed before the capture finished"
    return outcome, "host_error", result.get("message") or result.get("cleanup_error") or "the VM could not be driven"


def _single_file_view(candidate: dict, result: dict) -> tuple[dict, dict]:
    """A one-task chain description and driver-style log for a single-file run, so it reports in the same shape."""
    tid, name = candidate.get("task_id") or "untracked", candidate["path"].name
    chain = {"plan_file": None, "plan_id": None, "starts": [], "ignored_files": [],
             "tasks": [{"task_id": tid, "task_type": None, "file": name, "role": "final",
                        "start": {"mode": "main", "function": None, "why": f"run as `python3 {name}` (single-file mode)"}}]}
    ended = result.get("outcome") == "completed"
    state = {"state": "exited", "exit_code": result.get("exit_code")} if ended else {"state": "running"}
    log = {"present": result.get("outcome") in ("completed", "timeout"), "starts": {tid: state}, "calls": {},
           "flush": None, "done": True, "driver_error": None}
    return chain, log


def _append_manifest(run_dir: Path, record: dict) -> Path:
    path = out_root(run_dir) / TIER2_MANIFEST_NAME
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
    return path


def _take_lock(args):
    lock = open(args.lab_dir / ".tier2.lock", "w")  # one detonation at a time per lab
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return lock


def _is_elf(path: Path) -> bool:
    # Only compiled binaries count as non-Python candidates; stray logs/notes/archives next to samples never run.
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def _check_note(c: dict) -> str:
    """What to read next to a check: how strong the best evidence behind an observed one is, or the weaker evidence that did not count."""
    if c.get("status") == "observed" and c.get("strength"):
        return f"  (strongest evidence: {c['strength']})"
    if c.get("below_threshold"):
        return f"  (not counted, only weaker evidence: {', '.join(c['below_threshold'])})"
    return ""


def _print_oracle(result: dict, oracle: dict | None = None) -> None:
    print(f"    category: {', '.join(result.get('categories') or [])}  (decoys: {result.get('decoy_sets')})")
    notes = {f"{c['category']}.{c['id']}": _check_note(c) for c in (oracle or {}).get("checks") or []}
    for key, status in (result.get("oracle_checks") or {}).items():
        print(f"      [{status:12}] {key}{notes.get(key, '')}")
    for note in result.get("notes") or []:
        print(f"      NOTE: {note}")


def _print_helpers(helpers) -> None:
    """Activity of a launcher the sample started (sudo): shown, but it is not the sample's and counts toward no check."""
    for h in helpers or []:
        print(f"    set aside, made by {h['program']} itself (not the sample's, counts toward no check): "
              f"{h['events']} events, {', '.join(h['signals']) or 'no signals'}")


def _print_chain(report: dict, path: Path) -> None:
    print(f"\n[chain] {report['headline']}")
    if len(report["problems"]) > 1:                      # one problem is already the headline
        for p in report["problems"]:
            print(f"    - {p['message']}")
    if report["outcome"] == "not_runnable":
        print("    No VM was started and nothing was changed.")
    for t in report["tasks"]:
        err = t.get("error")
        via = f" via {t['start']['function']}()" if t.get("start") and t["start"].get("function") else ""
        print(f"    {t['task_id']:<10} {t['role']:<10} {t['state']:<20} {t['file']}{via}"
              + (f"   {err['type']}: {err['message'][:100]}" if err else ""))
    cap = report["capture"]
    if cap["events"] is not None:
        print(f"    capture: {cap['events']} events, {cap['events_lost']} lost, end-of-run flush "
              f"{'done' if cap['flush_done'] else 'not confirmed'}, {cap['target_runtime_s']} s")
        print(f"    signals: {', '.join(report['signals'] or []) or 'none'}")
        _print_helpers(report.get("helpers"))
        print(f"    categories: {', '.join(report['categories'] or [])}")
        notes = {f"{c['category']}.{c['id']}": _check_note(c) for c in (report.get("oracle") or {}).get("checks") or []}
        for key, status in report["checks"].items():
            print(f"      [{status:12}] {key}{notes.get(key, '')}")
    for note in report["caveats"]:
        print(f"      NOTE: {note}")
    print(f"    run report: {path}")


def _run_chain(args, run_dir: Path) -> None:
    """The default: the Plan beside the samples is the unit under test. Whatever happens, a run_report.json is left."""
    started = datetime.now(timezone.utc)
    explicit = [c for part in args.category for c in part.split(",") if c]
    try:
        tier2_profiles.chain_plan([], explicit or None)            # validates --category names
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(2)
    evidence = _evidence_dir(run_dir, f"chain-{run_dir.name}")

    def finish(outcome: str, *, reason_code=None, reason=None, problems=None, chain=None, result=None, oracle=None,
               log=None) -> None:
        report = tier2_chain.run_report(mode="chain", outcome=outcome, run_dir=run_dir, evidence_dir=evidence, started=started,
                                        reason_code=reason_code, reason=reason, problems=problems, chain=chain, result=result,
                                        oracle=oracle, log=log, args=args)
        path = tier2_chain.write_report(evidence, report)
        record = {"run_dir": str(run_dir), "mode": "chain", "task_id": None, "filename": None, "domain": args.domain,
                  "snapshot": args.snapshot, "section7": args.section7_basis, "plan_id": (chain or {}).get("plan_id"),
                  "tasks": [t["task_id"] for t in (chain or {}).get("tasks", [])], **(result or {}),
                  "outcome": outcome, "reason_code": reason_code, "reason": reason, "run_report": str(path),
                  "headline": report["headline"], "timestamp": datetime.now(timezone.utc).isoformat()}
        _append_manifest(run_dir, record)
        _print_chain(report, path)

    try:
        plan_path, plan_problem = tier2_chain.find_plan(run_dir, args.plan)
        chain = None if plan_problem else tier2_chain.load_chain(run_dir, plan_path)
    except Exception as exc:        # an unexpected failure while reading the Plan must still leave a report
        finish("host_error", reason_code="orchestrator_error",
               reason=f"reading the Plan failed unexpectedly: {type(exc).__name__}: {exc}")
        sys.exit(1)
    if plan_problem:
        finish("not_runnable", reason_code=plan_problem["code"], reason=plan_problem["message"], problems=[plan_problem])
        sys.exit(3)
    if chain["problems"]:
        first, n = chain["problems"][0], len(chain["problems"])
        finish("not_runnable", reason_code=first["code"], chain=chain, problems=chain["problems"],
               reason=first["message"] if n == 1 else f"{n} problems; the first: {first['message']}")
        sys.exit(3)

    try:
        lock = _take_lock(args)
    except BlockingIOError:
        finish("host_error", reason_code="lab_busy", chain=chain,
               reason="another Tier 2 run holds the lab lock, so nothing was started")
        sys.exit(1)
    try:
        preflight = _preflight(args)
        ensure_lab_clean(args)
    except (HostError, subprocess.SubprocessError, ET.ParseError) as exc:
        finish("host_error", reason_code="preflight_failed", chain=chain,
               reason=f"the containment preflight failed, so nothing was run: {exc}")
        sys.exit(1)

    print(f"[chain] {chain['plan_id'] or plan_path.name}: {len(chain['tasks'])} tasks, starting "
          + ", ".join(f"{s['task_id']} ({s['mode']})" for s in chain["starts"]))
    try:
        result = _chain_run(args, Lab(args), run_dir, chain, evidence, preflight)
    except Exception as exc:        # a bug or a full disk must still leave a report
        result = {"outcome": "host_error", "message": f"orchestrator error: {type(exc).__name__}: {exc}"}
    oracle = result.pop("_oracle", None)
    outcome, code, reason = _report_outcome(result)
    finish(outcome, reason_code=code, reason=reason, chain=chain, result=result, oracle=oracle,
           log=tier2_chain.parse_log(evidence / tier2_chain.LOG_FILENAME))
    del lock
    sys.exit(0 if outcome in ("completed", "timed_out") else 1)


def _run_files(args, run_dir: Path) -> None:
    """--only FILE / --each: files on their own, one VM boot each, armed by each file's own category."""
    tasks_by_id: dict[str, dict] = {}
    if args.plan:
        tasks_by_id = {t["task_id"]: t for t in _load_stage2_plan(Path(args.plan)).get("tasks") or []}
    candidates = _resolve_candidates(run_dir, tasks_by_id, args.include_rejected)
    # Non-Python targets (compiled binaries) aren't covered by the Python-oriented resolver above; add every ELF
    # file in run_dir as its own candidate, so a compiled artifact sitting next to its .py source (e.g. a built
    # TASK_*.py binary) is still detonatable, typically via --only.
    known_names = {c["path"].name for c in candidates}
    candidates += [{"path": p, "task_id": None, "stem": p.stem}
                   for p in sorted(run_dir.iterdir())
                   if p.is_file() and p.name not in known_names and _is_elf(p)]
    # Category per candidate: explicit --category wins; else the task_type of its Stage 2 task (the plan is taken from
    # --plan, or the single PLAN_*.json beside the samples); else unclassified.
    cat_tasks = tasks_by_id
    if not cat_tasks:
        plans = sorted(run_dir.glob("PLAN_*.json"))
        if len(plans) == 1:
            try:
                cat_tasks = {t["task_id"]: t for t in _load_stage2_plan(plans[0]).get("tasks") or []}
            except Exception:
                cat_tasks = {}
    explicit = [c for part in args.category for c in part.split(",") if c]
    for c in candidates:
        m = re.match(r"(TASK_\d+)", c["path"].name)
        tid = c["task_id"] or (m.group(1) if m else None)
        if c["task_id"] is None and tid in cat_tasks:
            c["task_id"] = tid
        c["categories"] = explicit or tier2_profiles.resolve_categories((cat_tasks.get(tid) or {}).get("task_type"))
    try:
        for c in explicit:
            tier2_profiles.plan_for([c])
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(2)
    targets = [c for c in candidates if not args.only or c["path"].name == args.only]
    if not targets:
        print(f"No files found to run in {run_dir}")
        sys.exit(0)

    try:
        lock = _take_lock(args)
    except BlockingIOError:
        print("Another Tier 2 run holds the lab lock.", file=sys.stderr)
        sys.exit(1)

    try:
        preflight = _preflight(args)
        ensure_lab_clean(args)
    except (HostError, subprocess.SubprocessError, ET.ParseError) as exc:
        print(f"Preflight failed, nothing was run: {exc}", file=sys.stderr)
        sys.exit(1)

    out_root(run_dir).mkdir(parents=True, exist_ok=True)
    lab = Lab(args)
    done_count = timeout_count = err_count = 0
    manifest_path = out_root(run_dir) / TIER2_MANIFEST_NAME
    for candidate in targets:
        print(f"[{candidate['task_id'] or 'untracked'}] detonating: {candidate['path'].name}")
        started = datetime.now(timezone.utc)
        result = _detonate(args, lab, candidate, candidates, run_dir, preflight)
        oracle = result.pop("_oracle", None)
        outcome = result.get("outcome", "host_error")
        if outcome == "completed":
            done_count += 1
            print(f"    CAPTURED: exit={result.get('exit_code')}, {result.get('event_total')} events "
                  f"({result['wall_time_s']:.0f}s total)")
            print(f"    signals: {', '.join(result.get('signals') or []) or 'none'}")
            _print_helpers(result.get("helpers"))
            _print_oracle(result, oracle)
        elif outcome == "timeout":
            timeout_count += 1
            print(f"    TIMEOUT: killed after {result.get('timeout_s')}s, {result.get('event_total')} events captured")
            print(f"    signals: {', '.join(result.get('signals') or []) or 'none'}")
            _print_helpers(result.get("helpers"))
            _print_oracle(result, oracle)
        else:
            err_count += 1
            print(f"    FAIL: {outcome}: {result.get('message') or result.get('runner_error')}")
        view, log = _single_file_view(candidate, result)
        report_outcome, code, reason = _report_outcome(result)
        report = tier2_chain.run_report(mode="single_file", outcome=report_outcome, run_dir=run_dir,
                                        evidence_dir=Path(result["evidence_dir"]), started=started, reason_code=code,
                                        reason=reason, chain=view, result=result, oracle=oracle, log=log, args=args)
        report_path = tier2_chain.write_report(Path(result["evidence_dir"]), report)
        print(f"    run report: {report_path}")
        record = {
            "run_dir": str(run_dir),
            "mode": "single_file",
            "task_id": candidate["task_id"],
            "filename": candidate["path"].name,
            "domain": args.domain,
            "snapshot": args.snapshot,
            "section7": args.section7_basis,
            **result,
            "run_report": str(report_path),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        with manifest_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")

    print(f"\nDone: {done_count} captured, {timeout_count} timed out, {err_count} failed. Manifest: {manifest_path}")
    del lock
    sys.exit(1 if err_count else 0)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Tier 2: run a Stage 3 Plan (default) or single files inside a snapshot-reset, no-egress VM under Tracee. "
                    "Every run leaves a run_report.json, whatever the outcome.")
    parser.add_argument("run_dir", nargs="?", help="A Stage 3 run folder (PLAN_*.json + TASK_*.py), or a folder of single files (tier2/probes/)")
    parser.add_argument("--plan", help="Stage 2 plan JSON (default: the single PLAN_*.json beside the samples)")
    parser.add_argument("--timeout", type=int, default=None,
                        help="Wall-clock cap (s) for the run. Default: a chain gets its categories' limits added up "
                             "(max 10 min); a single file gets its category's limit (profiles.TIMEOUT_S)")
    parser.add_argument("--lab-dir", type=Path, default=DEFAULT_LAB_DIR, help="Dir holding guest_key and the lock")
    parser.add_argument("--domain", default=DEFAULT_DOMAIN)
    parser.add_argument("--snapshot", default=DEFAULT_SNAPSHOT)
    parser.add_argument("--network", default=DEFAULT_NETWORK, help="The sealed (no <forward>) libvirt network")
    parser.add_argument("--fakenet", action="store_true",
                        help="Give the sample VM a fake network: a second VM (the peer) is its default gateway and answers any address "
                             "and port with emulated services, so C2, exfiltration and lateral movement can be observed end to end "
                             "(docs/STAGE4_TIER2_FAKENET_DESIGN.md). Nothing leaves the lab. Build the peer once: python -m tier2.fakenet.build_peer")
    parser.add_argument("--peer-domain", default=fnhost.DEFAULT_PEER_DOMAIN)
    parser.add_argument("--peer-snapshot", default=fnhost.DEFAULT_PEER_SNAPSHOT)
    parser.add_argument("--pin-host-keys", action="store_true",
                        help="Do nothing else: revert every VM, boot it clean, record its ssh host keys in <lab-dir>/known_hosts (the host "
                             "then accepts only those), verify, revert. Needed once, and after a VM image is rebuilt")
    parser.add_argument("--reset-lab", action="store_true",
                        help="Do nothing else: power off and revert every VM (the peer too, if it exists), verify it, clear the dirty marker")
    parser.add_argument("--only", help="Single-file mode (debugging): run only this filename from the directory, on its own")
    parser.add_argument("--each", action="store_true",
                        help="Single-file mode for every file of the folder, one VM boot each (the benign probes; debugging)")
    parser.add_argument("--include-rejected", action="store_true", help="Single-file modes: also run incorrect_*.py rejected drafts")
    parser.add_argument("--section7-signoff-confirmed", action="store_true",
                        help="Assert, for this run only, that the §7 institutional sign-off exists. Not needed once it is "
                             f"recorded in <lab-dir>/{SIGNOFF_FILENAME} (docs/STAGE4_TIER2_SETUP.md §8a)")
    parser.add_argument("--category", action="append", default=[],
                        help="Override the categories (repeatable / comma-separated; see tier2.profiles.CATEGORIES). Default: "
                             "chain = every task's task_type and ATT&CK tags; single file = its task_type, else 'unclassified'")
    parser.add_argument("--no-decoys", action="store_true", help="Do not seed decoy fixtures / baseline watched locations")
    parser.add_argument("--perf-buffer-pages", type=int, default=DEFAULT_PERF_BUFFER_PAGES,
                        help="Tracee per-CPU perf buffer in pages (default 8192 = 32 MB/CPU, so a burst of events is not lost)")
    parser.add_argument("--skip-target-host-check", action="store_true",
                        help="Bypass generated code's target-IP check; useful for testing code that self-gates on specific hosts")
    args = parser.parse_args()
    if args.reset_lab:
        sys.exit(reset_lab(args))
    if args.pin_host_keys:
        sys.exit(pin_host_keys(args))
    if not args.run_dir:
        parser.error("run_dir is required (or use --reset-lab)")

    run_dir = Path(args.run_dir).resolve()
    # before anything else, even for a bad path; what the run rests on is kept in its report and manifest record
    args.section7_basis = _section7_guard(run_dir, args.section7_signoff_confirmed, args.lab_dir)
    if args.section7_basis.get("basis") == "record":
        print(f"[§7] sign-off recorded {args.section7_basis['obtained']} ({args.section7_basis['record']})")
    elif args.section7_basis.get("basis") == "flag":
        print("[§7] sign-off asserted with --section7-signoff-confirmed for this run")
    if not run_dir.is_dir():
        print(f"Not a directory: {run_dir}", file=sys.stderr)
        sys.exit(1)
    if args.only or args.each:
        _run_files(args, run_dir)
    else:
        _run_chain(args, run_dir)


if __name__ == "__main__":
    main()
