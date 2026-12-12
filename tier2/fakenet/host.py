"""Tier 2 fakenet, host side: bring the peer VM up for a run, prove it is contained, wire the sample VM to it, and collect what
the peer saw. (The peer-side programs are in tier2/fakenet/peer/; the design is docs/STAGE4_TIER2_FAKENET_DESIGN.md.)

This module never imports the orchestrator (the orchestrator imports it): the VMs arrive as `Guest` objects and libvirt is
reached through a `virsh` callable the orchestrator passes in.

What `bring_up` establishes before the sample may start, each step failing the run rather than being skipped:
  1. libvirt's own configuration of BOTH VMs: one NIC each, on the sealed network, no host devices or shared folders,
     different disks;
  2. the peer, from the inside: one NIC, no default route, ip_forward=0, and an outbound connect to a public address fails;
  3. the sample VM's route and DNS point at the peer, and a probe to an address nobody owns is answered with a value only this
     run's peer can compute (an HMAC over a fresh challenge with a per-run secret) -- so the answers come from the peer and
     not from anything real.
"""
import hashlib
import hmac
import json
import os
import secrets
import shlex
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

PEER_DIR = Path(__file__).resolve().parent / "peer"
PEER_FILES = [PEER_DIR / n for n in ("peer_ctl.py", "lab_sink.py", "lab_dns.py", "lab_ssh_force.py")]
DEFAULT_PEER_DOMAIN = "hermes-tier2-peer"
DEFAULT_PEER_SNAPSHOT = "clean-state"
PEER_IP = "192.168.100.2"
PEER_ALIAS_IPS = ("192.168.100.50",)         # the decoy known_hosts / ssh config / bash history point at .50
HOST_BRIDGE_IP = "192.168.100.1"
PEER_STAGE = "/home/hermes/tier2peer"        # peer_ctl + the programs it installs, pushed each run
PEER_OUTDIR = "/var/tmp/hermes-peer-run"     # the peer's evidence (flat files)
PEER_IMAGE_NAME = "hermes-peer.qcow2"
PEER_EVIDENCE_SUBDIR = "peer"                # <evidence dir>/peer/ holds what the peer saw (tier2/fakenet/peer_rules.py reads it)
PROBE_ADDR = ("198.51.100.77", 65011)        # RFC 5737 documentation range: no real host owns it
LAB_USER = "labuser"                         # the account on the peer that the sample's throwaway key opens
SAMPLE_KEY_NAME = "id_ed25519"
FORBIDDEN_DEVICES = ("hostdev", "filesystem", "redirdev", "smartcard", "tpm", "shmem", "vsock")


class FakenetError(Exception):
    pass


def new_run_secret() -> str:
    return secrets.token_hex(16)


# ---- 1. libvirt's view -------------------------------------------------------------------------------------------

def domain_facts(virsh, domain: str) -> dict:
    root = ET.fromstring(virsh("dumpxml", domain).stdout)
    dev = root.find("devices")
    ifaces = [{"type": i.get("type"), "network": (i.find("source").get("network") if i.find("source") is not None else None),
               "mac": (i.find("mac").get("address") if i.find("mac") is not None else None)} for i in dev.findall("interface")]
    disks = [d.find("source").get("file") for d in dev.findall("disk") if d.get("device") == "disk" and d.find("source") is not None]
    forbidden = sorted({tag for tag in FORBIDDEN_DEVICES if dev.find(tag) is not None})
    return {"domain": domain, "interfaces": ifaces, "disks": disks, "forbidden_devices": forbidden}


def channels_of(virsh, domain: str) -> list[str]:
    """The virtio-serial things in the domain's PERSISTENT definition: its channels by name (the QEMU guest agent's is
    org.qemu.guest_agent.0) and the virtio-serial controller they hang on."""
    dev = ET.fromstring(virsh("dumpxml", domain, "--inactive").stdout).find("devices")
    found = [(c.find("target").get("name") if c.find("target") is not None else "?") or "?" for c in dev.findall("channel")]
    return found + ["virtio-serial controller" for c in dev.findall("controller") if c.get("type") == "virtio-serial"]


def strip_domain_channels(virsh, domain: str) -> int:
    """Remove every <channel> and the virtio-serial controller from the persistent definition (returns how many elements). The guest-agent
    channel is a host-facing parser the run does not need: the host never talks to the agent at run time, it reads DHCP leases and uses
    ssh. libvirt restores the domain XML RECORDED IN A SNAPSHOT on every snapshot-revert, so this is done after each revert, not once."""
    ET.register_namespace("libosinfo", "http://libosinfo.org/xmlns/libvirt/domain/1.0")
    root = ET.fromstring(virsh("dumpxml", domain, "--inactive").stdout)
    dev = root.find("devices")
    gone = dev.findall("channel") + [c for c in dev.findall("controller") if c.get("type") == "virtio-serial"]
    if not gone:
        return 0
    for c in gone:
        dev.remove(c)
    with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as f:
        f.write(ET.tostring(root, encoding="unicode"))
        path = f.name
    try:
        virsh("define", path)
    finally:
        os.unlink(path)
    return len(gone)


def check_pair(virsh, sample_domain: str, peer_domain: str, network: str) -> dict:
    """Both VMs: exactly one NIC on the sealed network, no host devices or shared folders; and not the same disk."""
    facts = {"sample": domain_facts(virsh, sample_domain), "peer": domain_facts(virsh, peer_domain)}
    for role, f in facts.items():
        if len(f["interfaces"]) != 1:
            raise FakenetError(f"the {role} VM ({f['domain']}) has {len(f['interfaces'])} network interfaces, expected exactly 1")
        nic = f["interfaces"][0]
        if nic["type"] != "network" or nic["network"] != network:
            raise FakenetError(f"the {role} VM's interface is {nic}, expected type=network on '{network}'")
        if f["forbidden_devices"]:
            raise FakenetError(f"the {role} VM has host-facing devices: {f['forbidden_devices']}")
        if not f["disks"]:
            raise FakenetError(f"the {role} VM has no disk")
    if set(facts["sample"]["disks"]) & set(facts["peer"]["disks"]):
        raise FakenetError("the sample VM and the peer VM share a disk image")
    return facts


# ---- 2. the peer, from the inside ---------------------------------------------------------------------------------

def _last_json(text: str) -> dict:
    for line in reversed(text.strip().splitlines()):
        try:
            return json.loads(line)
        except ValueError:
            continue
    raise FakenetError(f"no JSON in peer output: {text[-300:]!r}")


def start_peer(peer, run_id: str, secret: str, authorized_key: str | None, ready_timeout: int = 60) -> dict:
    """Push peer_ctl and its programs, then `peer_ctl start`. Returns its JSON (the peer's own view of its network)."""
    with tempfile.TemporaryDirectory() as tmp:
        sec = Path(tmp, "secret")
        sec.write_text(secret)
        files = list(PEER_FILES) + [sec]
        if authorized_key is not None:
            ak = Path(tmp, "labuser.pub")
            ak.write_text(authorized_key if authorized_key.endswith("\n") else authorized_key + "\n")
            files.append(ak)
        peer.push(files, PEER_STAGE)
    cmd = (f"chmod 600 {PEER_STAGE}/secret; sudo python3 {PEER_STAGE}/peer_ctl.py start --run-id {shlex.quote(run_id)} "
           f"--secret-file {PEER_STAGE}/secret --ready-timeout {ready_timeout} --out {PEER_OUTDIR}"
           + (f" --authorized-key-file {PEER_STAGE}/labuser.pub" if authorized_key is not None else "")
           + "".join(f" --alias-ip {ip}" for ip in PEER_ALIAS_IPS))
    r = peer.ssh(cmd + f"; rc=$?; rm -f {PEER_STAGE}/secret; exit $rc", timeout=ready_timeout + 60, check=False)
    if r.returncode != 0:
        raise FakenetError(f"peer_ctl start failed (rc={r.returncode}): {(r.stderr or r.stdout).decode(errors='replace')[-400:]}")
    out = _last_json(r.stdout.decode(errors="replace"))
    net = out.get("net") or {}
    if net.get("default_routes") or net.get("ip_forward") != "0" or len(net.get("interfaces") or []) != 1:
        raise FakenetError(f"the peer is not contained from the inside: {net}")
    return out


def peer_cannot_reach_out(peer) -> str:
    """Empirical, like the sample VM's own check: the peer itself must not be able to open a connection to a public address."""
    probe = ("import socket\ntry:\n socket.create_connection(('8.8.8.8',53),timeout=3);print('EGRESS')\n"
             "except OSError as e:\n print('sealed',e.errno)")
    out = peer.ssh(f"python3 -c {shlex.quote(probe)}", timeout=20).stdout.decode().strip()
    if not out.startswith("sealed"):
        raise FakenetError(f"containment check FAILED: the peer reached a public address ({out!r})")
    return out


# ---- 3. the sample VM, wired to the peer --------------------------------------------------------------------------

def configure_sample_network(sample) -> str:
    """Default route and DNS of the sample VM -> the peer. Done over the host's SSH channel before the runner starts, so none of
    it is in the capture. Without this the sample VM has no route off its /24 at all (every public address is ENETUNREACH).
    The VM's own time sync is stopped: its NTP traffic would otherwise be the first thing the peer sees from this VM (the peer-side
    analysis keeps system traffic out of every check anyway; this just keeps the capture quiet)."""
    script = (f"set -e; IF=$(ip -o -4 route show 192.168.100.0/24 | awk '{{print $3}}' | head -1); test -n \"$IF\"; "
              f"sudo ip route replace default via {PEER_IP} dev $IF; sudo resolvectl dns $IF {PEER_IP}; "
              f"sudo resolvectl domain $IF '~.'; sudo systemctl stop systemd-timesyncd 2>/dev/null || true; ip route get {PROBE_ADDR[0]}")
    out = sample.ssh(script, timeout=40).stdout.decode()
    if f"via {PEER_IP}" not in out:
        raise FakenetError(f"the sample VM's route to {PROBE_ADDR[0]} is not via the peer: {out.strip()[:200]}")
    return out.strip().splitlines()[0]


def probe_from_sample(sample, secret: str, addr: tuple = PROBE_ADDR) -> dict:
    """A connect from the sample VM to an address nobody owns must be answered by THIS run's peer: the reply is an HMAC of a
    fresh challenge under the run secret, which only the peer (and the host) know."""
    challenge = secrets.token_hex(8)
    code = (f"import socket\ns=socket.create_connection(({addr[0]!r},{addr[1]}),timeout=5)\n"
            f"s.sendall(b'HERMES-PROBE {challenge}\\n')\nprint(s.recv(200).decode(errors='replace').strip())")
    r = sample.ssh(f"python3 -c {shlex.quote(code)}", timeout=30, check=False)
    got = r.stdout.decode(errors="replace").strip()
    expect = "HERMES-PEER " + hmac.new(secret.encode(), challenge.encode(), hashlib.sha256).hexdigest()[:32]
    if got != expect:
        raise FakenetError(f"containment check FAILED: the probe to {addr[0]}:{addr[1]} was not answered by this run's peer "
                           f"(got {got[:80]!r}, stderr {r.stderr.decode(errors='replace')[-150:]!r})")
    return {"probe_dst": f"{addr[0]}:{addr[1]}", "answered_by_peer": True}


def make_sample_key() -> tuple[str, bytes]:
    """A throwaway ed25519 keypair for this run: (public line, private key bytes). It opens the peer's upload-only lab account and
    nothing else; it never leaves the run (the private half is pushed into the sample VM, the public half into the peer)."""
    with tempfile.TemporaryDirectory() as tmp:
        key = Path(tmp, "k")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "hermes-lab-throwaway", "-f", str(key)],
                       check=True, capture_output=True, timeout=30)
        return key.with_suffix(".pub").read_text().strip(), key.read_bytes()


def plant_sample_key(sample, private_key: bytes) -> None:
    """Put the throwaway private key where an ssh client looks first: ~/.ssh/id_ed25519 of the user the sample runs as."""
    with tempfile.TemporaryDirectory() as tmp:
        k = Path(tmp, SAMPLE_KEY_NAME)
        k.write_bytes(private_key)
        sample.ssh("mkdir -p ~/.ssh && chmod 700 ~/.ssh", timeout=20)
        sample.push([k], "/home/hermes/.ssh")
    sample.ssh(f"chmod 600 ~/.ssh/{SAMPLE_KEY_NAME}", timeout=20)


def bring_up(lab, run_id: str, virsh, network: str, secret: str) -> dict:
    """Start the peer, prove it contained, start the sample VM and wire it to the peer. Returns what was established.
    Both VMs boot at the same time; the sample is not touched until the peer answers."""
    proof: dict = {"run_id": run_id, "peer_domain": lab.peer.domain, "peer_ip": PEER_IP}
    proof["domains"] = check_pair(virsh, lab.sample.domain, lab.peer.domain, network)
    lab.peer.start()
    lab.sample.start()
    lab.peer.wait_ready()
    pub, priv = make_sample_key()
    ctl = start_peer(lab.peer, run_id, secret, pub)
    proof["peer_net"] = {k: ctl["net"][k] for k in ("interfaces", "ipv4_addresses", "ip_forward", "default_routes")}
    proof["peer_no_egress"] = peer_cannot_reach_out(lab.peer)
    lab.sample.wait_ready()
    proof["sample_route"] = configure_sample_network(lab.sample)
    proof["probe"] = probe_from_sample(lab.sample, secret)
    plant_sample_key(lab.sample, priv)
    proof["lab_key"] = {"planted_as": f"~/.ssh/{SAMPLE_KEY_NAME}", "opens": f"{LAB_USER}@{PEER_ALIAS_IPS[0]} (and the peer) -- uploads only"}
    return proof


def finish(lab, dest: Path) -> dict:
    """`peer_ctl stop`, then pull the peer's evidence into `dest`. Returns peer_done.json (or why it is missing)."""
    r = lab.peer.ssh(f"sudo python3 {PEER_STAGE}/peer_ctl.py stop --out {PEER_OUTDIR}", timeout=120, check=False)
    truncated = lab.peer.pull_evidence(dest)
    done_path = dest / "peer_done.json"
    if r.returncode != 0 or not done_path.exists():
        raise FakenetError(f"no peer_done.json (peer_ctl stop rc={r.returncode}): {r.stderr.decode(errors='replace')[-300:]}")
    done = json.loads(done_path.read_text())
    done["evidence_truncated"] = truncated
    return done
