#!/usr/bin/env python3
"""Build (or rebuild) the Tier 2 peer VM from the sample VM's clean snapshot. Host side; run once, from mvp/:

    python -m tier2.fakenet.build_peer            # first build
    python -m tier2.fakenet.build_peer --rebuild  # throw the old peer away (domain, image, snapshots) and build it again

What it does, each step checked:
  1. copies the sample VM's `clean-state` disk into a new image (~/hermes-tier2/images/hermes-peer.qcow2) and defines a second
     libvirt domain on it: same hardware, ONE NIC on the sealed network, a new MAC, no cloud-init seed;
  2. boots it and, through the QEMU guest agent (the clone has no network yet), gives it its own identity: a static address
     (192.168.100.2), hostname, machine-id, ssh host keys, systemd-resolved's stub listener off (lab_dns needs port 53);
  3. installs INetSim from .deb files fetched on the HOST and copied in: the exact packages and SHA256s are read from the peer's
     own (signed) apt index, so the peer itself never touches a network. The stock inetsim service is masked;
  4. creates the two accounts (hermes-sink for the catch-all, labuser for the upload-only ssh target), the sshd drop-in and the
     directories the run controller uses;
  5. powers it off and takes the peer's own `clean-state` snapshot (a shut-off snapshot: every run cold-boots from it);
  6. self-test: reverts, boots, runs `peer_ctl start`/`stop` once and checks the peer from the inside, then reverts again.
Nothing outside the lab dir and one libvirt domain is touched.
"""
import argparse
import fcntl
import hashlib
import json
import re
import shlex
import subprocess
import sys
import time
import types
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from tier2 import orchestrator as orch
from tier2.fakenet import host as fnhost
from tier2.fakenet import qga

PEER_MAC = "52:54:00:5c:02:09"
STATIC_NETPLAN = f"""network:
  version: 2
  ethernets:
    enp1s0:
      dhcp4: false
      dhcp6: false
      accept-ra: false
      link-local: []
      addresses: [{fnhost.PEER_IP}/24]
"""
BOOTSTRAP = r"""set -e
touch /etc/cloud/cloud-init.disabled
printf 'network: {config: disabled}\n' > /etc/cloud/cloud.cfg.d/99-hermes-peer-no-network.cfg
rm -f /etc/netplan/50-cloud-init.yaml
cat > /etc/netplan/01-hermes-peer.yaml <<'NETPLAN'
__NETPLAN__NETPLAN
chmod 600 /etc/netplan/01-hermes-peer.yaml
hostnamectl set-hostname hermes-tier2-peer
sed -i '/hermes-tier2-guest/d' /etc/hosts
grep -q 'hermes-tier2-peer' /etc/hosts || echo '127.0.1.1 hermes-tier2-peer' >> /etc/hosts
rm -f /etc/machine-id /var/lib/dbus/machine-id
systemd-machine-id-setup
ln -sf /etc/machine-id /var/lib/dbus/machine-id
rm -f /etc/ssh/ssh_host_*
ssh-keygen -A >/dev/null
mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' > /etc/systemd/resolved.conf.d/hermes-peer.conf
"""
CONFIGURE = r"""set -e
systemctl stop inetsim 2>/dev/null || true
systemctl disable inetsim 2>/dev/null || true
systemctl mask inetsim
id hermes-sink >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin hermes-sink
id labuser >/dev/null 2>&1 || useradd -m -s /bin/sh labuser
mkdir -p /opt/hermes-peer /etc/hermes-peer /var/lib/hermes-peer-work
chmod 755 /opt/hermes-peer /etc/hermes-peer /var/lib/hermes-peer-work
install -m 0644 -o root -g root /home/hermes/peer-build/sshd_lab.conf /etc/ssh/sshd_config.d/10-hermes-peer.conf
sshd -t
systemctl reload ssh
rm -rf /home/hermes/peer-debs /home/hermes/peer-build /var/tmp/hermes-peer-run
journalctl --rotate >/dev/null 2>&1 || true
journalctl --vacuum-time=1s >/dev/null 2>&1 || true
sync
"""


def log(msg: str) -> None:
    print(f"[build_peer] {msg}", flush=True)


def virsh_ok(*argv: str) -> bool:
    return orch._virsh(*argv, check=False).returncode == 0


def peer_args(lab_dir: Path, domain: str):
    import argparse as ap
    return ap.Namespace(lab_dir=lab_dir, domain=domain, snapshot=fnhost.DEFAULT_PEER_SNAPSHOT, network=orch.DEFAULT_NETWORK)


def make_domain_xml(sample_domain: str, peer_domain: str, image: Path) -> str:
    ET.register_namespace("libosinfo", "http://libosinfo.org/xmlns/libvirt/domain/1.0")
    root = ET.fromstring(orch._virsh("dumpxml", sample_domain).stdout)
    root.find("name").text = peer_domain
    uuid = root.find("uuid")
    if uuid is not None:
        root.remove(uuid)                                   # libvirt generates a new one (the guest derives its machine-id from it)
    dev = root.find("devices")
    for d in list(dev.findall("disk")):
        if d.get("device") == "cdrom":
            dev.remove(d)                                   # no cloud-init seed: the clone is configured below
        else:
            d.find("source").set("file", str(image))
    if dev.find("channel") is None:                          # the run-time definitions have none; the build needs the agent for its first boot
        ch = ET.SubElement(dev, "channel", {"type": "unix"})
        ET.SubElement(ch, "target", {"type": "virtio", "name": "org.qemu.guest_agent.0"})
    ifaces = dev.findall("interface")
    if len(ifaces) != 1:
        raise SystemExit(f"{sample_domain} has {len(ifaces)} interfaces; expected exactly one")
    ifaces[0].find("mac").set("address", PEER_MAC)
    return ET.tostring(root, encoding="unicode")


def plan_debs(peer) -> list[dict]:
    """What INetSim needs on the peer (exact URLs, sizes, SHA256), read from the peer's own apt state."""
    r = peer.ssh("apt-get install --print-uris -qq --no-install-recommends inetsim", timeout=60)
    rows = []
    for ln in r.stdout.decode().splitlines():
        m = re.match(r"'([^']+)' (\S+) (\d+) ", ln)
        if m:
            rows.append({"url": m.group(1), "filename": m.group(2), "size": int(m.group(3))})
    if not rows:
        raise SystemExit("the peer's apt reported nothing to install for inetsim (is it already installed in the sample image?)")
    names = " ".join(shlex.quote(re.match(r"([^_]+)_", row["filename"]).group(1)) for row in rows)
    out = peer.ssh(f"for p in {names}; do apt-cache show --no-all-versions $p | awk -v p=$p "
                   "'/^Filename:/{f=$2} /^SHA256:/{s=$2} END{print p, f, s}'; done", timeout=120).stdout.decode()
    sha = {}
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) == 3:
            sha[parts[1].rsplit("/", 1)[-1]] = parts[2]
    for row in rows:
        row["sha256"] = sha.get(row["filename"])
        if not row["sha256"]:
            raise SystemExit(f"no SHA256 for {row['filename']} in the peer's apt index")
    return rows


def fetch_debs(rows: list[dict], debs_dir: Path) -> None:
    debs_dir.mkdir(parents=True, exist_ok=True)
    for row in rows:
        dest = debs_dir / row["filename"]
        if dest.exists() and hashlib.sha256(dest.read_bytes()).hexdigest() == row["sha256"]:
            continue
        log(f"downloading {row['filename']} ({row['size']} bytes) from {row['url'].split('/ubuntu/')[0]}")
        req = urllib.request.Request(row["url"], headers={"User-Agent": "tier2-build-peer"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = resp.read(row["size"] + 1)
        if len(data) != row["size"] or hashlib.sha256(data).hexdigest() != row["sha256"]:
            raise SystemExit(f"{row['filename']}: size/SHA256 does not match what the peer's apt index says; not used")
        dest.write_bytes(data)
    (debs_dir / "SHA256.json").write_text(json.dumps(rows, indent=1))


def shutdown_and_wait(peer, timeout: int = 90) -> None:
    peer.ssh("sudo sync; sudo systemctl poweroff", timeout=20, check=False)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if orch._virsh("domstate", peer.domain, check=False).stdout.strip() == "shut off":
            return
        time.sleep(2)
    log("clean shutdown timed out; powering off")
    orch._virsh("destroy", peer.domain, check=False)


def build(a) -> int:
    lab_dir = a.lab_dir
    image = lab_dir / "images" / fnhost.PEER_IMAGE_NAME
    sample_domain, peer_domain = orch.DEFAULT_DOMAIN, a.peer_domain
    lock = open(lab_dir / ".tier2.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("another Tier 2 run holds the lab lock")
    if orch._virsh("domstate", sample_domain).stdout.strip() != "shut off":
        raise SystemExit(f"{sample_domain} must be shut off")
    if orch.DEFAULT_SNAPSHOT not in orch._virsh("snapshot-list", sample_domain, "--name").stdout.split():
        raise SystemExit(f"{sample_domain} has no '{orch.DEFAULT_SNAPSHOT}' snapshot")
    exists = virsh_ok("domstate", peer_domain)
    if (exists or image.exists()) and not a.rebuild:
        raise SystemExit(f"the peer already exists ({peer_domain} / {image}); use --rebuild to replace it")
    if exists:
        log(f"removing the old peer domain {peer_domain}")
        orch._virsh("destroy", peer_domain, check=False)
        orch._virsh("undefine", peer_domain, "--snapshots-metadata")
    if image.exists():
        image.unlink()

    log(f"copying the sample VM's '{orch.DEFAULT_SNAPSHOT}' disk to {image}")
    subprocess.run(["qemu-img", "convert", "-O", "qcow2", "-l", f"snapshot.name={orch.DEFAULT_SNAPSHOT}",
                    str(lab_dir / "images" / "hermes-guest.qcow2"), str(image)], check=True, timeout=900)
    xml = make_domain_xml(sample_domain, peer_domain, image)
    xml_path = lab_dir / "build" / "peer-domain.xml"
    xml_path.parent.mkdir(parents=True, exist_ok=True)
    xml_path.write_text(xml)
    orch._virsh("define", str(xml_path))
    log(f"defined {peer_domain} (one NIC on '{orch.DEFAULT_NETWORK}', MAC {PEER_MAC})")

    # while it is being built the peer is trusted by construction (we just cloned it): its host key is pinned once it is finished
    peer = orch.Guest(peer_args(lab_dir, peer_domain), domain=peer_domain, snapshot=fnhost.DEFAULT_PEER_SNAPSHOT,
                      static_ip=fnhost.PEER_IP, outdir=fnhost.PEER_OUTDIR, label="peer", pin_host_keys=False)
    try:
        peer.start()
        qga.wait_for_agent(peer_domain)
        rc, out, err = qga.exec_sh(peer_domain, BOOTSTRAP.replace("__NETPLAN__", STATIC_NETPLAN))
        if rc != 0:
            raise SystemExit(f"bootstrap failed (rc={rc}): {err[-300:]}")
        log("identity and static address written; rebooting")
        orch._virsh("reboot", peer_domain)
        time.sleep(10)
        peer.wait_ready(180)
        rows = plan_debs(peer)
        fetch_debs(rows, a.debs_dir)
        log(f"installing INetSim ({len(rows)} packages, {sum(r['size'] for r in rows)} bytes) from {a.debs_dir}")
        peer.ssh("mkdir -p ~/peer-debs ~/peer-build", timeout=20)
        peer.push([a.debs_dir / r["filename"] for r in rows], "/home/hermes/peer-debs")
        peer.push([fnhost.PEER_DIR / "sshd_lab.conf"], "/home/hermes/peer-build")
        r = peer.ssh("sudo dpkg -i ~/peer-debs/*.deb", timeout=300, check=False)
        if r.returncode != 0:
            raise SystemExit(f"dpkg failed: {r.stderr.decode()[-400:]}")
        peer.ssh("sudo sh -c " + shlex.quote(CONFIGURE), timeout=120)
        log("accounts, sshd drop-in and directories in place")
        shutdown_and_wait(peer)
        orch._virsh("snapshot-create-as", peer_domain, fnhost.DEFAULT_PEER_SNAPSHOT,
                    "--description", "Tier 2 peer: clean, cold-boots to the fakenet peer image (built by tier2.fakenet.build_peer)")
        log(f"snapshot '{fnhost.DEFAULT_PEER_SNAPSHOT}' taken")
        peer.reset()                                              # strips the build-time agent channel again
        peer.boot()
        for ln in orch.pin_keys_for(peer):
            log(f"pinned the peer's host key: {ln.split()[1]}")
        peer.reset()
    except BaseException:
        orch._virsh("destroy", peer_domain, check=False)
        raise
    return self_test(a, orch.Guest(peer_args(lab_dir, peer_domain), domain=peer_domain, snapshot=fnhost.DEFAULT_PEER_SNAPSHOT,
                                   static_ip=fnhost.PEER_IP, outdir=fnhost.PEER_OUTDIR, label="peer"))


def self_test(a, peer) -> int:
    log("self-test: revert, boot, start the peer's services, check it from the inside, stop, revert")
    secret = fnhost.new_run_secret()
    ok = False
    try:
        peer.reset()
        peer.boot()
        pub, _ = fnhost.make_sample_key()
        ctl = fnhost.start_peer(peer, "selftest", secret, pub)
        log(f"peer up: {ctl['net']}")
        log(f"peer cannot reach a public address: {fnhost.peer_cannot_reach_out(peer)}")
        done = fnhost.finish(types.SimpleNamespace(peer=peer), a.lab_dir / "build" / "selftest-evidence")
        alive = done["alive_at_stop"]
        if not all(alive.values()):
            raise SystemExit(f"a service was not alive at stop: {alive}")
        log(f"stopped; evidence pulled to {a.lab_dir / 'build' / 'selftest-evidence'} (alive_at_stop {alive})")
        ok = True
    finally:
        peer.reset()
    bad = peer.verify_clean()
    if bad:
        raise SystemExit(bad)
    log("peer is on its clean snapshot, powered off. Done." if ok else "self-test failed")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--rebuild", action="store_true", help="replace an existing peer (domain, image and snapshots)")
    ap.add_argument("--lab-dir", type=Path, default=orch.DEFAULT_LAB_DIR)
    ap.add_argument("--peer-domain", default=fnhost.DEFAULT_PEER_DOMAIN)
    ap.add_argument("--self-test-only", action="store_true", help="do not build: run only the self-test against the existing peer")
    ap.add_argument("--debs-dir", type=Path, default=None, help="where the INetSim .deb files are kept (default <lab-dir>/build/peer-debs)")
    a = ap.parse_args()
    a.debs_dir = a.debs_dir or a.lab_dir / "build" / "peer-debs"
    if a.self_test_only:
        peer = orch.Guest(peer_args(a.lab_dir, a.peer_domain), domain=a.peer_domain, snapshot=fnhost.DEFAULT_PEER_SNAPSHOT,
                          static_ip=fnhost.PEER_IP, outdir=fnhost.PEER_OUTDIR, label="peer")
        return self_test(a, peer)
    return build(a)


if __name__ == "__main__":
    sys.exit(main())
