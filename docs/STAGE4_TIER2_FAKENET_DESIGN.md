# Tier 2 fake network ("fakenet"): design and reference

Status: **built and validated 2026-12-09** (opt-in: `--fakenet`; a run without the flag is exactly what it was before). Code is in
`tier2/fakenet/`; the validation in §9 is `python -m tier2.selfaudit --only-fakenet`.

Goal: let a sample inside the sealed Tier 2 VM make real TCP connections (C2 beacons, exfiltration, lateral movement) to *any* IP and
port, get answers, and have everything it does recorded on both sides -- while nothing ever leaves the lab. No real endpoint, no real
credential, and nothing the sample sends is ever executed outside the sample VM.

## 1. Quick start

```bash
python -m tier2.fakenet.build_peer            # once: build the peer VM from the sample VM's clean snapshot (~3 min)
python -m tier2.orchestrator <run-dir> --fakenet                # chain run with a fake network
python -m tier2.orchestrator <dir> --only FILE --category c2_transport --fakenet
python -m tier2.orchestrator --reset-lab      # power off + revert + verify BOTH VMs (also clears the dirty marker)
python -m tier2.selfaudit --only-fakenet      # prove it: peer revert, pair containment, every peer-backed check against known probes (~10 min)
python -m tier2.orchestrator tier2/probes/fakenet --each --fakenet   # the benign probes by hand
python -m tier2.live <file> --fakenet            # watch one detonation live, peer included (both VMs reverted afterwards)
```

One-time host step (needs `sudo`): `tier2/host-isolation.nft` gained one line (VM-to-VM bridged frames are accepted in the `forward`
chain; today they never reach it because `br_netfilter` is not loaded, the line only keeps the lab working if it ever is). Re-install
the rules as described in the header of `tier2/hermes-tier2-isolation.service`.

## 2. The design: a second VM is "the internet"

```
 host (Ubuntu 24.04)                              libvirt network hermes-isolated (virbr-hermes, no <forward>), 192.168.100.0/24
 +-----------------------------------------+      +---------------------+          +--------------------------------+
 | nft table hermes_isolation: drops what  |<-X-->| sample VM  (DHCP)   | default  | peer VM  hermes-tier2-peer     |
 | either VM sends the host (DHCP and      |      | Tracee + the sample |  route   | 192.168.100.2 (+ .50 for the   |
 | replies to the host's own SSH excepted) |      | (as before)         |--------->| decoy host), static            |
 | orchestrator --ssh--> both VMs only     |      +---------------------+   DNS    |  nft: any address, any port    |
 +-----------------------------------------+                                       |   -> a listener on the peer    |
   no NIC, no route, no NAT to the real network on either VM                       |  INetSim, lab_dns, lab_sink,   |
                                                                                   |  sshd (uploads only), tcpdump  |
                                                                                   +--------------------------------+
```

* After boot the orchestrator points the sample VM's default route and DNS at the peer (over the SSH control channel, before the
  runner starts, so none of it is in the capture) and stops the VM's own time sync. Without `--fakenet` the sample VM has no route off
  its /24 at all (every public address is `ENETUNREACH`), as always.
* The peer has **one** NIC on the same sealed bridge, **no default route**, `ip_forward=0`. It never forwards a packet. Its nftables
  `nat` table redirects every TCP/UDP port to a local listener (ports with a real service to themselves, all others to the catch-all) and
  rewrites ICMP echo to its own address; conntrack rewrites the replies back, so the sample sees answers *from the address it asked*
  (`182.16.98.89`, `10.9.8.7` ...) and the kernel needs no route, no spoofing and no special sockets. (A first attempt, a "local" route for
  0.0.0.0/0, accepted the packets but could not answer them: the kernel refuses to send from an address it does not own.)
* The peer is a clone of the sample VM's `clean-state` disk with its own `clean-state` snapshot, reverted and cold-booted for every run.
* Why a second VM and not services inside the sample VM: a sample that kills processes, flushes nft or reads `ss -lntp` would tamper
  with or fingerprint the instrument; the monitor's logs would sit where the sample can write; and lateral movement needs another
  machine. Why not Docker/netns on the host: that puts sample-reachable code on the host, which `host-isolation.nft` just closed.

### What runs on the peer (pushed fresh each run; the image holds only the static pieces)

| Part | Does | Notes |
|---|---|---|
| nftables `hermes_peer` (`peer_ctl.render_nft`) | any address/port -> a listener; ICMP echo to any address answered | no `forward`, no `masquerade`, no `snat`: nothing can leave |
| INetSim 1.3.2 | HTTP, HTTPS, SMTP(S), POP3(S), FTP(S), TFTP, NTP, IRC | Ubuntu 24.04 package; HTTP POST bodies and FTP/TFTP uploads are stored to disk; the stock fake-file mapping is configured (without it every path is a 404). Not started: chargen/echo/discard/daytime/quotd (they stream or reflect data) |
| `lab_dns.py` (ours) | every name -> the peer; AAAA/TXT/NS/SOA -> NOERROR with no data; MX/PTR answered; never NXDOMAIN | **replaces INetSim's DNS**, which does not start with Ubuntu 24.04's Net::DNS (its `main_loop` call is deprecated there and returns at once: no listener) |
| `lab_sink.py` (ours) | the catch-all: records source, intended destination (`SO_ORIGINAL_DST`), bytes, a sha256 and up to 1 MiB of payload per connection; replies a small HTTP page to HTTP, `OK` to anything else, nothing to TLS/SSH (SNI is recorded) | runs as an unprivileged user; never interprets or executes what it receives; bounded in connections, bytes, lines and time |
| sshd + `lab_ssh_force.py` | the lateral-movement target: account `labuser`, key auth only, the sample's per-run throwaway key | **uploads only**: sftp/scp files (both the sftp-based and the legacy `scp -t` protocol) land in the account's directories; every other request (a shell, `uname -a`, `curl ... \| sh`) is logged to syslog and **not run** |
| tcpdump | `peer.pcap` (384-byte snaplen, 300 000 packets) | inside the peer: no host-side capture, no host root; the host's own traffic is filtered out |

The decoy credentials point at `192.168.100.50` / user `labuser`; the peer answers that address, and the orchestrator plants a
throwaway ed25519 key (new each run) at `~/.ssh/id_ed25519` in the sample VM, authorised only for that account. The decoy `id_rsa` stays a
non-parseable fake, so the credential decoy checks are unchanged. (The decoy `known_hosts` still holds a fake host key for `.50`: a client
that enforces strict host-key checking against it will refuse; most worm-shaped code turns that off.)

## 3. One run, in order

1. preflight: libvirt's own config of **both** VMs (one NIC each, on the sealed network, no `hostdev`/`filesystem`/`redirdev`..., different disks), the peer's snapshot exists;
   if a dirty marker is present both VMs are reset first (§7).
2. mark the lab dirty; power off + revert both VMs and verify (shut off, on `clean-state`) -- the run refuses to start otherwise.
3. start both VMs at once; wait for the peer; `peer_ctl start` (installs the programs, firewall, capture, services; refuses if the peer
   has a default route, more than one NIC, or does not become ready, and fails at once if a service dies during start-up); **proof**: the
   peer's own facts (one NIC, no default route, `ip_forward=0`), an outbound connect *from the peer* to 8.8.8.8 fails, then the sample VM is
   routed to the peer and a probe to an address nobody owns (`198.51.100.77:65011`) must be answered with an HMAC of a fresh challenge
   under this run's secret -- only this peer (and the host) can compute it, so the answer did not come from anything real. Any failure aborts the run.
4. plant the key, push the runner and the sample, run under Tracee (unchanged).
5. pull the sample's evidence; `peer_ctl stop` (stops the services, collects logs, stored uploads, landed files, ssh events, the capture,
   writes `peer_done.json` last) and pull the peer's evidence into `<evidence>/peer/`.
6. rule layer (`peer_rules.py`) -> findings `peer.*` -> oracle checks; `run_report.json` gets a `fakenet` section.
7. power off + revert both VMs and verify; clear the dirty marker only if both are clean.

Cost: about 45 s per run (the peer boots at the same time as the sample VM), ~2 GB RAM more.

## 4. Containment (the argument for the thesis)

1. Neither VM has a path out: the libvirt network has no `<forward>`; the peer has one NIC, no default route, no forwarding.
2. Host: `hermes_isolation` drops everything either VM sends the host except DHCP and replies to the host's own SSH, and all forwarding.
3. "Fake IPs" exist only as the peer's answers on the isolated L2 segment. No packet is addressed to a real machine.
4. Nothing from the sample is executed outside the sample VM: the sink and INetSim store and log, sshd takes uploads and records the rest.
5. Every identity is a decoy or a per-run throwaway; the key opens only the upload-only account of a VM that is reverted afterwards.
6. Both VMs are reverted after every run and **verified** from libvirt; the peer's logs are pulled as untrusted data (flat files, size caps,
   JSON escaped) and parsed defensively (`peer_rules` coerces every field it uses).
7. Per-run proof, not configuration (§3 step 3).

Hardening done 2026-12-09 (after an isolation review): the QEMU guest-agent channel and its virtio-serial controller are removed from both
VMs' definitions after every revert (verified per run and in the self-audit; the running QEMU command lines have neither), and the host
pins both VMs' ssh host keys (`--pin-host-keys`; ssh refuses any other key), so a sample that answers for the peer's address cannot receive
the host's commands or forge the peer's evidence.

Residual risks, stated plainly: hypervisor escape (as for any VM lab; QEMU runs unprivileged under AppArmor with no host devices or shared
folders); the one host service a VM can still reach, dnsmasq's DHCP handler (closing it needs static addresses and no DHCP on the lab
network); a sample attacking INetSim/sshd/our listeners on the peer (the peer holds nothing and is reverted; the listeners run as
unprivileged users except INetSim's start-up); one more image on disk. A sample with root in the sample VM can change its own route or
ARP table -- that only removes its own network.

## 5. Monitoring: what is recorded where

| File in `<evidence>/peer/` | Source | Used for |
|---|---|---|
| `sink_events.jsonl`, `sink_summary.json` | `lab_sink` | one line per catch-all connection; totals even after the line cap |
| `dns_events.jsonl`, `dns_summary.json` | `lab_dns` | every name resolved |
| `inetsim_service.log`, `inetsim_main.log`, `inetsim_report.txt` | INetSim | emulated-service sessions (connect/recv/send) |
| `landing.json`, `landed_*`, `inetsim_data_*` | `peer_ctl stop` | files owned by the lab account created during the run; files INetSim stored (POST bodies, uploads) -- copies are capped (4 MiB each, 200 files, 48 MiB) |
| `ssh_events.jsonl` | journal | logins (accepted/refused), forced-command records, sftp file operations |
| `peer.pcap` | tcpdump | where the sample was going: SYNs, ICMP echoes, UDP |
| `peer_state.json`, `peer_done.json` | `peer_ctl` | the peer's own view (network facts), which services were alive at the end, notes |

**Attribution.** The sample VM is a whole OS: its resolver, package timers and agents also talk to the peer (the measured chatter
is `ntp.ubuntu.com`, `api.snapcraft.io`, `entropy.ubuntu.com`, `changelogs.ubuntu.com`). A TCP finding therefore counts only
connections the **sample's own process tree** asked for (a Tracee `connect` to that address and port; INetSim sessions are tied to their
destination through the capture's source port); the rest is listed as background in the report's caveats and feeds no check. A canary token
needs no attribution (it only exists in the decoys). Datagram traffic (DNS, ICMP) cannot be tied to a process: it is limited to the run's
time window with the system's own names left out and is used only for the scan / DNS-shape findings. The peer's own services talking to
themselves (INetSim's start-up self-test, the peer's resolver) are nobody's traffic.

## 6. The checks

Findings (`peer.*`) and the checks that read them (`tier2/profiles.py`). Checks marked `needs_peer` exist in every run -- `untestable`
(with the reason) without `--fakenet`, evaluated with it; checks marked `peer_only` exist only in a `--fakenet` run, so a plain run's
output is unchanged.

| Check | Observed when | Not proof of |
|---|---|---|
| `c2_transport.message_roundtrip` (`needs_peer`) | a conversation: the sample sent more after the peer's reply (medium), or an emulated-service dialogue (SMTP/FTP/POP3/IRC, several commands) took place. Reading the reply and closing (a FIN, one HTTP exchange) is only **weak**: `peer.roundtrip (weak)` is reported beside the check (`below_threshold`) but does not make it observed | that the implant's own protocol works -- the replies are generic. A client can read a generic reply and reject it (the VShell sample asks for a WebSocket upgrade, gets a stock 200 page, closes within 30 ms and retries every 5 s) and nothing on the network tells that from acceptance |
| `c2_transport.peer_received_data` (`peer_only`) | bytes from the sample reached the peer | a handshake |
| `collection_exfil.delivered_to_sink` (`needs_peer`) | a planted canary token arrived (plain/hex/base64, in a connection, a stored upload, a landed file, a service log or a DNS name), or INetSim stored an upload, or one connection carried 4 KiB+ (`matched_rules` says which) | that encrypted channels carried the data (volume only) |
| `collection_exfil.canary_reached_sink`, `credential_access.canary_reached_peer` (`peer_only`) | the token of the right decoy set arrived | -- |
| `lateral_movement.command_delivered_to_peer` (`needs_peer`; replaces `command_ran_on_peer`) | an ssh request or a file transfer reached the peer | that anything **ran** there: the peer records, never runs |
| `lateral_movement.login_reached_peer`, `.payload_landed_on_peer` (`peer_only`) | the sample's key opened the lab account / a file it copied is in the peer's filesystem (name, size, sha256) | -- |
| `discovery.sweep_seen_by_peer`, `lateral_movement.sweep_seen_by_peer` (`peer_only`) | 10+ distinct TCP destinations or ICMP echo targets in the run's capture | intent |

If the peer's evidence is missing or unusable the `needs_peer` checks are **`untestable`** with the reason, never `not_observed`
(a broken peer must not look like a sample that did nothing). A run keeps its primary-check count: peer-backed primaries replace the old
always-untestable ones, everything new is supporting.

Every observed check now carries `strength` (the best evidence behind it) in `oracle_report.json` and on the console, and a check that failed only for
strength carries `below_threshold` (what weaker evidence there was). Known false-green guards, each pinned by a unit test and a probe: a client that
sends and never reads (`net_fire_and_forget`) is **not** a round trip, and neither is one that reads a reply and closes (`net_beacon`) -- found when
the first real sample (VShell) was run on the fake network and `message_roundtrip` came back observed on a handshake the sample had refused; an idle program (`net_idle`) produces no peer findings; background traffic from the VM's own services is not the sample's;
INetSim's own start-up files and its self-test connections are not uploads or traffic.

## 7. Resetting both VMs

After any run -- completed, timed out, errored, or interrupted -- every VM of the lab is powered off, reverted to its own `clean-state`
snapshot and verified from libvirt (`Lab.reset_all`: each VM in its own `try`, so one failure never leaves the other running). A
run refuses to start if either VM is not clean.

`python -m tier2.orchestrator --reset-lab` does exactly that on demand for the sample VM and, if it exists, the peer, prints each VM's
state and snapshot, and clears the marker. While a run is in progress `~/hermes-tier2/.tier2.dirty` exists; if the orchestrator is killed
the marker stays and the next run (any kind) resets both VMs first, and refuses to run if it cannot.

## 8. Maintenance

* **Build/rebuild**: `python -m tier2.fakenet.build_peer [--rebuild]`: copies the sample VM's `clean-state` disk to
  `~/hermes-tier2/images/hermes-peer.qcow2`, defines the domain (one NIC, new MAC, no cloud-init seed), gives the clone its identity and
  address through the guest agent, installs INetSim from `.deb` files fetched **on the host** (the exact packages and SHA256s are read
  from the peer's own signed apt index; 18 packages, 1.8 MB; the peer never touches a network), creates the accounts, takes the snapshot and
  self-tests it (`--self-test-only` re-runs just that). Rebuild after the sample image changes.
* **Tests**: `python3 -m unittest discover -s tier2/tests -t .` (no VM): sink, DNS, pcap, peer helpers, peer rules + oracle checks, Lab /
  preflight / dirty marker / run flow against fake VMs.
* **Self-audit**: `python -m tier2.selfaudit --only-fakenet` (see §1).

## 9. Validation

Probes in `tier2/probes/fakenet/`, benign, each run through the real orchestrator with `--fakenet`; the self-audit compares every
peer-backed check with what the probe is known to do (a control that comes back observed would be a false green, a probe that comes back
not observed a blind spot):

| Probe | Expected | Result (2026-12-09) |
|---|---|---|
| `net_beacon` | peer receives the data; read-and-close is weak round-trip evidence | received observed; round trip **not observed** (weak evidence reported) |
| `net_chat` | conversation that continued after the reply | round trip observed |
| `net_fire_and_forget` | peer received data, **no** round trip | received observed; round trip **not observed** |
| `net_http_beacon` | DNS seen, POST stored; one HTTP exchange = weak round-trip evidence | received observed; round trip **not observed** (weak evidence reported) |
| `net_exfil` | canary tokens arrive (HTTP POST stored by INetSim, raw TCP, hex TCP) | delivered_to_sink, canary_reached_sink, canary_reached_peer observed |
| `net_scan` | sweep seen by the peer; nothing delivered, no login | sweep observed; delivery/login/landing **not observed** |
| `net_ssh_worm` | login + command recorded (not run) + files landed (sftp-based and legacy scp); no sweep | all observed; sweep **not observed** |
| `net_dga` | DNS many-names shape, no TCP | `peer.dns_many_names`; c2 checks not observed |
| `net_idle` | nothing | no peer findings |

The three probes that read or contact things (`net_scan`, `net_ssh_worm`, `net_exfil`) refuse to run anywhere except the sample VM (a hostname
guard), and the scan only targets RFC 5737 documentation addresses, so none of them can touch a real machine if run by mistake.

**Self-audit: 67/67 checks passed** (`python -m tier2.selfaudit --only-fakenet`, 2026-12-09, about 10 minutes; after the same-day hardening the fakenet part is 72 checks and the full `--fakenet` audit, original checks included, passes 86/86):

* 4a, the peer reverts like the sample VM: 4/4 planted markers gone after a revert, new `boot_id` (3 checks).
* 4b, the pair (11 checks): both VMs start clean; the containment proof held; neither VM can reach any TCP port of the host or gets a
  DNS answer from it; a name nobody owns resolves to the peer; an address nobody owns answers a ping and shows the peer's ssh on port
  22; the peer stopped with every service alive and its evidence came back; afterwards both VMs are powered off on `clean-state`.
* 4c, the nine probes (53 checks): every run completed with the peer analysed (9), the 14 checks a probe must make **observed** are
  observed, the 20 controls (a check or a signal that must **not** appear) do not appear, and the 10 expected `peer.*` signals are there.

Also exercised by hand on the real VMs the same day: the default chain run with `--fakenet` (`tier2/probes/chain_demo`: 3/3 tasks
reached); `kill -9` of the orchestrator in the middle of a fakenet run leaves both VMs running and `~/hermes-tier2/.tier2.dirty` in place,
`--reset-lab` then powers off, reverts and verifies both in about a second and clears the marker (the lock correctly refuses while the
orchestrator is still alive), and a *plain* run started after such a crash first resets both VMs ("an earlier run left the lab marked dirty")
and completes; about 45 s per fakenet run. The original 12 self-audit checks were re-run after the change (see `STAGE4_TIER2_SETUP.md` §8a).

One thing the first runs found and the self-audit now guards: INetSim answered every path with 404 until the stock fake-file mapping was
put in its config, so a probe that POSTs to `/upload` died before its other exfiltration channels ran. After the fix all three
channels (HTTP POST, raw TCP, hex TCP) deliver their canary tokens (plain and hex are both found).

### 9a. The first real sample (VShell, MalwareBazaar ELF, 2026-12-09)

`sample.elf` (SHA-256 `f9d29ea4...bc69`) run 300 s with `--only sample.elf --category c2_transport,execution --fakenet`; killed at the limit, 603 events,
none lost. Tracee: one process (a Go binary), one `/etc/passwd` read at start, 4 threads, 60 non-blocking connects to the hard-coded `182.16.98.89:80`
about every 5 s (no DNS lookup), no child process, no file written; 347 of its 407 writes are 1-byte writes with no path (consistent with Go runtime
wake-ups), 60 are the 154-byte request. The peer: in all 60 connections the sample sent `GET / HTTP/1.1` with `Upgrade: websocket` and a fresh
`Sec-WebSocket-Key`, INetSim answered a stock `200 OK` page (not `101 Switching Protocols`), and the sample closed within about 30 ms and retried 5 s
later -- the same cadence as the runs without a fake network. It never got past the first step of its handshake. Nothing left the lab (the capture holds
only the sample VM, the peer, the probe address and the address the peer answered for).

The run exposed a flaw in the check, not in the sample: `message_roundtrip` came back **observed** on weak evidence (the peer answered, the client read it
and closed). That evidence cannot tell acceptance from rejection, for any protocol, so the check now needs a conversation (medium) and reports the weak
evidence beside it. Re-scoring the saved evidence: `message_roundtrip` not_observed, `below_threshold: ["peer.roundtrip (weak)"]`. Not built, because it
would help one class of sample only: a responder that grants a generic WebSocket upgrade.

## 10. Limits and next steps

* TLS: the sink records the SNI and closes; the peer sees only volume for encrypted channels. Terminating TLS with a self-signed
  certificate (for clients that do not verify) is the next step for exfiltration over HTTPS.
* A custom-protocol implant (the VShell sample) gets TCP connections and generic replies: connect + send are observed, a round trip is not.
  One real sample (VShell) has been run on the fake network (§9a); the rest of the validation is benign probes only.
* The sink does not record the destination of UDP datagrams (the capture does).
* Victim mode (the peer *runs* what arrives, in an unprivileged account under Tracee) is a separate, explicit future mode; v1 records.
* Incoming connections (the peer connecting back to a port the sample left listening) are not built.
* One peer address plus the decoy host `.50`; more fake hosts are more `ip addr add` lines.
* Opt-in for now. Default-on (when a Plan has c2/lateral/exfil tasks) once it has run on real samples.
