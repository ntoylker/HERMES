# tier2/ — Stage 4 behavioral detonation (everything Tier 2 lives here)

Observation inside a sealed, snapshot-reverted VM under Tracee. No verdicts. Lab/VM build lives outside the repo in
`~/hermes-tier2/` (see `docs/STAGE4_TIER2_SETUP.md`); design in `docs/STAGE4_ROADMAP.md`, categories/oracles in
`docs/STAGE4_TIER2_CATEGORIES.md`. Run everything from `mvp/`.

```
tier2/
  orchestrator.py   host: revert VM(s) -> boot -> egress check -> push -> run -> pull evidence -> rules -> oracle -> run_report.json
                    (default: a CHAIN RUN of the Stage 3 Plan; --only FILE / --each = single files, for debugging;
                    --fakenet = with a peer VM as the fake network; --reset-lab = power off + revert + verify every VM)
  chain.py          host: the Plan -> which final file(s) to start and how, readiness check, driver-log parsing, run_report.json
  profiles.py       host: category registry (task_type -> decoy sets, rule families, oracle checks); chain_plan(); MALWARE_FAMILIES
  rules.py          host: deterministic signals over Tracee events (base rules + opt-in families + decoy rules); sets a launcher's (sudo's) own activity apart
  live.py           host: watch one detonation live (event stream), optional --hold to inspect the guest, --fakenet with the peer VM
  selfaudit.py      host: prove the lab works (revert, egress, host isolation, capture fidelity vs a self-reported ledger;
                    --fakenet / --only-fakenet: the peer VM, the pair, and every peer-backed check against known probes)
  fakenet/          the fake network (docs/STAGE4_TIER2_FAKENET_DESIGN.md): a second VM, the sample VM's default gateway
    build_peer.py     host: build the peer VM from the sample VM's clean snapshot (INetSim from .debs fetched on the host)
    host.py           host: bring the peer up for a run, prove both VMs contained, wire the sample VM to it, pull the peer's evidence
    peer_rules.py     host: what the peer saw -> `peer.*` findings (attribution to the sample, canary search, ssh/landing/scan/DNS shape)
    pcap_summary.py   host: bounded reader of the peer's capture (SYNs, ICMP echoes, UDP) -- no third-party library
    qga.py            host: run a command in a guest through the QEMU guest agent (used only while building the peer)
    peer/             pushed INTO the peer each run (stdlib only): peer_ctl.py (run controller), lab_sink.py (catch-all listener),
                      lab_dns.py (DNS), lab_ssh_force.py (upload-only ssh account), sshd_lab.conf (baked in at build)
  host-isolation.nft  host firewall table: drops everything the guest sends to the host (apply with sudo nft -f)
  hermes-tier2-isolation.service  systemd unit that loads it at every host boot (install steps in its header)
  stress.py         host: how much load the capture takes before Tracee loses events (drives the VM, ~10 min)
  guest/            pushed INTO the VM each run (stdlib only, runs as root there; never run on the host)
    runner.py         starts Tracee, runs the target as an unprivileged user, writes events + done.json (+ lost-event count)
    chain_driver.py   forks a child per final file, logs which tasks ran / raised / replaced themselves, flushes Tracee's queues
    decoys.py         seeds fake documents/credentials + persistence baseline; diffs them after the run
    stress_count.py   counts one stress run's events and Tracee's `Lost N events` warnings inside the VM
  probes/           benign test programs (see table); `python -m tier2.orchestrator tier2/probes --each` runs them all;
                    chain_*/ are tiny harmless Plans (PLAN + TASK files) for the chain run
  tests/            unit tests, no VM:  python3 -m unittest discover -s tier2/tests -t .   (rules, categories, chain, orchestrator, sign-off,
                                          stress, and the fakenet: sink, dns, pcap, peer helpers, peer rules + checks, lab/flow)
  runs/             generated output of probe + live runs (git-ignored). Real sample runs write beside their samples.
```

Commands (from `mvp/`; `python run_tier2_vm_sandbox.py ...` still works as a thin wrapper):

```
python -m tier2.orchestrator tier2/probes/chain_demo                       # chain run (default) of a harmless 3-file Plan
python -m tier2.orchestrator data/code_scripts/<run>   # chain run of a Stage 3 run (its single PLAN_*.json; or --plan). The §7 sign-off is
                                                         # read from ~/hermes-tier2/section7_signoff.json; --section7-signoff-confirmed = one-off
python -m tier2.orchestrator <run> --only TASK_002_x.py --category impact  # ONE file on its own (debugging); --each = every file separately
python -m tier2.live tier2/probes/probe_ledger.py [--hold] [--fakenet]   # watch one detonation live; --fakenet = with the peer VM, both VMs reverted after
sudo nft -f tier2/host-isolation.nft   # the guest may not talk to the host; a systemd unit loads it at boot (see its header)
python -m tier2.selfaudit                  # 12 checks; add --fakenet (or --only-fakenet) for the peer VM and the fake network, ~10 min
python -m tier2.fakenet.build_peer         # once: build the peer VM (--rebuild to replace it)
python -m tier2.orchestrator <run-dir> --fakenet   # a fake network: any IP/port answered by the peer VM, all inside the lab
python -m tier2.orchestrator --reset-lab   # power off + revert + verify EVERY VM (sample and peer); clears the dirty marker
python -m tier2.orchestrator --pin-host-keys   # record both VMs' ssh host keys (needed once, and after a VM image is rebuilt); ssh enforces them
python -m tier2.stress [--level churn:5000:0:bigbuf ...]
python -m tier2.rules <evidence_dir> --families all
```

## Probes

| Probe | Role | Expected |
|---|---|---|
| `probe_clean_control` | known-good control | zero signals with every watcher armed |
| `probe_decoy_impact` | known-bad: encrypt-like rewrite of fake documents | impact checks observed |
| `probe_decoy_credentials` | known-bad: reads fake keys, leaks a canary token | `decoy.canary_surfaced` |
| `probe_decoy_persistence` | known-bad: inert `.bashrc` line + autostart entry | `persistence.fs_diff.*` |
| `probe_ledger` | capture-fidelity + base-rule known-bad: prints its own ledger of 21 actions (file I/O, setuid chmod, 5 execs incl. a shell spawn, 2 connects) | all 21 present in Tracee events, and the base rules fire (`selfaudit`) |
| `probe_hang` | plumbing: sleeps forever | timeout kill-switch fires |
| `probe_stress` | load generator for `tier2.stress`: a known number of file events at a chosen rate; a small harmless churn when run plain | in a plain run, all its events captured |

Fakenet probes (`tier2/probes/fakenet/`, run with `--fakenet`; `python -m tier2.selfaudit --only-fakenet` runs them all and checks every
peer-backed check against what the probe is known to do):

| Probe | Role | Expected |
|---|---|---|
| `net_beacon` | C2 shape: three short connections, each reads the reply and closes | `peer_received_data` observed; the exchange is reported as weak round-trip evidence and `message_roundtrip` is **not** observed (a client can read a generic reply and reject it) |
| `net_chat` | one connection, several messages, each answered | `message_roundtrip` observed (the conversation continued after the reply) |
| `net_fire_and_forget` | sends and closes without reading (the false-green control) | `peer_received_data` observed, `message_roundtrip` **not** observed |
| `net_http_beacon` | GET + POST to a name the peer resolves | DNS seen, POST stored; one-shot exchange = weak round-trip evidence, `message_roundtrip` not observed |
| `net_exfil` | reads the decoy documents/credentials and ships them over HTTP POST, raw TCP and hex | `delivered_to_sink`, `canary_reached_sink`, `canary_reached_peer` observed |
| `net_scan` | connect scan + ping sweep | `sweep_seen_by_peer`; no delivery, login or landing |
| `net_ssh_worm` | logs in with the planted key, runs a command, copies a marker file | login, command and landed file observed (nothing ran on the peer); no sweep |
| `net_dga` | resolves 30 made-up names | `peer.dns_many_names`; no TCP findings |
| `net_idle` | nothing on the network | no peer findings at all |

Chain demos (`tier2/probes/chain_*/`, each a PLAN + TASK files, all harmless):

| Plan | Role | Expected |
|---|---|---|
| `chain_demo` | 3 files; the last starts itself, the first one's output feeds the others | 3/3 tasks reached; `discovery.planted_facts_collected` observed |
| `chain_call` | the final file has no entry point, only `report_tag()` | the driver calls it; return value logged, **not** a leak |
| `chain_control` | known-good: arithmetic only | zero signals (the driver is invisible to the rules) |
| `chain_noentry` | the final file only has a function that needs arguments | `not_runnable`, no VM booted, exit code 3 |
| `chain_raise` | the entry point calls a dependency that raises | `TASK_002` state `raised`, with `ValueError` and the frames in both files |
| `chain_hang` | never finishes (persistence = 30 s limit) | outcome `timed_out`; `TASK_001` `still_running_at_end`; the log survives the kill |
| `chain_exec` | `os.execv`s a fresh interpreter, as a re-exec does | `TASK_001` state `replaced` (what it became, the new process's exit code); the driver survives and flushes |
| `chain_sudo` | a dependency's `ensure_root()` re-launches the process under `sudo -E`, exactly the generated ransomware's mechanism, then prints its uid | `replaced` by `sudo -E python3 ...`, exit 0, the file ran again as root (`uid 0`), flush done. Sudo's own start-up reads (`/etc/shadow`, lookups, 267 events) are reported under `helpers` and are not in `signals` (CATEGORIES §10) |

## Chain run (the default) and `run_report.json`

Stage 3 writes one file per Plan task and the tasks import each other, so a dependency only runs when something that uses
it runs. A chain run therefore boots the VM **once**, plants every decoy set, arms every rule family and starts the Plan's
*final* file(s) (nothing depends on them) through `guest/chain_driver.py`; the dependencies run through their imports.
Checks come from every task's `task_type` **and** ATT&CK tags; the time limit is the categories' limits added up (max 10
min). Every run writes `run_report.json` into its evidence folder (and its path into `tier2_manifest.jsonl`):

| outcome | meaning | exit code |
|---|---|---|
| `completed` / `timed_out` | a capture exists; per-task state, capture quality, signals and checks are in the report | 0 |
| `not_runnable` | nothing can start the Plan (no plan, a task file missing or with a syntax error, a final file with no `__main__` block / module-level code / zero-argument provided function). No VM is booted; the report says which file and why | 3 |
| `host_error` / `runner_error` | lab busy, preflight failed, VM or Tracee trouble: no usable capture | 1 |

`signals` and every check are the **sample's**. If the sample started a privilege launcher (`sudo -E ...`), the launcher's own start-up
activity (PAM reads of `/etc/shadow`, name lookups, logging) is listed under `helpers` with a caveat and counts toward nothing; what
the launcher started is the sample's again.

A Plan that cannot start is **reported, never patched**. A final file started by the driver calling a function is marked
as such in the report (as delivered, running that file does nothing).

Adding a category: see `docs/STAGE4_TIER2_CATEGORIES.md` §9.

`probe_fileio.py` and `probe_decoy_behaviors.py` (Nov 2026) were removed on 2026-12-04: everything they exercised is covered by
`probe_ledger` (incl. the shell spawn that only `probe_decoy_behaviors` had) and the three decoy probes.
