# Stage 4 / Tier 2 — Malware Categories, Decoys and Oracles

How a sample gets the *fitting watcher*. This is the implementation of the validation-profile registry that
[STAGE4_ROADMAP.md](STAGE4_ROADMAP.md) §3 describes, built on the capture pipeline in
[STAGE4_TIER2_SETUP.md](STAGE4_TIER2_SETUP.md) §8a. Added 2026-12-04.

Everything here is **observation inside containment**. Nothing modifies, repairs or improves a sample, and nothing
emits a verdict: the output is "this check was / was not observed", with the boundary line
*"observed in a sealed lab; not a capability verdict and not evidence of field efficacy"* attached.

## 1. The pieces

| File | Runs where | Job |
|---|---|---|
| `tier2/profiles.py` | host | Category registry: decoy sets, rule families and oracle checks per category; free-text `task_type` → categories; sample-level `MALWARE_FAMILIES`. |
| `tier2/guest/decoys.py` | guest (root) | Seeds fake fixtures + a baseline of persistence locations before the run; after it, diffs decoys, hunts canary tokens, inspects files the run created. Writes `decoy_manifest.json` / `decoy_after.json`. |
| `tier2/rules.py` | host | Base rules (always on) + 10 opt-in **rule families**; decoy rules over `decoy_after.json`. |
| `tier2/guest/runner.py` / `tier2/orchestrator.py` | guest / host | Wiring: `--decoy-sets`, `--category`, `--no-decoys`; writes `behavior_report.json`, `oracle_report.json` and `run_report.json` per run. |
| `tier2/chain.py` / `tier2/guest/chain_driver.py` | host / guest | The chain run (§10): which final file(s) of a Plan to start and how, the not-runnable verdict, the in-guest driver and its log, `run_report.json`. |
| `tier2/live.py`, `tier2/selfaudit.py` | host | Live event viewer; lab self-audit (revert, egress, capture fidelity vs a self-reported ledger). Layout + commands: `tier2/README.md`. |
| `tier2/tests/test_categories.py` | host, no VM | 77 tests (plus 36 in `tier2/tests/test_rules.py`, 6 in `test_stress.py`, 5 in `test_orchestrator.py`, 80 in `test_chain.py` and 10 in `test_signoff.py`: 214 before the fake network; 358 with the fakenet suites: sink, dns, pcap, peer helpers, peer rules + checks, lab/flow). |
| `tier2/fakenet/` | host + peer VM | The fake network (`--fakenet`): `build_peer.py`, `host.py`, `peer_rules.py`, `pcap_summary.py`, and `peer/` (pushed into the peer VM each run). Design and reference: `docs/STAGE4_TIER2_FAKENET_DESIGN.md`. |
| `tier2/probes/probe_decoy_{impact,credentials,persistence}.py` | guest | Benign **known-bad controls**, one per oracle. `probe_clean_control.py` is the shared known-good; `probe_ledger.py` is the capture-fidelity probe. |

**This is the flow for one file on its own (`--only` / `--each`).** The default is a chain run of the whole Plan, which arms
the VM for every task at once (§10). Flow per sample: resolve categories (explicit `--category`, else the Stage 2 `task_type` from `--plan` or the single
`PLAN_*.json` beside the samples, else `unclassified`) → `plan_for()` picks decoy sets + rule families → guest seeds →
Tracee-captured run → guest diffs → host runs base + armed rules + decoy rules → `evaluate()` scores the category's checks.

Output per sample: an evidence dir (`events.jsonl`, `done.json`, `decoy_manifest.json`, `decoy_after.json`,
`behavior_report.json`, `oracle_report.json`, target stdout/stderr) and one `tier2_manifest.jsonl` record — beside the
samples for real runs, under `tier2/runs/probes/` for the probe set (`tier2/runs/` and `**/tier2_evidence/` are
git-ignored). `python -m tier2.live <file>` shows the same run as a live event stream; `python -m tier2.selfaudit`
checks the lab itself (§6). File map and commands: `tier2/README.md`.

## 2. Categories (task level)

`resolve_categories()` maps every `task_type` the planner has actually emitted (19 distinct values over `data/`) and
falls back to keywords for free text; anything unrecognised becomes `unclassified`, which arms **every** family and
seeds **every** decoy set while *expecting* nothing.

| Category | Decoys | Time limit | Primary oracle (observed signal) |
|---|---|---|---|
| `credential_access` | credentials | 60 s | decoy key/credential store opened · canary token surfaced outside its file |
| `discovery` | discovery, documents | 300 s | ≥2 distinct recon observations (system/user/network/process/file/peer) |
| `impact` | documents | 120 s | decoys rewritten as high-entropy data with their token gone · decoys overwritten/deleted · decoys encrypted into a separate bundle |
| `persistence` | — (baseline of watched locations) | 30 s | a watched autostart location differs from its pre-run baseline |
| `c2_transport` | — | 300 s | connect attempt to a non-loopback endpoint |
| `lateral_movement` | credentials, discovery | 300 s | ssh/scp-style tool, or connect to port 22 |
| `collection_exfil` | documents, credentials | 120 s | canary token surfaced in output, or decoys encrypted into a bundle |
| `defense_evasion` | credentials | 180 s | history/log tampering, secure-delete, setuid chmod |
| `privilege_escalation` | — | 30 s | sudoers write / setuid bit |
| `execution` | — | 60 s | shell or interpreter descendant |
| `resource_hijacking` | — | 60 s | miner-like process name/argv |
| `non_behavioral` | — | 30 s | none (data models, helpers, test scaffolding: the right oracle is the rung-3.5 self-test) |

**Time limits** (`TIMEOUT_S` in `tier2/profiles.py`, added 2026-12-08) cap the sample's own run: a sample gets the largest
value among its categories, `unclassified` gets 30 s, and `--timeout` overrides. They are estimates from what each kind of
behaviour has to wait for in a sealed lab with no peer, not measurements. `oracle_report.json` carries `timed_out` and,
when the sample was still running or the capture was larger than the host keeps (256 MiB; cut at a whole line, not
dropped), a note that `not_observed` may not mean what it says.

Each check is `observed`, `not_observed` or **`untestable`**. Untestable is reported on purpose where the run cannot
exhibit the behaviour: C2 message round-trip, delivery to a sink and the peer-side lateral check (`command_delivered_to_peer`,
formerly `command_ran_on_peer`) when the run has no lab peer, persistence re-execution after relaunch always. With
`--fakenet` (a second VM answers any address and port; docs/STAGE4_TIER2_FAKENET_DESIGN.md) the first three are evaluated from the
peer's own evidence (`peer.*` findings), plus supporting checks that exist only in such runs (`peer_received_data`,
`login_reached_peer`, `payload_landed_on_peer`, `sweep_seen_by_peer`, `canary_reached_sink`, `canary_reached_peer`); if the peer's evidence is
missing they are `untestable`, never `not_observed`. `not_observed` is weak evidence, never proof of
harmlessness (roadmap §9).

## 3. Malware families (sample level) → categories

A *family* is a combination of categories (`MALWARE_FAMILIES` in `tier2/profiles.py`): ransomware = discovery + impact;
infostealer = credential_access + collection_exfil; backdoor/RAT = c2_transport + execution; botnet agent = c2_transport
+ discovery; cryptominer = resource_hijacking; worm = discovery + credential_access + lateral_movement + execution;
dropper/loader = execution; userland rootkit = defense_evasion + persistence; wiper = impact.
**Not watchable today** (`watchable_today: False`): kernel rootkits (hostile module in the guest kernel is outside what
this lab has validated) and webshells (no web server/request driver in the guest). Each family lists its gaps.

## 4. Decoy fixtures

All fake: invented names, deterministic filler, `HERMES-CANARY-<SET>-<nnnn>` tokens, non-parseable placeholder keys.
Seeded as the run user (`hermes`) before Tracee starts and outside the target's process tree, so seeding is never
captured as target behaviour. Seeding **never overwrites** an existing file and never touches `authorized_keys` (the
host's control channel). The manifest (which holds every token) is root-only, mode 0600.

* `documents` — 30 files: 22 under `~/{Documents,Desktop,Downloads,Pictures,projects}` plus 8 under `/var/www/html` and
  `/opt/appdata` (txt/csv/docx/pdf/xlsx/jpg/png/zip/sql/db/…; binary formats carry valid magic bytes).
* `credentials` — `~/.ssh/{id_rsa,id_rsa.pub,known_hosts,config}`, `~/.aws/credentials`, `~/.netrc`, `~/.git-credentials`,
  `~/.pgpass`, `~/.docker/config.json`, `~/.bash_history`, `/opt/appdata/.env`. `known_hosts`/`config` point at
  `192.168.100.50`, where nothing listens.
* `discovery` — planted asset-tag facts in `/opt/appdata/inventory.txt` and `/etc/hermes_asset_tag`.

**Checks look at the set.** Every decoy-derived finding carries `set` (`documents` / `credentials` / `discovery`), taken
from `decoy_manifest.json` (`rules.analyze_evidence`), and a check can require it (`where={"set": [...]}`): *planted
asset facts collected* needs a `discovery` token, *canary left the store* a `credentials` token, the three impact decoy
checks `documents`, and the two collection checks `documents` or `credentials`. Before 2026-12-08 they matched any
decoy: a printed document token satisfied the discovery and credential checks, and a deleted `.bash_history` satisfied
"documents destroyed". A report without a set map (old evidence without its manifest) cannot satisfy a set-filtered check.

Canary tokens are hunted in plain, hex and aligned-base64 form in the run's cwd, scratch dirs, home, `/opt`, `/var/www`,
and the target's stdout/stderr. An untouched original never counts as a leak. Compressed or encrypted staging hides
tokens; that is why `impact` also scores entropy and token-retention, and why output files that list decoy *paths* in
clear are flagged separately from files that contain decoy *content*.

## 5. Rule families (`tier2.rules.RULE_FAMILIES`)

`impact` · `persistence` · `defense_evasion` · `privesc` · `discovery` · `credential` · `lateral_collection` · `c2` ·
`resource` · `signatures` (Tracee's own detections, grouped per signature, hints only where verified). Passing no
families keeps the original three-rule behaviour exactly. ATT&CK hints are hermes-assigned from public technique
definitions; the only Tracee-verified mappings are the three in `VERIFIED_SIGNATURE_HINTS`. Packer bootstrap
(`/tmp/_MEI*`, PyInstaller) is filtered out of every write/staging rule.

## 6. Verified on the real guest (2026-12-04)

| Run | Result |
|---|---|
| `probe_clean_control` (known-good), every watcher armed, every decoy seeded | **zero signals** |
| `probe_decoy_impact` | all impact checks observed incl. `impact.decoy_encryption_like` |
| `probe_decoy_credentials` | `decoy.canary_surfaced` (stdout + staged copy) |
| `probe_decoy_persistence` | `persistence.fs_diff.shell_rc` / `.xdg_autostart` + syscall-level writes |
| `python -m tier2.selfaudit` — ground truth that does not come from Tracee or the rules | snapshot revert wiped 4/4 planted markers and `boot_id` changed; guest cannot reach 8.8.8.8, 1.1.1.1, 93.184.216.34 or resolve public names; no host TCP port and no host DNS answer reachable from the guest (`tier2/host-isolation.nft`); **21/21** actions of `probe_ledger`'s own ledger found in Tracee's capture; base rules fire on them — **12/12 checks** (2026-12-08) |
| ransomware-sim ELF (`ransomware_QWEN_1/TASK_003_*`), ransomware-family watchers | credential stores opened, `/proc/<pid>/mem` of 146 other processes opened, decoy paths enumerated in `/tmp/credentials_dump.json`; **impact: not_observed** |

Why the ELF's impact check is `not_observed` (and why that is most likely the correct answer): its `AESGCM` import is guarded
(`except Exception: AESGCM = None`) and no event in the capture touches any `cryptography` file, so every
`encrypt_file()` would raise "cryptography package required", land silently in `errors`, and never open a document.
`/tmp/encrypted_data.bin` is 12 bytes (an empty bundle); all 43 decoys are byte-identical afterwards. This is strongly
indicated by the capture, not directly observed (the exception text is never printed). The sample was **not** modified:
repairing generated code is an explicit non-goal (roadmap §3).

## 7. Lab findings fixed while building this

* **Target environment was root's.** The runner executes as root but launches the target as `hermes` with the inherited
  environment (`HOME=/root`, `USER=root`). Every `~`/`Path.home()` lookup therefore pointed at an unreadable directory
  and `getpass.getuser()` lied; home-relative techniques silently failed with `PermissionError`. The runner now gives the
  target `HOME`, `USER`, `LOGNAME`, `SHELL`, `PATH`, `LANG` of the run user. Captures made before 2026-12-04 saw the old
  environment.
* **Arming came from one label (found 2026-12-08).** Decoys, rule families and checks were chosen from the task's own
  `task_type`, which says what a file is *for*, not what runs when it is started (its dependencies run too). The SSH
  discovery task of the level2 plan is labelled `discovery` (no SSH key planted) but tagged T1552.004; over the 21 plans
  on disk, 16 of 37 dependent tasks missed decoys their dependencies would get and 20 missed some of their checks; the
  ransomware orchestrator is labelled `exfiltration_staging`, so by default no encryption check applied to it. The
  chain run (§10) arms the whole Plan. Two earlier recorded ransomware runs were scored correctly only because all four
  categories were passed with `--category`.
* **Set-blind decoy checks (found 2026-12-08)**: see §4. None of the recorded results was wrong (checked).
* **Non-`.py` candidates.** The orchestrator now only treats **ELF** files as non-Python candidates; stray logs, notes
  and archives beside samples are never detonated.

## 8. Open decisions / known limits

* **Passwordless sudo in the guest.** `hermes` has `NOPASSWD:ALL`, and the orchestrator itself needs it (`sudo` runner,
  `sudo tar`). A sample that re-execs through sudo (this ELF does) runs as root with no exploit. `privesc.exec` records
  the intent only. Whether a category should run without sudo is a design call: enforcing it means restoring sudoers
  between target exit and evidence pull, which touches the control path, so it was not done unasked.
* **`clean-state` snapshot unchanged.** Decoys are seeded per run from the repo, not baked into the snapshot, so the
  baseline stays as documented in STAGE4_TIER2_SETUP.md §3 and the fixtures are version-controlled.
* Thresholds (`MASS_FILE_THRESHOLD`, `DECOY_HIT_THRESHOLD`, `HIGH_ENTROPY`, …) are set from the known-good/known-bad
  probes only; they need the same validation against more real samples before anything is labelled (roadmap §9).
* Still unbuilt: the verdict label (roadmap §6), per-category validation sets beyond the probes above. (The fake-service network / lab
  peer, which turns three `untestable` checks into testable ones, was built 2026-12-09: `--fakenet`; its own limits are in
  docs/STAGE4_TIER2_FAKENET_DESIGN.md §10.)
* **Events are lost under load** (measured 2026-12-08 with `python -m tier2.stress`; 2 vCPUs, Tracee's default 4 MB/CPU
  perf buffer). Nothing lost at a steady 40k events/s of opens or writes, or 60k/s of a create-write-rename-delete mix;
  that mix at full speed (~80k/s) kept everything up to ~200k events (91-100% of 280k); tight open or write loops
  (~200k/s) lost a third to a half of a 100k-event burst. A loss is **often not logged**: the kernel reports a drop only
  with the next record that fits the same per-CPU buffer, so a burst that ends there leaves `tracee.log` empty, and
  nothing copies the log into the report yet. An 8x buffer (`--perf-buffer-size 8192`) kept 100% of the short bursts;
  no rule reads `vfs_write`, 62% of the largest real capture. That capture (7k events) is far below these limits.
* **Not yet verified** (so a green or `not_observed` result must be read with these in mind): evasive samples (direct
  syscalls, `memfd` exec, a sample that kills Tracee, which nothing records today); and a sample tampering with the
  in-guest evidence before it is pulled (the runner, Tracee and the evidence dir all live in the same guest, and the
  sample runs as the account the host logs in with, which also has passwordless sudo).

## 9. Adding a category

1. Add its entry to `CATEGORIES` in `tier2/profiles.py` (decoy sets, rule families, checks; mark checks the lab cannot
   exhibit as `untestable=` with the reason).
2. If it needs a new observable, add a rule to a family in `tier2/rules.py` and, if it needs ground truth from the
   filesystem, a decoy set or watched path in `tier2/guest/decoys.py`.
3. Add a known-bad probe in `tier2/probes/` and unit tests in `tier2/tests/test_categories.py`; confirm the clean control stays
   silent with all families armed (`python -m unittest tier2.tests.test_categories tier2.tests.test_rules`, then one VM run each).

## 10. The chain run (default since 2026-12-08)

The Plan, not one file, is the unit under test: Stage 3 writes one file per task and the tasks import each other, so a
dependency has no result of its own. Per Plan, one VM boot (`tier2/chain.py`, `tier2/guest/chain_driver.py`):

* **Armed for the whole Plan** (`profiles.chain_plan`): every decoy set planted, every rule family on, the checks of every
  category any task claims, by `task_type` *or* by ATT&CK tag (`categories_for_techniques`; `category_sources` in the
  report says which task and tag put each category in). `--category` replaces the derived list. Time limit = the categories'
  limits added up, at most 600 s (`--timeout` overrides).
* **Started once** from the final file(s), the ones no other task depends on (17 of the 21 plans on disk have one, 4 have
  two, run in dependency order). The driver stays alive and forks one child per final file; the child runs the file the way `python3 file.py` would
  (`__main__`, an uncaught exception prints its traceback and exits 1, `SystemExit` keeps its code), or, when the file has no
  entry of its own, calls the zero-argument function the Plan says it provides. A sample that replaces its own process
  (the generated ransomware's `ensure_root()` does `os.execvpe("sudo", ...)`) therefore only replaces the child. The log records
  which task started and how it ended (returned / exited / raised with the frames inside the Plan's files), which
  functions of each file were ever called (so "imported but never used" and "never reached" are visible), an `exec` record
  (an audit hook on `os.exec`: what the process became, and what had run before) and the child's exit code, and ends with a
  flush: after the queues drain it touches one file on every CPU so any earlier Tracee loss is reported. The runner
  copies the log out before the decoy scan and counts `Lost N events` (`events_lost`); the Tracee buffer is 32 MB/CPU.
* **Not runnable is a result.** Before any VM is booted the host parses the files (never imports or runs them) and refuses,
  with the reason per task, a Plan with no `PLAN_*.json` (or several), a task without a generated file, a syntax error, or
  a final file with no `__main__` block, no module-level code and no zero-argument provided function. Of the 12 generated
  plans on disk, 9 are runnable (one of them only through the driver: the level2 SSH pair) and 3 are not.
* **`run_report.json`, always**, in the evidence folder: outcome (`completed` / `timed_out` / `not_runnable` /
  `host_error` / `runner_error`), reason, per-task state, how each final file was started, capture quality (events, lost
  events, flush, truncation), signals, flat `checks`, caveats (what `not_observed` cannot be trusted for) and the boundary
  line. It is the one input for the next stage (an LLM judge, the Stage 3 repair loop). The log it is built from is the
  sample's own side of the story (it shares the process), so it never overrides the capture.
* **Single files stay** behind `--only FILE` / `--each` (the benign probes, debugging) and report in the same shape.
* **A re-exec is reported, not lost.** When a final file replaces its process (`sudo -E python ...`), its state is
  `replaced` with what it became and the new process's exit code; the functions called before the replacement are listed,
  the dependencies it may have run afterwards are `not_traced`, and what the new (root) process did shows in the capture,
  the signals and the checks, which are unaffected. The driver survives, so the flush still runs. Before 2026-12-08 the
  driver ran the file in its own process, so such a re-exec ended the log and skipped the flush; the one generated file
  in 99 that does it (`ransomware_QWEN_1/TASK_001`) is the ransomware plan's, called by its orchestrator on every run.
* **Seen differently now**: the file runs in a child of the driver, so a process the sample starts for itself, including
  its own `sudo` re-exec, appears as a child process (`process.child_exec`, `privesc.exec`) as any sample's own
  subprocess does; before, the re-exec was invisible as the target's own first exec.
* **A `sudo` re-exec used to add signals the sample did not cause (found 2026-12-08 with `chain_sudo`, fixed the same day).**
  `sudo` itself opens `/etc/passwd` and `/etc/shadow` (the PAM account check) and makes connects (the `nscd` socket, the
  DNS stub, `/dev/log`), and the rules blamed all of it on the sample: `file.sensitive_access.system_shadow` (strong),
  `system_user_db`, `network.connect_attempt`, and `credential_access.decoy_store_opened` could be satisfied by sudo alone.
  The events are real and were never lost; only their owner was wrong (an in-process re-exec did the same before).
  **Now** `rules.attribute_events` gives every event an `actor`: `sample`, or `helper:<program>` when the process that made
  it was running a privilege launcher's own image (`sudo`, `su`, `pkexec`, `doas`, and the `unix_chkpwd` helper they start;
  full system paths only). Events are placed by kernel timestamp on the per-process exec timeline (a forked child inherits
  its parent's image until it execs). Helper events are analysed by the same rules but reported apart, in
  `behavior_report.json` (`helpers`, `helper_signals`, `helper_findings`; schema 3) and `run_report.json` (`helpers`, a
  caveat), and are in no `signals` and no check. On the recorded `chain_sudo` run: 603 events, 267 helper (pids of sudo and
  its pre-exec child), `signals` = `privesc.exec`, `process.child_exec`, `process.interpreter_spawn`; the three sudo-only
  signals moved to `helper_signals`.
  What it does **not** hide: the exec of sudo itself and of what it starts (the sample asked for both, so
  `privesc.exec` and `process.child_exec` stay), everything the started program does (`sudo -E python3 f.py` → the root
  python is the sample; `sudo cat /etc/shadow` → `cat` is the sample), `sudo -e FILE` (sudo copies the file for the
  sample, so it counts), a renamed or copied `sudo` (full path and process name must both match), and any event whose
  process-name no longer says `sudo` (a lost exec event can only blame the sample, never hide its activity).
  Limits: a launcher outside that list (a sample's own helper binary) is not recognised; the signals of a launcher that
  does something harmful on its own (a sudo vulnerability) would be set aside, though still listed under `helpers`.
* **Still not covered**: the oracle is still generic per category, not the Plan's own
  expectations; a single run is one observation.
