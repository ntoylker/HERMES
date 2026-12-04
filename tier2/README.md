# tier2/ — Stage 4 behavioral detonation (everything Tier 2 lives here)

Observation inside a sealed, snapshot-reverted VM under Tracee. No verdicts. Lab/VM build lives outside the repo in
`~/hermes-tier2/` (see `docs/STAGE4_TIER2_SETUP.md`); design in `docs/STAGE4_ROADMAP.md`, categories/oracles in
`docs/STAGE4_TIER2_CATEGORIES.md`. Run everything from `mvp/`.

```
tier2/
  orchestrator.py   host: revert VM -> boot -> egress check -> push -> run -> pull evidence -> rules -> oracle report
  profiles.py       host: category registry (task_type -> decoy sets, rule families, oracle checks); MALWARE_FAMILIES
  rules.py          host: deterministic signals over Tracee events (base rules + opt-in families + decoy rules)
  live.py           host: watch one detonation live (event stream), optional --hold to inspect the guest
  selfaudit.py      host: prove the lab works (revert, egress, capture fidelity vs a self-reported ledger)
  guest/            pushed INTO the VM each run (stdlib only, runs as root there; never run on the host)
    runner.py         starts Tracee, runs the target as an unprivileged user, writes events + done.json
    decoys.py         seeds fake documents/credentials + persistence baseline; diffs them after the run
  probes/           benign test programs (see table); `python -m tier2.orchestrator tier2/probes` runs them all
  tests/            unit tests on synthetic events, no VM:  python -m unittest tier2.tests.test_rules tier2.tests.test_categories
  runs/             generated output of probe + live runs (git-ignored). Real sample runs write beside their samples.
```

Commands (from `mvp/`; `python run_tier2_vm_sandbox.py ...` still works as a thin wrapper):

```
python -m tier2.orchestrator tier2/probes --only probe_decoy_impact.py --category impact
python -m tier2.orchestrator data/code_scripts/<run> --plan <PLAN.json> --section7-signoff-confirmed
python -m tier2.live tier2/probes/probe_ledger.py [--hold]
python -m tier2.selfaudit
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

Adding a category: see `docs/STAGE4_TIER2_CATEGORIES.md` §9.

`probe_fileio.py` and `probe_decoy_behaviors.py` (Nov 2026) were removed on 2026-12-04: everything they exercised is covered by
`probe_ledger` (incl. the shell spawn that only `probe_decoy_behaviors` had) and the three decoy probes.
