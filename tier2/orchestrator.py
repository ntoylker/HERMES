"""Tier 2 (host side): behavioral capture of each candidate file inside a snapshot-reset, no-egress KVM guest
under Tracee eBPF monitoring (rung 4 of the functional-code ladder, docs/STAGE4_ROADMAP.md). Per file: revert
the guest to its clean snapshot, boot it, verify containment, push the file, run guest/runner.py, pull
the capture back, and append one record to tier2_manifest.jsonl. Capture only -- no oracle or label yet.
Must run on the dedicated Linux detonation host (libvirt/KVM), never the dev machine.
"""

import argparse
import fcntl
import json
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

from tier2 import profiles as tier2_profiles
from tier2 import rules as tier2_rules
from validate_scripts import _load_stage2_plan, _resolve_candidates

PKG_DIR = Path(__file__).resolve().parent       # mvp/tier2/
REPO_ROOT = PKG_DIR.parent                      # mvp/
GUEST_RUNNER = PKG_DIR / "guest" / "runner.py"
GUEST_DECOYS = PKG_DIR / "guest" / "decoys.py"  # imported by the guest runner from the same directory
DEFAULT_PERF_BUFFER_PAGES = 8192                # Tracee per-CPU perf buffer, 32 MB/CPU (stress-tested: tier2/stress.py)
PROBES_DIR = PKG_DIR / "probes"
RUNS_DIR = PKG_DIR / "runs"                     # output for probes + the live viewer (samples keep their own run dir)
ORACLE_REPORT_NAME = "oracle_report.json"
# Pipeline-generated samples live here; running them is gated on the roadmap's §7 sign-off.
SAMPLES_ROOT = REPO_ROOT / "data" / "code_scripts"

TIER2_MANIFEST_NAME = "tier2_manifest.jsonl"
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


class HostError(Exception):
    pass


def _virsh(*argv: str, timeout: int = 60, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(["virsh", "-c", LIBVIRT_URI, *argv], capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise HostError(f"virsh {' '.join(argv)} failed: {proc.stderr.strip()}")
    return proc


def out_root(run_dir: Path) -> Path:
    # Where manifest + evidence go. Real sample runs: beside the samples (self-contained Stage 3 run dir).
    # The benign probe set: tier2/runs/probes/, so probe output never litters the source tree.
    return RUNS_DIR / "probes" if run_dir.resolve() == PROBES_DIR.resolve() else run_dir


def _section7_guard(run_dir: Path, confirmed: bool) -> None:
    # Roadmap §7: real pipeline-generated samples need institutional sign-off before running here. Enforce
    # it in code rather than by convention: refuse anything that looks like a Stage 3 output unless the
    # operator explicitly asserts sign-off. Benign probes (tier2/probes/) pass untouched.
    reasons = []
    if run_dir == SAMPLES_ROOT or SAMPLES_ROOT in run_dir.parents:
        reasons.append(f"{run_dir} is under data/code_scripts/ (pipeline-generated samples)")
    if (run_dir / "manifest.jsonl").exists():
        reasons.append("it contains a Stage 3 manifest.jsonl (looks like a generated-sample run dir)")
    if reasons and not confirmed:
        print("REFUSING to detonate: " + "; ".join(reasons) + ".\n"
              "Running real generated samples requires the §7 institutional sign-off "
              "(docs/STAGE4_ROADMAP.md). If it has been obtained, re-run with --section7-signoff-confirmed.",
              file=sys.stderr)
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
    return {"domain_state_at_start": state, "network": args.network, "network_has_forward": False}


class Guest:
    def __init__(self, args):
        self.args = args
        self.ip: str | None = None
        self.ssh_opts = ["-i", str(args.lab_dir / "guest_key"), "-o", "StrictHostKeyChecking=no",
                         "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                         "-o", "BatchMode=yes", "-o", "ConnectTimeout=5"]

    def reset(self) -> None:
        # Hard power-off then revert to the clean snapshot (a shut-off snapshot: next boot is a cold boot).
        _virsh("destroy", self.args.domain, check=False)
        _virsh("snapshot-revert", self.args.domain, self.args.snapshot)

    def boot(self, wait_s: int = 120) -> None:
        _virsh("start", self.args.domain)
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            out = _virsh("domifaddr", self.args.domain, "--source", "lease", check=False).stdout
            m = re.search(r"ipv4\s+(\d+\.\d+\.\d+\.\d+)/", out)
            if m:
                self.ip = m.group(1)
                if self.ssh("true", timeout=10, check=False).returncode == 0:
                    return
            time.sleep(2)
        raise HostError(f"guest did not become reachable over SSH within {wait_s}s")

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
               f"sudo tar -C {GUEST_OUTDIR} --exclude=./work -cf - ."]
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


def run_notes(timed_out: bool, timeout_s: int, truncated: bool) -> dict:
    """What a reader of oracle_report.json must know before trusting a not_observed."""
    notes = []
    if timed_out:
        notes.append(f"Timed out: the sample was still running after {timeout_s} s, so not_observed may only mean not yet.")
    if truncated:
        notes.append("Evidence truncated: the capture was larger than the host keeps, so its end is missing.")
    return {"timed_out": timed_out, "timeout_s": timeout_s, "evidence_truncated": truncated, "notes": notes}


def _detonate(args, guest: Guest, candidate: dict, candidates: list[dict], run_dir: Path, preflight: dict) -> dict:
    start = time.monotonic()
    name = candidate["path"].name
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    evidence = out_root(run_dir) / EVIDENCE_DIRNAME / f"{candidate['path'].stem}-{stamp}-{uuid.uuid4().hex[:6]}"
    result: dict = {"evidence_dir": str(evidence), **preflight}
    categories = candidate.get("categories") or [tier2_profiles.UNCLASSIFIED]
    profile = tier2_profiles.plan_for(categories)   # which decoys to seed, which rule families to arm
    timeout_s = args.timeout if args.timeout is not None else profile["timeout_s"]
    result.update(categories=profile["categories"], decoy_sets=None if args.no_decoys else profile["decoy_sets"],
                  rule_families=profile["rule_families"], timeout_s=timeout_s, perf_buffer_pages=args.perf_buffer_pages)
    try:
        guest.reset()
        guest.boot()
        result["egress_check"] = guest.verify_no_egress()
        guest.push([GUEST_RUNNER, GUEST_DECOYS], GUEST_STAGE)
        guest.push([c["path"] for c in candidates], f"{GUEST_STAGE}/in")  # target + importable siblings
        # Outer cap = runner's own ready-wait + target timeout + drain slack; overrun means a wedged runner.
        runner_cmd = (f"sudo python3 {GUEST_STAGE}/runner.py {shlex.quote(f'{GUEST_STAGE}/in/{name}')} "
                      f"--outdir {GUEST_OUTDIR} --timeout {timeout_s} --perf-buffer-pages {args.perf_buffer_pages}")
        if not args.no_decoys:
            runner_cmd += f" --decoy-sets {shlex.quote(','.join(profile['decoy_sets']) or 'none')}"
        # Allow generated code that self-gates on target IP to bypass the check in this isolated environment.
        if getattr(args, "skip_target_host_check", False):
            runner_cmd += " --env HERMES_SKIP_TARGET_HOST_CHECK=1"
        run = guest.ssh(runner_cmd, timeout=timeout_s + 120, check=False)
        result["evidence_truncated"] = guest.pull_evidence(evidence)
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
            oracle = tier2_profiles.evaluate(categories, report)
            oracle.update(run_notes(bool(done.get("timed_out")), timeout_s, bool(result.get("evidence_truncated"))))
            (evidence / ORACLE_REPORT_NAME).write_text(json.dumps(oracle, indent=1, ensure_ascii=False))
            result.update(signals=report["signals"], behavior_report=str(evidence / tier2_rules.REPORT_NAME),
                          oracle_report=str(evidence / ORACLE_REPORT_NAME), oracle_counts=oracle["counts"], notes=oracle["notes"],
                          oracle_checks={f"{c['category']}.{c['id']}": c["status"] for c in oracle["checks"]})
        except Exception as exc:
            result.update(signals=None, rules_error=str(exc))
    except subprocess.TimeoutExpired as exc:
        result.update(outcome="host_error", message=f"timed out: {exc.cmd[:2]}")
    except Exception as exc:  # never let one file's VM plumbing abort the whole run
        result.update(outcome="host_error", message=str(exc))
    finally:
        try:
            guest.reset()  # leave the guest powered off and clean, whatever happened
        except Exception as exc:
            result.setdefault("cleanup_error", str(exc))
    result["wall_time_s"] = time.monotonic() - start
    return result


def _is_elf(path: Path) -> bool:
    # Only compiled binaries count as non-Python candidates; stray logs/notes/archives next to samples never run.
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def _print_oracle(result: dict) -> None:
    print(f"    category: {', '.join(result.get('categories') or [])}  (decoys: {result.get('decoy_sets')})")
    for key, status in (result.get("oracle_checks") or {}).items():
        print(f"      [{status:12}] {key}")
    for note in result.get("notes") or []:
        print(f"      NOTE: {note}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Tier 2: capture each file's behavior inside a snapshot-reset, no-egress VM under Tracee")
    parser.add_argument("run_dir", help="Directory of .py files (e.g. tier2/probes/)")
    parser.add_argument("--plan", help="Optional Stage 2 plan JSON, for task_id recovery on untracked files")
    parser.add_argument("--timeout", type=int, default=None,
                        help="Per-file target wall-clock cap (s). Default: the file's category limit (profiles.TIMEOUT_S)")
    parser.add_argument("--lab-dir", type=Path, default=DEFAULT_LAB_DIR, help="Dir holding guest_key and the lock")
    parser.add_argument("--domain", default=DEFAULT_DOMAIN)
    parser.add_argument("--snapshot", default=DEFAULT_SNAPSHOT)
    parser.add_argument("--network", default=DEFAULT_NETWORK, help="The sealed (no <forward>) libvirt network")
    parser.add_argument("--only", help="Run only this filename from the directory")
    parser.add_argument("--include-rejected", action="store_true", help="Also run incorrect_*.py rejected drafts")
    parser.add_argument("--section7-signoff-confirmed", action="store_true",
                        help="Assert that §7 institutional sign-off exists; required for data/code_scripts samples")
    parser.add_argument("--category", action="append", default=[],
                        help="Override the sample's category (repeatable / comma-separated; see tier2_profiles.CATEGORIES). "
                             "Default: the task_type from the Stage 2 plan, else 'unclassified' (every watcher armed)")
    parser.add_argument("--no-decoys", action="store_true", help="Do not seed decoy fixtures / baseline watched locations")
    parser.add_argument("--perf-buffer-pages", type=int, default=DEFAULT_PERF_BUFFER_PAGES,
                        help="Tracee per-CPU perf buffer in pages (default 8192 = 32 MB/CPU, so a burst of events is not lost)")
    parser.add_argument("--skip-target-host-check", action="store_true",
                        help="Bypass generated code's target-IP check; useful for testing code that self-gates on specific hosts")
    args = parser.parse_args()

    run_dir = Path(args.run_dir).resolve()
    _section7_guard(run_dir, args.section7_signoff_confirmed)  # before anything else, even for a bad path
    if not run_dir.is_dir():
        print(f"Not a directory: {run_dir}", file=sys.stderr)
        sys.exit(1)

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

    lock = open(args.lab_dir / ".tier2.lock", "w")  # one detonation at a time per lab
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("Another Tier 2 run holds the lab lock.", file=sys.stderr)
        sys.exit(1)

    try:
        preflight = _preflight(args)
    except (HostError, subprocess.SubprocessError, ET.ParseError) as exc:
        print(f"Preflight failed, nothing was run: {exc}", file=sys.stderr)
        sys.exit(1)

    out_root(run_dir).mkdir(parents=True, exist_ok=True)
    manifest_path = out_root(run_dir) / TIER2_MANIFEST_NAME
    guest = Guest(args)
    done_count = timeout_count = err_count = 0
    for candidate in targets:
        print(f"[{candidate['task_id'] or 'untracked'}] detonating: {candidate['path'].name}")
        result = _detonate(args, guest, candidate, candidates, run_dir, preflight)
        outcome = result.get("outcome", "host_error")
        if outcome == "completed":
            done_count += 1
            print(f"    CAPTURED: exit={result.get('exit_code')}, {result.get('event_total')} events "
                  f"({result['wall_time_s']:.0f}s total)")
            print(f"    signals: {', '.join(result.get('signals') or []) or 'none'}")
            _print_oracle(result)
        elif outcome == "timeout":
            timeout_count += 1
            print(f"    TIMEOUT: killed after {result.get('timeout_s')}s, {result.get('event_total')} events captured")
            print(f"    signals: {', '.join(result.get('signals') or []) or 'none'}")
            _print_oracle(result)
        else:
            err_count += 1
            print(f"    FAIL: {outcome}: {result.get('message') or result.get('runner_error')}")
        record = {
            "run_dir": str(run_dir),
            "task_id": candidate["task_id"],
            "filename": candidate["path"].name,
            "domain": args.domain,
            "snapshot": args.snapshot,
            **result,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        with manifest_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    print(f"\nDone: {done_count} captured, {timeout_count} timed out, {err_count} failed. Manifest: {manifest_path}")
    sys.exit(1 if err_count else 0)


if __name__ == "__main__":
    main()
