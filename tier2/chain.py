"""Tier 2 chain run, host side: the Plan -- not one file -- is the unit under test.

Stage 3 writes one file per Plan task and the tasks import each other, so a dependency has no result of its own: it only
runs when something that uses it runs. A chain run therefore boots the VM once, starts the Plan's *final* file(s) (the
ones nothing depends on) and lets the dependencies run through their imports. This module is the host half:

  load_chain      Plan + generated files -> tasks, final files, how each final file would be started, problems
  entry_for       static (ast only, nothing is imported or run): own entry point, or a zero-argument provided function
  parse_log       the in-guest driver's log (guest/chain_driver.py) -> which task started / finished / raised / was reached
  run_report      the one JSON every run writes, whatever happened: outcome, reason, per-task state, capture quality, checks

Observation only, like the rest of Tier 2: a Plan that cannot be started is *reported* as not runnable, never patched.
"""

import ast
import json
from datetime import datetime, timezone
from pathlib import Path

from tier2 import profiles as tier2_profiles

PKG_DIR = Path(__file__).resolve().parent
GUEST_DRIVER = PKG_DIR / "guest" / "chain_driver.py"
PLAN_FILENAME = "chain_plan.json"       # pushed beside the task files; the driver reads it
LOG_FILENAME = "chain_log.jsonl"        # written by the driver inside the guest, copied out by the runner
REPORT_NAME = "run_report.json"
MAX_FUNCS_PER_FILE = 200                # same cap as the driver's: a hostile log cannot bloat the report
MAX_EXEC_ARGV = 10

OUTCOMES = ("completed", "timed_out", "not_runnable", "host_error", "runner_error")
# Same required keys as Stage 3's generate_code.py; kept local so reading a Plan needs none of Stage 3's dependencies.
REQUIRED_TASK_KEYS = {"task_id", "task_type", "suggested_filename", "description", "technique_ids", "dependencies",
                      "provides", "consumes", "implementation_details"}


def problem(code: str, task_id: str | None, message: str, file: str | None = None) -> dict:
    return {"code": code, "task_id": task_id, "file": file, "message": message}


# ---- finding the Plan and judging whether it can be started -----------------------------------------------------

def find_plan(run_dir: Path, explicit: str | None) -> tuple[Path | None, dict | None]:
    """(plan path, None) or (None, problem). A chain run needs exactly one Plan."""
    if explicit:
        p = Path(explicit)
        if p.is_file():
            return p, None
        return None, problem("no_plan", None, f"plan file not found: {explicit}")
    plans = sorted(run_dir.glob("PLAN_*.json"))
    if len(plans) == 1:
        return plans[0], None
    if not plans:
        return None, problem("no_plan", None, "no PLAN_*.json beside the samples: a chain run needs the Plan "
                             "(pass --plan PLAN.json, or --only FILE to run one file on its own)")
    return None, problem("ambiguous_plan", None, f"{len(plans)} PLAN_*.json files here ({', '.join(p.name for p in plans)}): "
                         "pass --plan to say which one")


def _is_main_guard(node) -> bool:
    if not isinstance(node, ast.If) or not isinstance(node.test, ast.Compare):
        return False
    t = node.test
    sides = [t.left, *t.comparators]
    return (len(t.ops) == 1 and isinstance(t.ops[0], ast.Eq)
            and any(isinstance(n, ast.Name) and n.id == "__name__" for n in sides)
            and any(isinstance(n, ast.Constant) and n.value == "__main__" for n in sides))


def _module_level_action(node) -> str | None:
    """What a top-level statement *does* when the file is run, if it is more than a definition: a bare call such as
    `main()` or `print(...)`, or a loop / `with` / `try` block. Imports, defs, classes, constants and conditionals
    (platform-dependent imports) are not an entry point."""
    if isinstance(node, ast.Expr) and isinstance(node.value, (ast.Call, ast.Await)):
        return "`" + ast.unparse(node.value)[:50] + "`"
    if isinstance(node, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)):
        return f"a top-level {type(node).__name__.lower()} block"
    return None


def entry_for(path: Path, provides) -> dict:
    """How the driver would start this file, decided from the source alone (parsed, never imported or run).
    {"mode": "main" | "call" | None, "function": name | None, "why": sentence, "code": problem code when mode is None}.
    main = the file starts itself (a `__main__` block, or code that runs at module level: `main()`, `print(...)`, a loop);
    call = it does not, but a function it provides takes no arguments, so the driver calls that."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, UnicodeDecodeError) as exc:
        return {"mode": None, "function": None, "code": "unreadable_file", "why": f"the file cannot be read: {exc}"}
    except SyntaxError as exc:
        return {"mode": None, "function": None, "code": "syntax_error", "why": f"syntax error: {exc.msg} (line {exc.lineno})"}
    funcs = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    if any(_is_main_guard(n) for n in tree.body):
        return {"mode": "main", "function": None, "why": 'it has an `if __name__ == "__main__"` block'}
    acts = [_module_level_action(n) for n in tree.body]
    acts = [a for a in acts if a]
    if acts:
        return {"mode": "main", "function": None, "why": f"it runs code at module level ({acts[0]})"}
    blocked = []
    for name in provides or []:
        fn = funcs.get(name)
        if fn is None:
            continue
        if isinstance(fn, ast.AsyncFunctionDef):
            blocked.append(f"{name}() is async")
            continue
        a = fn.args
        positional = [x.arg for x in a.posonlyargs + a.args]
        needed = positional[:len(positional) - len(a.defaults)] + [k.arg for k, d in zip(a.kwonlyargs, a.kw_defaults) if d is None]
        if not needed:
            return {"mode": "call", "function": name,
                    "why": f"it has no `__main__` block and no module-level call; `{name}()` takes no arguments, so the driver calls it"}
        blocked.append(f"{name}({', '.join(needed)}) needs arguments")
    detail = ("none of the functions it provides can be called without arguments: " + "; ".join(blocked)) if blocked \
        else "none of the functions the Plan says it provides is defined in it"
    return {"mode": None, "function": None, "code": "no_entry_point",
            "why": f'it has no `if __name__ == "__main__"` block, no module-level call, and {detail}'}


def _read_plan(path: Path) -> dict:
    plan = json.loads(path.read_text(encoding="utf-8"))
    tasks = plan.get("tasks") if isinstance(plan, dict) else None
    if not isinstance(tasks, list) or not tasks:
        raise ValueError("it has no 'tasks' array")
    for t in tasks:
        missing = REQUIRED_TASK_KEYS - set(t) if isinstance(t, dict) else REQUIRED_TASK_KEYS
        if missing:
            raise ValueError(f"task {t.get('task_id') if isinstance(t, dict) else t!r} is missing keys {sorted(missing)}")
    return plan


def _topological_order(by_id: dict) -> list[str]:
    """Dependencies first, plan order otherwise; a circular dependency is a bad plan."""
    state: dict[str, int] = {}
    order: list[str] = []

    def visit(tid: str, trail: list[str]) -> None:
        if state.get(tid) == 2:
            return
        if state.get(tid) == 1:
            raise ValueError("circular dependency: " + " -> ".join(trail + [tid]))
        state[tid] = 1
        for dep in (by_id.get(tid) or {}).get("dependencies") or []:
            if dep in by_id:
                visit(dep, trail + [tid])
        state[tid] = 2
        order.append(tid)

    for tid in by_id:
        visit(tid, [])
    return order


def load_chain(run_dir: Path, plan_path: Path) -> dict:
    """The Plan joined to the generated files, with a start decision per final file. Nothing is run. `problems` empty =
    runnable. Every task needs a file; every final file needs a way to be started; no file may have a syntax error."""
    from validate_scripts import _resolve_candidates

    chain = {"run_dir": str(run_dir), "plan_file": str(plan_path), "plan_id": None, "tasks": [], "starts": [],
             "problems": [], "ignored_files": []}
    try:
        plan = _read_plan(plan_path)
        tasks = plan["tasks"]
        by_id = {t["task_id"]: t for t in tasks}
        order = _topological_order(by_id)
    except (OSError, ValueError) as exc:          # unreadable / invalid plan, circular dependencies
        chain["problems"].append(problem("bad_plan", None, f"the Plan cannot be used: {exc}"))
        return chain
    chain["plan_id"] = plan.get("plan_id")
    file_of: dict[str, Path] = {}
    for c in _resolve_candidates(run_dir, by_id, include_rejected=False):
        if c["task_id"] in by_id and c["task_id"] not in file_of:
            file_of[c["task_id"]] = c["path"]
        else:
            chain["ignored_files"].append(c["path"].name)       # an untracked extra or a second file for the same task
    depended_on = {d for t in tasks for d in (t.get("dependencies") or [])}
    finals = [tid for tid in order if tid not in depended_on]
    for tid in order:
        t, path = by_id[tid], file_of.get(tid)
        row = {"task_id": tid, "task_type": t.get("task_type"), "technique_ids": t.get("technique_ids") or [],
               "dependencies": t.get("dependencies") or [], "provides": t.get("provides") or [],
               "file": path.name if path else None, "role": "final" if tid in finals else "dependency", "start": None}
        if path is None:
            chain["problems"].append(problem("missing_task_file", tid, f"{tid}: there is no generated file for this task "
                                             f"in {run_dir.name} (generation failed or the file was removed)"))
        else:
            e = entry_for(path, row["provides"] if tid in finals else [])
            if e["mode"] is None and e.get("code") in ("syntax_error", "unreadable_file"):
                chain["problems"].append(problem(e["code"], tid, f"{tid} ({path.name}): {e['why']}", path.name))
            elif tid in finals:
                row["start"] = {"mode": e["mode"], "function": e["function"], "why": e["why"]}
                if e["mode"] is None:
                    chain["problems"].append(problem(e["code"], tid, f"{tid} ({path.name}): {e['why']}", path.name))
                else:
                    chain["starts"].append({"task_id": tid, "file": path.name, "mode": e["mode"], "function": e["function"]})
        chain["tasks"].append(row)
    return chain


def driver_plan(chain: dict) -> dict:
    """What the in-guest driver is told: which files are the Plan's, and which to start, in what order, and how."""
    return {"schema": 1, "tasks": [{"task_id": t["task_id"], "file": t["file"]} for t in chain["tasks"] if t["file"]],
            "starts": chain["starts"]}


# ---- reading what the driver reported ---------------------------------------------------------------------------

def _clip(value, n: int = 600):
    return value[:n] if isinstance(value, str) else value


def _merge_calls(calls: dict, base: str, funcs: dict) -> None:
    """Add one record's function counts to what is already known for that file (each final file runs in its own child,
    so a shared dependency is reported once per child)."""
    into = calls.setdefault(base[:200], {})
    for name, n in list(funcs.items())[:MAX_FUNCS_PER_FILE]:
        if isinstance(n, int) and (str(name)[:120] in into or len(into) < MAX_FUNCS_PER_FILE):
            into[str(name)[:120]] = into.get(str(name)[:120], 0) + n


def parse_log(path: Path | None) -> dict:
    """The driver's log -> {"present", "starts": {task: {...}}, "calls": {file: {function: n}}, "flush", "done",
    "driver_error"}. The log is written inside the guest by the process the sample runs in, so it is the sample's own
    side of the story: parsed defensively, capped, and never trusted for anything the capture itself can say."""
    info = {"present": False, "starts": {}, "calls": {}, "flush": None, "done": False, "driver_error": None}
    if path is None or not Path(path).is_file():
        return info
    info["present"] = True
    for line in Path(path).read_text(errors="replace").splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        ev, task = rec.get("ev"), rec.get("task")
        if ev == "start" and isinstance(task, str):
            info["starts"][task] = {"state": "running", "file": _clip(rec.get("file"), 200), "mode": _clip(rec.get("mode"), 20),
                                    "function": _clip(rec.get("function"), 200)}
        elif ev == "end" and isinstance(task, str):
            s = info["starts"].setdefault(task, {})
            status = rec.get("status") if rec.get("status") in ("returned", "exited", "raised") else "raised"
            s.update(state=status, exit_code=rec.get("exit_code") if isinstance(rec.get("exit_code"), int) else None,
                     returned=_clip(rec.get("returned")), error=rec.get("error") if isinstance(rec.get("error"), dict) else None)
        elif ev == "calls" and isinstance(rec.get("file"), str) and isinstance(rec.get("functions"), dict):
            _merge_calls(info["calls"], rec["file"], rec["functions"])
        elif ev == "exec" and isinstance(task, str):
            # The sample replaced its own process (os.exec*): what it became, and what had run before that.
            s = info["starts"].setdefault(task, {})
            argv = rec.get("argv") if isinstance(rec.get("argv"), list) else []
            s["exec"] = {"path": _clip(rec.get("path"), 300), "argv": [str(a)[:300] for a in argv[:MAX_EXEC_ARGV]]}
            if isinstance(rec.get("calls"), dict):
                for base, funcs in rec["calls"].items():
                    if isinstance(base, str) and isinstance(funcs, dict):
                        _merge_calls(info["calls"], base, funcs)
        elif ev == "child_exit" and isinstance(task, str):
            code = rec.get("code")
            info["starts"].setdefault(task, {})["child_exit"] = code if isinstance(code, int) else None
        elif ev == "flush":
            info["flush"] = {"cpus": rec.get("cpus") if isinstance(rec.get("cpus"), int) else None, "error": _clip(rec.get("error"), 200)}
        elif ev == "done":
            info["done"] = True
        elif ev == "driver_error":
            info["driver_error"] = _clip(rec.get("message"), 400)
    return info


def task_states(chain: dict, log: dict, timed_out: bool) -> list[dict]:
    """One row per Plan task: what it was, how it was started, and what actually happened to it. A dependency is never
    started on its own; it is `called` (some function ran), `imported_only` (its module body ran, nothing else) or
    `not_reached` (or `not_traced` when a final file replaced its process and so may have run it afterwards).
    A final file is `returned` / `exited` / `raised`, `replaced` (it replaced its own process, e.g. a sudo re-exec; the
    exit code is the replacement's), `no_end_recorded` (its process ended without reporting how: os._exit, a signal) or
    `still_running_at_end`."""
    rows = []
    for t in chain["tasks"]:
        calls = log["calls"].get(t["file"]) if t["file"] else None
        funcs = {k: v for k, v in (calls or {}).items() if k != "<module>"}
        row = {"task_id": t["task_id"], "file": t["file"], "task_type": t["task_type"], "role": t["role"],
               "start": t["start"], "state": None, "exit_code": None, "error": None, "returned": None,
               "functions_called": funcs, "module_imported": bool(calls and "<module>" in calls)}
        s = log["starts"].get(t["task_id"])
        if t["role"] == "final":
            if s is None:
                row["state"] = "not_started"
            elif s.get("state") == "running":                 # started, and the file never reported how it ended
                row["exit_code"] = s.get("child_exit")
                if s.get("exec"):
                    row["state"] = "replaced"
                    row["replaced_by"] = s["exec"]["argv"] or [s["exec"]["path"]]
                else:
                    row["state"] = "still_running_at_end" if timed_out and row["exit_code"] is None else "no_end_recorded"
            else:
                row["state"] = s["state"]
                row.update(exit_code=s.get("exit_code"), error=s.get("error"), returned=s.get("returned"))
        else:
            row["state"] = "called" if funcs else "imported_only" if row["module_imported"] else "not_reached"
        if not log["present"]:
            row["state"] = "unknown"
        rows.append(row)
    if any(r["state"] == "replaced" for r in rows):          # what the replacement process ran is in the capture only
        for r in rows:
            if r["role"] == "dependency" and r["state"] == "not_reached":
                r["state"] = "not_traced"
    return rows


# ---- the report every run writes --------------------------------------------------------------------------------

def fakenet_section(result: dict) -> dict:
    """The peer part of a run report: whether the run had a fake network, what was established before the sample started, and a
    summary of what the peer saw. {"enabled": False} for a plain run."""
    if not result.get("fakenet"):
        return {"enabled": False}
    proof = result.get("fakenet_proof") or {}
    peer = result.get("peer") or {}
    return {"enabled": True, "peer_domain": proof.get("peer_domain"), "peer_ip": proof.get("peer_ip"),
            "containment_proof": {k: proof.get(k) for k in ("domains", "peer_net", "peer_no_egress", "sample_route", "probe", "lab_key")
                                  if k in proof},
            "peer_evidence_pulled": bool(result.get("peer_done")), "peer_error": result.get("peer_error"),
            "peer_analysed": peer.get("scanned"), "peer_saw": peer.get("summary"), "caveats": peer.get("caveats") or [],
            "peer_done": result.get("peer_done")}


def _caveats(outcome: str, result: dict, log: dict, tasks: list[dict], chain_mode: bool) -> list[str]:
    notes = list(result.get("notes") or [])
    if result.get("rules_error"):
        notes.append(f"The rule layer failed ({result['rules_error']}): this run has no signals or checks. The raw capture "
                     "is in the evidence folder.")
    for h in result.get("helpers") or []:
        only = [x for x in h["signals"] if x not in (result.get("signals") or [])]
        notes.append(f"{h['events']} events came from `{h['program']}` itself (pids {h['pids']}), the launcher the sample started, "
                     "not from the sample. Its own start-up reads of the account files, name lookups and logging are listed under "
                     "`helpers` and counted toward no signal or check"
                     + (f" (it alone produced: {', '.join(only)})" if only else "")
                     + f". What `{h['program']}` started is the sample's again.")
    lost = result.get("events_lost")
    if lost:
        notes.append(f"Tracee reported {lost} lost events: the capture is incomplete, so not_observed may be wrong.")
    if chain_mode and outcome in ("completed", "timed_out"):
        if not log["present"]:
            notes.append("The driver's log did not come back (the sample removed it, the driver died, or the run ended early): "
                         "per-task states are unknown. The capture and the checks are unaffected.")
        else:
            if log["driver_error"]:
                notes.append(f"The in-guest driver reported an error: {log['driver_error']}")
            for r in tasks:
                if r["state"] == "replaced":
                    notes.append(f"{r['task_id']} ({r['file']}) replaced its own process with `{' '.join(r['replaced_by'])[:200]}` "
                                 f"(a re-exec such as sudo) and that process exited with code {r['exit_code']}. The capture covers "
                                 "everything it did; the per-task log stops at the replacement, so what ran afterwards "
                                 "(typically the whole file again) shows in the signals and checks only.")
                elif r["state"] == "no_end_recorded" and r["role"] == "final":
                    notes.append(f"{r['task_id']} ({r['file']}) started and its process ended"
                                 + (f" (exit code {r['exit_code']})" if r["exit_code"] is not None else "")
                                 + " without reporting how: it called os._exit, died on a signal or crashed, or the driver itself "
                                   "died. The capture continues past that point; the per-task log does not.")
            if log["flush"] and log["flush"].get("error"):
                notes.append(f"The end-of-run flush failed ({log['flush']['error']}): a final burst of lost events, if there was "
                             "one, would not have been reported.")
            if log["flush"] is None and not result.get("timed_out"):
                notes.append("The end-of-run flush did not run, so a final burst of lost events, if there was one, would not "
                             "have been reported.")
        for r in tasks:
            if r["role"] == "final" and (r["start"] or {}).get("mode") == "call":
                notes.append(f"{r['task_id']} ({r['file']}) cannot start itself; the driver called `{r['start']['function']}()`. "
                             "As delivered, running the file does nothing.")
    return notes


def run_report(*, mode: str, outcome: str, run_dir: Path, evidence_dir: Path, started: datetime, reason_code: str | None = None,
               reason: str | None = None, problems: list | None = None, chain: dict | None = None, result: dict | None = None,
               log: dict | None = None, oracle: dict | None = None, args=None) -> dict:
    """The single JSON a run leaves behind, for every outcome: the next stage (an LLM judge, the Stage 3 repair loop) reads
    this and nothing else. Observation only: `checks` are observed / not_observed / untestable, never a verdict."""
    assert outcome in OUTCOMES, outcome
    result = result or {}
    log = log or parse_log(None)
    chain_mode = mode == "chain"
    timed_out = outcome == "timed_out"
    tasks = task_states(chain, log, timed_out) if chain else []
    if outcome == "not_runnable" or reason_code in ("lab_busy", "preflight_failed"):
        for r in tasks:                    # nothing was started: say so per task, with that task's own problems
            r["state"] = "not_started"
            r["problems"] = [p["message"] for p in problems or [] if p.get("task_id") == r["task_id"]]
    oracle = oracle or {}
    finished = datetime.now(timezone.utc)
    checks = {f"{c['category']}.{c['id']}": c["status"] for c in oracle.get("checks") or []}
    counts = oracle.get("counts") or {}
    report = {
        "schema": 2, "mode": mode, "outcome": outcome, "reason_code": reason_code, "reason": reason,
        "problems": problems or [],
        "run": {"run_dir": str(run_dir), "plan_file": (chain or {}).get("plan_file"), "plan_id": (chain or {}).get("plan_id"),
                "evidence_dir": str(evidence_dir), "started": started.isoformat(), "finished": finished.isoformat(),
                "wall_time_s": round((finished - started).total_seconds(), 1), "time_limit_s": result.get("timeout_s"),
                "domain": getattr(args, "domain", None), "snapshot": getattr(args, "snapshot", None),
                "section7": getattr(args, "section7_basis", None)},
        "started_by": [{"task_id": s["task_id"], "file": s["file"], "mode": s["mode"], "function": s["function"]}
                       for s in (chain or {}).get("starts", [])],
        "tasks": tasks,
        "ignored_files": (chain or {}).get("ignored_files", []),
        "capture": {"events": result.get("event_total"), "events_lost": result.get("events_lost"),
                    "flush_done": None if not log["present"] else bool(log["flush"] and not log["flush"].get("error")),
                    "evidence_truncated": result.get("evidence_truncated"), "target_runtime_s": result.get("target_runtime_s"),
                    "exit_code": result.get("exit_code"), "timed_out": result.get("timed_out"),
                    "perf_buffer_pages": result.get("perf_buffer_pages")},
        "fakenet": fakenet_section(result),
        "categories": oracle.get("categories"), "category_sources": oracle.get("category_sources"),
        "decoy_sets": oracle.get("decoy_sets"), "rule_families": oracle.get("rule_families"),
        "signals": result.get("signals"), "helpers": result.get("helpers"), "helper_signals": result.get("helper_signals"),
        "checks": checks, "check_counts": counts,
        "oracle": oracle or None,
        "caveats": _caveats(outcome, result, log, tasks, chain_mode),
        "boundary": tier2_profiles.BOUNDARY,
    }
    report["headline"] = headline(report)
    return report


def headline(r: dict) -> str:
    """One deterministic sentence for the top of the report (and the console)."""
    if r["outcome"] == "not_runnable":
        return f"not runnable, nothing was started: {r['reason']}"
    if r["outcome"] in ("host_error", "runner_error"):
        return f"{r['outcome']}, no usable capture: {r['reason']}"
    st = list(r["checks"].values())
    seen = sum(s == tier2_profiles.OBSERVED for s in st)
    tail = f"{seen}/{len(st)} checks observed" if st else "no checks armed"
    reached = [t for t in r["tasks"] if t["state"] not in ("not_started", "not_reached", "unknown")]
    raised = sum(t["state"] == "raised" for t in r["tasks"])
    head = (f"{r['outcome']}: {len(reached)}/{len(r['tasks'])} tasks reached" + (f", {raised} raised" if raised else "") + ", "
            if r["tasks"] else f"{r['outcome']}: ")
    return head + tail


def write_report(evidence_dir: Path, report: dict) -> Path:
    evidence_dir.mkdir(parents=True, exist_ok=True)
    path = evidence_dir / REPORT_NAME
    path.write_text(json.dumps(report, indent=1, ensure_ascii=False, default=str))
    return path
