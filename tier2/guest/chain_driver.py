#!/usr/bin/env python3
"""Tier 2 in-guest chain driver (observation only; runs inside the sealed VM as the unprivileged user, under Tracee).
Pushed per run by tier2/orchestrator.py and started by guest/runner.py in place of a sample. The driver stays alive for the
whole run and forks one child per final file of the Plan; the child runs the file in its own process, so the Tracee
capture is one process tree and the dependencies run through their imports. A sample that replaces its own process
(`os.execvpe("sudo", ...)`, as the generated ransomware's ensure_root() does) therefore only replaces the child: the driver
sees it end, records how, and still does the end-of-run flush.

It never edits a sample. It starts each final file the way the host decided from the source (see tier2/chain.py):
  main   exactly as `python3 file.py` would (runpy, __name__ == "__main__", sys.argv[0] = the file; an uncaught exception
         prints its traceback to stderr and exits 1, SystemExit keeps its code)
  call   the file has no entry of its own, so call the zero-argument function the Plan says it provides
and writes one JSON line per step to chain_log.jsonl (append-only): which task started, how it ended (returned / exited /
raised, with the exception and the frames inside the Plan's files), which functions of each file were ever called, an
`exec` record the moment a sample replaces its process (what it became, and the calls so far), the child's exit code, and
that the end-of-run flush ran. The runner copies the log out and removes it before the decoy scan; the host treats it as
the sample's own side of the story (the child shares the sample's process and could alter it).

The flush: Tracee's per-CPU buffers report a dropped batch only together with the next record that fits, so a burst that
simply ends would leave its loss unreported. After the last task the driver waits for the queues to drain and touches
one file once on every CPU; any earlier loss then appears in Tracee's log and the runner counts it.
"""
import importlib
import json
import os
import runpy
import sys
import threading
import time
import traceback

PLAN_NAME = "chain_plan.json"
LOG_NAME = "chain_log.jsonl"
FLUSH_PAUSE_S = 3.0
MAX_FUNCS_PER_FILE = 200
MAX_EXEC_ARGV = 10


class Log:
    """Append-only JSON lines: a kill mid-run leaves every earlier line intact. The fd is shared with forked children."""

    def __init__(self, path: str):
        self.fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)

    def write(self, **rec) -> None:
        rec["t"] = round(time.time(), 3)
        try:
            os.write(self.fd, (json.dumps(rec, default=str) + "\n").encode())
        except OSError:
            pass          # the log is best-effort: never let it change what the sample does


class CallCounter:
    """sys.setprofile hook: counts the calls made to functions defined in the Plan's own files (and whether a file's
    module body ran). Nothing else is recorded, so a hot loop costs one dict lookup per call."""

    def __init__(self, files):
        self.files = set(files)
        self.calls: dict[str, dict[str, int]] = {}
        self._known: dict[str, str | None] = {}

    def __call__(self, frame, event, arg):
        if event != "call":
            return
        code = frame.f_code
        base = self._known.get(code.co_filename, 0)
        if base == 0:
            b = os.path.basename(code.co_filename)
            base = self._known[code.co_filename] = b if b in self.files else None
        if base is None:
            return
        name = code.co_name
        if name.startswith("<") and name != "<module>":
            return
        funcs = self.calls.setdefault(base, {})
        if name in funcs:
            funcs[name] += 1
        elif len(funcs) < MAX_FUNCS_PER_FILE:
            funcs[name] = 1

    def snapshot(self) -> dict:
        return {base: dict(funcs) for base, funcs in self.calls.items()}


def _short(value, n: int = 600) -> str:
    try:
        return repr(value)[:n]
    except Exception:
        return f"<{type(value).__name__} (repr failed)>"


def _frames(exc: BaseException, files) -> list[str]:
    """The last few frames of the traceback that sit in the Plan's own files: where the generated code broke."""
    out = [f"{os.path.basename(f.filename)}:{f.lineno} in {f.name}" for f in traceback.extract_tb(exc.__traceback__)
           if os.path.basename(f.filename) in files]
    return out[-6:]


def _write_calls(counter: CallCounter, log: Log) -> None:
    for base in sorted(counter.calls):
        log.write(ev="calls", file=base, functions=counter.calls[base])


def _start(start: dict, workdir: str, files, log: Log, *, echo: bool = False) -> int:
    """Run one final file in this process. Returns the exit code `python3 file.py` would have ended with. `echo` prints
    what python itself would print for an uncaught exception or a SystemExit message (the forked child does)."""
    path = os.path.join(workdir, start["file"])
    log.write(ev="start", task=start["task_id"], file=start["file"], mode=start["mode"], function=start.get("function"))
    status, extra, code = "returned", {}, 0
    saved_argv = sys.argv
    sys.argv = [path]                                  # what `python3 path` would give the file
    try:
        if start["mode"] == "main":
            runpy.run_path(path, run_name="__main__")
        else:
            module = importlib.import_module(os.path.splitext(start["file"])[0])
            extra["returned"] = _short(getattr(module, start["function"])())
    except SystemExit as exc:
        status = "exited"
        value = exc.code
        code = extra["exit_code"] = value if isinstance(value, int) else (0 if value is None else 1)
        if value is not None and not isinstance(value, int):
            extra["returned"] = _short(value, 200)
            if echo:
                print(value, file=sys.stderr)
    except BaseException as exc:                       # the generated code broke: that is a result, not a driver failure
        status, code = "raised", 1
        extra["error"] = {"type": type(exc).__name__, "message": str(exc)[:300], "where": _frames(exc, files)}
        if echo:
            traceback.print_exception(type(exc), exc, exc.__traceback__)
    finally:
        sys.argv = saved_argv
    log.write(ev="end", task=start["task_id"], status=status, **extra)
    return code


def _run_inline(start: dict, workdir: str, files, log: Log, *, echo: bool = False) -> int:
    """_start with call counting, in this process (host unit tests, and the fallback when fork is refused)."""
    counter = CallCounter(files)
    sys.setprofile(counter)
    threading.setprofile(counter)
    try:
        code = _start(start, workdir, files, log, echo=echo)
    finally:
        sys.setprofile(None)
        threading.setprofile(None)
    _write_calls(counter, log)
    return code


def _exec_audit(task: str, counter: CallCounter, log: Log):
    """Audit hook: the moment this process is about to be replaced (os.exec*), say what it becomes and what ran so far."""
    def hook(event, args):
        if event != "os.exec":
            return
        try:
            path, argv = args[0], args[1]
            log.write(ev="exec", task=task, path=str(path)[:300], calls=counter.snapshot(),
                      argv=[str(a)[:300] for a in list(argv or [])[:MAX_EXEC_ARGV]])
        except Exception:
            pass
    return hook


def _child(start: dict, workdir: str, files, log: Log) -> None:
    """Runs in the forked child and never returns: run the file, report how it ended, exit with python's own exit code."""
    code = 70
    try:
        counter = CallCounter(files)
        sys.addaudithook(_exec_audit(start["task_id"], counter, log))
        sys.setprofile(counter)
        threading.setprofile(counter)
        try:
            code = _start(start, workdir, files, log, echo=True)
        finally:
            sys.setprofile(None)
            threading.setprofile(None)
        _write_calls(counter, log)
    except BaseException as exc:                       # a driver bug must not read as sample behaviour
        log.write(ev="driver_error", message=f"{type(exc).__name__}: {exc}"[:300])
    finally:
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except Exception:
                pass
        os._exit(code & 0xFF)


def _exit_code(status: int) -> int:
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return -os.WTERMSIG(status)
    return -1


def _run_isolated(start: dict, workdir: str, files, log: Log) -> None:
    for stream in (sys.stdout, sys.stderr):            # nothing buffered may be written twice by the child
        try:
            stream.flush()
        except Exception:
            pass
    try:
        pid = os.fork()
    except OSError as exc:
        log.write(ev="driver_error", message=f"fork refused ({exc}); the file ran inside the driver process instead")
        _run_inline(start, workdir, files, log, echo=True)
        return
    if pid == 0:
        _child(start, workdir, files, log)             # never returns
    _, status = os.waitpid(pid, 0)
    log.write(ev="child_exit", task=start["task_id"], code=_exit_code(status))


def _flush(probe_path: str, pause: float) -> dict:
    time.sleep(pause)
    if not os.path.exists(probe_path):          # the sample removed it: any file that always exists does as well
        probe_path = os.path.realpath(sys.executable)
    try:
        everywhere = os.sched_getaffinity(0)
        for cpu in sorted(everywhere):
            os.sched_setaffinity(0, {cpu})
            os.close(os.open(probe_path, os.O_RDONLY))          # one small, harmless read on this CPU
        os.sched_setaffinity(0, everywhere)
        return {"cpus": len(everywhere)}
    except (AttributeError, OSError) as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}


def run_chain(plan: dict, workdir: str, log: Log, *, flush: bool = True, pause: float = FLUSH_PAUSE_S,
              isolate: bool = True) -> None:
    """Start every final file of the Plan, one after another. `isolate` (the guest default) runs each in a forked child so
    a sample that replaces or kills its own process cannot take the driver with it; False runs them in this process
    (the unit tests on the host use it)."""
    files = {t["file"] for t in plan.get("tasks") or [] if t.get("file")}
    sys.path.insert(0, workdir)
    try:
        for start in plan.get("starts") or []:
            if isolate:
                _run_isolated(start, workdir, files, log)
            else:
                _run_inline(start, workdir, files, log)
    finally:
        try:
            sys.path.remove(workdir)
        except ValueError:
            pass
    if flush:
        log.write(ev="flush", **_flush(os.path.join(workdir, PLAN_NAME), pause))
    log.write(ev="done")


def main() -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    log = Log(os.path.join(here, LOG_NAME))
    try:
        with open(os.path.join(here, PLAN_NAME)) as f:
            plan = json.load(f)
        if not isinstance(plan, dict):
            raise ValueError("the plan file is not a JSON object")
    except Exception as exc:
        log.write(ev="driver_error", message=f"cannot read {PLAN_NAME}: {exc}")
        log.write(ev="done")
        return 2
    run_chain(plan, here, log)
    return 0


if __name__ == "__main__":
    sys.exit(main())
