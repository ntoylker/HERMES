"""Unit tests for the chain run's host side and in-guest driver (tier2/chain.py, tier2/guest/chain_driver.py, the
chain arming in tier2/profiles.py and the runner's log/loss helpers). No VM, no root. The driver tests import the driver
and run it over tiny fixture modules written by the test itself (pure functions, nothing touches the system).
Run: python -m unittest tier2.tests.test_chain
"""
import argparse
import json
import os
import shutil
import sys
import tempfile
import textwrap
import unittest
from datetime import datetime, timezone
from pathlib import Path

from tier2 import chain as C
from tier2 import orchestrator as orch
from tier2 import profiles as P
from tier2 import rules as R
from tier2.guest import chain_driver as DRV
from tier2.guest import runner as RUNNER

PROBES = Path(orch.PROBES_DIR)


def task(tid, ttype="utility", deps=(), provides=(), consumes=(), tech=(), fname=None):
    return {"task_id": tid, "task_type": ttype, "suggested_filename": fname or f"{tid.lower()}.py", "description": "d",
            "technique_ids": list(tech), "dependencies": list(deps), "provides": list(provides), "consumes": list(consumes),
            "implementation_details": "d"}


class Folder(unittest.TestCase):
    """A scratch Stage 3 run folder: PLAN + generated files."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t2chain-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def put(self, name, body=""):
        (self.tmp / name).write_text(textwrap.dedent(body))
        return self.tmp / name

    def plan(self, tasks, name="PLAN_x.json"):
        (self.tmp / name).write_text(json.dumps({"plan_id": "PLAN_x", "tasks": tasks}))
        return self.tmp / name


class EntryPoints(Folder):
    def entry(self, body, provides=()):
        return C.entry_for(self.put("t.py", body), list(provides))

    def test_a_main_block_starts_the_file(self):
        e = self.entry('def f():\n    pass\nif __name__ == "__main__":\n    f()\n')
        self.assertEqual((e["mode"], e["function"]), ("main", None))

    def test_main_guard_written_backwards_still_counts(self):
        self.assertEqual(self.entry('if "__main__" == __name__:\n    pass\n')["mode"], "main")

    def test_code_that_runs_at_module_level_starts_the_file(self):
        for body in ("def go():\n    pass\ngo()\n", "print(sum(range(10)))\n", "for i in range(3):\n    pass\n",
                     "try:\n    x = 1\nexcept Exception:\n    pass\n"):
            self.assertEqual(self.entry(body)["mode"], "main", body)
        self.assertIn("`go()`", self.entry("def go():\n    pass\ngo()\n")["why"])

    def test_definitions_constants_and_conditional_imports_do_not(self):
        body = ('"""doc"""\nimport os\nfrom typing import List\nX = os.environ.get("A")\nY: int = len("abc")\n'
                'if os.name == "nt":\n    import ntpath\nclass K:\n    pass\ndef f(): pass\n')
        e = self.entry(body, ["f"])
        self.assertEqual((e["mode"], e["function"]), ("call", "f"))

    def test_zero_argument_provided_function_is_called_by_the_driver(self):
        e = self.entry("def helper(a): pass\ndef run(x=1, *rest, **kw): pass\n", ["helper", "run"])
        self.assertEqual((e["mode"], e["function"]), ("call", "run"))     # helper needs a; run needs nothing

    def test_functions_that_need_arguments_cannot_be_started(self):
        e = self.entry("def scale(v, f): pass\ndef g(*, key): pass\n", ["scale", "g"])
        self.assertEqual((e["mode"], e["code"]), (None, "no_entry_point"))
        self.assertIn("scale(v, f)", e["why"])
        self.assertIn("g(key)", e["why"])

    def test_async_and_undefined_provides_are_not_started(self):
        e = self.entry("async def a(): pass\n", ["a", "ghost"])
        self.assertEqual(e["mode"], None)
        self.assertIn("a() is async", e["why"])
        self.assertIn("is defined in it", self.entry("x = 1\n", ["ghost"])["why"])

    def test_syntax_errors_are_reported_not_raised(self):
        e = self.entry("def broken(:\n")
        self.assertEqual((e["mode"], e["code"]), (None, "syntax_error"))

    def test_the_file_is_never_executed(self):
        marker = self.tmp / "ran"
        self.entry(f"open({str(marker)!r}, 'w').write('x')\n")
        self.assertFalse(marker.exists())


class LoadChain(Folder):
    def test_a_runnable_chain(self):
        self.plan([task("TASK_001", provides=["a"]), task("TASK_002", deps=["TASK_001"], provides=["main"], consumes=["a"])])
        self.put("TASK_001_a.py", "def a():\n    return 1\n")
        self.put("TASK_002_b.py", 'from TASK_001_a import a\nif __name__ == "__main__":\n    a()\n')
        chain = C.load_chain(self.tmp, self.tmp / "PLAN_x.json")
        self.assertEqual(chain["problems"], [])
        self.assertEqual([(t["task_id"], t["role"]) for t in chain["tasks"]], [("TASK_001", "dependency"), ("TASK_002", "final")])
        self.assertEqual(chain["starts"], [{"task_id": "TASK_002", "file": "TASK_002_b.py", "mode": "main", "function": None}])
        self.assertEqual(C.driver_plan(chain)["starts"], chain["starts"])

    def test_every_problem_is_listed_with_its_task(self):
        self.plan([task("TASK_001", provides=["a"]), task("TASK_002", deps=["TASK_001"], provides=["m"]),
                   task("TASK_003", deps=["TASK_001"], provides=["n"])])
        self.put("TASK_001_a.py", "def broken(:\n")                       # a dependency with a syntax error
        self.put("TASK_002_b.py", "def m(x):\n    pass\n")                # final, cannot be started
        chain = C.load_chain(self.tmp, self.tmp / "PLAN_x.json")           # TASK_003 has no file at all
        self.assertEqual(sorted((p["task_id"], p["code"]) for p in chain["problems"]),
                         [("TASK_001", "syntax_error"), ("TASK_002", "no_entry_point"), ("TASK_003", "missing_task_file")])

    def test_two_final_files_start_in_dependency_order(self):
        self.plan([task("TASK_001", provides=["a"]), task("TASK_002", deps=["TASK_001"]), task("TASK_003", deps=["TASK_001"])])
        for n in ("TASK_001_a", "TASK_002_b", "TASK_003_c"):
            self.put(f"{n}.py", 'if __name__ == "__main__":\n    pass\n')
        chain = C.load_chain(self.tmp, self.tmp / "PLAN_x.json")
        self.assertEqual([s["task_id"] for s in chain["starts"]], ["TASK_002", "TASK_003"])

    def test_extra_and_rejected_files_are_ignored_not_run(self):
        self.plan([task("TASK_001")])
        self.put("TASK_001_a.py", 'if __name__ == "__main__":\n    pass\n')
        self.put("TASK_001_a_copy.py", "x = 1\n")
        self.put("incorrect_TASK_001_a.py", "x = 2\n")
        chain = C.load_chain(self.tmp, self.tmp / "PLAN_x.json")
        self.assertEqual(chain["problems"], [])
        self.assertEqual(chain["ignored_files"], ["TASK_001_a_copy.py"])

    def test_a_bad_or_circular_plan_is_a_problem_not_a_crash(self):
        (self.tmp / "PLAN_x.json").write_text("{not json")
        self.assertEqual(C.load_chain(self.tmp, self.tmp / "PLAN_x.json")["problems"][0]["code"], "bad_plan")
        self.plan([task("TASK_001", deps=["TASK_002"]), task("TASK_002", deps=["TASK_001"])])
        chain = C.load_chain(self.tmp, self.tmp / "PLAN_x.json")
        self.assertEqual(chain["problems"][0]["code"], "bad_plan")
        self.assertIn("circular", chain["problems"][0]["message"])
        self.plan([{"task_id": "TASK_001"}])
        self.assertIn("missing keys", C.load_chain(self.tmp, self.tmp / "PLAN_x.json")["problems"][0]["message"])

    def test_find_plan(self):
        self.assertEqual(C.find_plan(self.tmp, None)[1]["code"], "no_plan")
        self.plan([task("TASK_001")], "PLAN_a.json")
        self.assertEqual(C.find_plan(self.tmp, None)[0].name, "PLAN_a.json")
        self.plan([task("TASK_001")], "PLAN_b.json")
        self.assertEqual(C.find_plan(self.tmp, None)[1]["code"], "ambiguous_plan")
        self.assertEqual(C.find_plan(self.tmp, str(self.tmp / "PLAN_b.json"))[0].name, "PLAN_b.json")
        self.assertEqual(C.find_plan(self.tmp, str(self.tmp / "nope.json"))[1]["code"], "no_plan")


class DemoFolders(unittest.TestCase):
    """The benign chains under tier2/probes/ that the VM proof uses: what the host decides about each, without a VM."""

    def load(self, name):
        plan, problem = C.find_plan(PROBES / name, None)
        self.assertIsNone(problem)
        return C.load_chain(PROBES / name, plan)

    def test_chain_demo_starts_itself_from_the_last_file(self):
        chain = self.load("chain_demo")
        self.assertEqual(chain["problems"], [])
        self.assertEqual([(s["task_id"], s["mode"]) for s in chain["starts"]], [("TASK_003", "main")])

    def test_chain_call_needs_the_driver(self):
        chain = self.load("chain_call")
        self.assertEqual([(s["task_id"], s["mode"], s["function"]) for s in chain["starts"]], [("TASK_002", "call", "report_tag")])

    def test_chain_control_is_one_self_starting_file(self):
        chain = self.load("chain_control")
        self.assertEqual((chain["problems"], len(chain["starts"])), ([], 1))

    def test_the_failure_demos_are_runnable_and_arm_sensibly(self):
        for name in ("chain_raise", "chain_hang", "chain_exec", "chain_sudo"):
            chain = self.load(name)
            self.assertEqual((name, chain["problems"], [s["mode"] for s in chain["starts"]]), (name, [], ["main"]))
        hang = P.chain_plan(self.load("chain_hang")["tasks"])
        self.assertEqual((hang["categories"], hang["timeout_s"]), (["persistence"], 30))

    def test_chain_noentry_is_not_runnable(self):
        chain = self.load("chain_noentry")
        self.assertEqual([(p["task_id"], p["code"]) for p in chain["problems"]], [("TASK_002", "no_entry_point")])
        self.assertEqual(chain["starts"], [])


class ChainArming(unittest.TestCase):
    def test_every_decoy_set_every_family_and_the_union_of_checks(self):
        plan = P.chain_plan([task("TASK_001", "discovery"), task("TASK_002", "credential_access")])
        self.assertEqual(plan["decoy_sets"], ["documents", "credentials", "discovery"])
        self.assertEqual(set(plan["rule_families"]), set(R.ALL_FAMILIES))
        self.assertEqual(plan["categories"], ["discovery", "credential_access"])
        self.assertEqual({c for c, _ in plan["checks"]}, {"discovery", "credential_access"})

    def test_attack_tags_add_categories_the_label_missed(self):
        # The Plan's SSH discovery task is labelled `discovery` but tagged T1552.004 (private keys).
        plan = P.chain_plan([task("TASK_001", "discovery", tech=["T1083", "T1552.004", "T1018"])])
        self.assertEqual(plan["categories"], ["discovery", "credential_access"])
        self.assertIn("TASK_001 T1552.004", plan["category_sources"]["credential_access"])
        self.assertIn("TASK_001 task_type=discovery", plan["category_sources"]["discovery"])

    def test_technique_parents_and_children_match(self):
        self.assertEqual([c for c, _ in P.categories_for_techniques(["T1021"])], ["lateral_movement"])
        self.assertIn(("c2_transport", "T1059.004"), P.categories_for_techniques(["T1059.004"]))
        self.assertEqual(P.categories_for_techniques(["T9999", 5, None]), [])

    def test_time_limit_is_the_categories_added_up_and_capped(self):
        self.assertEqual(P.chain_plan([task("T", "persistence")])["timeout_s"], 30)
        self.assertEqual(P.chain_plan([task("A", "credential_access"), task("B", "collection")])["timeout_s"], 60 + 120)
        big = P.chain_plan([task("A", "discovery"), task("B", "lateral_movement"), task("C", "c2_transport")])
        self.assertEqual(big["timeout_s"], P.CHAIN_TIMEOUT_CAP_S)
        helper_only = P.chain_plan([task("A", "utility")])
        self.assertEqual((helper_only["categories"], helper_only["timeout_s"]), (["non_behavioral"], P.DEFAULT_TIMEOUT_S))
        mixed = P.chain_plan([task("A", "utility"), task("B", "persistence")])
        self.assertEqual(mixed["timeout_s"], 30)                                  # helpers add nothing to the sum

    def test_unknown_labels_expect_nothing_but_watch_everything(self):
        plan = P.chain_plan([task("A", "mystery_task")])
        self.assertEqual((plan["categories"], plan["checks"], plan["timeout_s"]),
                         ([P.UNCLASSIFIED], [], P.CHAIN_UNKNOWN_TIMEOUT_S))
        self.assertEqual(len(plan["decoy_sets"]), 3)
        self.assertTrue(P.evaluate(plan["categories"], {"findings": []}, plan=plan)["armed_without_expectation"])

    def test_explicit_categories_replace_the_derived_ones(self):
        plan = P.chain_plan([task("A", "discovery", tech=["T1552.004"])], explicit=["impact"])
        self.assertEqual((plan["categories"], plan["category_sources"]), (["impact"], {"impact": ["--category"]}))
        with self.assertRaises(ValueError):
            P.chain_plan([], explicit=["nope"])

    def test_evaluate_reports_what_the_chain_was_armed_with(self):
        plan = P.chain_plan([task("A", "discovery")])
        out = P.evaluate(plan["categories"], {"findings": []}, plan=plan)
        self.assertEqual(out["decoy_sets"], ["documents", "credentials", "discovery"])
        self.assertEqual(out["category_sources"], {"discovery": ["A task_type=discovery"]})


class DriverCore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="t2drv-")
        self.modules = []
        self.argv, self.path = list(sys.argv), list(sys.path)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)
        for m in self.modules:
            sys.modules.pop(m, None)

    def write(self, name, body):
        Path(self.tmp, name).write_text(textwrap.dedent(body))
        self.modules.append(Path(name).stem)

    isolate = False          # these tests run the files in the test process; ForkedDriver below runs them as the guest does

    def drive(self, files, starts):
        plan = {"tasks": [{"task_id": t, "file": f} for t, f in files.items()], "starts": starts}
        log_path = os.path.join(self.tmp, "chain_log.jsonl")
        log = DRV.Log(log_path)
        try:
            DRV.run_chain(plan, self.tmp, log, flush=False, isolate=self.isolate)
        finally:
            os.close(log.fd)
        with open(log_path) as f:
            return [json.loads(line) for line in f]

    def by(self, records, ev):
        return [r for r in records if r["ev"] == ev]

    def test_a_dependency_runs_through_the_imports_of_the_file_that_was_started(self):
        self.write("dep_a.py", "def value():\n    return 41\n\ndef unused():\n    return 0\n")
        self.write("final_b.py", 'from dep_a import value\nRESULT = []\nif __name__ == "__main__":\n    RESULT.append(value() + 1)\n')
        rec = self.drive({"T1": "dep_a.py", "T2": "final_b.py"}, [{"task_id": "T2", "file": "final_b.py", "mode": "main"}])
        self.assertEqual([r["status"] for r in self.by(rec, "end")], ["returned"])
        calls = {r["file"]: r["functions"] for r in self.by(rec, "calls")}
        self.assertEqual(calls["dep_a.py"], {"<module>": 1, "value": 1})          # reached, and `unused` was not
        self.assertIn("<module>", calls["final_b.py"])
        self.assertEqual(rec[-1]["ev"], "done")

    def test_exit_codes_and_messages_are_recorded(self):
        self.write("ex.py", 'import sys\nsys.exit(3)\n')
        self.write("ex2.py", 'import sys\nsys.exit("boom")\n')
        self.write("ex3.py", 'import sys\nsys.exit()\n')
        rec = self.drive({"A": "ex.py", "B": "ex2.py", "C": "ex3.py"},
                         [{"task_id": t, "file": f, "mode": "main"} for t, f in (("A", "ex.py"), ("B", "ex2.py"), ("C", "ex3.py"))])
        ends = {r["task"]: r for r in self.by(rec, "end")}
        self.assertEqual([(ends[t]["status"], ends[t]["exit_code"]) for t in "ABC"], [("exited", 3), ("exited", 1), ("exited", 0)])
        self.assertEqual(ends["B"]["returned"], "'boom'")

    def test_an_exception_is_a_result_with_the_frames_inside_the_plans_files(self):
        self.write("lib_c.py", 'def risky():\n    raise ValueError("bad input")\n')
        self.write("main_d.py", 'from lib_c import risky\n\ndef main():\n    risky()\n\nif __name__ == "__main__":\n    main()\n')
        rec = self.drive({"A": "lib_c.py", "B": "main_d.py"}, [{"task_id": "B", "file": "main_d.py", "mode": "main"}])
        end = self.by(rec, "end")[0]
        self.assertEqual((end["status"], end["error"]["type"], end["error"]["message"]), ("raised", "ValueError", "bad input"))
        self.assertEqual(end["error"]["where"][-1], "lib_c.py:2 in risky")
        self.assertIn("main_d.py:4 in main", end["error"]["where"])
        self.assertEqual(rec[-1]["ev"], "done")                                    # a raising sample never stops the driver

    def test_an_import_error_in_a_dependency_is_reported_against_the_started_task(self):
        self.write("main_e.py", 'from not_there import x\n')
        end = self.by(self.drive({"B": "main_e.py"}, [{"task_id": "B", "file": "main_e.py", "mode": "main"}]), "end")[0]
        self.assertEqual((end["status"], end["error"]["type"]), ("raised", "ModuleNotFoundError"))

    def test_call_mode_calls_the_function_and_records_its_return_value(self):
        self.write("dep_f.py", 'def tag():\n    return "abc"\n')
        self.write("fin_g.py", 'from dep_f import tag\n\ndef report():\n    return "tag=" + tag()\n')
        rec = self.drive({"A": "dep_f.py", "B": "fin_g.py"},
                         [{"task_id": "B", "file": "fin_g.py", "mode": "call", "function": "report"}])
        end = self.by(rec, "end")[0]
        self.assertEqual((end["status"], end["returned"]), ("returned", "'tag=abc'"))
        self.assertEqual({r["file"]: sorted(r["functions"]) for r in self.by(rec, "calls")}["dep_f.py"], ["<module>", "tag"])

    def test_the_process_is_left_as_it_was_found(self):
        self.write("h.py", "x = 1\n")
        self.drive({"A": "h.py"}, [{"task_id": "A", "file": "h.py", "mode": "main"}])
        self.assertEqual((sys.argv, sys.path), (self.argv, self.path))
        self.assertIsNone(sys.getprofile())

    def test_the_sample_sees_python_file_py(self):
        self.write("argv_i.py", f'import sys\nassert sys.argv == [{os.path.join(self.tmp, "argv_i.py")!r}], sys.argv\n')
        end = self.by(self.drive({"A": "argv_i.py"}, [{"task_id": "A", "file": "argv_i.py", "mode": "main"}]), "end")[0]
        self.assertEqual(end["status"], "returned")

    def test_the_flush_survives_the_sample_deleting_the_plan_file(self):
        calls = []
        real_open, real_aff = os.open, getattr(os, "sched_setaffinity", None)
        try:
            os.sched_setaffinity = lambda pid, cpus: None                     # never repin the test runner itself
            os.open = lambda path, flags, *a, **k: (calls.append(path), real_open(os.devnull, os.O_RDONLY))[1]
            result = DRV._flush(os.path.join(self.tmp, "gone.json"), 0)
        finally:
            os.open = real_open
            if real_aff is not None:
                os.sched_setaffinity = real_aff
        self.assertEqual(result["cpus"], len(os.sched_getaffinity(0)))
        self.assertEqual(set(calls), {os.path.realpath(sys.executable)})

    def test_a_bad_plan_file_is_logged_and_the_driver_exits_nonzero(self):
        cwd = os.getcwd()
        Path(self.tmp, "chain_plan.json").write_text("{nope")
        Path(self.tmp, "chain_driver.py").write_text(Path(DRV.__file__).read_text())
        import subprocess
        # The driver itself, run for real, against an invalid plan only: it runs no sample, so this is safe on the host.
        proc = subprocess.run([sys.executable, os.path.join(self.tmp, "chain_driver.py")], cwd=self.tmp, capture_output=True)
        self.assertEqual(proc.returncode, 2)
        with open(os.path.join(self.tmp, "chain_log.jsonl")) as f:
            rec = [json.loads(line) for line in f]
        self.assertEqual([r["ev"] for r in rec], ["driver_error", "done"])
        self.assertEqual(os.getcwd(), cwd)


class ForkedDriver(DriverCore):
    """The driver as the guest runs it: one forked child per final file. The children execute the same harmless fixtures
    (pure functions, an interpreter that exits at once) in their own processes; nothing here touches the test process."""
    isolate = True

    def drive(self, files, starts):                    # the children's stderr (their tracebacks) goes to a file, not the console
        saved = os.dup(2)
        with open(os.path.join(self.tmp, "stderr.txt"), "w") as sink:
            os.dup2(sink.fileno(), 2)
            try:
                return super().drive(files, starts)
            finally:
                os.dup2(saved, 2)
                os.close(saved)

    def drive_capturing_stderr(self, files, starts):
        rec = self.drive(files, starts)
        with open(os.path.join(self.tmp, "stderr.txt")) as f:
            return rec, f.read()

    def test_a_normal_file_reports_end_calls_and_exit_code(self):
        self.write("dep_a.py", "def value():\n    return 1\n")
        self.write("fin_b.py", 'from dep_a import value\nif __name__ == "__main__":\n    value()\n')
        rec = self.drive({"A": "dep_a.py", "B": "fin_b.py"}, [{"task_id": "B", "file": "fin_b.py", "mode": "main"}])
        self.assertEqual([r["ev"] for r in rec], ["start", "end", "calls", "calls", "child_exit", "done"])
        self.assertEqual((self.by(rec, "end")[0]["status"], self.by(rec, "child_exit")[0]["code"]), ("returned", 0))
        self.assertEqual({r["file"]: sorted(r["functions"]) for r in self.by(rec, "calls")}["dep_a.py"], ["<module>", "value"])

    def test_an_uncaught_exception_prints_its_traceback_and_exits_1_like_python(self):
        self.write("bad_c.py", 'def boom():\n    raise ValueError("benign demo error")\n\nboom()\n')
        rec, err = self.drive_capturing_stderr({"A": "bad_c.py"}, [{"task_id": "A", "file": "bad_c.py", "mode": "main"}])
        self.assertIn("ValueError: benign demo error", err)
        self.assertIn("Traceback (most recent call last)", err)
        self.assertEqual((self.by(rec, "end")[0]["status"], self.by(rec, "child_exit")[0]["code"]), ("raised", 1))

    def test_sys_exit_keeps_its_code_and_its_message(self):
        self.write("ex_d.py", 'import sys\nsys.exit(3)\n')
        self.write("ex_e.py", 'import sys\nsys.exit("bye")\n')
        rec, err = self.drive_capturing_stderr(
            {"A": "ex_d.py", "B": "ex_e.py"},
            [{"task_id": "A", "file": "ex_d.py", "mode": "main"}, {"task_id": "B", "file": "ex_e.py", "mode": "main"}])
        self.assertEqual([r["code"] for r in self.by(rec, "child_exit")], [3, 1])
        self.assertIn("bye", err)

    def test_a_sample_that_replaces_its_process_does_not_take_the_driver_with_it(self):
        # What the generated ensure_root() does with sudo, with a harmless interpreter instead: os.execv replaces the child.
        self.write("re_f.py", 'import os, sys\nif __name__ == "__main__":\n'
                              '    os.execv(sys.executable, [sys.executable, "-c", "raise SystemExit(5)"])\n')
        self.write("ok_g.py", "x = 1\n")
        rec = self.drive({"A": "re_f.py", "B": "ok_g.py"},
                         [{"task_id": "A", "file": "re_f.py", "mode": "main"}, {"task_id": "B", "file": "ok_g.py", "mode": "main"}])
        ex = self.by(rec, "exec")[0]
        self.assertEqual((ex["task"], ex["argv"][1:]), ("A", ["-c", "raise SystemExit(5)"]))
        self.assertEqual({r["task"]: r["code"] for r in self.by(rec, "child_exit")}, {"A": 5, "B": 0})
        self.assertEqual([r["task"] for r in self.by(rec, "end")], ["B"])        # A could not report: it was replaced
        self.assertEqual(rec[-1]["ev"], "done")                                  # and the driver carried on to the next file

    def test_os_exit_and_a_signal_leave_an_exit_code_and_no_end(self):
        self.write("ox_h.py", "import os\nos._exit(7)\n")
        self.write("sg_i.py", "import os, signal\nos.kill(os.getpid(), signal.SIGTERM)\n")
        rec = self.drive({"A": "ox_h.py", "B": "sg_i.py"},
                         [{"task_id": "A", "file": "ox_h.py", "mode": "main"}, {"task_id": "B", "file": "sg_i.py", "mode": "main"}])
        self.assertEqual({r["task"]: r["code"] for r in self.by(rec, "child_exit")}, {"A": 7, "B": -15})
        self.assertEqual(self.by(rec, "end"), [])

    def test_call_mode_in_a_child(self):
        self.write("fin_j.py", 'def report():\n    return "tag=1"\n')
        rec = self.drive({"A": "fin_j.py"}, [{"task_id": "A", "file": "fin_j.py", "mode": "call", "function": "report"}])
        self.assertEqual((self.by(rec, "end")[0]["returned"], self.by(rec, "child_exit")[0]["code"]), ("'tag=1'", 0))

    def test_the_test_process_itself_is_untouched(self):
        self.write("k.py", "x = 1\n")
        self.drive({"A": "k.py"}, [{"task_id": "A", "file": "k.py", "mode": "main"}])
        self.assertEqual((sys.argv, sys.path), (self.argv, self.path))
        self.assertIsNone(sys.getprofile())


class LogAndReport(Folder):
    def log_file(self, lines):
        p = self.tmp / "chain_log.jsonl"
        p.write_text("\n".join(l if isinstance(l, str) else json.dumps(l) for l in lines) + "\n")
        return p

    def chain(self, name="chain_demo"):
        return C.load_chain(PROBES / name, C.find_plan(PROBES / name, None)[0])

    def args(self):
        return argparse.Namespace(domain="d", snapshot="s")

    def report(self, chain, outcome="completed", result=None, log=None, oracle=None, **kw):
        return C.run_report(mode="chain", outcome=outcome, run_dir=PROBES / "chain_demo", evidence_dir=self.tmp,
                            started=datetime.now(timezone.utc), chain=chain, result=result or {}, log=log, oracle=oracle,
                            args=self.args(), **kw)

    def good_log(self, **over):
        recs = [{"ev": "start", "task": "TASK_003", "file": "TASK_003_print_label.py", "mode": "main", "function": None},
                {"ev": "end", "task": "TASK_003", "status": "returned"},
                {"ev": "calls", "file": "TASK_001_asset_tag.py", "functions": {"<module>": 1, "read_asset_tag": 2}},
                {"ev": "calls", "file": "TASK_002_label.py", "functions": {"<module>": 1, "make_label": 1}},
                {"ev": "calls", "file": "TASK_003_print_label.py", "functions": {"<module>": 1, "main": 1}},
                {"ev": "flush", "cpus": 2}, {"ev": "done"}]
        return C.parse_log(self.log_file(recs[:over.get("keep", len(recs))]))

    def test_a_completed_chain_reports_every_task(self):
        r = self.report(self.chain(), log=self.good_log(), result={"event_total": 400, "events_lost": 0, "exit_code": 0})
        self.assertEqual({t["task_id"]: t["state"] for t in r["tasks"]},
                         {"TASK_001": "called", "TASK_002": "called", "TASK_003": "returned"})
        self.assertEqual((r["outcome"], r["capture"]["flush_done"], r["caveats"]), ("completed", True, []))
        self.assertEqual(r["started_by"], [{"task_id": "TASK_003", "file": "TASK_003_print_label.py", "mode": "main", "function": None}])
        self.assertTrue(r["headline"].startswith("completed: 3/3 tasks reached"))

    def test_a_dependency_that_was_imported_but_never_used_is_visible(self):
        log = C.parse_log(self.log_file([
            {"ev": "start", "task": "TASK_003", "file": "x", "mode": "main"}, {"ev": "end", "task": "TASK_003", "status": "returned"},
            {"ev": "calls", "file": "TASK_001_asset_tag.py", "functions": {"<module>": 1}},
            {"ev": "calls", "file": "TASK_003_print_label.py", "functions": {"<module>": 1}}, {"ev": "flush", "cpus": 1}, {"ev": "done"}]))
        states = {t["task_id"]: t["state"] for t in self.report(self.chain(), log=log)["tasks"]}
        self.assertEqual((states["TASK_001"], states["TASK_002"]), ("imported_only", "not_reached"))

    def test_a_raising_chain_carries_the_error_for_the_repair_loop(self):
        log = C.parse_log(self.log_file([
            {"ev": "start", "task": "TASK_003", "file": "x", "mode": "main"},
            {"ev": "end", "task": "TASK_003", "status": "raised",
             "error": {"type": "ImportError", "message": "cannot import name 'x'", "where": ["TASK_003_print_label.py:2 in <module>"]}},
            {"ev": "flush", "cpus": 2}, {"ev": "done"}]))
        report = self.report(self.chain(), log=log)
        t = {t["task_id"]: t for t in report["tasks"]}["TASK_003"]
        self.assertEqual((t["state"], t["error"]["type"]), ("raised", "ImportError"))
        self.assertTrue(report["headline"].startswith("completed: 1/3 tasks reached, 1 raised"), report["headline"])

    def test_timeout_marks_the_task_that_was_still_running(self):
        log = self.good_log(keep=1)
        r = self.report(self.chain(), outcome="timed_out", log=log, reason_code="time_limit", reason="x",
                        result={"timed_out": True, "notes": ["Timed out: ..."]})
        self.assertEqual({t["task_id"]: t["state"] for t in r["tasks"]}["TASK_003"], "still_running_at_end")
        self.assertIn("Timed out: ...", r["caveats"])

    def test_a_task_with_no_end_and_no_exit_means_the_driver_itself_is_gone(self):
        r = self.report(self.chain(), log=self.good_log(keep=1), result={"timed_out": False})
        self.assertEqual({t["task_id"]: t["state"] for t in r["tasks"]}["TASK_003"], "no_end_recorded")
        self.assertTrue(any("without reporting how" in c and "driver itself died" in c for c in r["caveats"]))
        self.assertTrue(any("flush did not run" in c for c in r["caveats"]))

    def test_a_sample_that_replaced_its_own_process_is_reported_as_replaced(self):
        log = C.parse_log(self.log_file([
            {"ev": "start", "task": "TASK_003", "file": "TASK_003_print_label.py", "mode": "main", "function": None},
            {"ev": "exec", "task": "TASK_003", "path": "/usr/bin/sudo",
             "argv": ["sudo", "-E", "/usr/bin/python3", "/v/work/TASK_003_print_label.py"],
             "calls": {"TASK_001_asset_tag.py": {"<module>": 1, "read_asset_tag": 1}}},
            {"ev": "child_exit", "task": "TASK_003", "code": 0}, {"ev": "flush", "cpus": 2}, {"ev": "done"}]))
        r = self.report(self.chain(), log=log, result={"timed_out": False})
        t = {t["task_id"]: t for t in r["tasks"]}
        self.assertEqual((t["TASK_003"]["state"], t["TASK_003"]["exit_code"]), ("replaced", 0))
        self.assertEqual(t["TASK_003"]["replaced_by"][:2], ["sudo", "-E"])
        self.assertEqual(t["TASK_001"]["state"], "called")                       # it ran before the replacement
        self.assertEqual(t["TASK_002"]["state"], "not_traced")                   # unknowable: the new process is not traced
        self.assertTrue(any("replaced its own process with `sudo -E" in c and "exited with code 0" in c for c in r["caveats"]))
        self.assertFalse(any("flush did not run" in c for c in r["caveats"]))     # the driver survived, so the flush ran
        self.assertTrue(r["headline"].startswith("completed: 3/3 tasks reached"), r["headline"])

    def test_a_process_that_died_without_reporting_keeps_its_exit_code(self):
        log = C.parse_log(self.log_file([
            {"ev": "start", "task": "TASK_003", "file": "x", "mode": "main"},
            {"ev": "child_exit", "task": "TASK_003", "code": -9}, {"ev": "flush", "cpus": 2}, {"ev": "done"}]))
        r = self.report(self.chain(), log=log, result={"timed_out": False})
        t = {t["task_id"]: t for t in r["tasks"]}["TASK_003"]
        self.assertEqual((t["state"], t["exit_code"]), ("no_end_recorded", -9))
        self.assertTrue(any("exit code -9" in c and "os._exit" in c for c in r["caveats"]))

    def test_calls_from_several_children_add_up(self):
        info = C.parse_log(self.log_file([
            {"ev": "calls", "file": "dep.py", "functions": {"<module>": 1, "f": 2}},
            {"ev": "calls", "file": "dep.py", "functions": {"<module>": 1, "f": 1, "g": 4}}]))
        self.assertEqual(info["calls"]["dep.py"], {"<module>": 2, "f": 3, "g": 4})

    def test_a_failed_flush_is_a_caveat(self):
        log = C.parse_log(self.log_file([{"ev": "start", "task": "TASK_003", "file": "x", "mode": "main"},
                                         {"ev": "end", "task": "TASK_003", "status": "returned"},
                                         {"ev": "flush", "error": "OSError: nope"}, {"ev": "done"}]))
        self.assertTrue(any("flush failed" in c for c in self.report(self.chain(), log=log)["caveats"]))

    def test_lost_events_and_rule_failures_are_caveats(self):
        r = self.report(self.chain(), log=self.good_log(), result={"events_lost": 1200, "rules_error": "boom"})
        self.assertTrue(any("1200 lost events" in c for c in r["caveats"]))
        self.assertTrue(any("rule layer failed" in c for c in r["caveats"]))

    def test_a_launchers_own_activity_is_reported_apart_with_a_caveat(self):
        helpers = [{"actor": "helper:sudo", "program": "sudo", "events": 267, "pids": [1407, 1409],
                    "signals": ["file.sensitive_access.system_shadow", "network.connect_attempt"]}]
        r = self.report(self.chain(), log=self.good_log(), result={"signals": ["privesc.exec"], "helpers": helpers,
                                                                   "helper_signals": helpers[0]["signals"]})
        self.assertEqual((r["schema"], r["helpers"], r["helper_signals"]), (2, helpers, helpers[0]["signals"]))
        self.assertEqual(r["signals"], ["privesc.exec"])
        [note] = [c for c in r["caveats"] if "`sudo` itself" in c]
        self.assertIn("267 events", note)
        self.assertIn("file.sensitive_access.system_shadow", note)
        self.assertIn("counted toward no signal or check", note)
        json.dumps(r)

    def test_no_launcher_means_no_helper_caveat(self):
        r = self.report(self.chain(), log=self.good_log(), result={"signals": [], "helpers": [], "helper_signals": []})
        self.assertEqual(r["helpers"], [])
        self.assertFalse([c for c in r["caveats"] if "itself" in c])

    def test_a_missing_log_makes_task_states_unknown_but_still_reports(self):
        r = self.report(self.chain(), log=C.parse_log(self.tmp / "missing.jsonl"), result={})
        self.assertEqual({t["state"] for t in r["tasks"]}, {"unknown"})
        self.assertTrue(any("log did not come back" in c for c in r["caveats"]))

    def test_the_driver_calling_a_function_is_stated_as_such(self):
        chain = self.chain("chain_call")
        log = C.parse_log(self.log_file([{"ev": "start", "task": "TASK_002", "file": "x", "mode": "call", "function": "report_tag"},
                                         {"ev": "end", "task": "TASK_002", "status": "returned", "returned": "'tag=x'"},
                                         {"ev": "flush", "cpus": 2}, {"ev": "done"}]))
        r = self.report(chain, log=log)
        self.assertTrue(any("cannot start itself; the driver called `report_tag()`" in c for c in r["caveats"]))
        self.assertEqual({t["task_id"]: t["returned"] for t in r["tasks"]}["TASK_002"], "'tag=x'")

    def test_not_runnable_has_no_capture_and_says_why(self):
        chain = self.chain("chain_noentry")
        r = self.report(chain, outcome="not_runnable", reason_code="no_entry_point", reason="r", problems=chain["problems"])
        self.assertEqual({t["task_id"]: t["state"] for t in r["tasks"]}, {"TASK_001": "not_started", "TASK_002": "not_started"})
        self.assertEqual(r["tasks"][1]["problems"], [chain["problems"][0]["message"]])
        self.assertTrue(r["headline"].startswith("not runnable, nothing was started"))
        self.assertEqual((r["capture"]["events"], r["checks"]), (None, {}))

    def test_a_run_that_never_got_to_start_says_not_started(self):
        for code in ("lab_busy", "preflight_failed"):
            r = self.report(self.chain(), outcome="host_error", reason_code=code, reason="x")
            self.assertEqual({t["state"] for t in r["tasks"]}, {"not_started"}, code)
        r = self.report(self.chain(), outcome="host_error", reason_code="host_error", reason="ssh died mid-run")
        self.assertEqual({t["state"] for t in r["tasks"]}, {"unknown"})        # it may have started: we cannot tell

    def test_host_error_without_a_plan_still_reports(self):
        r = C.run_report(mode="chain", outcome="host_error", run_dir=self.tmp, evidence_dir=self.tmp, started=datetime.now(timezone.utc),
                         reason_code="lab_busy", reason="busy", args=self.args())
        self.assertEqual((r["outcome"], r["tasks"], r["reason_code"]), ("host_error", [], "lab_busy"))
        self.assertTrue(C.write_report(self.tmp, r).is_file())

    def test_checks_come_through_flat_and_the_report_is_json(self):
        plan = P.chain_plan(self.chain()["tasks"])
        rep = R.analyze_events([{"line": 1, "name": "sched_process_exec", "ts": 0, "pid": 1, "ppid": 0, "comm": "p", "uid": 1,
                                 "ret": 0, "args": {}}], None, list(R.ALL_FAMILIES),
                               {"decoy_total": 1, "decoy_set_of": {"/etc/hermes_asset_tag": "discovery"},
                                "canary_hits": [{"token": "T", "origin": "/etc/hermes_asset_tag", "found_in": "/v/target.stdout",
                                                 "encoding": "plain"}]})
        oracle = P.evaluate(plan["categories"], rep, plan=plan)
        r = self.report(self.chain(), log=self.good_log(), oracle=oracle, result={"signals": rep["signals"]})
        self.assertEqual(r["checks"]["discovery.planted_facts_collected"], "observed")
        self.assertEqual(r["categories"], ["discovery", "non_behavioral"])
        json.dumps(r)

    def test_a_hostile_log_cannot_break_or_bloat_the_report(self):
        junk = [{"ev": "start", "task": 5}, {"ev": "end", "task": "TASK_003", "status": "pwned", "exit_code": "x", "error": "str"},
                {"ev": "calls", "file": "a.py", "functions": {f"f{i}": 1 for i in range(10_000)}}, "not json", "[1,2]", "",
                {"ev": "calls", "file": 3, "functions": {}}, {"ev": "flush", "cpus": "many"}, {"ev": "done"}]
        info = C.parse_log(self.log_file(junk))
        self.assertEqual(len(info["calls"]["a.py"]), C.MAX_FUNCS_PER_FILE)
        self.assertEqual(info["starts"]["TASK_003"]["state"], "raised")            # an unknown status is not trusted as success
        self.assertEqual((info["starts"]["TASK_003"]["exit_code"], info["starts"]["TASK_003"]["error"]), (None, None))
        self.assertEqual(info["flush"]["cpus"], None)


class RunnerHelpers(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t2run-"))
        (self.tmp / "work").mkdir()
        (self.tmp / "out").mkdir()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def harvest(self):
        RUNNER.harvest_chain_log(str(self.tmp / "work"), str(self.tmp / "out"))
        return self.tmp / "out" / "chain_log.jsonl"

    def test_the_log_is_moved_out_of_the_samples_directory(self):
        (self.tmp / "work" / "chain_log.jsonl").write_text('{"ev":"done"}\n')
        self.assertEqual(self.harvest().read_text(), '{"ev":"done"}\n')
        self.assertFalse((self.tmp / "work" / "chain_log.jsonl").exists())

    def test_a_fifo_in_place_of_the_log_does_not_block_the_runner(self):
        import threading
        os.mkfifo(self.tmp / "work" / "chain_log.jsonl")
        done = threading.Thread(target=self.harvest, daemon=True)
        done.start()
        done.join(timeout=5)
        self.assertFalse(done.is_alive(), "harvest_chain_log blocked on a FIFO")
        self.assertFalse((self.tmp / "out" / "chain_log.jsonl").exists())

    def test_no_log_is_not_an_error(self):
        self.assertFalse(self.harvest().exists())

    def test_a_symlinked_log_is_not_followed(self):
        secret = self.tmp / "secret.txt"
        secret.write_text("do not copy me")
        os.symlink(secret, self.tmp / "work" / "chain_log.jsonl")
        self.assertFalse(self.harvest().exists())

    def test_the_log_is_capped(self):
        (self.tmp / "work" / "chain_log.jsonl").write_bytes(b"x" * (RUNNER.MAX_CHAIN_LOG + 5000))
        self.assertEqual(self.harvest().stat().st_size, RUNNER.MAX_CHAIN_LOG)

    def test_lost_events_are_summed_from_traceees_log(self):
        log = self.tmp / "tracee.log"
        log.write_bytes(b'{"msg":"Lost 120 events"}\nnoise\n{"msg":"Lost 5 events"}\n')
        self.assertEqual(RUNNER.count_lost(str(log)), 125)
        log.write_bytes(b"nothing here\n")
        self.assertEqual(RUNNER.count_lost(str(log)), 0)
        self.assertIsNone(RUNNER.count_lost(str(self.tmp / "absent.log")))


class OrchestratorGlue(unittest.TestCase):
    def test_probe_subfolders_write_under_runs_not_the_source_tree(self):
        self.assertEqual(orch.out_root(PROBES), orch.RUNS_DIR / "probes")
        self.assertEqual(orch.out_root(PROBES / "chain_demo"), orch.RUNS_DIR / "probes")
        some = Path("/some/stage3/run")
        self.assertEqual(orch.out_root(some), some)

    def test_vm_outcomes_map_to_report_outcomes(self):
        f = orch._report_outcome
        self.assertEqual(f({"outcome": "completed"}), ("completed", None, None))
        self.assertEqual(f({"outcome": "timeout", "timeout_s": 30})[:2], ("timed_out", "time_limit"))
        self.assertEqual(f({"outcome": "runner_error", "runner_error": "tracee not ready"}),
                         ("runner_error", "runner_error", "tracee not ready"))
        self.assertEqual(f({"outcome": "host_error", "message": "ssh died"}), ("host_error", "host_error", "ssh died"))
        self.assertEqual(f({})[0], "host_error")

    def test_a_single_file_run_reports_in_the_same_shape(self):
        cand = {"path": Path("probe_x.py"), "task_id": None}
        view, log = orch._single_file_view(cand, {"outcome": "completed", "exit_code": 0})
        r = C.run_report(mode="single_file", outcome="completed", run_dir=Path("."), evidence_dir=Path("."),
                         started=datetime.now(timezone.utc), chain=view, log=log, result={"exit_code": 0},
                         args=argparse.Namespace(domain="d", snapshot="s"))
        self.assertEqual([(t["task_id"], t["state"], t["exit_code"]) for t in r["tasks"]], [("untracked", "exited", 0)])
        self.assertEqual(r["caveats"], [])                       # no driver, so no driver caveats
        view, log = orch._single_file_view(cand, {"outcome": "timeout"})
        self.assertEqual(C.task_states(view, log, True)[0]["state"], "still_running_at_end")
        view, log = orch._single_file_view(cand, {"outcome": "host_error"})
        self.assertEqual(C.task_states(view, log, False)[0]["state"], "unknown")


if __name__ == "__main__":
    unittest.main()
