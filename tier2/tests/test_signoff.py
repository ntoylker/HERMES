"""Unit tests for the §7 sign-off gate (tier2/orchestrator.py): the sign-off is recorded once per lab instead of being
passed on every run, and the gate still refuses a Stage 3 run folder when nothing asserts it. No VM, no samples run.
Run: python -m unittest tier2.tests.test_signoff
"""
import argparse
import contextlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from tier2 import chain as C
from tier2 import orchestrator as orch


class Section7Gate(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t2s7-"))
        self.lab, self.run = self.tmp / "lab", self.tmp / "run"
        self.lab.mkdir()
        self.run.mkdir()
        (self.run / "manifest.jsonl").write_text("")          # what a Stage 3 run folder looks like

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def record(self, text=None, **over):
        body = text if text is not None else json.dumps({"section7_signoff": True, "obtained": "2026-11-16", **over})
        (self.lab / orch.SIGNOFF_FILENAME).write_text(body)

    def guard(self, confirmed=False, lab=None, run=None):
        return orch._section7_guard(run or self.run, confirmed, self.lab if lab is None else lab)

    def refused(self, **kw):
        err = io.StringIO()
        with self.assertRaises(SystemExit) as cm, contextlib.redirect_stderr(err):
            self.guard(**kw)
        return cm.exception.code, err.getvalue()

    def test_benign_folders_need_nothing(self):
        plain = self.tmp / "plain"
        plain.mkdir()
        self.assertEqual(self.guard(run=plain), {"required": False})
        self.assertEqual(self.guard(run=orch.PROBES_DIR / "chain_demo"), {"required": False})

    def test_a_stage3_folder_is_refused_when_nothing_asserts_the_sign_off(self):
        code, msg = self.refused()
        self.assertEqual(code, 2)
        self.assertIn("REFUSING to detonate", msg)
        self.assertIn(str(self.lab / orch.SIGNOFF_FILENAME), msg)         # says where to record it once
        self.assertIn("--section7-signoff-confirmed", msg)                # and that the flag still works

    def test_the_flag_still_works_for_one_run(self):
        self.assertEqual(self.guard(confirmed=True), {"required": True, "basis": "flag"})

    def test_a_recorded_sign_off_replaces_the_flag(self):
        self.record(scope="x")
        basis = self.guard()
        self.assertEqual((basis["required"], basis["basis"], basis["obtained"]), (True, "record", "2026-11-16"))
        self.assertEqual(basis["record"], str(self.lab / orch.SIGNOFF_FILENAME))

    def test_the_record_also_covers_the_data_code_scripts_tree(self):
        samples = self.tmp / "code_scripts"
        (samples / "some_run").mkdir(parents=True)
        with mock.patch.object(orch, "SAMPLES_ROOT", samples):
            self.assertEqual(self.refused(run=samples / "some_run")[0], 2)
            self.record()
            self.assertEqual(self.guard(run=samples / "some_run")["basis"], "record")

    def test_a_record_that_is_not_valid_does_not_count(self):
        for bad in ("{not json", "[]", json.dumps({"section7_signoff": False, "obtained": "2026-11-16"}),
                    json.dumps({"section7_signoff": "yes", "obtained": "2026-11-16"}),
                    json.dumps({"section7_signoff": True}), json.dumps({"section7_signoff": True, "obtained": "  "})):
            self.record(bad)
            code, msg = self.refused()
            self.assertEqual(code, 2, bad)
            self.assertIn("exists but", msg, bad)                          # the reason is shown, not just "refused"

    def test_a_record_in_another_lab_does_not_count(self):
        self.record()
        other = self.tmp / "other_lab"
        other.mkdir()
        self.assertEqual(self.refused(lab=other)[0], 2)

    def test_the_record_never_lives_in_the_repo(self):
        # A clone of the repo must not inherit the operator's sign-off: the record is per lab, outside the tree.
        self.assertFalse((orch.REPO_ROOT / orch.SIGNOFF_FILENAME).exists())
        self.assertFalse((orch.PKG_DIR / orch.SIGNOFF_FILENAME).exists())
        self.assertIn(orch.SIGNOFF_FILENAME, (orch.REPO_ROOT / ".gitignore").read_text())

    def test_the_basis_is_kept_in_the_run_report(self):
        self.record()
        args = argparse.Namespace(domain="d", snapshot="s", section7_basis=self.guard())
        report = C.run_report(mode="chain", outcome="not_runnable", run_dir=self.run, evidence_dir=self.run,
                              started=datetime.now(timezone.utc), reason_code="no_plan", reason="x", args=args)
        self.assertEqual(report["run"]["section7"]["basis"], "record")
        self.assertEqual(report["run"]["section7"]["obtained"], "2026-11-16")

    def cli(self, *extra):
        # --category nope is rejected before any lock, preflight or VM, so this only exercises the gate.
        return subprocess.run([sys.executable, "-m", "tier2.orchestrator", str(self.run), "--lab-dir", str(self.lab),
                               "--category", "nope", *extra], cwd=orch.REPO_ROOT, capture_output=True, text=True)

    def test_from_the_command_line_no_flag_is_needed_once_it_is_recorded(self):
        before = self.cli()
        self.assertIn("REFUSING to detonate", before.stderr)
        self.record()
        after = self.cli()
        self.assertNotIn("REFUSING", after.stderr)
        self.assertIn("[§7] sign-off recorded 2026-11-16", after.stdout)
        self.assertIn("unknown categories", after.stderr)                   # it got past the gate and stopped at the stub check
        flagged = self.cli("--section7-signoff-confirmed")
        self.assertIn("asserted with --section7-signoff-confirmed", flagged.stdout)


if __name__ == "__main__":
    unittest.main()
