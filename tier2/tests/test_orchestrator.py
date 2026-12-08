"""Unit tests for host-side orchestrator behaviour that needs no VM: per-category time limits, the report notes and
what the evidence pull keeps when a capture is over the cap.  python -m unittest tier2.tests.test_orchestrator"""
import argparse
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tier2 import orchestrator as orch
from tier2 import profiles as P


class TimeLimits(unittest.TestCase):
    def test_every_category_has_one_and_none_is_below_the_default(self):
        self.assertEqual(set(P.TIMEOUT_S), set(P.CATEGORIES))
        self.assertTrue(all(v >= P.DEFAULT_TIMEOUT_S for v in P.TIMEOUT_S.values()))

    def test_a_sample_gets_the_longest_of_its_categories(self):
        self.assertEqual(P.plan_for(["persistence"])["timeout_s"], 30)
        self.assertEqual(P.plan_for(["discovery", "impact"])["timeout_s"], 300)
        self.assertEqual(P.plan_for(P.resolve_categories("discovery_and_encryption"))["timeout_s"], 300)
        self.assertEqual(P.plan_for([P.UNCLASSIFIED])["timeout_s"], P.DEFAULT_TIMEOUT_S)

    def test_notes_say_when_not_observed_is_unreliable(self):
        self.assertEqual(orch.run_notes(False, 30, False)["notes"], [])
        timed_out = orch.run_notes(True, 300, False)
        self.assertTrue(timed_out["timed_out"])
        self.assertIn("300 s", timed_out["notes"][0])
        self.assertEqual(len(orch.run_notes(True, 30, True)["notes"]), 2)


class EvidencePull(unittest.TestCase):
    def pull(self, files: dict, cap: int):
        """Run Guest.pull_evidence against a local tar standing in for the guest, with a shrunken cap."""
        with tempfile.TemporaryDirectory() as tmp:
            src, dest = Path(tmp, "src"), Path(tmp, "dest")
            src.mkdir()
            for name, data in files.items():
                (src / name).write_bytes(data)
            real_popen = subprocess.Popen
            fake = lambda cmd, **kw: real_popen(["tar", "-C", str(src), "--sort=name", "-cf", "-", "."], **kw)
            guest = orch.Guest(argparse.Namespace(lab_dir=Path(tmp), domain="x"))
            with mock.patch.object(orch.subprocess, "Popen", fake), mock.patch.object(orch, "MAX_EVIDENCE_BYTES", cap), \
                    mock.patch.object(orch, "SMALL_FILE_BYTES", 100), mock.patch.object(orch, "SMALL_RESERVE_BYTES", 1000):
                truncated = guest.pull_evidence(dest)
            return truncated, {p.name: p.read_bytes() for p in dest.iterdir()}

    def test_an_oversized_events_file_is_cut_at_a_whole_line_and_the_rest_survives(self):
        events = b"".join(b'{"n":%d}\n' % i for i in range(1000))            # about 9 KB
        truncated, kept = self.pull({"done.json": b'{"status":"timeout"}', "events.jsonl": events,
                                     "target.stdout": b"hello\n"}, cap=500)
        self.assertTrue(truncated)
        self.assertEqual(kept["done.json"], b'{"status":"timeout"}')
        self.assertEqual(kept["target.stdout"], b"hello\n")                   # sorts after events.jsonl: still there
        self.assertTrue(0 < len(kept["events.jsonl"]) <= 500)
        self.assertTrue(events.startswith(kept["events.jsonl"]) and kept["events.jsonl"].endswith(b"}\n"))

    def test_nothing_is_cut_when_everything_fits(self):
        truncated, kept = self.pull({"done.json": b"{}", "events.jsonl": b'{"n":1}\n' * 20}, cap=10_000)
        self.assertFalse(truncated)
        self.assertEqual(len(kept["events.jsonl"]), 160)


if __name__ == "__main__":
    unittest.main()
