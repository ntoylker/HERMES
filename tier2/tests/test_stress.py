"""Unit tests for the capture stress test: the probe's own event arithmetic, the guest-side counter and the level
specs. No VM.  python -m unittest tier2.tests.test_stress"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tier2 import stress
from tier2.guest import stress_count

PROBE = Path(__file__).resolve().parent.parent / "probes" / "probe_stress.py"


def run_probe(tmp: str, **env) -> dict:
    out = subprocess.run([sys.executable, str(PROBE)], capture_output=True, text=True, check=True, timeout=60,
                         env={**os.environ, "STRESS_DIR": tmp, **{k: str(v) for k, v in env.items()}}).stdout
    return json.loads(next(line for line in out.splitlines() if line.startswith("STRESS "))[7:])


class StressProbe(unittest.TestCase):
    def test_expected_counts_per_mode_and_nothing_left_behind(self):
        # the same arithmetic was checked against strace: one event per hook the runner captures
        with tempfile.TemporaryDirectory() as tmp:
            for mode, expected in (("churn", 7 * 20), ("open", 2 * 20 + 4), ("write", 20 + 4)):
                ledger = run_probe(tmp, STRESS_MODE=mode, STRESS_OPS=20, STRESS_TAG=f"t-{mode}")
                self.assertEqual(ledger["expected"], expected, mode)
            self.assertEqual(os.listdir(tmp), [])

    def test_rate_limit_slows_it_down(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = run_probe(tmp, STRESS_OPS=40, STRESS_RATE=1400)       # 280 events at 1400/s is about 0.2 s
            self.assertGreaterEqual(ledger["elapsed_s"], 0.18)

    def test_refuses_to_reuse_an_existing_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.mkdir(os.path.join(tmp, "taken"))
            with self.assertRaises(subprocess.CalledProcessError):
                run_probe(tmp, STRESS_TAG="taken", STRESS_OPS=1)


class Counter(unittest.TestCase):
    def test_counts_marked_events_and_sums_lost_warnings(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "events.jsonl").write_text('{"eventName":"openat","args":"/tmp/m1/f"}\n'
                                               '{"eventName":"openat","args":"/etc/x"}\n'
                                               '{"eventName":"vfs_write","args":"/tmp/m1/f"}\n')
            Path(d, "tracee.log").write_text('{"level":"warn","ts":2.5,"msg":"Lost 7 events"}\n'
                                             '{"level":"error","ts":3,"msg":"unrelated"}\n'
                                             '{"level":"warn","ts":4,"msg":"Lost 40 events"}\n')
            got = stress_count.count(d, "m1")
        self.assertEqual(got["matched"], {"openat": 1, "vfs_write": 1})
        self.assertEqual((got["events_total"], got["lost_lines"], got["lost_total"], got["lost_first_ts"], got["lost_last_ts"]),
                         (3, 2, 47, 2.5, 4.0))


class Accounting(unittest.TestCase):
    def test_lost_records_are_converted_to_missing_events(self):
        # the calibration run: 25,450 events missing, Tracee said 29,085 lost -> all explained
        self.assertEqual(stress.explained_by_log(29085, "churn", lean=False), 25449)
        self.assertEqual(stress.explained_by_log(700, "churn", lean=True), 600)
        self.assertEqual(stress.explained_by_log(500, "open", lean=False), 500)


class Levels(unittest.TestCase):
    def test_default_sweep_parses_and_bad_specs_are_rejected(self):
        for spec in stress.DEFAULT_LEVELS:
            stress.parse_level(spec)
        self.assertEqual(stress.parse_level("churn:10:0:lean"), ("churn", 10, 0, "lean"))
        for bad in ("churn:10", "spawn:10:0", "churn:10:0:huge"):
            with self.assertRaises(argparse.ArgumentTypeError):
                stress.parse_level(bad)


if __name__ == "__main__":
    unittest.main()
