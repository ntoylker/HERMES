#!/usr/bin/env python3
"""Tier 2 capture stress test: how much can this lab take before Tracee loses events?

Host side; drives the real VM. Boots it once, then for each level runs probes/probe_stress.py through the normal guest
runner and compares three numbers: what the probe says it did, what reached events.jsonl, and what Tracee logged as
lost. Whatever is in neither of the last two vanished without a trace. Prints a table, writes tier2/runs/stress/.

    python -m tier2.stress                                       # default sweep (about 10 minutes)
    python -m tier2.stress --level churn:5000:0 --level churn:5000:0:bigbuf

Level = mode:operations:events_per_second[:variant]; rate 0 = as fast as possible. Variants:
  base    exactly what the pipeline runs today
  bigbuf  8x the perf buffer (32 MB per CPU instead of Tracee's 4 MB)
  lean    without vfs_write events (no host rule reads them)
  both    bigbuf + lean
  flush   as base, but the probe adds one late event per CPU so the kernel reports what it dropped
"""
import argparse
import fcntl
import json
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tier2 import orchestrator as orch  # noqa: E402

PROBE = orch.PROBES_DIR / "probe_stress.py"
COUNTER = orch.PKG_DIR / "guest" / "stress_count.py"
OUT_DIR = orch.RUNS_DIR / "stress"
BIG_PAGES = 8192
VARIANTS = {"base": "", "bigbuf": f" --perf-buffer-pages {BIG_PAGES}", "lean": " --exclude-events vfs_write",
            "both": f" --perf-buffer-pages {BIG_PAGES} --exclude-events vfs_write", "flush": " --env STRESS_FLUSH=1"}
DEFAULT_LEVELS = [
    "churn:500:0", "churn:2000:0", "churn:5000:0", "churn:15000:0", "churn:40000:0",       # bursts
    "churn:7000:5000", "churn:14000:10000", "churn:28000:20000", "churn:57000:40000",      # ~10 s at a steady rate
    "open:50000:0", "write:100000:0",
]


def parse_level(spec: str) -> tuple[str, int, int, str]:
    parts = spec.split(":")
    if len(parts) not in (3, 4):
        raise argparse.ArgumentTypeError(f"level must be mode:ops:rate[:variant], got {spec!r}")
    mode, ops, rate = parts[0], int(parts[1]), int(parts[2])
    variant = parts[3] if len(parts) == 4 else "base"
    if mode not in ("churn", "open", "write") or variant not in VARIANTS:
        raise argparse.ArgumentTypeError(f"unknown mode or variant in {spec!r}")
    return mode, ops, rate, variant


def run_level(g: "orch.Guest", index: int, mode: str, ops: int, rate: int, variant: str) -> dict:
    tag = f"hstress-{uuid.uuid4().hex[:8]}"          # marks the probe's own paths; deliberately not in the outdir name
    outdir = f"/var/tmp/hermes-stress-{index:02d}"
    cmd = (f"sudo python3 {orch.GUEST_STAGE}/runner.py {orch.GUEST_STAGE}/in/{PROBE.name} --outdir {outdir} --timeout 120 "
           f"--env STRESS_MODE={mode} --env STRESS_OPS={ops} --env STRESS_RATE={rate} --env STRESS_TAG={tag}{VARIANTS[variant]}")
    start = time.monotonic()
    g.ssh(f"sudo rm -rf {outdir}", timeout=60)
    g.ssh(cmd, timeout=420, check=False)

    def sh(command: str, timeout: int = 300) -> str:
        return g.ssh(command, timeout=timeout).stdout.decode(errors="replace")

    done = json.loads(sh(f"sudo cat {outdir}/done.json"))
    printed = sh(f"sudo cat {outdir}/target.stdout")
    ledger = next((json.loads(line[7:]) for line in printed.splitlines() if line.startswith("STRESS {")), None)
    counted = json.loads(sh(f"sudo python3 {orch.GUEST_STAGE}/{COUNTER.name} {outdir} {tag}"))
    free_mb = int(sh("df --output=avail -m /var/tmp | tail -1").strip())
    sh(f"sudo rm -rf {outdir} /tmp/{tag}")

    lean = variant in ("lean", "both")
    expected = ledger["expected"] if ledger else None
    captured = sum(counted["matched"].values())
    if lean and ledger:                              # vfs_write was switched off, so it is not expected either
        expected -= ops if mode in ("churn", "write") else 0
    lost = counted["lost_total"]
    not_logged = max(0, expected - captured - explained_by_log(lost, mode, lean)) if expected else None
    return {"level": f"{mode}:{ops}:{rate}:{variant}", "mode": mode, "ops": ops, "target_rate": rate, "variant": variant,
            "status": done.get("status"), "generated_per_s": (ledger or {}).get("generated_per_s"),
            "probe_elapsed_s": (ledger or {}).get("elapsed_s"), "expected": expected, "captured": captured,
            "kept_pct": round(100 * captured / expected, 1) if expected else None, "lost_logged": lost,
            "lost_warnings": counted["lost_lines"], "missing_not_logged": not_logged,
            "by_event": counted["matched"], "events_bytes": counted["events_bytes"], "guest_free_mb": free_mb,
            "level_wall_s": round(time.monotonic() - start, 1)}


def explained_by_log(lost_records: int, mode: str, lean: bool) -> int:
    """How many missing *events* a "Lost N" total accounts for. N counts kernel records, and for two of the signatures
    the runner requests Tracee also queues one internal magic_write record per newly written file, which never shows up
    in events.jsonl. Measured on the churn load: 25,450 missing events against 29,085 lost records, exactly 7 : 8."""
    events, records = ((6, 7) if lean else (7, 8)) if mode == "churn" else (1, 1)
    return round(lost_records * events / records)


HEADER = f"{'level':28} {'made/s':>8} {'expected':>9} {'kept':>9} {'kept %':>7} {'lost, logged':>13} {'missing, not logged':>20}"


def row_text(r: dict) -> str:
    if r.get("expected") is None:
        return f"{r['level']:28} FAILED: status={r.get('status')}"
    return (f"{r['level']:28} {r['generated_per_s'] or 0:>8} {r['expected']:>9} {r['captured']:>9} {r['kept_pct']:>7} "
            f"{r['lost_logged']:>13} {r['missing_not_logged']:>20}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Tier 2: find where Tracee starts losing events in this lab")
    ap.add_argument("--level", action="append", type=parse_level, help="mode:ops:rate[:variant] (repeatable)")
    ap.add_argument("--repeat", type=int, default=1, help="run the whole list this many times")
    ap.add_argument("--label", default="", help="suffix for the result file name")
    a = ap.parse_args()
    levels = (a.level or [parse_level(s) for s in DEFAULT_LEVELS]) * a.repeat

    ns = argparse.Namespace(lab_dir=orch.DEFAULT_LAB_DIR, domain=orch.DEFAULT_DOMAIN, snapshot=orch.DEFAULT_SNAPSHOT,
                            network=orch.DEFAULT_NETWORK)
    lock = open(ns.lab_dir / ".tier2.lock", "w")             # same lock as the orchestrator: one user of the VM at a time
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit("Another Tier 2 run holds the lab lock.")
    preflight = orch._preflight(ns)
    g = orch.Guest(ns)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    result_path = OUT_DIR / f"stress-{stamp}{('-' + a.label) if a.label else ''}.json"
    report = {"started": stamp, "preflight": preflight, "rows": []}
    try:
        g.reset()
        g.boot()
        report["egress_check"] = g.verify_no_egress()
        g.push([orch.GUEST_RUNNER, orch.GUEST_DECOYS, COUNTER], orch.GUEST_STAGE)
        g.push([PROBE], f"{orch.GUEST_STAGE}/in")
        report["guest"] = g.ssh("uname -r; nproc; awk '/MemTotal/ {print $2\" kB\"}' /proc/meminfo; df --output=avail -m /var/tmp | tail -1",
                                timeout=30).stdout.decode().split("\n")
        print(f"guest: {report['guest']}\n{HEADER}", flush=True)
        for i, level in enumerate(levels):
            try:
                row = run_level(g, i, *level)
            except Exception as exc:                          # one broken level must not throw the others away
                row = {"level": ":".join(map(str, level)), "status": f"driver error: {exc}"}
            report["rows"].append(row)
            result_path.write_text(json.dumps(report, indent=1))
            print(row_text(row), flush=True)
    finally:
        g.reset()                                             # leave the guest powered off and clean
    print(f"\nresult file: {result_path}")


if __name__ == "__main__":
    main()
