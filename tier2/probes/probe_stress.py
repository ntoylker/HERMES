#!/usr/bin/env python3
"""Benign stress probe: make a KNOWN number of capturable events, at a chosen rate, so `python -m tier2.stress` can see
how many of them Tracee keeps. It only creates and deletes files inside its own scratch directory.

Parameters come from the environment (the stress driver sets them):
  STRESS_MODE  churn  create, write, rename and delete one file per operation (the shape of ransomware), 7 events each
               open   open one file again and again (the shape of a filesystem walk), 2 events each
               write  many tiny writes to one file (the shape of writing a big file in small chunks), 1 event each
  STRESS_OPS   number of operations
  STRESS_RATE  target events per second; 0 = as fast as possible
  STRESS_TAG   marker that appears in every path, so captured events can be told apart from everything else
  STRESS_DIR   where the scratch directory is created (default /tmp)
  STRESS_FLUSH 1 = after the load, pause and add one event per CPU (makes the kernel report earlier drops)

Prints one line `STRESS {json}` saying what it really did. With no environment it runs a small, harmless churn, so it is
safe in a normal `python -m tier2.orchestrator tier2/probes` run."""
import json
import os
import time
import uuid

EVENTS_PER_OP = {"churn": 7, "open": 2, "write": 1}
SETUP_EVENTS = {"churn": 0, "open": 4, "write": 4}   # creating and removing the one file those two modes work on
MAX_OPS = 2_000_000


def paced(ops: int, events_per_op: int, rate: float):
    """Yield 0..ops-1, no faster than `rate` events per second (rate 0 = no limit)."""
    start = time.monotonic()
    for i in range(ops):
        if rate > 0:
            wait = start + i * events_per_op / rate - time.monotonic()
            if wait > 0.001:
                time.sleep(wait)
        yield i


def main() -> None:
    mode = os.environ.get("STRESS_MODE", "churn")
    if mode not in EVENTS_PER_OP:
        raise SystemExit(f"unknown STRESS_MODE {mode!r}")
    ops = min(int(os.environ.get("STRESS_OPS", "300")), MAX_OPS)
    rate = float(os.environ.get("STRESS_RATE", "0"))
    tag = os.environ.get("STRESS_TAG") or f"hstress-{uuid.uuid4().hex[:8]}"
    scratch = os.path.join(os.environ.get("STRESS_DIR", "/tmp"), tag)
    os.makedirs(scratch)                                   # fails if it exists: never touch anything not ours
    chunk = b"x" * 64
    one = os.path.join(scratch, "one")
    fd = None
    if mode != "churn":
        fd = os.open(one, os.O_CREAT | os.O_WRONLY, 0o600)   # open + file_open: 2 of the 4 setup events
        if mode == "open":
            os.close(fd)

    t0 = time.monotonic()
    if mode == "churn":
        for i in paced(ops, 7, rate):
            path = os.path.join(scratch, f"f{i:07d}")
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.write(fd, chunk)
            os.close(fd)
            os.rename(path, path + ".locked")
            os.unlink(path + ".locked")
    elif mode == "open":
        for _ in paced(ops, 2, rate):
            os.close(os.open(one, os.O_RDONLY))
    else:
        for _ in paced(ops, 1, rate):
            os.write(fd, chunk)
        os.close(fd)
    elapsed = time.monotonic() - t0

    flushed = 0
    if os.environ.get("STRESS_FLUSH") == "1":
        # The kernel reports a dropped batch only together with the NEXT record that fits in the same per-CPU queue.
        # So wait for the queues to drain, then put one small event into every CPU's queue.
        time.sleep(3)
        everywhere = os.sched_getaffinity(0)
        for cpu in everywhere:
            os.sched_setaffinity(0, {cpu})
            os.close(os.open(scratch, os.O_RDONLY))
            flushed += 2
        os.sched_setaffinity(0, everywhere)

    if mode != "churn":
        os.unlink(one)                                       # unlink + inode_unlink: the other 2 setup events
    os.rmdir(scratch)
    expected = ops * EVENTS_PER_OP[mode] + SETUP_EVENTS[mode] + flushed
    print("STRESS " + json.dumps({"mode": mode, "ops": ops, "target_rate": rate, "expected": expected,
                                  "elapsed_s": round(elapsed, 3),
                                  "generated_per_s": round(ops * EVENTS_PER_OP[mode] / elapsed) if elapsed else None}))


if __name__ == "__main__":
    main()
