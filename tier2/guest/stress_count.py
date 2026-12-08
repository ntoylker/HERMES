#!/usr/bin/env python3
"""Tier 2 guest side: count what Tracee actually wrote for one stress run, and what it says it lost. Stdlib only.

Counted inside the guest because a heavy run writes hundreds of MB of events, more than the host will pull.
Usage: stress_count.py <runner outdir> <marker>  ->  one JSON object on stdout."""
import collections
import json
import os
import re
import sys

NAME = re.compile(rb'"eventName":"([^"]+)"')
LOST = re.compile(rb'Lost (\d+) events')     # pkg/ebpf/processor.go: one warning per batch the kernel dropped
LOST_TS = re.compile(rb'"ts":([0-9.]+)')


def count(outdir: str, marker: str) -> dict:
    needle = marker.encode()
    matched, total = collections.Counter(), 0
    events = os.path.join(outdir, "events.jsonl")
    with open(events, "rb") as f:
        for line in f:
            total += 1
            if needle in line:
                m = NAME.search(line)
                matched[m.group(1).decode() if m else "?"] += 1
    lost_lines, lost_total, first_ts, last_ts = 0, 0, None, None
    try:
        with open(os.path.join(outdir, "tracee.log"), "rb") as f:
            for line in f:
                m = LOST.search(line)
                if m:
                    lost_lines += 1
                    lost_total += int(m.group(1))
                    ts = LOST_TS.search(line)
                    if ts:
                        last_ts = float(ts.group(1))
                        first_ts = first_ts if first_ts is not None else last_ts
    except FileNotFoundError:
        pass
    return {"events_total": total, "matched": dict(matched), "events_bytes": os.path.getsize(events),
            "lost_lines": lost_lines, "lost_total": lost_total, "lost_first_ts": first_ts, "lost_last_ts": last_ts}


if __name__ == "__main__":
    print(json.dumps(count(sys.argv[1], sys.argv[2])))
