#!/usr/bin/env python3
"""Watch a Tier 2 detonation LIVE, on your own screen, using the same lab code path as the orchestrator.

    ./venv/bin/python -m tier2.live tier2/probes/probe_ledger.py
    ./venv/bin/python -m tier2.live path/to/sample.py --timeout 60 --hold      # leave the guest up afterwards

What you see, in order: snapshot revert -> boot -> guest IP -> egress proof -> push -> runner starts -> every Tracee
event of the target's process tree as it is captured (time, pid, process, event, key args) -> runner sentinel ->
oracle report. With --hold the VM is NOT reverted at the end: the script prints the ssh command and a `virt-viewer`
command so you can poke at the guest yourself, then waits for Enter and only then powers it off and reverts.

Nothing here weakens containment: same preflight, same sealed network, same no-egress check. Read-only on the sample.
"""
import argparse, json, shlex, subprocess, sys, threading, time
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tier2 import orchestrator as orch
from tier2 import profiles as tier2_profiles, rules as tier2_rules

NOISE_ARGS = ("dev", "inode", "ctime", "flags", "stack", "mountns", "pidns", "inode_mode")


def fmt(ev):
    args = {a.get("name"): a.get("value") for a in ev.get("args") or []}
    keep = {k: v for k, v in args.items() if k not in NOISE_ARGS}
    s = ", ".join(f"{k}={json.dumps(v)[:70]}" for k, v in list(keep.items())[:4])
    t = time.strftime("%H:%M:%S", time.localtime(ev.get("timestamp", 0) / 1e9)) if ev.get("timestamp") else "--:--:--"
    return f"{t} pid={ev.get('processId'):<6} {str(ev.get('processName'))[:14]:14} {ev.get('eventName'):22} {s}"


def stream(g, outdir, stop):
    # tail -F the capture file inside the guest; each JSON line is one event.
    p = subprocess.Popen(["ssh", *g.ssh_opts, f"{orch.GUEST_USER}@{g.ip}",
                          f"while [ ! -f {outdir}/events.jsonl ]; do sleep 0.3; done; sudo tail -n +1 -F {outdir}/events.jsonl 2>/dev/null"],
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    n = 0
    try:
        for line in p.stdout:
            if stop.is_set():
                break
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            n += 1
            print("  EVT " + fmt(ev), flush=True)
    finally:
        p.kill()
        print(f"  (streamed {n} events)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", type=Path)
    ap.add_argument("--timeout", type=int, default=None, help="default: by category (profiles.TIMEOUT_S), 30 if unclassified")
    ap.add_argument("--category", action="append", default=[])
    ap.add_argument("--hold", action="store_true", help="keep the guest running after the run (no revert) until you press Enter")
    ap.add_argument("--skip-target-host-check", action="store_true")
    a = ap.parse_args()
    target = a.target.resolve()
    ns = argparse.Namespace(lab_dir=orch.DEFAULT_LAB_DIR, domain=orch.DEFAULT_DOMAIN, snapshot=orch.DEFAULT_SNAPSHOT,
                            network=orch.DEFAULT_NETWORK)
    print("preflight:", orch._preflight(ns))
    g = orch.Guest(ns)
    cats = [c for part in a.category for c in part.split(",") if c] or [tier2_profiles.UNCLASSIFIED]
    profile = tier2_profiles.plan_for(cats)
    timeout_s = a.timeout if a.timeout is not None else profile["timeout_s"]
    print(f"categories={profile['categories']} decoys={profile['decoy_sets']} families={profile['rule_families']} "
          f"time limit={timeout_s}s")
    evid = orch.RUNS_DIR / "live" / f"{target.stem}-{int(time.time())}"
    try:
        print("\n[1] revert to snapshot + cold boot"); g.reset(); g.boot()
        print(f"    guest up at {g.ip}; boot_id={g.ssh('cat /proc/sys/kernel/random/boot_id', timeout=20).stdout.decode().strip()}")
        print("[2] egress check:", g.verify_no_egress())
        print(f"    watch the screen too:  virt-viewer -c qemu:///system {orch.DEFAULT_DOMAIN}")
        g.push([orch.GUEST_RUNNER, orch.GUEST_DECOYS], orch.GUEST_STAGE)
        siblings = [target] + [p for p in target.parent.glob("*.py") if p != target]
        g.push(siblings, f"{orch.GUEST_STAGE}/in")
        cmd = (f"sudo python3 {orch.GUEST_STAGE}/runner.py {shlex.quote(f'{orch.GUEST_STAGE}/in/{target.name}')} "
               f"--outdir {orch.GUEST_OUTDIR} --timeout {timeout_s} --decoy-sets {shlex.quote(','.join(profile['decoy_sets']) or 'none')}")
        if a.skip_target_host_check:
            cmd += " --env HERMES_SKIP_TARGET_HOST_CHECK=1"
        print("[3] runner:", cmd, "\n    --- live Tracee events (target process tree only) ---")
        stop = threading.Event()
        th = threading.Thread(target=stream, args=(g, orch.GUEST_OUTDIR, stop), daemon=True)
        th.start()
        t0 = time.time()
        run = g.ssh(cmd, timeout=timeout_s + 120, check=False)
        time.sleep(2); stop.set(); th.join(timeout=5)
        print(f"    --- runner exited rc={run.returncode} after {time.time() - t0:.1f}s ---")
        g.pull_evidence(evid)
        done = json.loads((evid / "done.json").read_text())
        print("[4] sentinel:", {k: done.get(k) for k in ("status", "exit_code", "timed_out", "target_runtime_s", "event_total", "decoys_seeded", "decoy_error")})
        so = (evid / "target.stdout").read_bytes()[:2000].decode(errors="replace")
        se = (evid / "target.stderr").read_bytes()[:1000].decode(errors="replace")
        print("    target stdout:", so.strip()[:600] or "(empty)"); print("    target stderr:", se.strip()[:400] or "(empty)")
        rep = tier2_rules.analyze_evidence(evid, families=profile["rule_families"])
        oracle = tier2_profiles.evaluate(cats, rep)
        print("[5] signals:", list(rep["signals"]))
        for c in oracle["checks"]:
            print(f"      [{c['status']:12}] {c['category']}.{c['id']}")
        print(f"    evidence kept at {evid}")
        if a.hold:
            print(f"\nGuest is STILL UP (not reverted).  ssh: ssh -i {orch.DEFAULT_LAB_DIR / 'guest_key'} {orch.GUEST_USER}@{g.ip}")
            print("  inspect /var/tmp/hermes-run/ (capture), the decoys under ~hermes, then press Enter to power off + revert.")
            input()
    finally:
        g.reset()
        print("guest powered off and reverted.")


if __name__ == "__main__":
    main()
