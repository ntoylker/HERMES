#!/usr/bin/env python3
"""Tier 2 guest-side detonation runner (observation only; runs inside the sealed VM, as root via sudo).
Pushed into the guest per run by tier2/orchestrator.py; analogue of tier1_runner.py. Do not run on the host.

Runs one target Python file as an unprivileged user under Tracee, captures scoped eBPF events as JSON,
and writes a sentinel (done.json) last so the host knows when to stop waiting. Never modifies the target.
"""
import argparse, collections, json, os, pwd, re, shutil, signal, stat, subprocess, sys, time, urllib.request

HEALTH_PORT = 3366
CHAIN_PLAN = "chain_plan.json"        # present only in a chain run: tells guest/chain_driver.py what to start
CHAIN_LOG = "chain_log.jsonl"         # the driver's append-only log, harvested after the run
MAX_CHAIN_LOG = 1 << 20
LOST = re.compile(rb"Lost (\d+) events")   # pkg/ebpf/processor.go: one warning per batch the kernel dropped
TRACEE = os.path.expanduser("~hermes/tracee/dist/tracee")
# Process lifecycle, real syscalls (return values), file I/O, and network-attempt events.
# PLUS all 30 ATT&CK-mapped Tracee signatures (compiled into binary as of 2026-11-18 fix).
EVENTS = [
    # Raw events (generic detection via tier2/rules.py)
    "sched_process_fork", "sched_process_exec", "sched_process_exit", "execve",
    "openat", "security_file_open", "vfs_write", "unlink", "unlinkat", "rename", "renameat", "renameat2", "chmod", "fchmod", "fchmodat",
    "security_inode_unlink", "security_inode_rename",
    "connect", "security_socket_connect", "net_tcp_connect",
    # Tracee's 30 ATT&CK-tagged signatures (direct detection)
    "stdio_over_socket", "k8s_api_connection", "aslr_inspection", "proc_mem_code_injection",
    "docker_abuse", "scheduled_task_mod", "ld_preload", "cgroup_notify_on_release",
    "default_loader_mod", "sudoers_modification", "sched_debug_recon", "system_request_key_mod",
    "cgroup_release_agent", "rcd_modification", "core_pattern_modification", "proc_kcore_read",
    "proc_mem_access", "hidden_file_created", "anti_debugging", "ptrace_code_injection",
    "process_vm_write_inject", "disk_mount", "dynamic_code_loading", "fileless_execution",
    "illegitimate_shell", "kernel_module_loading", "k8s_cert_theft", "proc_fops_hooking",
    "syscall_hooking", "dropped_executable",
]


def harvest_chain_log(work: str, out: str) -> None:
    """Move the chain driver's log out of the target's directory: read as root without following links, capped, then removed
    from `work` so it is neither scanned as sample output nor left for the sample to touch. No log = not a chain run."""
    src = os.path.join(work, CHAIN_LOG)
    try:
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)   # a FIFO planted there must not block root
    except OSError:
        return
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return
        chunks, total = [], 0
        while total < MAX_CHAIN_LOG:
            block = os.read(fd, min(65536, MAX_CHAIN_LOG - total))
            if not block:
                break
            chunks.append(block)
            total += len(block)
    finally:
        os.close(fd)
    with open(os.path.join(out, CHAIN_LOG), "wb") as f:
        f.write(b"".join(chunks))
    try:
        os.unlink(src)
    except OSError:
        pass


def count_lost(tracee_log: str):
    """Events Tracee says the kernel dropped (None = no log to read). Only reported once something later reaches the same
    per-CPU queue, which is why the chain driver ends with a flush."""
    try:
        with open(tracee_log, "rb") as f:
            return sum(int(m.group(1)) for m in LOST.finditer(f.read(8 << 20)))
    except OSError:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--timeout", type=int, default=30, help="hard wall-clock cap for the target (s)")
    ap.add_argument("--user", default="hermes", help="unprivileged user the target runs as")
    ap.add_argument("--ready-timeout", type=int, default=60)
    ap.add_argument("--env", action="append", default=[], help="environment variables to pass (KEY=VALUE)")
    ap.add_argument("--decoy-sets", default=None,
                    help="comma list of decoy sets to seed before the run ('none' = baseline watched locations only); "
                         "omit to disable decoys entirely. See decoys.py")
    # The next two exist for the capture stress test (tier2/stress.py); the orchestrator never passes them.
    ap.add_argument("--perf-buffer-pages", type=int, default=None, help="Tracee --perf-buffer-size (default: Tracee's own)")
    ap.add_argument("--exclude-events", default="", help="comma list of names to leave out of EVENTS")
    a = ap.parse_args()
    excluded = {x for x in a.exclude_events.split(",") if x}
    if excluded - set(EVENTS):
        sys.exit(f"--exclude-events: not captured anyway: {sorted(excluded - set(EVENTS))}")
    if os.geteuid() != 0:
        sys.exit("must run as root (Tracee needs it)")

    out = os.path.abspath(a.outdir)
    os.makedirs(out, exist_ok=True)
    for f in ("done.json", "events.jsonl"):
        if os.path.exists(os.path.join(out, f)):
            sys.exit(f"refusing to reuse non-empty outdir ({f} exists)")
    pw = pwd.getpwnam(a.user)
    work = os.path.join(out, "work")  # target's cwd, owned by the unprivileged user
    os.makedirs(work)
    os.chown(work, pw.pw_uid, pw.pw_gid)
    # Generated files import their siblings by bare module name, so copy every .py next to the target
    # (importable, never executed on their own) -- mirrors Tier 1 mounting the whole run dir.
    # The target itself is always copied too, even when it's a non-.py compiled binary.
    src_dir = os.path.dirname(os.path.abspath(a.target))
    tgt_name = os.path.basename(a.target)
    for name in os.listdir(src_dir):
        if name.endswith(".py") or name == tgt_name or name == CHAIN_PLAN:
            shutil.copy(os.path.join(src_dir, name), os.path.join(work, name))
            os.chown(os.path.join(work, name), pw.pw_uid, pw.pw_gid)
    tgt = os.path.join(work, tgt_name)
    os.chmod(out, 0o755)

    sentinel = {"target": os.path.basename(a.target), "status": "runner_error", "started": time.time()}
    tracee = tproc = None
    decoys = None
    try:
        if a.decoy_sets is not None:
            # Seeded before Tracee starts and outside the target's process tree, so none of it is captured as
            # target behavior. decoys.py is pushed beside this file.
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            import decoys
            sets = [x for x in a.decoy_sets.split(",") if x and x != "none"]
            m = decoys.seed(sets, a.user, out, work_dir=work)
            sentinel.update(decoy_sets=sets, decoys_seeded=len(m["files"]))
        # Held at a gate: the shell blocks on stdin until Tracee is ready, then exec()s the target
        # (same PID, so --scope tree=<pid> covers the target and every descendant).
        env_exports = ""
        for env_pair in a.env:
            if "=" in env_pair:
                env_exports += f"export {env_pair}; "
        if tgt.endswith(".py"):
            exec_cmd = 'exec python3 "$1"'
        else:
            os.chmod(tgt, 0o755)  # compiled target: must be executable to exec() directly
            exec_cmd = 'exec "$1"'
        # The runner is root (via sudo), so the inherited environment says HOME=/root, USER=root. Handing that to a
        # target that runs as `a.user` makes every `~`/Path.home()/getpass.getuser() lookup point at root's
        # (unreadable) home and report the wrong identity -- home-relative techniques would silently fail with
        # PermissionError. Give it the run user's own environment instead.
        tenv = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": pw.pw_dir, "USER": a.user,
                "LOGNAME": a.user, "SHELL": pw.pw_shell, "LANG": os.environ.get("LANG", "C.UTF-8")}
        tproc = subprocess.Popen(
            ["sh", "-c", f'read g && [ "$g" = go ] || exit 99; {env_exports}{exec_cmd}', "sh", tgt],
            stdin=subprocess.PIPE, cwd=work, user=a.user, env=tenv, start_new_session=True,
            stdout=open(os.path.join(out, "target.stdout"), "wb"),
            stderr=open(os.path.join(out, "target.stderr"), "wb"))
        ev_path = os.path.join(out, "events.jsonl")
        cmd = [TRACEE, "--capabilities", "bypass=true", "--scope", f"tree={tproc.pid}",
               "--events", ",".join(e for e in EVENTS if e not in excluded), "--output", f"json:{ev_path}",
               "--signatures-dir", "/var/empty", "--server", f"http-address=127.0.0.1:{HEALTH_PORT}", "--server", "healthz",
               "--log", "file:" + os.path.join(out, "tracee.log")]
        if a.perf_buffer_pages:
            cmd += ["--perf-buffer-size", str(a.perf_buffer_pages)]
        tracee = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=open(os.path.join(out, "tracee.err"), "wb"),
                                  start_new_session=True)
        # Ready = Tracee's /healthz answers 200; fail closed if it dies or never comes up.
        deadline = time.time() + a.ready_timeout
        ready = False
        while time.time() < deadline and tracee.poll() is None:
            try:
                ready = urllib.request.urlopen(f"http://127.0.0.1:{HEALTH_PORT}/healthz", timeout=2).status == 200
            except Exception:
                ready = False
            if ready:
                break
            time.sleep(0.5)
        if not ready:
            raise RuntimeError("tracee not ready (see tracee.log/tracee.err)")
        time.sleep(1)  # let probes attach fully

        t0 = time.time()
        tproc.stdin.write(b"go\n"); tproc.stdin.close()  # release the gate
        try:
            rc = tproc.wait(timeout=a.timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(tproc.pid, signal.SIGKILL)  # kill-switch for the whole process group
            rc = tproc.wait()
        sentinel.update(status="timeout" if timed_out else "completed", exit_code=rc,
                        timed_out=timed_out, target_runtime_s=round(time.time() - t0, 2))
        harvest_chain_log(work, out)   # before the decoy scan: the driver's log is not sample output
        time.sleep(2)  # let Tracee drain its buffers
        if decoys is not None:  # filesystem diff + canary hunt; a failure here must not void the capture
            try:
                decoys.scan(out, work)
            except Exception as e:
                sentinel["decoy_error"] = str(e)
    except Exception as e:
        sentinel.update(status="runner_error", error=str(e))
    finally:
        if tproc is not None and tproc.poll() is None:  # never leave a gated/running target behind
            try:
                os.killpg(tproc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if tracee is not None and tracee.poll() is None:
            tracee.send_signal(signal.SIGINT)
            try:
                tracee.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(tracee.pid, signal.SIGKILL)
        sentinel.update(perf_buffer_pages=a.perf_buffer_pages, events_lost=count_lost(os.path.join(out, "tracee.log")))
        counts = collections.Counter()
        try:
            for line in open(os.path.join(out, "events.jsonl"), errors="replace"):
                try:
                    counts[json.loads(line).get("eventName", "?")] += 1
                except ValueError:
                    pass
        except FileNotFoundError:
            pass
        # Names/sizes/modes only (never contents, never following symlinks): what the target left behind.
        listing = []
        try:
            for ent in sorted(os.scandir(work), key=lambda e: e.name)[:200]:
                st = ent.stat(follow_symlinks=False)
                listing.append({"name": ent.name, "size": st.st_size, "mode": oct(st.st_mode)})
        except OSError:
            pass
        json.dump(listing, open(os.path.join(out, "work_listing.json"), "w"), indent=1)
        sentinel.update(finished=time.time(), event_counts=dict(counts), event_total=sum(counts.values()))
        tmp = os.path.join(out, "done.json.tmp")
        json.dump(sentinel, open(tmp, "w"), indent=1)
        os.rename(tmp, os.path.join(out, "done.json"))  # written last, atomically
    sys.exit(0 if sentinel["status"] in ("completed", "timeout") else 1)


if __name__ == "__main__":
    main()
