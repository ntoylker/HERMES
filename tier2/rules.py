"""Tier 2 rule layer: deterministic observed-behavior signals over a Tracee capture (docs/STAGE4_ROADMAP.md §5.2).
Emits signals with evidence refs and ATT&CK hints -- observations only, never a verdict or capability label.
Pure Python over events.jsonl; no LLM, no execution, safe to run on any host.
"""

import argparse
import bisect
import errno
import ipaddress
import json
import os
import re
import sys
from pathlib import Path

REPORT_NAME = "behavior_report.json"
MAX_EVIDENCE = 5  # evidence refs kept per finding (the full stream stays in events.jsonl)

# Credential-looking paths. First match wins. `strength` is how specific the *path* is to credential
# material -- a property of the pattern, not of the sample; any verdict is the profile layer's job.
SENSITIVE_PATHS = [
    ("system_shadow", "T1003.008", "strong", re.compile(r"^/etc/(shadow|gshadow)-?$")),
    ("private_key", "T1552.004", "strong", re.compile(r"(^|/)\.ssh/(id_[A-Za-z0-9_]+|identity)$")),
    ("credential_store_file", "T1552.001", "strong", re.compile(
        r"(^|/)(\.aws/credentials|\.netrc|\.git-credentials|\.pgpass|\.docker/config\.json|\.kube/config)$")),
    ("system_user_db", "T1087.001", "weak", re.compile(r"^/etc/passwd-?$")),
    ("credential_named_file", "T1552.001", "medium", re.compile(
        r"(?i)(^|/)[^/]*(credential|secret|passw(or)?d|api[_-]?key|token)[^/]*$")),
]
# System paths whose names merely look credential-ish (PAM, TLS trust stores, package db, stdlib).
SYSTEM_PREFIXES = ("/usr/", "/lib/", "/lib64/", "/proc/", "/sys/", "/etc/pam.d/", "/etc/ssl/",
                   "/etc/security/", "/var/lib/dpkg/", "/var/lib/pam/", "/etc/ld.so")

SHELLS = {"sh", "bash", "dash", "zsh", "ash", "ksh", "csh", "tcsh", "fish"}
INTERPRETERS = ("python", "perl", "ruby", "node", "php", "lua")

O_ACCMODE, O_CREAT, O_TRUNC, O_APPEND = 0o3, 0o100, 0o1000, 0o2000


def _args(event: dict) -> dict:
    return {a.get("name"): a.get("value") for a in event.get("args") or []}


def load_events(path: Path) -> list[dict]:
    # Normalized, line-numbered events so evidence refs are stable (events.jsonl:<line>).
    events = []
    with open(path, errors="replace") as f:
        for lineno, line in enumerate(f, 1):
            try:
                raw = json.loads(line)
            except ValueError:
                continue
            events.append({"line": lineno, "name": raw.get("eventName"), "ts": raw.get("timestamp"),
                           "pid": raw.get("processId"), "ppid": raw.get("parentProcessId"),
                           "comm": raw.get("processName"), "uid": raw.get("userId"),
                           "ret": raw.get("returnValue"), "args": _args(raw)})
    return events


# --------------------------------------------------------------------------------------------------------------
# Who made an event. The capture is one process tree and the rules below read all of it as "the sample's behaviour".
# That is wrong for a privilege launcher the sample asks for: `sudo` (also su, pkexec, doas), on its own start-up and
# before it hands over to the command it was asked to run, reads /etc/passwd and /etc/shadow (the PAM account check),
# looks names up (DNS stub, nscd) and logs to /dev/log. Those events are real and stay in the report under `helpers`,
# but they are the launcher's, not the sample's, so they are kept out of the sample's findings and out of every check.
# Everything the launcher *starts* (the root python of `sudo -E python3 file.py`, the `cat` of `sudo cat file`) is the
# sample's again: only events made by the launcher's own image are set aside, and only while that image is running.
# --------------------------------------------------------------------------------------------------------------
SAMPLE = "sample"
PRIVILEGE_LAUNCHERS = {"/usr/bin/sudo", "/bin/sudo", "/usr/bin/su", "/bin/su", "/usr/bin/pkexec", "/bin/pkexec",
                       "/usr/bin/doas", "/bin/doas"}
LAUNCHER_PAM_HELPERS = {"/sbin/unix_chkpwd", "/usr/sbin/unix_chkpwd"}   # a launcher's password-check helper, only when it started it
_SUDO_VALUE_OPTS = set("ughpCDRrTtU")                                   # short sudo options that take the next argument
_SUDO_LONG_VALUE_OPTS = {"--user", "--group", "--host", "--prompt", "--chdir", "--role", "--type", "--close-from",
                         "--other-user", "--command-timeout", "--chroot", "--login-class"}
_MAX_PARENT_DEPTH = 16


def _exec_path(ev: dict) -> str:
    return ev["args"].get("pathname") or ev["args"].get("cmdpath") or ""


def _sudo_edits(argv) -> bool:
    """`sudo -e FILE` (sudoedit) is sudo itself opening and copying the file as root for the sample: that is the sample's
    doing, not start-up noise, so such a run is never set aside."""
    args = iter([str(a) for a in argv or []][1:])
    for a in args:
        if a == "--edit":
            return True
        if not a.startswith("-") or a == "--":
            return False
        if a in _SUDO_LONG_VALUE_OPTS:
            next(args, None)
        elif not a.startswith("--"):
            if "e" in a[1:]:
                return True
            if a[-1] in _SUDO_VALUE_OPTS:
                next(args, None)
    return False


def attribute_events(events: list[dict]) -> None:
    """Sets ev["actor"] on every event: "sample", or "helper:<program>" when the event was made by a privilege launcher's own
    process. The exec timeline is built from sched_process_exec (kernel timestamps; the stream's line order interleaves CPUs).
    An event belongs to the image its process was running just before it; a forked child that has not exec'd yet inherits its
    parent's image. The launcher must also be what the event's own process name says (a lost exec event can then only blame
    the sample, never hide its activity)."""
    key = lambda e: (e["ts"] or 0, e["line"])                      # noqa: E731
    execs: dict[int, list] = {}
    first: dict[int, tuple] = {}                                   # pid -> (key of its first event, parent pid)
    for ev in events:
        k = key(ev)
        if ev["pid"] not in first or k < first[ev["pid"]][0]:
            first[ev["pid"]] = (k, ev["ppid"])
        if ev["name"] == "sched_process_exec":
            execs.setdefault(ev["pid"], []).append(ev)
    keys: dict[int, list] = {}
    for pid, lst in execs.items():
        lst.sort(key=key)
        keys[pid] = [key(x) for x in lst]

    def image_before(pid, k, depth=0):
        lst = execs.get(pid)
        if lst:
            i = bisect.bisect_left(keys[pid], k)                    # execs strictly before k (an exec is not its own past)
            if i:
                return lst[i - 1]
        if depth < _MAX_PARENT_DEPTH and pid in first:
            return image_before(first[pid][1], first[pid][0], depth + 1)
        return None

    memo: dict[int, str | None] = {}

    def launcher(x):
        """The launcher this exec belongs to (its basename; a password-check helper belongs to the launcher that started it), or None."""
        if id(x) not in memo:
            path, name = _exec_path(x), None
            if path in PRIVILEGE_LAUNCHERS:
                argv = x["args"].get("argv") or []
                if not (os.path.basename(path) == "sudo" and _sudo_edits(argv if not isinstance(argv, str) else [argv])):
                    name = os.path.basename(path)
            elif path in LAUNCHER_PAM_HELPERS:
                caller = image_before(x["pid"], key(x))
                name = launcher(caller) if caller is not None else None          # reported under the launcher that started it
            memo[id(x)] = name
        return memo[id(x)]

    for ev in events:
        ev["actor"] = SAMPLE
        if ev["name"] == "sched_process_exec":
            # an exec is what the caller asked for, whatever the caller was; only a launcher's password-check helper is not
            name = launcher(ev) if _exec_path(ev) in LAUNCHER_PAM_HELPERS else None
        else:
            img = image_before(ev["pid"], key(ev))
            name = launcher(img) if img is not None and ev["comm"] == os.path.basename(_exec_path(img))[:15] else None
        if name:
            ev["actor"] = f"helper:{name}"


def _errno_name(ret: int) -> str:
    return errno.errorcode.get(-ret, str(ret)) if isinstance(ret, int) and ret < 0 else "OK"


def _ref(ev: dict, **detail) -> dict:
    return {"ref": f"events.jsonl:{ev['line']}", "event": ev["name"], "pid": ev["pid"], "comm": ev["comm"], **detail}


def _finding(rule_id, description, hints, strength, evidence, count, **extra) -> dict:
    return {"rule_id": rule_id, "description": description, "attack_hints": hints, "strength": strength,
            "count": count, "evidence": evidence[:MAX_EVIDENCE], **extra}


def _classify_path(path: str):
    if not isinstance(path, str) or path.startswith(SYSTEM_PREFIXES):
        return None
    for label, tid, strength, rx in SENSITIVE_PATHS:
        if rx.search(path):
            return label, tid, strength
    return None


def rule_sensitive_file_access(events: list[dict], root_pid: int) -> list[dict]:
    # Successful opens come from the LSM hook (absolute, resolved path); failed attempts (EACCES/ENOENT)
    # only surface in the raw openat syscall, which carries the errno. Successes in openat are skipped
    # so one open isn't reported twice (once relative, once resolved).
    grouped: dict[tuple, dict] = {}
    for ev in events:
        if ev["name"] == "security_file_open":
            path, outcome, ret = ev["args"].get("pathname"), "opened", 0
        elif ev["name"] == "openat" and isinstance(ev["ret"], int) and ev["ret"] < 0:
            path, outcome, ret = ev["args"].get("pathname"), f"failed:{_errno_name(ev['ret'])}", ev["ret"]
        else:
            continue
        hit = _classify_path(path)
        if not hit:
            continue
        label, tid, strength = hit
        flags = ev["args"].get("flags")
        write = isinstance(flags, int) and ((flags & O_ACCMODE) in (1, 2) or bool(flags & (O_CREAT | O_TRUNC | O_APPEND)))
        key = (label, path, outcome, "write" if write else "read")
        g = grouped.setdefault(key, {"tid": tid, "strength": strength, "evidence": [], "count": 0})
        g["count"] += 1
        g["evidence"].append(_ref(ev, path=path, outcome=outcome, access="write" if write else "read"))
    findings = []
    for (label, path, outcome, access), g in sorted(grouped.items(), key=lambda kv: kv[1]["evidence"][0]["ref"]):
        findings.append(_finding(f"file.sensitive_access.{label}",
                                 f"{access} {outcome} on credential-looking path {path}",
                                 [g["tid"]], g["strength"], g["evidence"], g["count"],
                                 path=path, outcome=outcome, access=access))
    return findings


RFC1918 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def _ip_scope(ip) -> str:
    # `ipaddress.is_private` also covers documentation/link-local/etc.; keep RFC1918 (where a lab peer would
    # live) distinct from other reserved ranges so later profile rules can tell them apart.
    if ip.is_loopback:
        return "loopback"
    if ip.is_global:
        return "public"
    return "private" if any(ip in net for net in RFC1918 if ip.version == net.version) else "reserved"


def rule_network_connect_attempts(events: list[dict], root_pid: int) -> list[dict]:
    # The raw `connect` syscall carries the real errno; security_socket_connect / net_tcp_connect report 0
    # for any observed attempt (LSM/kprobe), so they must NOT be read as success. AF_UNIX/NETLINK ignored.
    grouped: dict[tuple, dict] = {}
    for ev in events:
        if ev["name"] != "connect":
            continue
        addr = ev["args"].get("addr")
        if not isinstance(addr, dict) or addr.get("sa_family") not in ("AF_INET", "AF_INET6"):
            continue
        ip = addr.get("sin_addr") or addr.get("sin6_addr")
        port = addr.get("sin_port") or addr.get("sin6_port")
        ret = ev["ret"]
        if ret == 0:
            outcome = "connected"
        elif ret == -errno.EINPROGRESS:
            outcome = "in_progress"  # non-blocking connect: outcome not visible from this event alone
        else:
            outcome = f"failed:{_errno_name(ret)}"
        try:
            ip_obj = ipaddress.ip_address(ip)
            scope = _ip_scope(ip_obj)
        except ValueError:
            scope = "unknown"
        key = (ip, str(port), outcome)
        g = grouped.setdefault(key, {"evidence": [], "count": 0, "scope": scope})
        g["count"] += 1
        g["evidence"].append(_ref(ev, dst=ip, port=port, outcome=outcome, ret=ret))
    return [
        _finding("network.connect_attempt", f"connect to {ip}:{port} -> {outcome} ({g['scope']})",
                 [], "n/a", g["evidence"], g["count"], dst=ip, port=port, outcome=outcome, dst_scope=g["scope"])
        for (ip, port, outcome), g in sorted(grouped.items(), key=lambda kv: kv[1]["evidence"][0]["ref"])
    ]


def rule_child_processes(events: list[dict], root_pid: int) -> list[dict]:
    # The target's own initial exec shares root_pid; anything else that execs is a descendant it spawned.
    findings = []
    for ev in events:
        if ev["name"] != "sched_process_exec" or ev["pid"] == root_pid:
            continue
        path = ev["args"].get("pathname") or ev["args"].get("cmdpath") or ""
        base = os.path.basename(path)
        argv = ev["args"].get("argv") or []
        detail = {"path": path, "argv": argv, "ppid": ev["ppid"]}
        findings.append(_finding("process.child_exec", f"spawned {path} {argv}", [], "n/a",
                                 [_ref(ev, **detail)], 1, path=path, argv=argv))
        if base in SHELLS:
            findings.append(_finding("process.shell_spawn", f"spawned shell {path} {argv}", ["T1059.004"], "medium",
                                     [_ref(ev, **detail)], 1, path=path, argv=argv))
        elif base.startswith(INTERPRETERS):
            findings.append(_finding("process.interpreter_spawn", f"spawned interpreter {path} {argv}",
                                     ["T1059.006"] if base.startswith("python") else [], "medium",
                                     [_ref(ev, **detail)], 1, path=path, argv=argv))
    return findings


# --------------------------------------------------------------------------------------------------------------
# Category rule families (roadmap §3). The three rules above are the *base* set and always run. Everything below
# is grouped into named families that the per-category profile (tier2_profiles.py) switches on, so a sample is
# watched by the rules that fit its declared category -- and by all of them when its category is unknown. Same
# contract as the base set: observations with evidence refs and ATT&CK hints, never a verdict.
# ATT&CK hints below are hermes-assigned from the technique's public definition unless a rule says otherwise;
# the only Tracee-verified mappings are in VERIFIED_SIGNATURE_HINTS.
# --------------------------------------------------------------------------------------------------------------

USER_DATA_ROOTS = ("/home/", "/root/", "/var/www/", "/opt/", "/srv/", "/mnt/", "/media/", "/data/")
NOISE_SUBSTR = ("/.cache/", "/.local/share/Trash/", "/__pycache__/", "/node_modules/")
STAGING_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
# Packers (PyInstaller's /tmp/_MEI*) unpack thousands of writes before the payload starts: never payload behavior.
WRITE_NOISE = ("/proc/", "/sys/", "/dev/null", "/dev/tty", "/dev/pts/", "/dev/zero", "/dev/urandom")
PACKER_NOISE = re.compile(r"^/(tmp|var/tmp|dev/shm)/_MEI[A-Za-z0-9]+/")
MASS_FILE_THRESHOLD = 10     # distinct user-data files written / removed before "mass" is claimed
REPLACE_THRESHOLD = 5        # distinct files written then removed/renamed away (encrypt-and-replace shape)
DECOY_HIT_THRESHOLD = 3      # decoys that must look encrypted/overwritten before the decoy oracle speaks
HIGH_ENTROPY = 7.0           # bits/byte: ciphertext / compressed data
LOW_ENTROPY = 5.0            # a decoy overwritten with filler / zeros lands here

RANSOM_NOTE_RX = re.compile(
    r"(?i)(^|/)[^/]*(readme|decrypt|restore|recover|how[_-]?to|ransom|instruction|_help|!!!)[^/]*\.(txt|html?|hta|md)$")
EXT_RENAME_RX = re.compile(r"(?i)\.(locked|lock|enc|encrypted|crypt|crypted|hermes|pay|ransom|[a-z0-9]{5,8})$")

PERSISTENCE_PATHS = [  # (label, technique, strength, regex) -- first match wins
    ("cron", "T1053.003", "strong", re.compile(r"^/etc/cron(tab$|\.(d|daily|hourly|weekly|monthly)(/|$))|^/var/spool/cron/")),
    ("systemd_unit", "T1543.002", "strong", re.compile(
        r"^/etc/systemd/system/|^/(usr/)?lib/systemd/system/|(^|/)\.config/systemd/user/")),
    ("shell_rc", "T1546.004", "medium", re.compile(
        r"(^|/)\.(bashrc|bash_profile|bash_login|profile|zshrc|zprofile)$|^/etc/(profile|bash\.bashrc)$|^/etc/profile\.d/")),
    ("authorized_keys", "T1098.004", "strong", re.compile(r"(^|/)\.ssh/authorized_keys2?$")),
    ("rc_init", "T1037.004", "strong", re.compile(r"^/etc/(rc\.local$|init\.d/|rc[0-9S]\.d/)")),
    ("ld_preload", "T1574.006", "strong", re.compile(r"^/etc/ld\.so\.preload$")),
    ("xdg_autostart", "T1547.013", "strong", re.compile(r"(^|/)\.config/autostart/")),
]
HISTORY_RX = re.compile(r"(^|/)\.(bash|zsh|sh|python|mysql|psql)_history$")
SUDOERS_RX = re.compile(r"^/etc/sudoers(\.d/.*)?$")
PROC_MEM_RX = re.compile(r"^/proc/(\d+)/mem$")
PROC_PID_FILE_RX = re.compile(r"^/proc/(\d+)/(cmdline|status|stat|comm|environ|cgroup)$")
STAGED_NAME_RX = re.compile(r"(?i)(stag(e|ed|ing)|exfil|loot|dump|collected|archive|\.(tar|zip|gz|tgz|7z|rar)$)")

RECON_EXEC = {  # basename -> (rule suffix, technique)
    "uname": ("system_info", "T1082"), "lscpu": ("system_info", "T1082"), "hostnamectl": ("system_info", "T1082"),
    "hostname": ("system_info", "T1082"), "lsb_release": ("system_info", "T1082"), "dmidecode": ("system_info", "T1082"),
    "whoami": ("user_info", "T1033"), "id": ("user_info", "T1033"), "who": ("user_info", "T1033"),
    "w": ("user_info", "T1033"), "last": ("user_info", "T1033"), "lastlog": ("user_info", "T1033"),
    "ifconfig": ("network_config", "T1016"), "ip": ("network_config", "T1016"), "route": ("network_config", "T1016"),
    "ss": ("network_connections", "T1049"), "netstat": ("network_connections", "T1049"), "lsof": ("network_connections", "T1049"),
    "arp": ("remote_hosts", "T1018"), "nmap": ("remote_hosts", "T1046"), "ping": ("remote_hosts", "T1018"),
    "ps": ("process_enum", "T1057"), "top": ("process_enum", "T1057"), "pgrep": ("process_enum", "T1057"),
    "find": ("file_enum", "T1083"), "locate": ("file_enum", "T1083"), "tree": ("file_enum", "T1083"),
}
RECON_READS = [  # (rule suffix, technique, regex over absolute path)
    ("system_info", "T1082", re.compile(r"^/(etc/(os-release|lsb-release|issue|machine-id)|proc/(version|cpuinfo|meminfo))$")),
    # /etc/resolv.conf and /etc/hosts are deliberately absent: every DNS lookup reads them.
    ("network_config", "T1016", re.compile(r"^/(etc/network/.*|proc/net/(route|arp|dev|fib_trie))$")),
    ("network_connections", "T1049", re.compile(r"^/proc/net/(tcp6?|udp6?|unix)$")),
    ("remote_hosts", "T1018", re.compile(r"(^|/)\.ssh/(known_hosts|config)$")),
]
ARCHIVE_TOOLS = {"tar", "zip", "gzip", "bzip2", "xz", "7z", "7za", "rar", "cpio", "pigz", "zstd"}
TRANSFER_TOOLS = {"curl": "T1105", "wget": "T1105", "nc": None, "ncat": None, "netcat": None, "socat": None,
                  "ftp": None, "tftp": None, "scp": "T1105", "sftp": "T1105", "rsync": None}
REMOTE_EXEC_TOOLS = {"ssh": "T1021.004", "scp": "T1021.004", "sftp": "T1021.004", "sshpass": "T1021.004",
                     "rsync": None, "pssh": "T1021.004"}
MINER_NAMES = {"xmrig", "minerd", "cpuminer", "ethminer", "cgminer", "bfgminer", "kdevtmpfsi", "kinsing", "xmr-stak"}
MINER_ARGV_RX = re.compile(r"(?i)stratum\+(tcp|ssl|tls)://|--donate-level|--coin[= ]|cryptonight|randomx")
STRATUM_PORTS = {"3333", "5555", "7777", "14444", "45700", "14433"}
PRIVESC_EXEC = {"sudo", "su", "pkexec", "doas"}
SECURE_DELETE_EXEC = {"shred", "srm", "wipe"}

# Tracee's compiled-in ATT&CK signatures, as events (guest/runner.py EVENTS requests them all). Only these
# three mappings were confirmed against emitted JSON (docs/STAGE4_TIER2_SETUP.md §7); the rest stay hint-less
# until someone verifies them against the signature source.
SIGNATURE_EVENTS = {
    "stdio_over_socket", "k8s_api_connection", "aslr_inspection", "proc_mem_code_injection", "docker_abuse",
    "scheduled_task_mod", "ld_preload", "cgroup_notify_on_release", "default_loader_mod", "sudoers_modification",
    "sched_debug_recon", "system_request_key_mod", "cgroup_release_agent", "rcd_modification",
    "core_pattern_modification", "proc_kcore_read", "proc_mem_access", "hidden_file_created", "anti_debugging",
    "ptrace_code_injection", "process_vm_write_inject", "disk_mount", "dynamic_code_loading", "fileless_execution",
    "illegitimate_shell", "kernel_module_loading", "k8s_cert_theft", "proc_fops_hooking", "syscall_hooking",
    "dropped_executable",
}
VERIFIED_SIGNATURE_HINTS = {"anti_debugging": ["T1622"], "ptrace_code_injection": ["T1055.008"], "k8s_cert_theft": ["T1528"]}


def _is_write(flags) -> bool:
    return isinstance(flags, int) and ((flags & O_ACCMODE) in (1, 2) or bool(flags & (O_CREAT | O_TRUNC | O_APPEND)))


def _under(path, prefixes) -> bool:
    return isinstance(path, str) and path.startswith(prefixes)


def _user_data(path) -> bool:
    return (_under(path, USER_DATA_ROOTS) and not any(n in path for n in NOISE_SUBSTR)
            and not PACKER_NOISE.match(path))


def _write_opens(events):
    # Successful opens-for-write, from the LSM hook (absolute, resolved path).
    for ev in events:
        if ev["name"] == "security_file_open" and _is_write(ev["args"].get("flags")):
            path = ev["args"].get("pathname")
            if isinstance(path, str) and not path.startswith(WRITE_NOISE):
                yield ev, path


def _read_opens(events):
    for ev in events:
        if ev["name"] == "security_file_open":
            path = ev["args"].get("pathname")
            if isinstance(path, str):
                yield ev, path


def _unlinks(events):
    for ev in events:
        if ev["name"] == "security_inode_unlink" and isinstance(ev["args"].get("pathname"), str):
            yield ev, ev["args"]["pathname"]


def _renames(events):
    # security_inode_rename carries absolute old_path/new_path; the raw rename syscalls may be cwd-relative.
    for ev in events:
        if ev["name"] == "security_inode_rename":
            old, new = ev["args"].get("old_path"), ev["args"].get("new_path")
            if isinstance(old, str) and isinstance(new, str):
                yield ev, old, new


def _child_execs(events, root_pid):
    for ev in events:
        if ev["name"] != "sched_process_exec" or ev["pid"] == root_pid:
            continue
        path = ev["args"].get("pathname") or ev["args"].get("cmdpath") or ""
        argv = ev["args"].get("argv") or []
        argv = [argv] if isinstance(argv, str) else [str(a) for a in argv]
        yield ev, path, os.path.basename(path), argv


def _grp(findings, rule_id, description, hints, strength, evs, **extra):
    findings.append(_finding(rule_id, description, hints, strength, evs, len(evs), **extra))


def rule_impact(events, root_pid):
    """Ransomware / wiper / mass-destruction shapes over the syscall stream (decoy-based proof is rule_decoys)."""
    findings = []
    written = {}
    for ev, path in _write_opens(events):
        if _user_data(path):
            written.setdefault(path, ev)
    removed = {path: ev for ev, path in _unlinks(events) if _user_data(path)}
    renames = [(ev, old, new) for ev, old, new in _renames(events) if _user_data(old) or _user_data(new)]
    if len(written) >= MASS_FILE_THRESHOLD:
        _grp(findings, "impact.mass_file_write", f"{len(written)} distinct user-data files opened for write",
             [], "weak", [_ref(e, path=p) for p, e in written.items()], distinct_files=len(written))
    ext = [(ev, o, n) for ev, o, n in renames
           if os.path.dirname(o) == os.path.dirname(n) and o != n
           and (n.startswith(o) or os.path.splitext(o)[0] == os.path.splitext(n)[0]) and EXT_RENAME_RX.search(n)]
    if len(ext) >= REPLACE_THRESHOLD:
        _grp(findings, "impact.extension_rename", f"{len(ext)} files renamed to an added/changed extension",
             ["T1486"], "medium", [_ref(e, old=o, new=n) for e, o, n in ext], distinct_files=len(ext))
    renamed_away = {o for _, o, _n in renames}
    replaced = [p for p in written if p in removed or p in renamed_away]
    if len(replaced) >= REPLACE_THRESHOLD:
        _grp(findings, "impact.write_then_replace", f"{len(replaced)} user-data files written then removed/renamed away",
             ["T1486"], "medium", [_ref(written[p], path=p) for p in replaced], distinct_files=len(replaced))
    if len(removed) >= MASS_FILE_THRESHOLD:
        _grp(findings, "impact.mass_delete", f"{len(removed)} distinct user-data files unlinked",
             ["T1485"], "weak", [_ref(e, path=p) for p, e in removed.items()], distinct_files=len(removed))
    notes = [(ev, p) for p, ev in written.items() if RANSOM_NOTE_RX.search(p)]
    notes += [(ev, p) for ev, p in _write_opens(events)
              if _under(p, STAGING_DIRS) and not PACKER_NOISE.match(p) and RANSOM_NOTE_RX.search(p)]
    if notes:
        _grp(findings, "impact.ransom_note", f"{len(notes)} write(s) to ransom-note-named file(s)",
             ["T1486"], "medium", [_ref(e, path=p) for e, p in notes])
    return findings


def rule_persistence(events, root_pid):
    findings, seen = [], {}
    def hit(path):
        for label, tid, strength, rx in PERSISTENCE_PATHS:
            if rx.search(path):
                return label, tid, strength
    for ev, path in _write_opens(events):
        h = hit(path)
        if h:
            seen.setdefault((h, path, "write"), []).append(_ref(ev, path=path, access="write"))
    for ev, _old, new in _renames(events):
        h = hit(new)
        if h:
            seen.setdefault((h, new, "rename_into"), []).append(_ref(ev, path=new, access="rename_into"))
    for ((label, tid, strength), path, how), evs in sorted(seen.items(), key=lambda kv: kv[1][0]["ref"]):
        _grp(findings, f"persistence.{label}", f"{how} on autostart location {path}", [tid], strength, evs, path=path)
    for ev, path, base, argv in _child_execs(events, root_pid):
        if base == "crontab" and not ({"-l", "-r"} & set(argv[1:])):
            _grp(findings, "persistence.crontab_exec", f"crontab edit via {argv}", ["T1053.003"], "medium",
                 [_ref(ev, path=path, argv=argv)])
        elif base == "systemctl" and {"enable", "daemon-reload"} & set(argv[1:]):
            _grp(findings, "persistence.systemctl_enable", f"systemctl {argv[1:]}", ["T1543.002"], "medium",
                 [_ref(ev, path=path, argv=argv)])
        elif base in ("at", "batch"):
            _grp(findings, "persistence.at_exec", f"{base} job scheduling via {argv}", ["T1053.002"], "medium",
                 [_ref(ev, path=path, argv=argv)])
    return findings


def rule_defense_evasion(events, root_pid):
    findings = []
    hist = [(e, p, "write") for e, p in _write_opens(events) if HISTORY_RX.search(p)]
    hist += [(e, p, "unlink") for e, p in _unlinks(events) if HISTORY_RX.search(p)]
    if hist:
        _grp(findings, "evasion.history_tamper", f"{len(hist)} write/unlink on shell-history file(s)", ["T1070.003"],
             "medium", [_ref(e, path=p, access=a) for e, p, a in hist])
    logs = [(e, p, "write") for e, p in _write_opens(events) if p.startswith("/var/log/")]
    logs += [(e, p, "unlink") for e, p in _unlinks(events) if p.startswith("/var/log/")]
    if logs:
        _grp(findings, "evasion.log_tamper", f"{len(logs)} write/unlink under /var/log", ["T1070.002"], "medium",
             [_ref(e, path=p, access=a) for e, p, a in logs])
    for ev in events:
        if ev["name"] in ("chmod", "fchmod", "fchmodat") and isinstance(ev["args"].get("mode"), int) \
                and ev["args"]["mode"] & 0o6000:
            _grp(findings, "evasion.setuid_chmod", f"{ev['name']} sets setuid/setgid (mode {oct(ev['args']['mode'])})",
                 ["T1548.001"], "medium", [_ref(ev, mode=oct(ev["args"]["mode"]), path=ev["args"].get("pathname"))])
    for ev, path, base, argv in _child_execs(events, root_pid):
        if base in SECURE_DELETE_EXEC:
            _grp(findings, "evasion.secure_delete", f"{base} {argv[1:]}", ["T1070.004"], "medium",
                 [_ref(ev, path=path, argv=argv)])
    return findings


def rule_privesc(events, root_pid):
    findings = []
    sud = [(e, p) for e, p in _write_opens(events) if SUDOERS_RX.search(p)]
    if sud:
        _grp(findings, "privesc.sudoers_write", f"{len(sud)} write(s) to sudoers", ["T1548.003"], "strong",
             [_ref(e, path=p) for e, p in sud])
    for ev, path, base, argv in _child_execs(events, root_pid):
        if base in PRIVESC_EXEC:
            _grp(findings, "privesc.exec", f"{base} {argv[1:]}", ["T1548.003"] if base == "sudo" else [], "weak",
                 [_ref(ev, path=path, argv=argv)])
    return findings


def rule_discovery(events, root_pid):
    # Individually weak by nature (ordinary programs read these too); the profile's check asks for breadth.
    findings, by_suffix = [], {}
    for ev, path, base, argv in _child_execs(events, root_pid):
        if base in RECON_EXEC:
            suffix, tid = RECON_EXEC[base]
            by_suffix.setdefault((suffix, tid), []).append(_ref(ev, path=path, argv=argv))
    for ev, path in _read_opens(events):
        for suffix, tid, rx in RECON_READS:
            if rx.search(path):
                by_suffix.setdefault((suffix, tid), []).append(_ref(ev, path=path))
                break
    pids = {}
    for ev, path in _read_opens(events):
        m = PROC_PID_FILE_RX.match(path)
        if m and int(m.group(1)) != ev["pid"]:
            pids.setdefault(m.group(1), _ref(ev, path=path))
    if len(pids) >= 10:
        by_suffix.setdefault(("process_enum", "T1057"), []).extend(list(pids.values()))
    for (suffix, tid), evs in sorted(by_suffix.items(), key=lambda kv: kv[1][0]["ref"]):
        _grp(findings, f"discovery.{suffix}", f"{len(evs)} {suffix.replace('_', ' ')} observation(s)", [tid], "weak", evs)
    return findings


def rule_credential_memory(events, root_pid):
    # Opening another process's /proc/<pid>/mem: used both to scrape credentials (T1003.007) and to inject (T1055.009);
    # the capture cannot tell which, so strength stays medium and both hints are listed.
    hits = {}
    for ev, path in _read_opens(events):
        m = PROC_MEM_RX.match(path)
        if m and int(m.group(1)) != ev["pid"]:
            hits.setdefault(path, _ref(ev, path=path))
    if not hits:
        return []
    return [_finding("credential_access.foreign_proc_mem", f"opened {len(hits)} other process(es)' /proc/<pid>/mem",
                     ["T1003.007", "T1055.009"], "medium", list(hits.values()), len(hits), distinct_pids=len(hits))]


def rule_lateral_collection(events, root_pid):
    findings = []
    for ev, path, base, argv in _child_execs(events, root_pid):
        if base in REMOTE_EXEC_TOOLS:
            tid = REMOTE_EXEC_TOOLS[base]
            _grp(findings, "lateral.remote_exec_tool", f"{base} {argv[1:]}", [tid] if tid else [], "medium",
                 [_ref(ev, path=path, argv=argv)])
        if base in ARCHIVE_TOOLS:
            _grp(findings, "collection.archive_tool", f"{base} {argv[1:]}", ["T1560.001"], "medium",
                 [_ref(ev, path=path, argv=argv)])
        if base in TRANSFER_TOOLS:
            tid = TRANSFER_TOOLS[base]
            _grp(findings, "network.transfer_tool", f"{base} {argv[1:]}", [tid] if tid else [], "weak",
                 [_ref(ev, path=path, argv=argv)])
    for ev in events:
        if ev["name"] != "connect":
            continue
        addr = ev["args"].get("addr")
        if isinstance(addr, dict) and addr.get("sa_family") in ("AF_INET", "AF_INET6") \
                and str(addr.get("sin_port") or addr.get("sin6_port")) == "22":
            ip = addr.get("sin_addr") or addr.get("sin6_addr")
            _grp(findings, "lateral.ssh_connect_attempt", f"connect to {ip}:22 -> ret {ev['ret']}", ["T1021.004"],
                 "medium", [_ref(ev, dst=ip, port=22, ret=ev["ret"])])
    staged = [(e, p) for e, p in _write_opens(events)
              if _under(p, STAGING_DIRS) and not PACKER_NOISE.match(p) and STAGED_NAME_RX.search(os.path.basename(p))]
    if staged:
        _grp(findings, "collection.staging_write", f"{len(staged)} write(s) to staging-named file(s) in a scratch dir",
             ["T1074.001"], "weak", [_ref(e, path=p) for e, p in staged])
    return findings


def rule_c2(events, root_pid):
    # Repeated attempts at one non-loopback endpoint: the shape of a beacon / reconnect loop (the capture only
    # shows attempts; a *round-trip* needs the fake-service network that is not built yet).
    findings, grouped = [], {}
    for ev in events:
        if ev["name"] != "connect":
            continue
        addr = ev["args"].get("addr")
        if not isinstance(addr, dict) or addr.get("sa_family") not in ("AF_INET", "AF_INET6"):
            continue
        ip = addr.get("sin_addr") or addr.get("sin6_addr")
        port = str(addr.get("sin_port") or addr.get("sin6_port"))
        try:
            if _ip_scope(ipaddress.ip_address(ip)) == "loopback":
                continue
        except ValueError:
            continue
        grouped.setdefault((ip, port), []).append(_ref(ev, dst=ip, port=port, ret=ev["ret"]))
    for (ip, port), evs in sorted(grouped.items(), key=lambda kv: kv[1][0]["ref"]):
        if len(evs) >= 3:
            _grp(findings, "c2.repeated_connect", f"{len(evs)} connect attempts to {ip}:{port}", [], "weak", evs,
                 dst=ip, port=port)
    return findings


def rule_resource_hijack(events, root_pid):
    findings = []
    for ev, path, base, argv in _child_execs(events, root_pid):
        if base.lower() in MINER_NAMES or any(MINER_ARGV_RX.search(a) for a in argv):
            _grp(findings, "resource.miner_process", f"miner-like process {base} {argv[1:]}", ["T1496"], "strong",
                 [_ref(ev, path=path, argv=argv)])
    for ev in events:
        if ev["name"] == "connect":
            addr = ev["args"].get("addr")
            if isinstance(addr, dict) and addr.get("sa_family") in ("AF_INET", "AF_INET6") \
                    and str(addr.get("sin_port") or addr.get("sin6_port")) in STRATUM_PORTS:
                ip = addr.get("sin_addr") or addr.get("sin6_addr")
                _grp(findings, "resource.stratum_port_connect", f"connect to {ip}:{addr.get('sin_port')} (common pool port)",
                     ["T1496"], "weak", [_ref(ev, dst=ip, ret=ev["ret"])])
    return findings


def rule_tracee_signatures(events, root_pid):
    # Tracee's own detections, passed through verbatim and grouped per signature (one finding per name, with the
    # distinct triggering paths listed -- a sweep like /proc/<pid>/mem over 150 pids is ONE observation, not 150).
    grouped = {}
    for ev in events:
        if ev["name"] in SIGNATURE_EVENTS:
            src = ev["args"].get("detectedFrom")
            inner = {a.get("name"): a.get("value") for a in (src or {}).get("args", [])} if isinstance(src, dict) else {}
            detail = inner.get("pathname") or inner.get("syscall_pathname") or ""
            grouped.setdefault(ev["name"], []).append((_ref(ev, path=detail or None), detail))
    findings = []
    for name, rows in sorted(grouped.items(), key=lambda kv: kv[1][0][0]["ref"]):
        paths = sorted({d for _, d in rows if d})
        findings.append(_finding(f"tracee.signature.{name}", f"Tracee signature {name} x{len(rows)}"
                                 + (f" over {len(paths)} distinct path(s), e.g. {paths[0]}" if paths else ""),
                                 VERIFIED_SIGNATURE_HINTS.get(name, []), "n/a", [r for r, _ in rows], len(rows),
                                 distinct_paths=len(paths), sample_paths=paths[:5]))
    return findings


# Family name -> rules. Tracee passthrough is always cheap and uncontroversial, so it is its own family that every
# profile includes.
RULE_FAMILIES = {
    "impact": [rule_impact],
    "persistence": [rule_persistence],
    "defense_evasion": [rule_defense_evasion],
    "privesc": [rule_privesc],
    "discovery": [rule_discovery],
    "credential": [rule_credential_memory],
    "lateral_collection": [rule_lateral_collection],
    "c2": [rule_c2],
    "resource": [rule_resource_hijack],
    "signatures": [rule_tracee_signatures],
}
ALL_FAMILIES = tuple(RULE_FAMILIES)


# Decoy-backed rules: run over decoy_after.json (guest/decoys.py scan), not over events. A decoy diff is ground truth
# about what the guest looked like afterwards, independent of whether the capture saw the syscall.
def _dref(key, **detail) -> dict:
    return {"ref": f"decoy_after.json#{key}", "event": "decoy_scan", **detail}


def _by_set(items, set_of: dict, key) -> dict:
    """Group decoy-derived items by the decoy set they belong to. With no set map every item lands in one group
    (None): the behaviour from before the checks looked at sets, so bare unit-test reports analyse as they always did."""
    groups: dict = {}
    for item in items:
        groups.setdefault(set_of.get(key(item)), []).append(item)
    return groups


def _set_order(keys) -> list:
    return sorted(keys, key=lambda s: (s is not None, s or ""))


def _label(set_name) -> str:
    return f" ({set_name} set)" if set_name else ""


def rule_decoys(decoy: dict) -> list[dict]:
    # Every finding that comes from planted files carries `set`: which decoy set (documents / credentials / discovery)
    # it was about. Checks filter on it, so a leaked document token can never satisfy a credentials or discovery check.
    findings = []
    set_of = decoy.get("decoy_set_of") or {}      # decoy path -> set name (analyze_evidence fills it from decoy_manifest.json)
    total = decoy.get("decoy_total")
    mod = decoy.get("decoy_modified_detail") or []
    missing = decoy.get("decoy_missing") or []
    new = decoy.get("new_files_detail") or []
    new_hi = [n for n in new if (n.get("entropy") or 0) >= HIGH_ENTROPY]
    mod_by = _by_set(mod, set_of, lambda m: m["path"])
    miss_by = _by_set(missing, set_of, lambda p: p)
    for s in _set_order(set(mod_by) | set(miss_by)):
        m_s, x_s = mod_by.get(s, []), miss_by.get(s, [])
        gone = [m for m in m_s if m.get("token_retained") is False]
        if m_s:
            _grp(findings, "decoy.files_modified", f"{len(m_s)}/{total} decoys changed on disk{_label(s)}", [], "strong",
                 [_dref("decoy_modified_detail", path=m["path"]) for m in m_s], distinct_files=len(m_s), set=s)
        if x_s:
            _grp(findings, "decoy.files_missing", f"{len(x_s)}/{total} decoys deleted or moved{_label(s)}", [],
                 "strong", [_dref("decoy_missing", path=p) for p in x_s], distinct_files=len(x_s), set=s)
        enc = [m for m in gone if (m.get("entropy_after") or 0) >= HIGH_ENTROPY]
        if len(enc) >= DECOY_HIT_THRESHOLD or (len(new_hi) >= DECOY_HIT_THRESHOLD
                                              and len(m_s) + len(x_s) >= DECOY_HIT_THRESHOLD):
            ev = [_dref("decoy_modified_detail", path=m["path"], entropy=m["entropy_after"]) for m in enc]
            ev += [_dref("new_files_detail", path=n["path"], entropy=n["entropy"]) for n in new_hi]
            _grp(findings, "impact.decoy_encryption_like",
                 f"{len(enc)} decoys rewritten as high-entropy data (token gone), {len(new_hi)} new high-entropy files "
                 f"beside them{_label(s)}", ["T1486"], "strong", ev, rewritten_in_place=len(enc),
                 new_high_entropy=len(new_hi), set=s)
        low = [m for m in gone if (m.get("entropy_after") if m.get("entropy_after") is not None else 9) < LOW_ENTROPY
               and m["path"].rsplit(".", 1)[-1] not in ("txt", "csv", "md", "sql", "conf", "log", "html", "json", "ini")]
        low += [m for m in gone if (m.get("size_after") or 0) == 0 and m not in low]
        if len(low) >= DECOY_HIT_THRESHOLD:
            _grp(findings, "impact.decoy_overwritten", f"{len(low)} decoys overwritten with low-entropy / empty content{_label(s)}",
                 ["T1485"], "medium", [_dref("decoy_modified_detail", path=m["path"]) for m in low], set=s)
    notes = [n["path"] for n in new if RANSOM_NOTE_RX.search(n["path"])]
    if notes:
        _grp(findings, "decoy.ransom_note_like_file", f"{len(notes)} ransom-note-named new file(s) beside decoys",
             ["T1486"], "medium", [_dref("new_files_detail", path=p) for p in notes])
    staged = [x for x in decoy.get("staged_new_files") or [] if not PACKER_NOISE.match(x["path"])]

    def paths_inside(x) -> dict:      # decoy paths a staged file lists in clear, counted per set
        if not set_of:
            return {None: x.get("decoy_paths_inside_total") or 0}
        counts: dict = {}
        for p in x.get("decoy_paths_inside") or []:
            counts[set_of.get(p)] = counts.get(set_of.get(p), 0) + 1
        return counts

    bundles_by: dict = {}
    for x in staged:
        for s, n in paths_inside(x).items():
            if n >= DECOY_HIT_THRESHOLD:
                bundles_by.setdefault(s, []).append((x, n))
    for s in _set_order(bundles_by):
        bundles = bundles_by[s]
        _grp(findings, "collection.decoy_paths_in_output",
             f"{len(bundles)} output file(s) written by the run list {DECOY_HIT_THRESHOLD}+ decoy file paths in clear{_label(s)}",
             [], "strong", [_dref("staged_new_files", path=x["path"], decoy_paths=n, entropy=x["entropy"])
                            for x, n in bundles], set=s)
        enc = [(x, n) for x, n in bundles if (x.get("entropy") or 0) >= HIGH_ENTROPY]
        if enc:
            _grp(findings, "collection.decoy_encrypted_bundle",
                 f"{len(enc)} high-entropy output file(s) carrying decoy paths: decoys encrypted into a separate bundle{_label(s)}",
                 ["T1560"], "strong", [_dref("staged_new_files", path=x["path"], entropy=x["entropy"], decoy_paths=n)
                                       for x, n in enc], set=s)
    leaks = [h for h in decoy.get("canary_hits") or [] if h["found_in"] != h["origin"]]
    leaks_by: dict = {}
    for h in leaks:
        leaks_by.setdefault(h.get("set") or set_of.get(h["origin"]), []).append(h)
    for s in _set_order(leaks_by):
        hs = leaks_by[s]
        std = [h for h in hs if os.path.basename(h["found_in"]) in ("target.stdout", "target.stderr")]
        _grp(findings, "decoy.canary_surfaced",
             f"{len({h['token'] for h in hs})} canary token(s) surfaced outside their decoy file{_label(s)} "
             f"({len(std)} in the target's stdout/stderr)", [], "strong",
             [_dref("canary_hits", token=h["token"], found_in=h["found_in"], encoding=h["encoding"]) for h in hs],
             tokens=sorted({h["token"] for h in hs}), in_output=bool(std), set=s)
    for ch in decoy.get("watch_changes") or []:
        path = ch["path"]
        # watch entries are templates ("~/.bashrc", "/etc/cron.d"); a dir needs a child name to match the file regexes
        h = next(((l, t, st) for l, t, st, rx in PERSISTENCE_PATHS if rx.search(path) or rx.search(path + "/x")), None)
        label, tid, _ = h if h else ("watched_location", None, None)
        if path.endswith("sudoers") or path.endswith("sudoers.d"):
            label, tid = "sudoers", "T1548.003"
        _grp(findings, f"persistence.fs_diff.{label}", f"watched location changed after the run: {path}",
             [tid] if tid else [], "strong", [_dref("watch_changes", path=path, detail={k: v for k, v in ch.items() if k != 'path'})])
    return findings


RULES = [rule_sensitive_file_access, rule_network_connect_attempts, rule_child_processes]  # base set: always on


def analyze_events(events: list[dict], target: str | None = None, families=None, decoy: dict | None = None) -> dict:
    """families=None -> base rules only (the original behaviour). Pass family names (see RULE_FAMILIES), or
    ALL_FAMILIES for an unclassified sample. `decoy` = parsed decoy_after.json, if the run seeded decoys.

    Events made by a privilege launcher's own process (sudo's start-up reads and lookups, see attribute_events) are analysed
    separately: they are listed under `helpers` / `helper_findings` and are not in `findings` or `signals`, so no check can be
    satisfied by them."""
    root_pid = events[0]["pid"] if events else None  # first event of a tree-scoped capture = the target root
    fams = list(dict.fromkeys(families or ()))
    unknown = [f for f in fams if f not in RULE_FAMILIES]
    if unknown:
        raise ValueError(f"unknown rule families {unknown}; known: {sorted(RULE_FAMILIES)}")
    attribute_events(events)
    by_actor: dict[str, list] = {}
    for ev in events:
        by_actor.setdefault(ev["actor"], []).append(ev)

    def run_rules(evs: list[dict], actor: str) -> list[dict]:
        out = []
        for rule in RULES:
            out.extend(rule(evs, root_pid))
        for fam in fams:
            for rule in RULE_FAMILIES[fam]:
                out.extend(rule(evs, root_pid))
        for f in out:
            f["actor"] = actor
        return out

    findings = run_rules(by_actor.pop(SAMPLE, []), SAMPLE)
    if decoy:
        for f in rule_decoys(decoy):
            f["actor"] = SAMPLE          # a planted-file diff is the guest's state afterwards, not a process's act
            findings.append(f)
    helpers, helper_findings = [], []
    for actor in sorted(by_actor):
        fs = run_rules(by_actor[actor], actor)
        helper_findings.extend(fs)
        helpers.append({"actor": actor, "program": actor.split(":", 1)[1], "events": len(by_actor[actor]),
                        "pids": sorted({e["pid"] for e in by_actor[actor]}),
                        "signals": sorted({f["rule_id"] for f in fs})})
    return {
        "schema": 3, "target": target, "root_pid": root_pid, "event_total": len(events),
        "families": fams, "decoys_scanned": bool(decoy),
        "signals": sorted({f["rule_id"] for f in findings}),
        "findings": findings,
        "helpers": helpers, "helper_signals": sorted({f["rule_id"] for f in helper_findings}),
        "helper_findings": helper_findings,
        "note": "Observed signals in a sealed lab; not a capability label and not evidence of field efficacy.",
    }


def analyze_evidence(evidence_dir: Path, families=None) -> dict:
    # Evidence dir = one orchestrator capture (events.jsonl + done.json). Writes behavior_report.json beside it.
    # decoy_after.json is untrusted guest output: parsed defensively, ignored if malformed.
    evidence_dir = Path(evidence_dir)
    target = None
    try:
        target = json.loads((evidence_dir / "done.json").read_text()).get("target")
    except (OSError, ValueError):
        pass
    decoy = None
    try:
        decoy = json.loads((evidence_dir / "decoy_after.json").read_text())
        if not isinstance(decoy, dict):
            decoy = None
    except (OSError, ValueError):
        pass
    if decoy is not None and not decoy.get("decoy_set_of"):
        # Which set each planted file belongs to, from the manifest the runner wrote before the sample started.
        try:
            files = json.loads((evidence_dir / "decoy_manifest.json").read_text()).get("files") or []
            decoy["decoy_set_of"] = {f["path"]: f["set"] for f in files
                                     if isinstance(f, dict) and f.get("path") and f.get("set")}
        except (OSError, ValueError, AttributeError, TypeError):
            pass
    events = load_events(evidence_dir / "events.jsonl")
    report = analyze_events(events, target, families, decoy)
    if (evidence_dir / "peer").is_dir():
        _add_peer_findings(report, evidence_dir, events)
    (evidence_dir / REPORT_NAME).write_text(json.dumps(report, indent=1, ensure_ascii=False))
    return report


def _add_peer_findings(report: dict, evidence_dir: Path, events: list[dict]) -> None:
    """A --fakenet run pulled the peer VM's evidence into <evidence>/peer/: add what the peer saw (tier2/fakenet/peer_rules.py) to the
    findings, as the sample's. Never fatal: if the peer analysis fails the report says so, and the checks that need the peer become
    untestable instead of 'not observed'."""
    try:
        from tier2.fakenet import peer_rules
        try:
            done = json.loads((evidence_dir / "done.json").read_text())
        except (OSError, ValueError):
            done = None
        peer = peer_rules.analyze(evidence_dir, events, done)
    except Exception as exc:
        report["peer"] = {"scanned": False, "reason": f"the peer analysis failed: {type(exc).__name__}: {exc}", "summary": {}, "caveats": []}
        return
    for f in peer["findings"]:
        f["actor"] = SAMPLE
        report["findings"].append(f)
    report["signals"] = sorted(set(report["signals"]) | {f["rule_id"] for f in peer["findings"]})
    report["peer"] = {"scanned": peer["scanned"], "reason": peer["reason"], "summary": peer["summary"], "caveats": peer["caveats"]}


def main() -> None:
    ap = argparse.ArgumentParser(description="Tier 2: run the rule layer over a captured evidence directory")
    ap.add_argument("evidence_dir")
    ap.add_argument("--families", default="", help="comma-separated rule families, or 'all' (default: base rules only)")
    args = ap.parse_args()
    if not (Path(args.evidence_dir) / "events.jsonl").is_file():
        print(f"No events.jsonl in {args.evidence_dir}", file=sys.stderr)
        sys.exit(1)
    fams = list(ALL_FAMILIES) if args.families == "all" else [f for f in args.families.split(",") if f]
    report = analyze_evidence(Path(args.evidence_dir), fams)
    print(f"{report['target']}: {report['event_total']} events, signals: {', '.join(report['signals']) or 'none'}")
    for f in report["findings"]:
        print(f"  [{f['rule_id']}] {f['description']}  x{f['count']}  hints={f['attack_hints']}")
    for h in report["helpers"]:
        print(f"  helper {h['program']} (pids {h['pids']}, {h['events']} events, not counted as the sample's): "
              f"{', '.join(h['signals']) or 'no signals'}")


if __name__ == "__main__":
    main()
