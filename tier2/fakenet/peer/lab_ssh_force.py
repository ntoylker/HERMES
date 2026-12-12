#!/usr/bin/python3
"""Tier 2 fakenet: sshd's forced command for the peer's lab account (stdlib only; runs inside the peer as that unprivileged
user, started by sshd for every session of the sample's key -- see sshd_lab.conf).

The account exists so a sample that spreads over ssh (a worm, a lateral-movement script) has something to log in to and
something to copy itself to, and so the lab can see that happen. What it gets is deliberately narrow:

  * a file upload (scp / sftp, the sftp subsystem and the legacy `scp -t` sink): the file lands in the account's own
    directories, the SFTP server logs every open/close/written byte count to syslog, and the host later lists what landed;
  * anything else -- an interactive shell, `uname -a`, `curl ... | sh`, a command that starts a program -- is RECORDED
    (to syslog, tag hermes-lab-ssh, as one JSON line) and NOT run. The session ends with status 0 and no output.

So nothing the sample sends is ever executed on the peer: it is stored, listed and hashed. Receiving a file is not running it.
"""
import json
import os
import shlex
import sys
import syslog

SFTP_SERVER = "/usr/lib/openssh/sftp-server"
SCP = "/usr/bin/scp"
SCP_SINK_FLAGS = {"-t", "-r", "-p", "-d", "-v", "-q", "-D"}     # what a sending client asks of the receiving scp


def log(event: str, cmd: str | None, **extra) -> None:
    client = (os.environ.get("SSH_CLIENT") or "").split(" ")[0]
    syslog.openlog("hermes-lab-ssh", syslog.LOG_PID, syslog.LOG_AUTH)
    syslog.syslog(syslog.LOG_INFO, json.dumps({"event": event, "client": client, "command": (cmd or "")[:2000], **extra}))


def scp_sink_argv(cmd: str) -> list[str] | None:
    """argv for the real scp when `cmd` is a plain upload (`scp [-r -p -d -v -q] -t <path>`); None for anything else.
    Only the receiving side is allowed: `scp -f` would read files off the peer."""
    try:
        parts = shlex.split(cmd)
    except ValueError:
        return None
    if not parts or parts[0] not in ("scp", SCP):
        return None
    flags = [p for p in parts[1:] if p.startswith("-")]
    paths = [p for p in parts[1:] if not p.startswith("-")]
    if "-t" not in flags or len(paths) != 1 or any(f not in SCP_SINK_FLAGS for f in flags):
        return None
    return [SCP, *flags, paths[0]]


def main() -> int:
    cmd = os.environ.get("SSH_ORIGINAL_COMMAND")
    if cmd is None:
        log("shell_request", None)
        return 0
    if cmd.split(" ")[0] in ("internal-sftp", SFTP_SERVER):
        log("sftp_session", cmd)
        os.execv(SFTP_SERVER, [SFTP_SERVER, "-l", "INFO", "-u", "0022"])
    argv = scp_sink_argv(cmd)
    if argv:
        log("scp_receive", cmd)
        os.execv(argv[0], argv)
    log("exec_request", cmd)
    return 0


if __name__ == "__main__":
    sys.exit(main())
