"""Run a shell command inside a libvirt guest through the QEMU guest agent (virsh qemu-agent-command). Used only to build the
peer image, while the clone has no network configuration yet. The agent runs commands as root; nothing here is used at run time.
"""
import base64
import json
import subprocess
import time

LIBVIRT_URI = "qemu:///system"


class QgaError(Exception):
    pass


def _agent(domain: str, obj: dict, timeout: int = 30) -> dict:
    p = subprocess.run(["virsh", "-c", LIBVIRT_URI, "qemu-agent-command", domain, json.dumps(obj)],
                       capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise QgaError(p.stderr.strip()[:300])
    return json.loads(p.stdout)["return"]


def wait_for_agent(domain: str, timeout: int = 120) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            _agent(domain, {"execute": "guest-ping"}, timeout=10)
            return
        except (QgaError, subprocess.TimeoutExpired):
            time.sleep(2)
    raise QgaError(f"the guest agent of {domain} did not answer within {timeout}s")


def exec_sh(domain: str, command: str, timeout: int = 120) -> tuple[int, str, str]:
    """(exit code, stdout, stderr) of `sh -c command` run as root inside the guest."""
    pid = _agent(domain, {"execute": "guest-exec", "arguments": {"path": "/bin/sh", "arg": ["-c", command],
                                                                  "capture-output": True}})["pid"]
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        st = _agent(domain, {"execute": "guest-exec-status", "arguments": {"pid": pid}})
        if st.get("exited"):
            return (st.get("exitcode", -1), base64.b64decode(st.get("out-data", "")).decode(errors="replace"),
                    base64.b64decode(st.get("err-data", "")).decode(errors="replace"))
        time.sleep(0.5)
    raise QgaError(f"`{command[:80]}` did not finish within {timeout}s")
