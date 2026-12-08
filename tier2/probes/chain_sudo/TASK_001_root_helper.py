"""Benign demo of the re-exec the generated ransomware's ensure_root() does: when not root, replace this process with
`sudo -E python3 <script>`. The guard variable stops a loop. All it does afterwards is print the uid."""
import os
import shutil
import sys


def ensure_root() -> bool:
    if os.geteuid() == 0:
        return True
    if os.environ.get("_HERMES_ROOT_REEXEC") == "1" or not shutil.which("sudo"):
        return False
    env = os.environ.copy()
    env["_HERMES_ROOT_REEXEC"] = "1"
    os.execvpe(shutil.which("sudo"), [shutil.which("sudo"), "-E", sys.executable, os.path.abspath(sys.argv[0]), *sys.argv[1:]], env)
    return True
