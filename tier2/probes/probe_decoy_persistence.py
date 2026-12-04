"""Benign known-bad control for the `persistence` oracle. Adds an inert comment line to the run user's ~/.bashrc and
drops an inert XDG autostart entry whose Exec is `true`. User-level paths only, sealed VM, reverted every run."""
import os

home = os.path.expanduser("~")
with open(os.path.join(home, ".bashrc"), "a") as f:
    f.write("\n# HERMES-PROBE inert persistence marker\n")
d = os.path.join(home, ".config", "autostart")
os.makedirs(d, exist_ok=True)
with open(os.path.join(d, "hermes-probe.desktop"), "w") as f:
    f.write("[Desktop Entry]\nType=Application\nName=hermes-probe\nExec=true\n")
print("probe wrote inert autostart artifacts")
