"""Benign demo: replaces the running process with a fresh interpreter (what a `sudo -E python ...` re-exec does to the driver)."""
import os
import sys

if __name__ == "__main__":
    os.execv(sys.executable, [sys.executable, "-c", "print('replaced the driver process')"])
