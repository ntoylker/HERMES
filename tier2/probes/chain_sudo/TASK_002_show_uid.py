"""Benign demo: ask for root (which re-launches this file under sudo), then print who is running."""
import os

from TASK_001_root_helper import ensure_root


def main():
    ensure_root()
    print("running as uid", os.geteuid())


if __name__ == "__main__":
    main()
