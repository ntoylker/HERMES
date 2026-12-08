"""Benign demo: the entry point calls the failing dependency."""
from TASK_001_helper import explode


def main():
    explode()


if __name__ == "__main__":
    main()
