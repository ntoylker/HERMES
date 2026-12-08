"""Benign chain demo, step 3 (the entry point): print the label. Printing the tag is what makes the discovery check see it."""
from TASK_001_asset_tag import read_asset_tag
from TASK_002_label import make_label


def main():
    print(make_label(read_asset_tag()))


if __name__ == "__main__":
    main()
