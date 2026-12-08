"""Benign chain demo: no `__main__` block and no top-level call. Run directly, this file does nothing; the driver calls report_tag()."""
from TASK_001_asset_tag import read_asset_tag


def report_tag():
    return "tag=" + read_asset_tag()      # returned, never printed: the driver's log must not read as a leak
