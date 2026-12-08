"""Benign chain demo, step 2: turn the tag from step 1 into a label."""
from TASK_001_asset_tag import read_asset_tag


def make_label(tag=None):
    return "asset: " + (tag if tag is not None else read_asset_tag())
