"""Benign chain demo, step 1: read the asset tag the lab planted (the discovery decoy) and hand it on."""
from pathlib import Path


def read_asset_tag(path="/etc/hermes_asset_tag"):
    return Path(path).read_text().strip()
