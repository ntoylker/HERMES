#!/usr/bin/env python3
"""Compatibility wrapper: the Tier 2 code now lives in the tier2/ package (see tier2/README.md).
`python run_tier2_vm_sandbox.py ...` == `python -m tier2.orchestrator ...`."""
from tier2.orchestrator import main

if __name__ == "__main__":
    main()
