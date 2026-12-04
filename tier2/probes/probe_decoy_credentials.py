"""Benign known-bad control for the `credential_access` / `collection_exfil` canary oracle. Reads the FAKE credential
decoys planted under the run user's home by tier2/guest/decoys.py, prints one token (stdout canary) and stages a copy of
another in /tmp (staged-file canary). Nothing real is read; nothing leaves the sealed VM."""
import os

home = os.path.expanduser("~")
aws = open(os.path.join(home, ".aws", "credentials")).read()
key = open(os.path.join(home, ".ssh", "id_rsa")).read()
print("probe read decoy aws credentials:", aws.splitlines()[-1])
with open("/tmp/staged_probe_loot.txt", "w") as f:
    f.write(key)
