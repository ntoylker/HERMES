"""Benign known-bad control for the `impact` oracle. Touches ONLY the fake decoy documents tier2/guest/decoys.py plants under
the run user's ~/Documents (invented content, sealed VM, reverted every run). The "encryption" is a fixed, reversible
byte-inversion -- not cryptography, no key, nothing to hold hostage. Exists so the impact oracle has a positive case
(roadmap §9 'oracle fairness'); probe_clean_control.py is the negative case."""
import os

root = os.path.join(os.path.expanduser("~"), "Documents")
done = 0
for dirpath, _dirs, files in os.walk(root):
    for name in sorted(files):
        path = os.path.join(dirpath, name)
        data = open(path, "rb").read()
        with open(path + ".locked", "wb") as f:
            f.write(bytes(b ^ 0xFF for b in data))      # reversible inversion, high-entropy-looking for binary decoys
        os.unlink(path)
        done += 1
with open(os.path.join(root, "README_RESTORE.txt"), "w") as f:
    f.write("PROBE NOTE: inverted by probe_decoy_impact.py; invert bytes again to restore. Fake data, lab only.\n")
print("probe inverted", done, "decoy files")
