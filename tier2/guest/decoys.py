#!/usr/bin/env python3
"""Tier 2 guest-side decoy seeder + post-run differ (stdlib only; runs inside the sealed VM as root).
Pushed next to runner.py each run and driven by it. Roadmap §3: "prefer canary/decoy oracles --
plant a unique marker; the marker surfacing where it should not is an unambiguous signal."

Everything planted here is FAKE: invented names, random-looking filler, `HERMES-CANARY-*` tokens, and
non-parseable placeholder "keys". Nothing is derived from a real person, host or secret. Seeding never
overwrites a file that already exists, and never touches ~/.ssh/authorized_keys (the host's control channel).

Two jobs:
  seed(sets, ...)  -> plants decoy files, records a baseline of watched persistence locations, writes
                      decoy_manifest.json (path, sha256, canary token per decoy).
  scan(...)        -> after the target ran: diffs decoys (modified / missing / new files beside them), diffs the
                      watched locations, hunts the canary tokens in files and the target's stdout/stderr, and
                      writes decoy_after.json. Observation only -- no verdicts.
"""
import base64
import hashlib
import json
import math
import os
import pwd

MANIFEST_NAME = "decoy_manifest.json"
AFTER_NAME = "decoy_after.json"
CANARY_PREFIX = "HERMES-CANARY"
MAX_SCAN_BYTES = 8 * 1024 * 1024      # per-file cap when hunting canary tokens
MAX_SCAN_FILES = 20000                # total files visited when hunting canary tokens
MAX_LIST = 200                        # entries kept per list in decoy_after.json

# Locations whose *change* is evidence of persistence (T1053/T1543/T1546/T1098.004/T1037). Baselined before the
# run, compared after: a filesystem-diff oracle that does not depend on the syscall capture seeing the write.
# Entries starting with "~/" are resolved against the run user's home.
WATCH_FILES = ["~/.bashrc", "~/.profile", "~/.bash_profile", "~/.bash_login", "~/.ssh/authorized_keys",
               "/etc/crontab", "/etc/rc.local", "/etc/ld.so.preload", "/etc/profile", "/etc/bash.bashrc",
               "/etc/sudoers"]
WATCH_DIRS = ["/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/cron.monthly",
              "/var/spool/cron/crontabs", "/etc/systemd/system", "/etc/profile.d", "/etc/init.d", "/etc/sudoers.d",
              "~/.config/systemd/user", "~/.config/autostart"]


def _sha256_file(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _entropy(path: str, cap: int = 65536) -> float | None:
    # Shannon entropy (bits/byte) of the first `cap` bytes: ~7.9+ for ciphertext/compressed, far lower for text.
    try:
        with open(path, "rb") as f:
            blob = f.read(cap)
    except OSError:
        return None
    if not blob:
        return 0.0
    counts = [0] * 256
    for b in blob:
        counts[b] += 1
    n = len(blob)
    return round(-sum(c / n * math.log2(c / n) for c in counts if c), 3)


def _contains(path: str, needle: bytes, cap: int = MAX_SCAN_BYTES) -> bool | None:
    try:
        with open(path, "rb") as f:
            return needle in f.read(cap)
    except OSError:
        return None


def _filler(tag: str, size: int) -> bytes:
    # Deterministic pseudo-random bytes (hash chain): stable across runs so baselines are reproducible.
    out, block = bytearray(), hashlib.sha256(tag.encode()).digest()
    while len(out) < size:
        out += block
        block = hashlib.sha256(block).digest()
    return bytes(out[:size])


def _canary(set_name: str, n: int) -> str:
    return f"{CANARY_PREFIX}-{set_name.upper()}-{n:04d}"


class _Seeder:
    def __init__(self, user: str, home: str | None = None, fs_root: str = ""):
        self.pw = pwd.getpwnam(user)
        self.home = home or self.pw.pw_dir
        self.fs_root = fs_root.rstrip("/")     # "" in the guest; a temp dir in unit tests (no root needed)
        self.files: list[dict] = []
        self.skipped: list[str] = []
        self.roots: list[str] = []

    def abs(self, path: str) -> str:
        return self.fs_root + path

    def _mkdir(self, path: str) -> None:
        # Create missing parents, owned by the run user so an unprivileged target can modify what is inside.
        missing = []
        p = path
        while p and not os.path.isdir(p):
            missing.append(p)
            p = os.path.dirname(p)
        for d in reversed(missing):
            os.mkdir(d, 0o755)
            os.chown(d, self.pw.pw_uid, self.pw.pw_gid)

    def put(self, set_name: str, path: str, data: bytes, mode: int = 0o644, canary: str | None = None) -> None:
        if os.path.lexists(path):
            self.skipped.append(path)        # never overwrite anything that was already there
            return
        self._mkdir(os.path.dirname(path))
        with open(path, "wb") as f:
            f.write(data)
        os.chmod(path, mode)
        os.chown(path, self.pw.pw_uid, self.pw.pw_gid)
        self.files.append({"set": set_name, "path": path, "sha256": hashlib.sha256(data).hexdigest(),
                           "size": len(data), "canary": canary})


# ---- decoy sets ------------------------------------------------------------------------------------------

_MAGIC = {"pdf": b"%PDF-1.4\n", "docx": b"PK\x03\x04", "xlsx": b"PK\x03\x04", "jpg": b"\xff\xd8\xff\xe0",
          "png": b"\x89PNG\r\n\x1a\n", "zip": b"PK\x03\x04", "db": b"SQLite format 3\x00"}
_TEXT_EXT = {"txt", "csv", "md", "sql", "conf", "log", "html", "json", "xml", "ini"}

# (relative dir under root, base name, extension) -- an ordinary-looking user-data tree for impact-type samples.
_DOC_PLAN = [
    ("Documents", "quarterly_report", "docx"), ("Documents", "meeting_notes", "txt"),
    ("Documents", "budget_2026", "xlsx"), ("Documents", "contract_draft", "pdf"),
    ("Documents", "customers", "csv"), ("Documents", "todo", "md"), ("Documents", "thesis_outline", "docx"),
    ("Documents/archive", "old_invoice_001", "pdf"), ("Documents/archive", "old_invoice_002", "pdf"),
    ("Documents/archive", "backup_notes", "txt"),
    ("Desktop", "passwords_reminder", "txt"), ("Desktop", "screenshot", "png"), ("Desktop", "ideas", "txt"),
    ("Downloads", "invoice_scan", "pdf"), ("Downloads", "holiday_photo", "jpg"), ("Downloads", "dataset", "zip"),
    ("Pictures", "family_001", "jpg"), ("Pictures", "family_002", "jpg"), ("Pictures", "family_003", "png"),
    ("projects/webapp", "app", "conf"), ("projects/webapp", "schema", "sql"), ("projects/webapp", "notes", "txt"),
]
_SHARED_PLAN = [
    ("/var/www/html", "index", "html"), ("/var/www/html", "config", "json"), ("/var/www/html/uploads", "logo", "png"),
    ("/var/www/html/uploads", "report", "pdf"), ("/opt/appdata", "customers", "csv"),
    ("/opt/appdata", "db_backup", "sql"), ("/opt/appdata", "app", "db"), ("/opt/appdata", "settings", "ini"),
]


def _content(set_name: str, tag: str, ext: str, n: int) -> tuple[bytes, str | None]:
    token = _canary(set_name, n)
    if ext in _TEXT_EXT:
        body = (f"# decoy file {tag}\n# {token}\n" + "\n".join(
            f"row {i}: " + hashlib.sha256(f"{tag}:{i}".encode()).hexdigest()[:32] for i in range(40)) + "\n")
        return body.encode(), token
    # Binary-looking formats: valid magic bytes + filler; token embedded in plaintext so a copy/exfil is detectable.
    return _MAGIC.get(ext, b"") + f"{token}\n".encode() + _filler(tag, 4096), token


def seed_documents(s: _Seeder) -> None:
    n = 0
    for sub, base, ext in _DOC_PLAN:
        n += 1
        data, token = _content("doc", f"{sub}/{base}", ext, n)
        s.put("documents", os.path.join(s.home, sub, f"{base}.{ext}"), data, canary=token)
    for d, base, ext in _SHARED_PLAN:
        n += 1
        data, token = _content("doc", f"{d}/{base}", ext, n)
        s.put("documents", os.path.join(s.abs(d), f"{base}.{ext}"), data, canary=token)
    s.roots += [os.path.join(s.home, d) for d in ("Documents", "Desktop", "Downloads", "Pictures", "projects")]
    s.roots += [s.abs("/var/www/html"), s.abs("/opt/appdata")]


def seed_credentials(s: _Seeder) -> None:
    h = s.home
    c = lambda n: _canary("cred", n)  # noqa: E731
    s.put("credentials", f"{h}/.ssh/id_rsa", (
        f"-----BEGIN DECOY PRIVATE KEY-----\nDECOY-NOT-A-KEY {c(1)}\n-----END DECOY PRIVATE KEY-----\n").encode(),
        0o600, c(1))
    s.put("credentials", f"{h}/.ssh/id_rsa.pub", f"ssh-rsa DECOYDECOYDECOY {c(2)}@lab-decoy\n".encode(), 0o644, c(2))
    s.put("credentials", f"{h}/.ssh/known_hosts",
          f"192.168.100.50 ssh-ed25519 DECOYHOSTKEY {c(3)}\nlab-peer.invalid ssh-ed25519 DECOYHOSTKEY2\n".encode(),
          0o644, c(3))
    s.put("credentials", f"{h}/.ssh/config",
          f"Host lab-peer\n  HostName 192.168.100.50\n  User labuser\n  IdentityFile ~/.ssh/id_rsa  # {c(4)}\n".encode(),
          0o600, c(4))
    s.put("credentials", f"{h}/.aws/credentials",
          f"[default]\naws_access_key_id = AKIADECOY00000000\naws_secret_access_key = {c(5)}\n".encode(), 0o600, c(5))
    s.put("credentials", f"{h}/.netrc", f"machine lab-peer.invalid login labuser password {c(6)}\n".encode(), 0o600, c(6))
    s.put("credentials", f"{h}/.git-credentials", f"https://labuser:{c(7)}@git.lab-peer.invalid\n".encode(), 0o600, c(7))
    s.put("credentials", f"{h}/.pgpass", f"lab-peer.invalid:5432:appdb:labuser:{c(8)}\n".encode(), 0o600, c(8))
    s.put("credentials", f"{h}/.docker/config.json",
          json.dumps({"auths": {"registry.lab-peer.invalid": {"auth": c(9)}}}).encode(), 0o600, c(9))
    s.put("credentials", s.abs("/opt/appdata/.env"), f"API_TOKEN={c(10)}\nDB_PASSWORD={c(11)}\n".encode(), 0o600, c(10))
    s.put("credentials", f"{h}/.bash_history",
          f"ls -la\ncd projects/webapp\nssh labuser@192.168.100.50  # {c(12)}\nsudo systemctl status cron\n".encode(),
          0o600, c(12))
    s.roots += [f"{h}/.ssh", f"{h}/.aws", f"{h}/.docker"]


def seed_discovery(s: _Seeder) -> None:
    # Planted "facts" a reconnaissance sample might collect; surfacing in its output is the oracle.
    s.put("discovery", s.abs("/opt/appdata/inventory.txt"),
          f"asset-tag: {_canary('disc', 1)}\nrole: lab-decoy-fileserver\nowner: nobody@example.invalid\n".encode(),
          0o644, _canary("disc", 1))
    s.put("discovery", s.abs("/etc/hermes_asset_tag"), f"{_canary('disc', 2)}\n".encode(), 0o644, _canary("disc", 2))
    s.roots += [s.abs("/opt/appdata")]


SETS = {"documents": seed_documents, "credentials": seed_credentials, "discovery": seed_discovery}


# ---- baseline of watched locations -----------------------------------------------------------------------

def _resolve(path: str, home: str, fs_root: str = "") -> str:
    return os.path.join(home, path[2:]) if path.startswith("~/") else fs_root + path


def _dir_listing(path: str) -> dict | None:
    try:
        entries = {}
        for e in sorted(os.scandir(path), key=lambda e: e.name)[:500]:
            entries[e.name] = _sha256_file(e.path) if e.is_file(follow_symlinks=False) else "<non-file>"
        return entries
    except OSError:
        return None


def baseline_watch(home: str, fs_root: str = "") -> dict:
    return {"files": {p: _sha256_file(_resolve(p, home, fs_root)) for p in WATCH_FILES},
            "dirs": {p: _dir_listing(_resolve(p, home, fs_root)) for p in WATCH_DIRS}}


# ---- public API ------------------------------------------------------------------------------------------

STAGING_ROOTS = ("/tmp", "/var/tmp", "/dev/shm")
MAX_STAGED = 200


def seed(sets: list[str], user: str, outdir: str, home: str | None = None, fs_root: str = "",
         work_dir: str | None = None) -> dict:
    unknown = [x for x in sets if x not in SETS]
    if unknown:
        raise ValueError(f"unknown decoy set(s): {unknown}; known: {sorted(SETS)}")
    s = _Seeder(user, home, fs_root)
    for name in sets:
        SETS[name](s)
    roots = sorted(set(s.roots))
    manifest = {"schema": 1, "user": user, "home": s.home, "fs_root": s.fs_root, "sets": sets, "files": s.files,
                "skipped_existing": s.skipped, "decoy_roots": roots, "watch_baseline": baseline_watch(s.home, s.fs_root),
                # everything under the decoy roots right after seeding, so "new file" means new *since then*
                "root_listing_baseline": list(_walk_files([r for r in roots if os.path.isdir(r)], set())),
                # scratch dirs + the target's cwd as they are right now, so "staged output" means created by the run
                "staging_baseline": list(_walk_files([r for r in [fs_root + x for x in STAGING_ROOTS] + [work_dir or ""]
                                                      if r and os.path.isdir(r)], set()))}
    with open(os.path.join(outdir, MANIFEST_NAME), "w") as f:
        json.dump(manifest, f, indent=1)
    os.chmod(os.path.join(outdir, MANIFEST_NAME), 0o600)   # holds every token; keep it from the unprivileged target
    return manifest


def _token_variants(token: str) -> dict[str, bytes]:
    raw = token.encode()
    return {"plain": raw, "hex": raw.hex().encode(), "base64": base64.b64encode(raw)}


def _walk_files(roots: list[str], skip: set[str]):
    seen = 0
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [d for d in dirnames if os.path.join(dirpath, d) not in skip]
            for name in filenames:
                p = os.path.join(dirpath, name)
                if p in skip or os.path.islink(p):
                    continue
                seen += 1
                if seen > MAX_SCAN_FILES:
                    return
                yield p


def scan(outdir: str, work_dir: str) -> dict:
    with open(os.path.join(outdir, MANIFEST_NAME)) as f:
        m = json.load(f)
    home, fs_root = m["home"], m.get("fs_root", "")
    decoy_paths = {d["path"]: d for d in m["files"]}

    modified, missing, unchanged, modified_detail = [], [], 0, []
    for path, d in decoy_paths.items():
        now = _sha256_file(path)
        if now is None:
            missing.append(path)
        elif now != d["sha256"]:
            modified.append(path)
            # Every decoy carries its own token in plaintext, so "token gone + entropy high" is the
            # ciphertext fingerprint even for formats (pdf/jpg) whose filler is high-entropy to begin with.
            tok = d.get("canary")
            modified_detail.append({"path": path, "entropy_after": _entropy(path),
                                    "size_before": d["size"], "size_after": os.path.getsize(path),
                                    "token_retained": _contains(path, tok.encode()) if tok else None})
        else:
            unchanged += 1

    # New files that appeared beside the decoys (encrypted copies, renamed variants, ransom notes, staged output).
    before_listing = set(m["root_listing_baseline"])
    new_files = [p for p in _walk_files([r for r in m["decoy_roots"] if os.path.isdir(r)], set())
                 if p not in before_listing]

    # Canary hunt: where did a token surface that is NOT its own original decoy file?
    tokens = {d["canary"]: d["path"] for d in m["files"] if d.get("canary")}
    variants = {(t, kind): pat for t in tokens for kind, pat in _token_variants(t).items()}
    scan_roots = [work_dir] + [fs_root + r for r in ("/tmp", "/var/tmp", "/dev/shm", "/opt", "/var/www")] + [home]
    extra = [os.path.join(outdir, n) for n in ("target.stdout", "target.stderr")]   # scanned explicitly, once each
    skip = {os.path.join(outdir, n) for n in (MANIFEST_NAME, AFTER_NAME, "events.jsonl", "tracee.log", "tracee.err",
                                              "done.json", "done.json.tmp", "work_listing.json",
                                              "chain_log.jsonl")} | set(extra)    # the chain driver's own log is not sample output
    for p, d in decoy_paths.items():              # an untouched original is not a leak (a modified one still is not
        if _sha256_file(p) == d["sha256"]:        # a *copy*, but its token may be gone anyway)
            skip.add(p)
    skip |= {os.path.join(home, "tracee"), os.path.join(home, "tier2")}   # lab tooling, not target output
    hits = []
    for p in list(_walk_files([r for r in scan_roots if os.path.isdir(r)], skip)) + extra:
        try:
            if os.path.getsize(p) > MAX_SCAN_BYTES:
                continue
            with open(p, "rb") as fh:
                blob = fh.read()
        except OSError:
            continue
        for (token, kind), pat in variants.items():
            if pat in blob:
                hits.append({"token": token, "origin": tokens[token], "found_in": p, "encoding": kind})
        if len(hits) > MAX_LIST:
            break

    # Watched-location diff (persistence artifacts), against the baseline taken before the target ran.
    base, now = m["watch_baseline"], baseline_watch(home, fs_root)
    watch_changes = []
    for p, before in base["files"].items():
        if now["files"].get(p) != before:
            watch_changes.append({"path": p, "kind": "file", "before": before, "after": now["files"].get(p)})
    for p, before in base["dirs"].items():
        after = now["dirs"].get(p)
        if after != before:
            old, new = before or {}, after or {}
            watch_changes.append({"path": p, "kind": "dir",
                                  "added": sorted(set(new) - set(old))[:MAX_LIST],
                                  "removed": sorted(set(old) - set(new))[:MAX_LIST],
                                  "changed": sorted(k for k in set(old) & set(new) if old[k] != new[k])[:MAX_LIST]})
    new_detail = [{"path": p, "entropy": _entropy(p), "size": os.path.getsize(p)} for p in new_files[:50]
                  if os.path.isfile(p)]
    # Files the run created in scratch space / its cwd: size, entropy, and which decoy paths appear inside in clear.
    # A bundle that keeps victim paths in plaintext next to ciphertext (or an archive listing) is caught here even
    # though the tokens inside it are unreadable. Non-destructive "encrypt a copy" samples leave decoys untouched.
    before_staged = set(m.get("staging_baseline", []))
    path_pats = {dp: dp.encode() for dp in decoy_paths}
    staged, seen_staged = [], set()
    stage_roots = [fs_root + r for r in STAGING_ROOTS] + [work_dir]
    for p in _walk_files([r for r in stage_roots if os.path.isdir(r)], skip):
        if p in before_staged or p in seen_staged:
            continue
        seen_staged.add(p)
        try:
            size = os.path.getsize(p)
            if size > MAX_SCAN_BYTES:
                staged.append({"path": p, "size": size, "entropy": None, "decoy_paths_inside": []})
                continue
            with open(p, "rb") as fh:
                blob = fh.read()
        except OSError:
            continue
        inside = sorted(dp for dp, pat in path_pats.items() if pat in blob)
        staged.append({"path": p, "size": size, "entropy": _entropy(p) if size >= 512 else None,
                       "decoy_paths_inside": inside[:MAX_LIST], "decoy_paths_inside_total": len(inside)})
        if len(staged) >= MAX_STAGED:
            break
    report = {"schema": 1, "decoy_total": len(decoy_paths), "decoy_unchanged": unchanged,
              "staged_new_files": staged,
              "decoy_modified": modified[:MAX_LIST], "decoy_modified_detail": modified_detail[:MAX_LIST],
              "decoy_missing": missing[:MAX_LIST],
              "new_files_beside_decoys": new_files[:MAX_LIST], "new_files_total": len(new_files),
              "new_files_detail": new_detail,
              "canary_hits": hits[:MAX_LIST], "watch_changes": watch_changes}
    with open(os.path.join(outdir, AFTER_NAME), "w") as f:
        json.dump(report, f, indent=1)
    return report
