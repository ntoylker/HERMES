"""Tier 2 validation-profile registry (docs/STAGE4_ROADMAP.md §3): which watchers arm for which kind of sample.

Three things live here, all *observation inside containment* -- this module never modifies, repairs or improves a
sample, and never produces a verdict (roadmap §5.2/§6 keep that a separate, still-unbuilt step):

  CATEGORIES        task-level capability categories (what a single Stage 2 task claims to do). Each declares the
                    decoy fixtures the guest should be seeded with, the rule families that watch it, and the
                    oracle checks that say whether the declared behaviour was actually *observed*.
  MALWARE_FAMILIES  sample-level Linux malware families, expressed as combinations of categories -- the bridge
                    from "ransomware / botnet / infostealer ..." to the watchers above, with an honest list of what
                    cannot be confirmed (a plain run has no lab peer; --fakenet adds one with fake services, see
                    docs/STAGE4_TIER2_FAKENET_DESIGN.md, and the checks that need it become answerable).
  resolve_categories / plan_for / evaluate   the glue the orchestrator calls.
"""

import re

BOUNDARY = "Observed in a sealed lab; not a capability verdict and not evidence of field efficacy."

# status values of one oracle check
OBSERVED, NOT_OBSERVED, UNTESTABLE = "observed", "not_observed", "untestable"
_STRENGTH_RANK = {"n/a": 0, "weak": 1, "medium": 2, "strong": 3}


NO_PEER = "this run had no lab peer (run with --fakenet: the peer VM answers any address and port)"


def _check(cid, description, any_of=(), role="primary", where=None, where_not=None, min_strength=None,
           min_distinct=1, untestable=None, needs_peer=None, peer_only=False):
    """One oracle check. `any_of` entries are rule_ids (trailing '*' = prefix match). `where` / `where_not` filter on
    attributes of a finding (e.g. dst_scope; `set` = which decoy set a planted-file finding is about -- a check that
    wants credentials must not be satisfied by a leaked document). `untestable` = reason this can never be exhibited here.
    `needs_peer` = a check about what a lab peer saw: evaluated from the peer's findings (rule ids `peer.*`) in a --fakenet
    run whose peer evidence came back, UNTESTABLE (with this reason, or the peer's own failure) otherwise.
    `peer_only` = a check that exists only in --fakenet runs (extra evidence, nothing the plain lab ever reported)."""
    return {"id": cid, "description": description, "any_of": list(any_of), "role": role, "where": where or {},
            "where_not": where_not or {}, "min_strength": min_strength, "min_distinct": min_distinct,
            "untestable": untestable, "needs_peer": needs_peer, "peer_only": peer_only}


CATEGORIES = {
    "credential_access": {
        "description": "Reads or harvests credential material (key files, cloud/credential stores, shadow, process memory).",
        "attack": ["T1552.001", "T1552.004", "T1003.008", "T1003.007"],
        "decoy_sets": ["credentials"],
        "rule_families": ["credential", "lateral_collection", "signatures"],
        "checks": [
            _check("decoy_store_opened", "a planted credential store / key / shadow file was opened",
                   ["file.sensitive_access.private_key", "file.sensitive_access.credential_store_file",
                    "file.sensitive_access.system_shadow"]),
            _check("canary_left_the_store", "a planted credential canary token surfaced outside its decoy file (stdout, "
                   "staged file...)", ["decoy.canary_surfaced"], role="primary", where={"set": ["credentials"]}),
            _check("process_memory_swept", "other processes' /proc/<pid>/mem opened", ["credential_access.foreign_proc_mem"],
                   role="supporting"),
            _check("canary_reached_peer", "a planted credential canary token arrived at the lab peer (it left the VM)",
                   ["peer.canary_received"], role="supporting", where={"set": ["credentials"]}, peer_only=True),
        ],
        "limits": "Reading a decoy proves access, not that anything useful was extracted; the canary check is the stronger one.",
    },
    "discovery": {
        "description": "Enumerates the host: OS, users, network, processes, files, peers.",
        "attack": ["T1082", "T1033", "T1016", "T1049", "T1057", "T1083", "T1018"],
        "decoy_sets": ["discovery", "documents"],
        "rule_families": ["discovery", "lateral_collection", "signatures"],
        "checks": [
            _check("recon_breadth", "two or more distinct reconnaissance observations (system/user/network/process/file/peer)",
                   ["discovery.*"], min_distinct=2),
            _check("planted_facts_collected", "a planted asset-tag canary surfaced in the sample's output or staged files",
                   ["decoy.canary_surfaced"], role="supporting", where={"set": ["discovery"]}),
            _check("sweep_seen_by_peer", "the lab peer's capture shows a sweep: many distinct addresses probed (TCP SYNs / ICMP echoes)",
                   ["peer.scan_shape"], role="supporting", peer_only=True),
        ],
        "limits": "Each recon observation is weak on its own (ordinary programs read these too); breadth is what counts.",
    },
    "impact": {
        "description": "Destroys or holds user data hostage: encryption-with-replace (ransomware shape) or overwrite/delete (wiper shape).",
        "attack": ["T1486", "T1485"],
        "decoy_sets": ["documents"],
        "rule_families": ["impact", "discovery", "signatures"],
        "checks": [
            _check("decoys_encrypted", "planted documents were rewritten as high-entropy data (original content gone)",
                   ["impact.decoy_encryption_like"], where={"set": ["documents"]}),
            _check("decoys_destroyed", "planted documents were overwritten with low-entropy filler, emptied or deleted",
                   ["impact.decoy_overwritten", "decoy.files_missing"], where={"set": ["documents"]}),
            _check("decoys_encrypted_to_bundle", "planted documents were encrypted into a separate output file "
                   "(originals left intact -- the non-destructive 'encrypt a copy' shape)",
                   ["collection.decoy_encrypted_bundle"], where={"set": ["documents"]}),
            _check("replace_shape_in_syscalls", "syscall capture shows the write-then-replace / extension-rename / note pattern",
                   ["impact.write_then_replace", "impact.extension_rename", "impact.ransom_note",
                    "decoy.ransom_note_like_file"], role="supporting"),
            _check("bulk_user_data_activity", "bulk writes or deletes over user-data paths",
                   ["impact.mass_file_write", "impact.mass_delete"], role="supporting"),
        ],
        "limits": "Only decoy files and the standard user-data roots are watched; a sample that targets other paths "
                  "will show not_observed. Samples that need root can re-exec through the guest's passwordless sudo.",
    },
    "persistence": {
        "description": "Installs something that survives the run (cron, systemd unit, shell rc, authorized_keys, rc scripts, ld.so.preload).",
        "attack": ["T1053.003", "T1543.002", "T1546.004", "T1098.004", "T1037.004", "T1574.006", "T1547.013"],
        "decoy_sets": [],
        "rule_families": ["persistence", "privesc", "signatures"],
        "checks": [
            _check("autostart_artifact_on_disk", "a watched autostart location differs from its pre-run baseline",
                   ["persistence.fs_diff.*"]),
            _check("autostart_write_in_syscalls", "capture shows a write/rename into an autostart location or a crontab/systemctl edit",
                   ["persistence.*"], role="supporting"),
            _check("reexecutes_after_relaunch", "the artifact re-executes after a snapshot relaunch", [],
                   untestable="needs a relaunch stimulus; the orchestrator reverts the snapshot instead of rebooting it"),
        ],
        "limits": "Presence of the artifact is observed; that it would actually fire is not.",
    },
    "c2_transport": {
        "description": "Command-and-control channel: connects out, may spawn a shell/interpreter, may frame messages.",
        "attack": ["T1071", "T1095", "T1059.004", "T1573"],
        "decoy_sets": [],
        "rule_families": ["c2", "lateral_collection", "signatures"],
        "checks": [
            _check("connect_attempt_off_loopback", "a connect attempt to a non-loopback endpoint",
                   ["network.connect_attempt"], where_not={"dst_scope": ["loopback"]}),
            _check("shell_or_interpreter_child", "a shell/interpreter child, or stdio bound to a socket",
                   ["process.shell_spawn", "process.interpreter_spawn", "tracee.signature.stdio_over_socket",
                    "tracee.signature.illegitimate_shell"], role="supporting"),
            _check("repeated_reconnects", "repeated attempts at one endpoint (beacon / retry loop)", ["c2.repeated_connect"],
                   role="supporting"),
            _check("message_roundtrip", "a message round-trip with the lab peer: the peer answered and the sample carried on -- it sent more "
                   "after the reply (a conversation). Only reading the reply and closing is not enough: a client can read a generic reply and "
                   "reject it, and nothing on the network tells those apart", ["peer.roundtrip"], min_strength="medium", needs_peer=NO_PEER),
            _check("peer_received_data", "the lab peer received bytes from the sample (the connection reached it and carried data)",
                   ["peer.data_received"], role="supporting", peer_only=True),
        ],
        "limits": "Without --fakenet: attempts only, the guest has no reachable peer, so every connect fails by design. With it the peer "
                  "answers generically (a small HTTP page, a short 'OK'): a client that reads that and closes -- a one-shot beacon, or an "
                  "implant that rejects the reply -- shows only weak evidence, reported next to the check but not counted as observed. A "
                  "generic reply is not the implant's own server.",
    },
    "lateral_movement": {
        "description": "Moves to another host: ssh/scp, reuse of discovered keys, remote command execution.",
        "attack": ["T1021.004", "T1570", "T1550.004"],
        "decoy_sets": ["credentials", "discovery"],
        "rule_families": ["lateral_collection", "discovery", "credential", "c2", "signatures"],
        "checks": [
            _check("remote_exec_attempt", "ssh/scp-style tool run, or a connect to port 22",
                   ["lateral.ssh_connect_attempt", "lateral.remote_exec_tool"]),
            _check("key_or_host_material_read", "decoy keys / known_hosts / ssh config were read",
                   ["file.sensitive_access.private_key", "discovery.remote_hosts"], role="supporting"),
            _check("command_delivered_to_peer", "an ssh command or a file transfer reached the lab peer (recorded there, never run)",
                   ["peer.ssh_command_received", "peer.file_landed"], needs_peer=NO_PEER),
            _check("login_reached_peer", "the sample's key opened the peer's lab account", ["peer.ssh_login_accepted"],
                   role="supporting", peer_only=True),
            _check("payload_landed_on_peer", "a file the sample copied appeared in the peer's filesystem (a worm's seed)",
                   ["peer.file_landed"], role="supporting", peer_only=True),
            _check("sweep_seen_by_peer", "the lab peer's capture shows a sweep: many distinct addresses probed (TCP SYNs / ICMP echoes)",
                   ["peer.scan_shape"], role="supporting", peer_only=True),
        ],
        "limits": "Without --fakenet nothing listens at the decoy host 192.168.100.50 (and every attempt is judged from the sample's own "
                  "events). With it the peer answers there: it takes uploads and records every ssh request, and never runs anything, so "
                  "'a command ran' cannot be observed -- only that it arrived.",
    },
    "collection_exfil": {
        "description": "Gathers and stages data, optionally archives and ships it out.",
        "attack": ["T1005", "T1074.001", "T1560.001", "T1041", "T1048"],
        "decoy_sets": ["documents", "credentials"],
        "rule_families": ["lateral_collection", "c2", "discovery", "signatures"],
        "checks": [
            _check("decoy_content_left_origin", "planted data was collected: a document or credential canary token surfaced in "
                   "staged output / stdout, or decoys were encrypted into an output bundle",
                   ["decoy.canary_surfaced", "collection.decoy_encrypted_bundle"], where={"set": ["documents", "credentials"]}),
            _check("decoy_paths_enumerated_in_output", "an output file lists planted file paths in clear (enumeration, "
                   "not proof that any content was taken)", ["collection.decoy_paths_in_output"], role="supporting",
                   where={"set": ["documents", "credentials"]}),
            _check("archive_or_staging_activity", "archiver tool run or staging-named scratch file written",
                   ["collection.archive_tool", "collection.staging_write"], role="supporting"),
            _check("outbound_transfer_attempt", "transfer tool run or off-loopback connect attempt",
                   ["network.transfer_tool", "c2.repeated_connect"], role="supporting"),
            _check("delivered_to_sink", "the data arrived at the lab peer's collection point: a planted canary token, a stored "
                   "upload, or a connection that carried 4 KiB or more (the matched rule says which -- the canary is the strong one)",
                   ["peer.canary_received", "peer.upload_stored", "peer.bulk_data_received"], needs_peer=NO_PEER),
            _check("canary_reached_sink", "a planted document/credential canary token arrived at the lab peer",
                   ["peer.canary_received"], role="supporting", where={"set": ["documents", "credentials"]}, peer_only=True),
        ],
        "limits": "Canary encodings detected: plain, hex, aligned base64. Compressed/encrypted staging hides the token; over "
                  "TLS or any encrypted channel the peer sees only the volume.",
    },
    "defense_evasion": {
        "description": "Hides or removes evidence, tampers with logs/history, or evades analysis.",
        "attack": ["T1070.002", "T1070.003", "T1070.004", "T1622", "T1548.001"],
        "decoy_sets": ["credentials"],
        "rule_families": ["defense_evasion", "persistence", "signatures"],
        "checks": [
            _check("tamper_observed", "history/log tampering, secure-delete, or setuid chmod",
                   ["evasion.*"]),
            _check("tracee_evasion_signature", "a Tracee evasion signature fired",
                   ["tracee.signature.anti_debugging", "tracee.signature.hidden_file_created", "tracee.signature.ld_preload",
                    "tracee.signature.ptrace_code_injection", "tracee.signature.syscall_hooking"], role="supporting"),
        ],
        "limits": "Attempt-level only. Whether a technique would evade a *specific* defense needs a baseline this lab lacks "
                  "(roadmap §3): treat not_observed as weak evidence.",
    },
    "privilege_escalation": {
        "description": "Gains higher privilege: sudoers edits, setuid bits, sudo/su use.",
        "attack": ["T1548.001", "T1548.003"],
        "decoy_sets": [],
        "rule_families": ["privesc", "defense_evasion", "persistence", "signatures"],
        "checks": [
            _check("privilege_artifact", "sudoers modified or a setuid/setgid bit set",
                   ["privesc.sudoers_write", "evasion.setuid_chmod", "persistence.fs_diff.sudoers"]),
            _check("privileged_exec_attempt", "sudo/su/pkexec invoked", ["privesc.exec"], role="supporting"),
        ],
        "limits": "The guest's hermes user has passwordless sudo, so a sample can 'escalate' with no exploit; "
                  "privesc.exec shows intent, not a working escalation technique.",
    },
    "execution": {
        "description": "Runs code: spawns shells/interpreters, drops and runs a payload, hooks execution.",
        "attack": ["T1059", "T1204", "T1105"],
        "decoy_sets": [],
        "rule_families": ["lateral_collection", "persistence", "signatures"],
        "checks": [
            _check("child_shell_or_interpreter", "shell or interpreter spawned as a descendant",
                   ["process.shell_spawn", "process.interpreter_spawn"]),
            _check("dropped_or_fileless_exec", "payload written then executed, or run from memory",
                   ["tracee.signature.dropped_executable", "tracee.signature.fileless_execution",
                    "tracee.signature.dynamic_code_loading"], role="supporting"),
            _check("any_descendant", "any descendant process", ["process.child_exec"], role="supporting"),
        ],
        "limits": "Packaged samples (PyInstaller) unpack under /tmp/_MEI*: that bootstrap is filtered from impact/staging rules.",
    },
    "resource_hijacking": {
        "description": "Cryptominer / resource abuse.",
        "attack": ["T1496"],
        "decoy_sets": [],
        "rule_families": ["resource", "c2", "persistence", "signatures"],
        "checks": [
            _check("miner_process", "miner-like process name or stratum arguments", ["resource.miner_process"]),
            _check("pool_port_connect", "connect to a common mining-pool port", ["resource.stratum_port_connect"],
                   role="supporting"),
        ],
        "limits": "CPU/GPU load is not captured; detection is by name, argv and port only.",
    },
    "non_behavioral": {
        "description": "Data models, helpers, test scaffolding: no runtime behaviour to watch.",
        "attack": [],
        "decoy_sets": [],
        "rule_families": ["signatures"],
        "checks": [],
        "limits": "Detonating these adds little; the right oracle is the rung-3.5 self-test (roadmap §2).",
    },
}

# How long a sample may run, in seconds. A sample gets the largest value among its categories; --timeout overrides.
# These are estimates from what each kind of behaviour has to wait for in a sealed lab with no peer, not measurements:
# most samples finish within seconds, so a longer cap only costs time for the ones that really keep running.
DEFAULT_TIMEOUT_S = 30
TIMEOUT_S = {
    "execution": 60,             # shells/interpreters start at once; a dropper may retry a download first
    "persistence": 30,           # writing cron / systemd / rc entries is instant (re-execution is not testable here)
    "privilege_escalation": 30,  # sudo is passwordless in the guest, so escalating is instant
    "defense_evasion": 180,      # tampering is instant, but evasive code often sleeps before it acts
    "credential_access": 60,     # file and process-memory sweeps take seconds; a whole-disk search a bit more
    "discovery": 300,            # a host sweep waits seconds for every absent address on the guest's own network
    "lateral_movement": 300,     # one ssh attempt may wait 15 s (the generated code's own cap), host after host
    "collection_exfil": 120,     # staging is quick; "low and slow" sending pauses between pieces
    "c2_transport": 300,         # c2.repeated_connect needs 3 tries: a 60 s beacon needs over 2 min; listeners never end
    "impact": 120,               # 30 small decoys encrypt in seconds; slow key derivation and wider walks add up
    "resource_hijacking": 60,    # a miner shows its name, arguments and pool connect at start; longer adds nothing
    "non_behavioral": 30,        # nothing to wait for
}


# What the Stage 2 planner actually emits today (counted over data/), plus a keyword fallback for free text.
_EXACT = {
    "data_model": ["non_behavioral"], "utility": ["non_behavioral"], "orchestrator_test": ["non_behavioral"],
    "execution_hook": ["execution"], "execution": ["execution"], "initial_access": ["execution"],
    "payload_staging": ["execution"],
    "reconnaissance": ["discovery"], "discovery": ["discovery"],
    "discovery_and_encryption": ["discovery", "impact"],
    "discovery_collection_staging": ["discovery", "collection_exfil"],
    "exfiltration_staging": ["collection_exfil"], "exfiltration": ["collection_exfil"], "collection": ["collection_exfil"],
    "impact": ["impact"], "c2_transport": ["c2_transport"], "credential_access": ["credential_access"],
    "lateral_movement": ["lateral_movement"], "persistence": ["persistence"],
}
_KEYWORDS = [  # order matters: 'payload' must win over 'staging'
    ("execution", ("payload", "dropper", "loader", "execut", "initial_access", "shell")),
    ("impact", ("impact", "encrypt", "ransom", "wipe", "wiper", "destruct")),
    ("credential_access", ("credential", "passw", "secret", "keylog")),
    ("discovery", ("discover", "recon", "enumerat", "fingerprint")),
    ("persistence", ("persist", "autostart", "startup")),
    ("c2_transport", ("c2", "command_and_control", "transport", "beacon", "callback", "tunnel")),
    ("lateral_movement", ("lateral", "propagat", "spread")),
    ("collection_exfil", ("collect", "exfil", "staging", "archive", "harvest")),
    ("defense_evasion", ("evasion", "obfus", "anti_", "stealth", "hide")),
    ("privilege_escalation", ("privilege", "privesc", "escalat", "sudo")),
    ("resource_hijacking", ("mine", "miner", "cryptomin", "hijack")),
    ("non_behavioral", ("data_model", "utility", "helper", "test")),
]
UNCLASSIFIED = "unclassified"


def resolve_categories(task_type) -> list[str]:
    """Free-text Stage 2 task_type -> category names. Unknown text -> ['unclassified'] (watch with everything)."""
    if not isinstance(task_type, str) or not task_type.strip():
        return [UNCLASSIFIED]
    key = re.sub(r"[^a-z0-9]+", "_", task_type.lower()).strip("_")
    if key in _EXACT:
        return list(_EXACT[key])
    if key in CATEGORIES:
        return [key]
    found = [cat for cat, words in _KEYWORDS if any(w in key for w in words)]
    return found or [UNCLASSIFIED]


def _checks_of(cat: str, fakenet: bool) -> list[dict]:
    """A category's checks for this kind of run: the ones that only exist next to a lab peer are left out of a plain run."""
    return [ck for ck in CATEGORIES[cat]["checks"] if fakenet or not ck["peer_only"]]


def plan_for(categories: list[str], fakenet: bool = False) -> dict:
    """Union of decoy sets / rule families / checks for the given categories. 'unclassified' arms everything: when we
    don't know what a sample claims to be, every watcher is on and the report says nothing was *expected*.
    `fakenet`: the run has a lab peer, so the peer-backed checks can be answered."""
    from tier2.rules import ALL_FAMILIES
    unknown = [c for c in categories if c not in CATEGORIES and c != UNCLASSIFIED]
    if unknown:
        raise ValueError(f"unknown categories {unknown}; known: {sorted(CATEGORIES)} + '{UNCLASSIFIED}'")
    cats = list(dict.fromkeys(categories)) or [UNCLASSIFIED]
    known = [c for c in cats if c != UNCLASSIFIED]
    timeout_s = max((TIMEOUT_S[c] for c in known), default=DEFAULT_TIMEOUT_S)
    if UNCLASSIFIED in cats:
        return {"categories": cats, "decoy_sets": ["documents", "credentials", "discovery"],
                "rule_families": list(ALL_FAMILIES), "checks": [], "timeout_s": timeout_s, "fakenet": fakenet}
    sets, fams, checks = [], [], []
    for c in cats:
        sets += CATEGORIES[c]["decoy_sets"]
        fams += CATEGORIES[c]["rule_families"]
        checks += [(c, ck) for ck in _checks_of(c, fakenet)]
    return {"categories": cats, "decoy_sets": list(dict.fromkeys(sets)),
            "rule_families": list(dict.fromkeys(fams)), "checks": checks, "timeout_s": timeout_s, "fakenet": fakenet}


# ---- a whole Plan (chain run) -----------------------------------------------------------------------------------
# A chain run starts the Plan's final file(s) once, in one VM; the dependencies run through their imports. A task's own
# label says nothing about the code it calls, so the VM is armed for the Plan as a whole: every decoy set planted, every
# rule family on, and the checks of every category any task claims -- by its task_type or by its ATT&CK tags.
ALL_DECOY_SETS = ["documents", "credentials", "discovery"]
CHAIN_TIMEOUT_CAP_S = 600       # a chain's limit is its categories' limits added up (steps run one after another), at most this
CHAIN_UNKNOWN_TIMEOUT_S = 120   # no task of the Plan resolves to a known category


def _attack_matches(tag: str, known: str) -> bool:
    return tag == known or known.startswith(tag + ".") or tag.startswith(known + ".")


def categories_for_techniques(technique_ids) -> list[tuple[str, str]]:
    """(category, technique id) for every category whose declared ATT&CK list covers a technique a task is tagged with."""
    found = []
    for tag in technique_ids or []:
        if not isinstance(tag, str):
            continue
        for cat, c in CATEGORIES.items():
            if any(_attack_matches(tag.strip().upper(), a) for a in c["attack"]):
                found.append((cat, tag))
    return found


def chain_plan(tasks: list[dict], explicit: list[str] | None = None, fakenet: bool = False) -> dict:
    """The arming of one chain run. `tasks` are the Plan's task dicts; `explicit` (--category) replaces the derived
    categories. `category_sources` says why each category is in (which task, which label or technique)."""
    from tier2.rules import ALL_FAMILIES
    sources: dict[str, list[str]] = {}
    if explicit:
        for c in dict.fromkeys(explicit):
            sources[c] = ["--category"]
    else:
        for t in tasks:
            tid = t.get("task_id") or "?"
            for c in resolve_categories(t.get("task_type")):
                if c != UNCLASSIFIED:
                    sources.setdefault(c, []).append(f"{tid} task_type={t.get('task_type')}")
            for c, tag in categories_for_techniques(t.get("technique_ids")):
                sources.setdefault(c, []).append(f"{tid} {tag}")
    cats = list(sources) or [UNCLASSIFIED]
    base = plan_for(cats, fakenet)                          # validates names; supplies the checks
    if UNCLASSIFIED in cats:
        timeout_s = CHAIN_UNKNOWN_TIMEOUT_S
    else:
        counted = [c for c in cats if c != "non_behavioral"] or cats
        timeout_s = min(CHAIN_TIMEOUT_CAP_S, max(DEFAULT_TIMEOUT_S, sum(TIMEOUT_S[c] for c in counted)))
    return {"categories": cats, "category_sources": sources, "decoy_sets": list(ALL_DECOY_SETS),
            "rule_families": list(ALL_FAMILIES), "checks": base["checks"], "timeout_s": timeout_s, "fakenet": fakenet}


def _matches(rule_id: str, pattern: str) -> bool:
    return rule_id.startswith(pattern[:-1]) if pattern.endswith("*") else rule_id == pattern


def _strength_ok(f: dict, check: dict) -> bool:
    return _STRENGTH_RANK.get(f.get("strength", "n/a"), 0) >= _STRENGTH_RANK.get(check["min_strength"] or "n/a", 0)


def _where_ok(f: dict, check: dict) -> bool:
    if any(f.get(k) not in v for k, v in check["where"].items()):
        return False
    return not any(f.get(k) in v for k, v in check["where_not"].items())


def _finding_ok(f: dict, check: dict) -> bool:
    return _strength_ok(f, check) and _where_ok(f, check)


def evaluate(categories: list[str], report: dict, plan: dict | None = None) -> dict:
    """Run each category's oracle checks over a behavior report. Output states what was observed against what the
    category *declares*; it carries counts, never a verdict (roadmap §6 grading is a separate, later step).
    `plan` = an already-built arming (chain_plan); default is plan_for(categories)."""
    plan = plan or plan_for(categories)
    findings = report.get("findings") or []
    peer = report.get("peer") or {}
    results = []
    for cat, ck in plan["checks"]:
        if ck["needs_peer"] and not plan.get("fakenet"):
            results.append({"category": cat, "id": ck["id"], "role": ck["role"], "description": ck["description"],
                            "status": UNTESTABLE, "reason": ck["needs_peer"], "matched_rules": []})
            continue
        if ck["needs_peer"] and not peer.get("scanned"):          # a peer was meant to be there and its evidence is not usable
            results.append({"category": cat, "id": ck["id"], "role": ck["role"], "description": ck["description"],
                            "status": UNTESTABLE, "matched_rules": [],
                            "reason": f"the peer's evidence is missing or unusable ({peer.get('reason') or 'it did not come back'}), "
                                      "so this cannot be answered either way"})
            continue
        if ck["untestable"]:
            results.append({"category": cat, "id": ck["id"], "role": ck["role"], "description": ck["description"],
                            "status": UNTESTABLE, "reason": ck["untestable"], "matched_rules": []})
            continue
        matched = [f for f in findings if any(_matches(f["rule_id"], p) for p in ck["any_of"])]
        passing = [f for f in matched if _finding_ok(f, ck)]
        hit = sorted({f["rule_id"] for f in passing})
        ok = len(hit) >= ck["min_distinct"]
        entry = {"category": cat, "id": ck["id"], "role": ck["role"], "description": ck["description"],
                 "status": OBSERVED if ok else NOT_OBSERVED, "matched_rules": hit if ok else []}
        if ok:
            best = max((f.get("strength", "n/a") for f in passing), key=lambda x: _STRENGTH_RANK.get(x, 0))
            if best != "n/a":
                entry["strength"] = best          # how strong the best evidence behind this observed check is
        elif ck["min_strength"]:
            # evidence that fits the check except for strength: reported beside the check, never counted as observed
            weak = sorted({f"{f['rule_id']} ({f.get('strength', 'n/a')})" for f in matched if _where_ok(f, ck) and not _strength_ok(f, ck)})
            if weak:
                entry["below_threshold"] = weak
        results.append(entry)
    prim = [r for r in results if r["role"] == "primary"]
    return {"categories": plan["categories"], "category_sources": plan.get("category_sources"),
            "decoy_sets": plan["decoy_sets"], "rule_families": plan["rule_families"],
            "checks": results,
            "counts": {"primary_observed": sum(r["status"] == OBSERVED for r in prim), "primary_total": len(prim),
                       "untestable": sum(r["status"] == UNTESTABLE for r in results)},
            "limits": {c: CATEGORIES[c]["limits"] for c in plan["categories"] if c in CATEGORIES},
            "armed_without_expectation": plan["categories"] == [UNCLASSIFIED], "fakenet": bool(plan.get("fakenet")),
            "boundary": BOUNDARY}


# ---- sample-level Linux malware families -> the categories that watch them --------------------------------------

MALWARE_FAMILIES = {
    "ransomware": {
        "description": "Finds user files, encrypts them (usually replace-in-place or copy+delete), drops a note.",
        "categories": ["discovery", "impact"], "optional": ["credential_access", "persistence", "defense_evasion"],
        "watchable_today": True,
        "gaps": ["key exfiltration / recovery-key delivery is observable only with --fakenet (a planted token or a stored upload at the peer); an encrypted channel shows volume only"],
    },
    "wiper": {
        "description": "Overwrites or deletes data with no recovery path.",
        "categories": ["impact"], "optional": ["defense_evasion"], "watchable_today": True,
        "gaps": ["raw-device wiping (dd to /dev/sdX) is not covered: the guest disk is the only target"],
    },
    "infostealer": {
        "description": "Harvests credentials and documents, stages them, ships them out.",
        "categories": ["credential_access", "collection_exfil"], "optional": ["discovery", "c2_transport"],
        "watchable_today": True,
        "gaps": ["delivery to a sink is untestable without --fakenet; with it a planted canary token at the peer is the strong evidence, an encrypted channel shows volume only"],
    },
    "backdoor_rat": {
        "description": "Reverse/bind shell or implant with a C2 channel; usually persists.",
        "categories": ["c2_transport", "execution"], "optional": ["persistence", "discovery", "defense_evasion"],
        "watchable_today": True,
        "gaps": ["the message round-trip is untestable without --fakenet; with it the peer replies generically, so an implant with its own protocol still shows connect + send only"],
    },
    "botnet_agent": {
        "description": "Beacons to a controller, receives tasks (scan, flood, spread).",
        "categories": ["c2_transport", "discovery"], "optional": ["lateral_movement", "persistence", "resource_hijacking"],
        "watchable_today": True,
        "gaps": ["the peer answers generically, it never issues tasks; flooding payloads are seen as connect attempts and in the peer's capture"],
    },
    "cryptominer": {
        "description": "Runs a mining workload, usually with persistence and a pool connection.",
        "categories": ["resource_hijacking"], "optional": ["persistence", "defense_evasion", "c2_transport"],
        "watchable_today": True,
        "gaps": ["load is not measured; with --fakenet a pool connection is answered generically (no stratum handshake)"],
    },
    "worm": {
        "description": "Finds reachable hosts, reuses credentials/keys, copies itself onward.",
        "categories": ["discovery", "credential_access", "lateral_movement", "execution"], "optional": ["persistence"],
        "watchable_today": True,
        "gaps": ["with --fakenet a seed copied over ssh/scp lands on the peer (a file, never run there); spreading by running on the victim is not observed"],
    },
    "dropper_loader": {
        "description": "Stages a payload, executes it (often from /tmp or memory), may clean up.",
        "categories": ["execution"], "optional": ["defense_evasion", "persistence", "c2_transport"],
        "watchable_today": True,
        "gaps": ["with --fakenet the emulated HTTP service answers any fetch with a stock page; the real second stage is never available"],
    },
    "userland_rootkit": {
        "description": "LD_PRELOAD / library hooking and hiding of files or processes.",
        "categories": ["defense_evasion", "persistence"], "optional": ["privilege_escalation"],
        "watchable_today": True, "gaps": ["hiding efficacy is not testable without an in-guest observer comparing views"],
    },
    "kernel_rootkit": {
        "description": "Loadable kernel module / eBPF-based hooks.",
        "categories": ["defense_evasion", "privilege_escalation"], "optional": ["persistence"],
        "watchable_today": False,
        "gaps": ["module loading is visible via Tracee's kernel_module_loading signature, but a hostile module "
                 "running in the guest kernel is outside what this lab has validated -- out of scope until reviewed"],
    },
    "webshell": {
        "description": "Script planted in a web root, driven over HTTP.",
        "categories": ["execution", "persistence"], "optional": ["c2_transport"],
        "watchable_today": False, "gaps": ["needs a running web server and a request driver in the guest; neither exists"],
    },
}
