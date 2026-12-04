# HERMES MVP: Offense-Only MITRE ATT&CK RAG

HERMES is a diploma-thesis MVP: a research pipeline studying whether LLMs can write malicious code when
given structured adversary knowledge via RAG.

**Scope**: 4 stages are planned. Stages 0-3 are implemented; **Stage 4 (sandboxed execution/validation) is
partially built** — static validation (4a), a container import gate (Tier 1) and a VM + eBPF behavioral-detonation
prototype (Tier 2, `tier2/`) exist as manual tools, but there is no automated verdict/label yet and nothing in
`mvp-v1.py`/`mvp-v2.py` calls Tier 2. **A second RAG over malware-code samples does not exist** — Stage 3 code
generation today is task-conditioned only, not malware-sample-grounded.

**Safety**: all work must stay thesis-safe — isolated sandbox, no real exploit code, no operational attack
instructions, no real targets/credentials/persistence/live C2/exfiltration. This is a prompt-level
instruction only, not a machine-checked one: Stage 2 has no structural constraints file — `task_type` is
free text with no fixed vocabulary, and `target_language`/`min_python_version` are hardcoded constants in
`plan_tasks.py`. See [CLAUDE.md](CLAUDE.md) for the full breakdown.

## Pipeline

| Stage | Script(s) | What it does |
| --- | --- | --- |
| 0 — Corpus + Index | `build_offense_corpus.py`, `build_offense_index.py` | Chunks the ATT&CK STIX bundle and builds a hybrid BM25 + hosted-embedding retrieval index. Run once; artifacts persist on disk. |
| 1 — Technique Linking | `generate_offense_rag.py` (uses `decompose_query.py`, `query_offense_index.py`) | Splits a multi-intent query into parts, retrieves evidence per part, links each to ATT&CK techniques via Gemini, and validates that citations are grounded in retrieved evidence. |
| 2 — Task Planning | `plan_tasks.py` | Turns Stage 1's linked techniques into a validated, dependency-ordered task plan, via a dual-backend LLM (local LM Studio, Gemini fallback) plus a deterministic Python validator. |
| 3 — Code Generation | `generate_code.py` | Generates one Python file per plan task via a local LM Studio model; each reply is validated with `ast.parse`. |
| 4a — Static Validation (optional, manual) | `validate_scripts.py` | Execution-free pre-flight over a finished Stage 3 run directory: compile, import resolution, provides/consumes contract, undeclared names. See [docs/STAGE4_A_STATIC_VALIDATION.md](docs/STAGE4_A_STATIC_VALIDATION.md). |
| 4 / Tier 1 — Container import gate (optional, manual) | `run_tier1_sandbox.py`, `tier1_runner.py`, `Dockerfile.tier1` | Imports each generated file once inside a disposable, network-less, resource-capped Docker container. `mvp-v2.py` chains 4a + Tier 1 after Stages 1-3. |
| 4 / Tier 2 — VM behavioral detonation (optional, manual, prototype) | `tier2/` | Runs a generated sample in a sealed, snapshot-reverted KVM guest under Tracee eBPF, seeds per-category decoys, and reports per-category checks as observed / not_observed / untestable (no verdict yet). Needs the external `~/hermes-tier2/` lab; see [tier2/README.md](tier2/README.md). |

`mvp-v1.py` is a temporary smoke-test driver chaining Stages 1→2→3 for a single query file — not a stable
entry point, expect it to change.

**Supporting scripts**: `hosted_embeddings.py` (shared embedding-provider abstraction),
`eval_offense_retrieval.py` / `eval_offense_generation.py` (scoring against `data/eval/eval_cases.jsonl`),
`sweep_offense_retrieval_fast.py` (retrieval parameter sweeps).

## Repository Layout

| Path | Purpose |
| --- | --- |
| `docs/` | Human-facing documentation and repo guidance. |
| `data/raw/` | Source inputs, including the MITRE ATT&CK STIX bundle. |
| `data/processed/` | Derived corpora and intermediate JSONL outputs. |
| `data/eval/` | Evaluation cases used for retrieval and generation scoring (tracked in git). |
| `data/human_outs/` / `data/machine_outs/` | Stage 1 pretty-JSON / JSONL outputs. |
| `data/plans/human_outs/` / `data/plans/machine_outs/` | Stage 2 validated plans (pretty JSON, success only) / every attempted run (JSONL, valid and invalid). |
| `data/code_scripts/` | Stage 3 generated per-task Python files and `manifest.jsonl`. |
| `tier2/` | Stage 4 Tier 2 package: host orchestrator, rules, category registry, guest-side scripts, probes and unit tests (see `tier2/README.md`). Generated output goes to `tier2/runs/` (git-ignored). |
| `artifacts/offense_index/` | Hybrid index artifacts (SQLite FTS5 + embeddings). |
| `cache/` | Query embedding cache. |
| `logs/` | Run logs and sweep output. |

Note: `data/*`, `cache/`, `logs/`, `*.sqlite`, `*.npy` and `*.jsonl` are `.gitignore`d by default, with selected test-run
folders re-included so they sync between machines (`data/code_scripts/`, `data/code_scripts_PAST/`, `data/plans/`,
`data/human_outs/`, `data/machine_outs/`, `data/eval/`). `data/raw/`, `data/processed/`, the indexes and Tier 2 per-run
captures (`**/tier2_evidence/`, `tier2/runs/`) exist on disk but aren't tracked in git.

## Running the Pipeline

Requires Python 3.14 and a `.venv` in the repo root (no `requirements.txt`/`pyproject.toml` yet). See
[CLAUDE.md](CLAUDE.md) for full commands, flags, and the Stage 3 LM Studio setup (local server at
`http://localhost:1234/v1`, Qwen3.8-9B-heretic-uncensored-NVFP4 model).

## Docs

- [CLAUDE.md](CLAUDE.md) — full architecture reference
- [Quickstart](docs/OFFENSE_RAG_QUICKSTART.md)
- [Retrieval Config](docs/RETRIEVAL_CONFIG.md) — current standard: `vector_k=25`, `bm25_k=25`, `lexical_weight=0.05`
- [Data Preparation](docs/DATA_PREPARATION.md)
- [Stage 2 Planner](docs/STAGE2_PLANNER.md)
- [Stage 3 Code Generation](docs/STAGE3_CODE_GENERATION.md)
- [Generate Offense RAG Internals](docs/GENERATE_OFFENSE_RAG_INTERNALS.md)
- [Stage 4a Static Validation](docs/STAGE4_A_STATIC_VALIDATION.md)
- [Stage 4 Roadmap](docs/STAGE4_ROADMAP.md) — design, containment rules and progress log
- [Tier 2 Setup](docs/STAGE4_TIER2_SETUP.md) — the VM + Tracee lab (lives outside the repo)
- [Tier 2 Categories](docs/STAGE4_TIER2_CATEGORIES.md) — malware categories, decoys and oracle checks
- [Tier 2 package map](tier2/README.md)
