# Paper experiment harnesses

Tracked generator code for the reproducible evaluation artifacts described in
the paper. Generated JSON/XML outputs are written to `artifacts/paper/`
(gitignored). The LaTeX text outputs under `artifacts/paper/latex/` are
tracked.

## Commands

Install the pinned harness dependencies first:

```bash
python -m pip install -r requirements-experiments.txt
```

```bash
# 1. Full test suite + JUnit report for T2 (T1..T13 build script reads it)
python -m pytest -q --junitxml=artifacts/paper/pytest_junit.xml

# 2. Existing evaluation harness (detection, guardrails, evidence)
python -m evaluation.run_all

# 3. New experiment harnesses (T1, T4, T5, T8, T9, T13)
python -m experiments.run_all

# 4. LaTeX tables and macro file (T1, T2, T4, T5, T6, T7, T8, T9, T13)
python scripts/build_paper_tables.py
```

`experiments.run_all` accepts `--reps` (default 500), `--warmup` (default 10),
`--fault-trials` (default 500 per deterministic cell), `--mixed-trials`
(default 2000), `--seed` (default 20261216), and `--out-dir`. Set
`SECASSURANCE_FAST=1` for a smoke run with 100 reps, 3 warmup iterations,
100 fault trials per cell, 400 mixed trials, and 5,000 Monte Carlo trials
per CTMC model. The full defaults are required for paper numbers.

`experiments.run_all` exits non-zero if a guard-kill, outcome-matrix, tamper,
fault-injection, formal-invariant, CTMC, trace-replay, or traceability check
fails.

## Output JSON schema (v1.0)

Every generated JSON file carries `"schema_version": "1.0"` and a top-level
identifier field.

| File | Contents |
| --- | --- |
| `artifacts/paper/env_manifest.json` | `repository` (commit, dirty flag, dirty paths, version), `platform` (OS, CPU, memory), `runtime` (Python), `tools` (pytest/cryptography/jsonschema), `inputs` (`files: {path: sha256}`, `file_count`, `inputs_digest_sha256`). |
| `artifacts/paper/guard_kill_matrix.json` | `row_count`, `passed_count`, `failed_count`, `all_passed`, `rows[]`. Each row: `id`, `guard`, `violated_condition`, `mechanism`, `environment`, `policy_decision`, `execution_decision`, `execution_status`, `execution_reason`, `target_sha256_before`, `target_sha256_after`, `target_unchanged`, `finding_status_after`, `audit_actions`, `assurance_state`, `gate_decision`, `gate_reason_codes`, `expected`, `expectation_details`, `passed`. |
| `artifacts/paper/outcome_matrix.json` | `dimensions`, `row_count`, `passed_count`, `all_passed`, `counts`, `rows[]` over `{lab, staging, production, unknown} × {approved, unapproved} × {supported, unsupported, missing_context}`. Rows include the guard-kill fields plus `approval_state`, `implementation_state`, `context_mode`, `expected_execution_status`, `expected_mutation`, `observed_mutation`, `invariant_checks`, `evidence_*`, `trust_decision`, `gate_policy_name`, `gate_policy_source`. |
| `artifacts/paper/tamper_matrix.json` | `row_count`, `controls`, `tamper_cases`, `tamper_cases_expected_detected`, `tamper_cases_detected`, `expected_undetectable_limitations`, `passed_count`, `all_passed`, `rows[]` (`id`, `category`, `description`, `control`, `expected_detected`, `observed_detected`, `passed`, `detail`, optional `limitation`). Covers manifest integrity, Ed25519 signatures, replay ledger, and hash-chained evidence. |
| `artifacts/paper/quorum_bench.json` | `clock` (`time.perf_counter_ns`), `params`, `cells[]`. Each cell: `m`, `ledger_size`, `reps`, `warmup`, `baseline` (validity/status), `full_ns`, `crypto_verify_ns`, `ledger_scan_ns`, `role_matching_ns`, `residual_median_ns`; every `*_ns` block has `reps`, `median`, `mean`, `sd`, `p95`, `p99`, `min`, `max`. |
| `artifacts/paper/fault_injection.json` | `params` (seed, trials, interval methods), `cells[]` (deterministic modes + seeded mixed series; `successes`, `trials`, `success_rate`, `wilson_95`, `clopper_pearson_95`, `observed_outcome_counts`, `failure_examples`), and `summary` (overall intervals). |
| `artifacts/paper/artifact_manifest.json` | SHA-256 and byte size of each generated JSON plus `inputs_digest_sha256`. |

## Notes

- `artifacts/` is gitignored except `numbers.tex`, `numbers_frozen.tex`,
  `numbers_frozen.sha256`, `numbers_env.tex`, `tables_*.tex`, and
  `tables_manifest.json` under `artifacts/paper/latex/`; regenerate rather
  than commit generated JSON/XML.
- `numbers.tex` is a thin wrapper that inputs `numbers_frozen.tex` and
  `numbers_env.tex`. Frozen macros hold deterministic counts, outcomes,
  invariants, matrices, and seeded CTMC probabilities; their SHA-256 is pinned
  in `numbers_frozen.sha256` and verified by CI on Python 3.12 and 3.13.
  Environment macros hold commit, Python, OS, CPU/RAM, latency, pytest
  duration/skip, and similar host-dependent values. The committed frozen files
  come from the Linux CI run.
- Wall-clock values in `quorum_bench.json` are hardware- and load-dependent;
  all structural parameters and seeded fault-injection variants are
  deterministic for a fixed seed.
- `evaluation/results/summary.json` is produced by `python -m evaluation.run_all`
  and consumed by the table builder for T6/T7.
- The deterministic Ed25519 seeds in `experiments/tamper_matrix.py`,
  `experiments/quorum_bench.py`, and `experiments/fault_injection.py` are
  test-vector material only and must never be used for production keys.
