# Cloud Security Labs v1.2.2 — Release Notes

**Prepared:** 2026-12-17

**Version:** `1.2.2`

**License:** MIT

**Concept DOI (all versions):** [10.5281/zenodo.25272053](https://doi.org/10.5281/zenodo.25272053)

**v1.2.2 version DOI:** `[VERSION-DOI-v1.2.2]` (pending Zenodo publication)

This release supersedes v1.2.1 (DOI 10.5281/zenodo.25272054), which contained only licensing and citation metadata and must not be cited as the research artifact.

## Citing this artifact

- **Concept DOI (always-latest pointer):** [10.5281/zenodo.25272053](https://doi.org/10.5281/zenodo.25272053)
- **v1.2.2 version DOI:** `[VERSION-DOI-v1.2.2]` — fill from the Zenodo record after publication.
- **v1.2.1 (metadata-only):** [10.5281/zenodo.25272054](https://doi.org/10.5281/zenodo.25272054) — do not cite as the research artifact.

## Summary

Cloud Security Labs v1.2.2 is the frozen research artifact for the accompanying
Springer chapter and *Computers & Security* manuscript. It adds a reproducible
manuscript harness, a TLA+ specification of fail-closed remediation with an
exhaustive Python checker, pure-Python CTMC quorum and rollback solvers, trace
replay and traceability analysis, and a LaTeX table generator. The release also
hardens the remediation path with atomic writes, byte-identical rollback, and
unconditional failure containment, and records an explicit Linux/Windows test
baseline. Deterministic LaTeX macros are separated from environment-dependent
macros and pinned by a committed SHA-256 digest.

## Verified artifact numbers (Linux, pinned)

The manuscript workflow runs on `ubuntu-latest` with Python 3.12 and 3.13 and
pinned dependencies from `requirements-experiments.txt`.

| Check | Verified result |
| --- | --- |
| Test suite | 373 collected and 373 passed on Linux; 0 failed, 0 skipped |
| Windows baseline | 371 passed + 2 platform skips (Bash demo, POSIX file mode) |
| Detection evaluation | 50 scenarios, 250 condition evaluations, TP/FP/TN/FN = 75/20/155/0 |
| Detection metrics | precision 78.9%, in-scope recall 100.0%, corpus recall 85.2%, F1 88.2%, FPR 8.0%, specificity 88.6%, accuracy 92.0% |
| Guard-kill matrix | 12/12 |
| Outcome matrix | 24/24 rows; 1 observed mutation |
| Tamper matrix | 34/34 |
| Fault injection | 5,500/5,500 trials followed the expected path under seeded faults (475 remediated, 523 verified rollback, 323 pre-commit apply failures with no mutation, 679 expected CRITICAL containment outcomes); these exercise containment paths and are not field failure-rate estimates |
| Quorum benchmark | 20 cells × 500 repetitions, 10 warmup iterations |
| Formal invariants | 7/7 over 4,648 distinct states |
| Trace replay | 48/48 traces, 5,536/5,536 trial-weighted; 48/48 terminal states matched |
| Traceability | 69/69 unique pytest node IDs across 10 control objectives |
| LaTeX outputs | 15 tables, 150 unique macros (133 frozen, 17 environment-dependent) |
| Frozen macro digest | `numbers_frozen.tex` verified against `numbers_frozen.sha256` on Python 3.12 and 3.13 |
| Artifact manifest | 12 artifacts, 97 input files, SHA-256 manifest verified |

## Formal model

`formal/FailClosedRemediation.tla` specifies 13 phases, 19 action labels, and
48 initial states. The primary oracle is the exhaustive breadth-first checker in
`experiments/formal_model.py`, which explores 8,916 generated states, 4,648
distinct states, and 8,868 transitions with diameter 10. All seven invariants
pass, including S4 failure containment and S7 advisory-AI non-interference. The
companion configuration is `formal/FailClosedRemediation.cfg`; the Python
checker also performs 12/12 structural checks on the TLA+ text. TLC was not
available in the preparation environment, so no TLC result is claimed.

## Safety and sandbox limitation

This artifact is a security-engineering research prototype, not a production
remediation system. The only implemented action is a single SSH remediation
(`SSH-002`, disabling root login) against an isolated fixture. Lab remediation
can apply; staging and production are dry-run only, and production remediation
is intentionally non-destructive. Execution is disabled by default and requires
explicit operator intent, actor identity, policy approval, and execution
context. The project is not a replacement for penetration testing, EDR, SIEM,
CSPM, or enterprise change-management systems.

## How to reproduce

From a clean checkout with Python 3.12 or 3.13:

```bash
python -m pip install -r requirements-experiments.txt

python -m pytest -q --junitxml=artifacts/paper/pytest_junit.xml
python -m evaluation.run_all
python -m experiments.run_all
python scripts/build_paper_tables.py
```

For a reduced smoke run, set `SECASSURANCE_FAST=1` before
`python -m experiments.run_all`. Full defaults (500 quorum repetitions and
50,000 Monte Carlo trials per CTMC model) are required for the published
numbers. The Linux workflow is
`.github/workflows/manuscript-artifacts.yml`; it uploads the generated
artifacts and fails on any invariant, guard-kill, outcome-matrix, tamper,
fault-injection, CTMC, trace-replay, or traceability failure.

The tracked LaTeX outputs are `numbers.tex` (a thin wrapper that inputs both
macro files), `numbers_frozen.tex` (deterministic counts, outcomes, invariants,
matrices, and seeded CTMC probabilities), `numbers_frozen.sha256`,
`numbers_env.tex` (commit, Python, OS, CPU/RAM, latency, and pytest timing
macros), `tables_empirical.tex`, and `tables_manifest.json`. CI recomputes the
SHA-256 of `numbers_frozen.tex`, requires it to match the committed
`numbers_frozen.sha256`, and confirms the digest is identical on Python 3.12
and 3.13. The committed frozen macro file and digest come from the Linux CI
run.

## Provenance

The environment manifest records the checked-out commit, version `1.2.2`, Python
version, OS, and host details for each rendering. Linux CI regenerates the
result and environment macros on Python 3.12 and 3.13; only the environment
macros differ between hosts. The v1.2.1 tag and GitHub release predate this
artifact and remain metadata-only.
