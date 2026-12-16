# Cloud Security Labs v1.2.1 — Release Notes

**Prepared:** 2026-12-16

**Version:** `1.2.1`

**License:** MIT

**DOI (version):** [10.5281/zenodo.25272054](https://doi.org/10.5281/zenodo.25272054)

**Concept DOI:** [10.5281/zenodo.25272053](https://doi.org/10.5281/zenodo.25272053)

## Summary

Cloud Security Labs v1.2.1 is the frozen research artifact for the accompanying
Springer chapter and *Computers & Security* manuscript. It adds a reproducible
manuscript harness, a TLA+ specification of fail-closed remediation with an
exhaustive Python checker, pure-Python CTMC quorum and rollback solvers, trace
replay and traceability analysis, and a LaTeX table generator. The release also
hardens the remediation path with atomic writes, byte-identical rollback, and
unconditional failure containment, and records an explicit Linux/Windows test
baseline.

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
| Fault injection | 5,500/5,500 successful safety outcomes (8 cells; fixed seed 20261216) |
| Quorum benchmark | 20 cells × 500 repetitions, 10 warmup iterations |
| Formal invariants | 7/7 over 4,648 distinct states |
| Trace replay | 48/48 traces, 5,536/5,536 trial-weighted; 48/48 terminal states matched |
| Traceability | 69/69 unique pytest node IDs across 10 control objectives |
| LaTeX outputs | 15 tables, 149 unique macros |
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

The tracked LaTeX output is `artifacts/paper/latex/numbers.tex`, with
`tables_empirical.tex` and `tables_manifest.json` alongside it. `numbers.tex`
embeds run-environment provenance and platform-dependent pytest duration, skip,
and wall-clock latency macros. The committed copy is the Windows rendering;
Linux CI verifies that all environment-independent result macros are identical.

## Provenance

The experiment environment manifest records base commit
`ae2fcf6738460c044b1d55f713cc3c32dd827093`, version `1.2.1`, Python 3.14.2 on
Windows for the committed local rendering, and the dirty working tree used to
prepare the release. Linux CI regenerates the same result macros on Python 3.12
and 3.13. No git tag or GitHub release is created by this preparation step.
