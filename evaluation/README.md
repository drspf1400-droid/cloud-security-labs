# Evaluation

Reproduces every number reported in Section 6 of the manuscript.

## Run

From the repository root:

```bash
python -m evaluation.run_all
```

Outputs:

- `results/detection.json` and `results/detection.csv`
- `results/guardrails.json`
- `results/evidence.json`
- `results/summary.json`

## Corpus

`corpus.py` builds 50 deterministic scenarios. Each scenario is
evaluated by five implemented checks, giving 250 condition evaluations.
A sixth violation (`PermitEmptyPasswords`) is deliberately not
implemented; the 13 scenarios carrying it are counted as corpus-level
false negatives and reported, not excluded.

Composition (asserted by the runner):

| Metric | Value |
|---|---|
| True positives | 75 |
| False positives | 20 |
| True negatives | 155 |
| In-scope false negatives | 0 |
| Uncovered cases | 13 |
| Precision | 78.9% |
| Recall (in scope) | 100% |
| Recall (corpus) | 85.2% |
| F1 (in scope) | 88.2% |
| False-positive rate | 8.0% |
| Specificity | 88.6% |
| Accuracy | 92.0% |

## Guardrails

Seven cases exercise `modules/remediation_policy.py`: approved and
unapproved findings across production, staging, lab, and an unknown
environment, plus an unknown finding. All must match the expected
decision.

## Evidence

`run_evidence_eval.py` builds an execution-evidence manifest, signs it
with Ed25519, verifies it, then attempts tampering, wrong-key
verification, chain truncation, and deletion. All attempts must be
detected for the run to succeed.

## Test suite

The repository test suite runs with:

```bash
python -m pytest
```

373 tests are collected. Linux CI runs all 373. Windows reaches a baseline
of 371 passed + 2 platform skips: the shell-based end-to-end demo
(`tests/test_mvp_demo.py`) cannot execute without a POSIX shell, and the
POSIX file-mode test in `tests/test_remediation.py` is skipped because
Windows does not expose Unix permission bits.
