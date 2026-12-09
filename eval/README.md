# Note on evaluation directories

This repository contains two evaluation configurations:

- **`evaluation/`** — the configuration used for the manuscript. It runs
  five implemented checks over 50 scenarios (250 condition evaluations),
  and additionally exercises the guardrail policy and the signed
  evidence chain. Every number reported in the paper is reproduced by
  `python -m evaluation.run_all`.
- **`eval/`** (this directory) — an earlier configuration that treats
  six check families as evaluated, including `ssh_empty_password`,
  which never fires. It therefore reports 300 condition evaluations and
  counts the 13 empty-password cases as in-scope false negatives.

The two designs answer slightly different questions and consequently
report different precision, false-positive rate, and accuracy. The
manuscript uses `evaluation/`; the numbers in `eval/metrics.json` should
not be compared directly with Section 6 of the paper.

Both are retained so that the earlier CI workflow keeps running. A
future revision will consolidate them into a single harness with a
configurable check set.
