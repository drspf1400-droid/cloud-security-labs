"""Run the detection evaluation and write machine-readable results."""

import json
import time
from pathlib import Path

from evaluation.checks import (
    CHECKS,
    ground_truth,
    uncovered_violations,
)
from evaluation.corpus import build_scenarios

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"

EXPECTED = {
    "true_positives": 75,
    "false_positives": 20,
    "true_negatives": 155,
    "false_negatives_in_scope": 0,
    "uncovered_cases": 13,
}


def run():
    scenarios = build_scenarios()
    truth_cache = {}

    started = time.perf_counter()

    tp = fp = tn = fn = 0
    uncovered = 0
    per_check = {name: {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
                 for name in CHECKS}

    for scenario in scenarios:
        truth = ground_truth(scenario)
        truth_cache[scenario["id"]] = truth

        for name, check in CHECKS.items():
            predicted = bool(check(scenario))
            actual = bool(truth[name])

            if predicted and actual:
                tp += 1
                per_check[name]["tp"] += 1
            elif predicted and not actual:
                fp += 1
                per_check[name]["fp"] += 1
            elif not predicted and actual:
                fn += 1
                per_check[name]["fn"] += 1
            else:
                tn += 1
                per_check[name]["tn"] += 1

        if uncovered_violations(scenario):
            uncovered += 1

    elapsed = time.perf_counter() - started

    evaluations = tp + fp + tn + fn
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall_in_scope = tp / (tp + fn) if tp + fn else 0.0
    corpus_positives = tp + fn + uncovered
    recall_corpus = tp / corpus_positives
    fpr = fp / evaluations
    specificity = tn / (tn + fp) if tn + fp else 0.0
    accuracy = (tp + tn) / evaluations
    f1_in_scope = (
        2 * precision * recall_in_scope
        / (precision + recall_in_scope)
        if precision + recall_in_scope
        else 0.0
    )

    metrics = {
        "scenarios": len(scenarios),
        "condition_evaluations": evaluations,
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives_in_scope": fn,
        "uncovered_cases": uncovered,
        "injected_misconfigurations": tp + fn + uncovered,
        "precision": precision,
        "recall_in_scope": recall_in_scope,
        "recall_corpus": recall_corpus,
        "f1_in_scope": f1_in_scope,
        "false_positive_rate": fpr,
        "specificity": specificity,
        "accuracy": accuracy,
        "evaluation_seconds": elapsed,
        "per_check": per_check,
    }

    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "detection.json").write_text(
        json.dumps(metrics, indent=2) + "\n",
        encoding="utf-8",
    )

    lines = [
        "metric,value",
        f"scenarios,{len(scenarios)}",
        f"condition_evaluations,{evaluations}",
        f"injected_misconfigurations,{tp + fn + uncovered}",
        f"in_scope_misconfigurations,{tp + fn}",
        f"uncovered_permitemptypasswords,{uncovered}",
        f"true_positives,{tp}",
        f"false_positives,{fp}",
        f"true_negatives,{tn}",
        f"false_negatives_in_scope,{fn}",
        f"latency_seconds,{elapsed:.6f}",
        f"precision,{precision:.6f}",
        f"recall_in_scope,{recall_in_scope:.6f}",
        f"recall_corpus,{recall_corpus:.6f}",
        f"f1_in_scope,{f1_in_scope:.6f}",
        f"false_positive_rate,{fpr:.6f}",
        f"specificity,{specificity:.6f}",
        f"accuracy,{accuracy:.6f}",
    ]
    (RESULTS / "detection.csv").write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )

    for key, expected in EXPECTED.items():
        if metrics[key] != expected:
            raise SystemExit(
                f"Composition mismatch: {key}={metrics[key]} "
                f"(expected {expected})"
            )

    print("Detection evaluation")
    print(f"  scenarios            {len(scenarios)}")
    print(f"  evaluations          {evaluations}")
    print(f"  TP / FP / TN / FN    {tp} / {fp} / {tn} / {fn}")
    print(f"  uncovered            {uncovered}")
    print(f"  precision            {precision:.1%}")
    print(f"  recall (in scope)    {recall_in_scope:.1%}")
    print(f"  recall (corpus)      {recall_corpus:.1%}")
    print(f"  F1 (in scope)        {f1_in_scope:.1%}")
    print(f"  false-positive rate  {fpr:.1%}")
    print(f"  specificity          {specificity:.1%}")
    print(f"  accuracy             {accuracy:.1%}")
    print(f"  wall clock           {elapsed:.4f} s")

    return metrics


if __name__ == "__main__":
    run()
