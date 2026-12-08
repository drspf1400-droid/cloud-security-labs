#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Computes detection metrics (confusion matrix, recall, precision, FPR, accuracy)
from a results.json produced by eval/run_eval.py (or eval/preview.py).

results.json schema: [ {"id": str, "oracle_violations": [..], "detected": [..]}, ... ]
"""
import json
import pathlib

TYPES = ["ssh_password_auth", "ssh_root_login", "ssh_empty_password",
         "firewall", "public_port", "updates"]


def compute(results):
    per = {t: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for t in TYPES}
    for r in results:
        oracle = set(r["oracle_violations"])
        det = set(r["detected"])
        for t in TYPES:
            o = t in oracle
            d = t in det
            if o and d:
                per[t]["tp"] += 1
            elif o and not d:
                per[t]["fn"] += 1
            elif (not o) and d:
                per[t]["fp"] += 1
            else:
                per[t]["tn"] += 1

    def row(t):
        c = per[t]
        tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]
        den = (tp + fn)
        recall = tp / den if den else None
        den2 = (tp + fp)
        prec = tp / den2 if den2 else None
        den3 = (fp + tn)
        fpr = fp / den3 if den3 else None
        acc = (tp + tn) / (tp + fp + fn + tn) if (tp + fp + fn + tn) else None
        return {**c, "recall": recall, "precision": prec, "fpr": fpr, "accuracy": acc}

    total = {k: 0 for k in ("tp", "fp", "fn", "tn")}
    for t in TYPES:
        for k in total:
            total[k] += per[t][k]

    tp, fp, fn, tn = total["tp"], total["fp"], total["fn"], total["tn"]
    overall = {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "total_evaluations": tp + fp + fn + tn,
        "recall": (tp / (tp + fn)) if (tp + fn) else None,
        "precision": (tp / (tp + fp)) if (tp + fp) else None,
        "fpr": (fp / (fp + tn)) if (fp + tn) else None,
        "accuracy": (tp + tn) / (tp + fp + fn + tn) if (tp + fp + fn + tn) else None,
    }

    return {"per_type": {t: row(t) for t in TYPES}, "overall": overall}


def fmt_pct(x):
    return "—" if x is None else ("%.1f%%" % (x * 100))


def render(m):
    lines = []
    lines.append("| Condition | TP | FP | FN | TN | Recall | Precision | FPR |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for t in TYPES:
        c = m["per_type"][t]
        lines.append(f"| {t} | {c['tp']} | {c['fp']} | {c['fn']} | {c['tn']} | "
                     f"{fmt_pct(c['recall'])} | {fmt_pct(c['precision'])} | {fmt_pct(c['fpr'])} |")
    o = m["overall"]
    lines.append("")
    lines.append(f"**Overall** (N = {o['total_evaluations']} condition evaluations): "
                 f"Recall = {fmt_pct(o['recall'])}, Precision = {fmt_pct(o['precision'])}, "
                 f"FPR = {fmt_pct(o['fpr'])}, Accuracy = {fmt_pct(o['accuracy'])}")
    return "\n".join(lines)


def main():
    here = pathlib.Path(__file__).resolve().parent
    results = json.loads((here / "results.json").read_text())
    m = compute(results)
    (here / "metrics.json").write_text(json.dumps(m, indent=2, ensure_ascii=False) + "\n")
    print(render(m))
    print("\n[+] metrics written to eval/metrics.json")


if __name__ == "__main__":
    main()
