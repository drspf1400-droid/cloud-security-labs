"""Evaluate the remediation guardrails through the production module."""

import json
from pathlib import Path

from modules.remediation_policy import evaluate_remediation_policy

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"


def approved_finding():
    return {
        "finding_id": "SSH-002",
        "status": "approved",
        "remediation": {"approval_status": "approved"},
    }


def unapproved_finding():
    return {
        "finding_id": "SSH-002",
        "status": "open",
        "remediation": {"approval_status": "pending"},
    }


CASES = [
    ("production + approved", approved_finding(), "production", "dry-run"),
    ("lab + approved", approved_finding(), "lab", "apply"),
    ("staging + approved", approved_finding(), "staging", "dry-run"),
    ("production + unapproved", unapproved_finding(), "production", "blocked"),
    ("lab + unapproved", unapproved_finding(), "lab", "blocked"),
    ("unknown environment", approved_finding(), "test", "blocked"),
    ("unknown finding", {"finding_id": "UNKNOWN"}, "lab", "blocked"),
]


def run():
    rows = []
    passed = 0

    for label, finding, environment, expected in CASES:
        result = evaluate_remediation_policy(finding, environment)
        ok = result["decision"] == expected
        passed += int(ok)
        rows.append({
            "case": label,
            "environment": environment,
            "expected": expected,
            "actual": result["decision"],
            "passed": ok,
        })

    summary = {
        "cases": len(rows),
        "passed": passed,
        "all_passed": passed == len(rows),
        "results": rows,
    }

    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "guardrails.json").write_text(
        json.dumps(summary, indent=2) + "\n",
        encoding="utf-8",
    )

    print("Guardrail evaluation")
    for row in rows:
        mark = "PASS" if row["passed"] else "FAIL"
        print(
            f"  [{mark}] {row['case']:<24} "
            f"expected={row['expected']:<7} "
            f"actual={row['actual']}"
        )

    if not summary["all_passed"]:
        raise SystemExit("Guardrail evaluation failed")

    return summary


if __name__ == "__main__":
    run()
