"""Run all evaluations and write a single summary artifact."""

import json
from pathlib import Path

from evaluation.run_detection_eval import run as run_detection
from evaluation.run_evidence_eval import run as run_evidence
from evaluation.run_guardrail_eval import run as run_guardrails

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"


def main():
    detection = run_detection()
    guardrails = run_guardrails()
    evidence = run_evidence()

    summary = {
        "detection": detection,
        "guardrails": guardrails,
        "evidence": evidence,
    }

    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "summary.json").write_text(
        json.dumps(summary, indent=2) + "\n",
        encoding="utf-8",
    )

    print("\nAll evaluations completed.")
    print(f"Artifacts written to {RESULTS}")


if __name__ == "__main__":
    main()
