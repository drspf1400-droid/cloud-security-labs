"""Evaluate evidence signing and the hash chain end to end."""

import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from modules.evidence_chain import (
    append_entry,
    read_entries,
    verify_chain,
)
from modules.evidence_signing import (
    sign_execution_manifest,
    verify_signed_manifest,
)
from modules.execution_evidence import build_execution_evidence

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"


def sample_execution():
    return {
        "environment": "production",
        "summary": {
            "executed": 0,
            "dry_run": 1,
            "blocked": 0,
            "failed": 0,
        },
        "results": [
            {
                "finding_id": "SSH-002",
                "decision": "dry-run",
                "action": "Set PermitRootLogin no",
                "status": "dry-run",
                "reason": "policy: production is dry-run only",
            }
        ],
        "assessment": {
            "findings": [
                {
                    "finding_id": "SSH-002",
                    "status": "approved",
                    "remediation": {"applied": False},
                    "audit_trail": [
                        {"action": "approved"},
                    ],
                }
            ]
        },
    }


def write_chain(path, key, count=3):
    for index in range(count):
        manifest = {
            "manifest_version": "1.0",
            "run_id": f"run-{index}",
            "actor": "evaluation",
            "environment": "production",
            "summary": {"executed": 0},
            "evidence": [],
        }
        append_entry(path, manifest, key)


def run(tmp_dir=None):
    tmp_dir = Path(tmp_dir or (HERE / "results" / "tmp"))
    tmp_dir.mkdir(parents=True, exist_ok=True)

    key = Ed25519PrivateKey.generate()
    other_key = Ed25519PrivateKey.generate()

    manifest = build_execution_evidence(sample_execution(), actor="evaluation")
    signed = sign_execution_manifest(manifest, key)

    results = {}

    results["signature_valid"] = verify_signed_manifest(
        signed, key.public_key()
    )

    tampered = json.loads(json.dumps(signed))
    tampered["actor"] = "attacker"
    results["tamper_detected"] = not verify_signed_manifest(
        tampered, key.public_key()
    )

    results["wrong_key_rejected"] = not verify_signed_manifest(
        signed, other_key.public_key()
    )

    chain_path = tmp_dir / "evidence-chain.jsonl"
    if chain_path.exists():
        chain_path.unlink()

    write_chain(chain_path, key, count=3)
    ok, message = verify_chain(chain_path, key.public_key())
    results["chain_valid"] = ok
    results["chain_message"] = message

    entries = read_entries(chain_path)
    entries.pop(1)
    broken_path = tmp_dir / "evidence-chain-deleted.jsonl"
    broken_path.write_text(
        "\n".join(json.dumps(e) for e in entries) + "\n",
        encoding="utf-8",
    )
    ok, message = verify_chain(broken_path, key.public_key())
    results["deletion_detected"] = (not ok) and (
        "sequence mismatch" in message
    )

    results["all_passed"] = all(
        results[key_name]
        for key_name in (
            "signature_valid",
            "tamper_detected",
            "wrong_key_rejected",
            "chain_valid",
            "deletion_detected",
        )
    )

    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "evidence.json").write_text(
        json.dumps(results, indent=2) + "\n",
        encoding="utf-8",
    )

    print("Evidence evaluation")
    for name in (
        "signature_valid",
        "tamper_detected",
        "wrong_key_rejected",
        "chain_valid",
        "deletion_detected",
    ):
        print(f"  {name:<20} {results[name]}")

    if not results["all_passed"]:
        raise SystemExit("Evidence evaluation failed")

    return results


if __name__ == "__main__":
    run()
