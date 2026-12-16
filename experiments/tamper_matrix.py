"""T8: expanded tamper-evidence matrix."""

import base64
from copy import deepcopy
import json
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from modules.approval_usage_ledger import (
    ApprovalUsageLedgerError,
    approval_usage_ledger_fingerprint,
    consume_approvals,
    create_approval_usage_ledger,
    evaluate_approval_replay,
    validate_approval_usage_ledger,
    verify_approval_usage_ledger_integrity,
)
from modules.evidence_chain import (
    append_entry,
    read_entries,
    verify_chain,
)
from modules.evidence_signing import (
    sign_execution_manifest,
    verify_manifest_signature,
    verify_signed_manifest,
)
from modules.execution_evidence import (
    build_execution_evidence,
    calculate_manifest_hash,
    verify_manifest_integrity,
)

from experiments.common import (
    DEFAULT_ARTIFACT_DIR,
    write_json,
)


KEY_SEED_SIGNER = "11" * 32
KEY_SEED_OTHER = "22" * 32
KEY_SEED_CHAIN = "33" * 32


def _fixed_key(seed):
    """Deterministic test-only Ed25519 key from a fixed seed."""
    return Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex(seed)
    )


def _sample_execution():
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
                "action": "disable_ssh_root_login",
                "status": "dry-run",
                "reason": (
                    "policy: production is dry-run only"
                ),
            }
        ],
        "assessment": {
            "findings": [
                {
                    "finding_id": "SSH-002",
                    "status": "approved",
                    "remediation": {
                        "applied": False,
                    },
                    "audit_trail": [
                        {"action": "approved"},
                    ],
                }
            ]
        },
    }


def _sample_approval():
    return {
        "approval_version": "1.0",
        "approval_id": "APPROVAL-T8-001",
        "approval_scope": "execute",
        "rotation_id": "ROTATION-T8-001",
        "plan_sha256": "a" * 64,
        "decision": "approved",
        "initiated_by": "security-operator",
        "approved_by": "security-admin",
        "approved_at": "2026-01-01T00:00:00+00:00",
        "approver_key": {
            "algorithm": "ed25519",
            "key_fingerprint": "b" * 64,
            "public_key_b64": "example",
        },
        "signature": {
            "algorithm": "ed25519",
            "value": "example-signature",
        },
    }


def _chain_manifest(index):
    return {
        "manifest_version": "1.0",
        "run_id": f"RUN-CHAIN-{index}",
        "actor": "evidence-evaluator",
        "environment": "production",
        "summary": {"executed": 0},
        "evidence": [],
    }


def run_tamper_matrix(
    out_dir=None,
    *,
    write=True,
):
    signer_key = _fixed_key(
        KEY_SEED_SIGNER
    )
    other_key = _fixed_key(KEY_SEED_OTHER)
    chain_key = _fixed_key(KEY_SEED_CHAIN)

    manifest = build_execution_evidence(
        _sample_execution(),
        actor="evidence-evaluator",
        run_id="RUN-TAMPER-BASE-001",
        timestamp="2026-01-01T00:00:00+00:00",
    )
    signed = sign_execution_manifest(
        manifest,
        signer_key,
    )

    rows = []

    def add_row(
        row_id,
        category,
        description,
        *,
        expected_detected,
        observed_detected,
        detail,
        control=False,
        limitation=None,
        operation=None,
    ):
        row = {
            "id": row_id,
            "category": category,
            "description": description,
            "control": bool(control),
            "expected_detected": bool(
                expected_detected
            ),
            "observed_detected": bool(
                observed_detected
            ),
            "passed": (
                bool(expected_detected)
                == bool(observed_detected)
            ),
            "detail": detail,
        }

        if operation is not None:
            row["operation"] = operation

        if limitation is not None:
            row["limitation"] = limitation

        rows.append(row)

    # --- Manifest integrity tamper cases ---------------------

    add_row(
        "T8-M01",
        "manifest_integrity",
        "unmodified signed manifest verifies",
        control=True,
        expected_detected=False,
        observed_detected=(
            not verify_signed_manifest(
                signed,
                signer_key.public_key(),
            )
        ),
        detail=(
            "integrity="
            f"{verify_manifest_integrity(signed)}, "
            "signature="
            f"{verify_manifest_signature(signed, signer_key.public_key())}"
        ),
    )

    tampered = deepcopy(manifest)
    tampered["actor"] = "attacker"

    add_row(
        "T8-M02",
        "manifest_integrity",
        "edit actor field in unsigned manifest",
        expected_detected=True,
        observed_detected=(
            not verify_manifest_integrity(
                tampered
            )
        ),
        detail=(
            "verify_manifest_integrity="
            f"{verify_manifest_integrity(tampered)}"
        ),
    )

    tampered = deepcopy(manifest)
    tampered["evidence"][0][
        "execution_status"
    ] = "executed"

    add_row(
        "T8-M03",
        "manifest_integrity",
        "edit evidence execution_status in manifest",
        expected_detected=True,
        observed_detected=(
            not verify_manifest_integrity(
                tampered
            )
        ),
        detail=(
            "verify_manifest_integrity="
            f"{verify_manifest_integrity(tampered)}"
        ),
    )

    tampered = deepcopy(manifest)
    tampered["summary"]["executed"] = 1

    add_row(
        "T8-M04",
        "manifest_integrity",
        "edit summary.executed in manifest",
        expected_detected=True,
        observed_detected=(
            not verify_manifest_integrity(
                tampered
            )
        ),
        detail=(
            "verify_manifest_integrity="
            f"{verify_manifest_integrity(tampered)}"
        ),
    )

    tampered = deepcopy(manifest)
    tampered.pop("integrity", None)

    add_row(
        "T8-M05",
        "manifest_integrity",
        "remove integrity block",
        expected_detected=True,
        observed_detected=(
            not verify_manifest_integrity(
                tampered
            )
        ),
        detail=(
            "verify_manifest_integrity="
            f"{verify_manifest_integrity(tampered)}"
        ),
    )

    tampered = deepcopy(manifest)
    tampered["integrity"]["sha256"] = "0" * 64

    add_row(
        "T8-M06",
        "manifest_integrity",
        "replace integrity.sha256 with zeros",
        expected_detected=True,
        observed_detected=(
            not verify_manifest_integrity(
                tampered
            )
        ),
        detail=(
            "verify_manifest_integrity="
            f"{verify_manifest_integrity(tampered)}"
        ),
    )

    recomputed = deepcopy(manifest)
    recomputed["actor"] = "attacker"
    recomputed["integrity"] = {
        "algorithm": "sha256",
        "sha256": calculate_manifest_hash(
            recomputed
        ),
    }

    add_row(
        "T8-M07",
        "manifest_integrity",
        "tamper actor and recompute unsigned SHA-256",
        expected_detected=True,
        observed_detected=(
            not verify_signed_manifest(
                recomputed,
                signer_key.public_key(),
            )
        ),
        detail=(
            "integrity="
            f"{verify_manifest_integrity(recomputed)}, "
            "signature="
            f"{verify_manifest_signature(recomputed, signer_key.public_key())}"
        ),
    )

    tampered = deepcopy(signed)
    tampered["evidence"][0][
        "rollback_performed"
    ] = True

    add_row(
        "T8-M08",
        "manifest_integrity",
        "edit signed manifest evidence after signing",
        expected_detected=True,
        observed_detected=(
            not verify_signed_manifest(
                tampered,
                signer_key.public_key(),
            )
        ),
        detail=(
            "integrity="
            f"{verify_manifest_integrity(tampered)}, "
            "signature="
            f"{verify_manifest_signature(tampered, signer_key.public_key())}"
        ),
    )

    tampered = deepcopy(signed)
    tampered["actor"] = "attacker"

    add_row(
        "T8-M09",
        "manifest_integrity",
        "edit signed manifest actor after signing",
        expected_detected=True,
        observed_detected=(
            not verify_signed_manifest(
                tampered,
                signer_key.public_key(),
            )
        ),
        detail=(
            "integrity="
            f"{verify_manifest_integrity(tampered)}, "
            "signature="
            f"{verify_manifest_signature(tampered, signer_key.public_key())}"
        ),
    )

    # --- Ed25519 signature tamper cases ----------------------

    add_row(
        "T8-S01",
        "signature",
        "verify signed manifest with wrong public key",
        expected_detected=True,
        observed_detected=(
            not verify_signed_manifest(
                signed,
                other_key.public_key(),
            )
        ),
        detail="verify_signed_manifest(wrong_key)=False",
    )

    tampered = deepcopy(signed)
    raw_signature = bytearray(
        base64.b64decode(
            tampered["provenance"][
                "signature"
            ]
        )
    )
    raw_signature[0] ^= 0xFF
    tampered["provenance"]["signature"] = (
        base64.b64encode(
            bytes(raw_signature)
        ).decode("ascii")
    )

    add_row(
        "T8-S02",
        "signature",
        "flip one byte in Ed25519 signature",
        expected_detected=True,
        observed_detected=(
            not verify_signed_manifest(
                tampered,
                signer_key.public_key(),
            )
        ),
        detail=(
            "verify_manifest_signature="
            f"{verify_manifest_signature(tampered, signer_key.public_key())}"
        ),
    )

    tampered = deepcopy(signed)
    tampered.pop("provenance", None)

    add_row(
        "T8-S03",
        "signature",
        "remove provenance/signature block",
        expected_detected=True,
        observed_detected=(
            not verify_signed_manifest(
                tampered,
                signer_key.public_key(),
            )
        ),
        detail=(
            "integrity="
            f"{verify_manifest_integrity(tampered)}, "
            "verify_manifest_signature="
            f"{verify_manifest_signature(tampered, signer_key.public_key())}"
        ),
    )

    tampered = deepcopy(signed)
    tampered["provenance"]["algorithm"] = "rsa"

    add_row(
        "T8-S04",
        "signature",
        "replace provenance algorithm with rsa",
        expected_detected=True,
        observed_detected=(
            not verify_manifest_signature(
                tampered,
                signer_key.public_key(),
            )
        ),
        detail="verify_manifest_signature=False",
    )

    tampered = deepcopy(signed)
    tampered["provenance"][
        "key_fingerprint"
    ] = "0" * 64

    add_row(
        "T8-S05",
        "signature",
        "replace provenance key_fingerprint",
        expected_detected=True,
        observed_detected=(
            not verify_manifest_signature(
                tampered,
                signer_key.public_key(),
            )
        ),
        detail="verify_manifest_signature=False",
    )

    tampered = deepcopy(signed)
    tampered["provenance"]["signature"] = "***"

    add_row(
        "T8-S06",
        "signature",
        "malformed base64 signature",
        expected_detected=True,
        observed_detected=(
            not verify_manifest_signature(
                tampered,
                signer_key.public_key(),
            )
        ),
        detail="verify_manifest_signature=False",
    )

    # --- Replay-protection ledger tamper cases ---------------

    approval = _sample_approval()
    ledger = create_approval_usage_ledger(
        created_at="2026-01-01T00:00:00+00:00",
        ledger_id="LEDGER-T8-001",
    )
    unused = evaluate_approval_replay(
        ledger,
        approval,
    )

    add_row(
        "T8-L01",
        "replay_ledger",
        "unused approval is accepted by empty ledger",
        control=True,
        expected_detected=False,
        observed_detected=not unused["accepted"],
        detail=f"accepted={unused['accepted']}, status={unused['status']}",
    )

    consumed = consume_approvals(
        ledger,
        [approval],
        action="execute",
        consumed_at="2026-01-01T00:05:00+00:00",
    )

    replay = evaluate_approval_replay(
        consumed,
        approval,
    )
    add_row(
        "T8-L02",
        "replay_ledger",
        "replay a previously consumed approval",
        expected_detected=True,
        observed_detected=not replay["accepted"],
        detail=f"accepted={replay['accepted']}, status={replay['status']}",
    )

    modified_approval = deepcopy(approval)
    modified_approval["approved_by"] = (
        "platform-owner"
    )
    collision = evaluate_approval_replay(
        consumed,
        modified_approval,
    )
    add_row(
        "T8-L03",
        "replay_ledger",
        "same approval_id with different artifact",
        expected_detected=True,
        observed_detected=not collision["accepted"],
        detail=f"accepted={collision['accepted']}, status={collision['status']}",
    )

    try:
        consume_approvals(
            consumed,
            [approval],
            action="execute",
            consumed_at="2026-01-01T00:06:00+00:00",
        )
        reconsume_detected = False
        reconsume_detail = "unexpectedly accepted"
    except ApprovalUsageLedgerError as exc:
        reconsume_detected = True
        reconsume_detail = f"rejected: {exc}"

    add_row(
        "T8-L04",
        "replay_ledger",
        "consume an already consumed approval again",
        expected_detected=True,
        observed_detected=reconsume_detected,
        detail=reconsume_detail,
        operation="consume_approvals",
    )

    pin = approval_usage_ledger_fingerprint(
        consumed
    )
    pin_check = (
        verify_approval_usage_ledger_integrity(
            consumed,
            pin,
        )
    )
    add_row(
        "T8-L05",
        "replay_ledger",
        "ledger matches pinned SHA-256",
        control=True,
        expected_detected=False,
        observed_detected=not pin_check["valid"],
        detail=f"valid={pin_check['valid']}, status={pin_check['status']}",
    )

    mutated_ledger = deepcopy(consumed)
    mutated_ledger["consumed_approvals"][0][
        "approved_by"
    ] = "attacker"
    pin_mismatch = (
        verify_approval_usage_ledger_integrity(
            mutated_ledger,
            pin,
        )
    )
    add_row(
        "T8-L06",
        "replay_ledger",
        "mutate ledger entry after integrity pinning",
        expected_detected=True,
        observed_detected=not pin_mismatch["valid"],
        detail=f"valid={pin_mismatch['valid']}, status={pin_mismatch['status']}",
    )

    def _ledger_validation_row(
        row_id,
        description,
        mutated,
    ):
        try:
            validate_approval_usage_ledger(
                mutated
            )
            detected = False
            detail = "unexpectedly valid"
        except ApprovalUsageLedgerError as exc:
            detected = True
            detail = f"rejected: {exc}"

        add_row(
            row_id,
            "replay_ledger",
            description,
            expected_detected=True,
            observed_detected=detected,
            detail=detail,
            operation="validate_approval_usage_ledger",
        )

    duplicate_id = deepcopy(consumed)
    duplicate_id["consumed_approvals"].append(
        deepcopy(
            duplicate_id[
                "consumed_approvals"
            ][0]
        )
    )
    _ledger_validation_row(
        "T8-L07",
        "duplicate approval_id in ledger",
        duplicate_id,
    )

    duplicate_artifact = deepcopy(consumed)
    second_entry = deepcopy(
        duplicate_artifact[
            "consumed_approvals"
        ][0]
    )
    second_entry["approval_id"] = (
        "APPROVAL-T8-002"
    )
    duplicate_artifact[
        "consumed_approvals"
    ].append(second_entry)
    _ledger_validation_row(
        "T8-L08",
        "duplicate approval artifact fingerprint in ledger",
        duplicate_artifact,
    )

    bad_action = deepcopy(consumed)
    bad_action["consumed_approvals"][0][
        "action"
    ] = "delete"
    _ledger_validation_row(
        "T8-L09",
        "unsupported consumption action in ledger",
        bad_action,
    )

    # --- Append-only signed evidence chain -------------------

    with tempfile.TemporaryDirectory(
        prefix="csl-tamper-chain-"
    ) as temp_dir:
        base_dir = Path(temp_dir)
        base_path = base_dir / "base.jsonl"

        for index in range(1, 4):
            append_entry(
                base_path,
                _chain_manifest(index),
                chain_key,
            )

        base_entries = read_entries(base_path)
        expected_entry_count = len(base_entries)

        def _verify_entries(
            name,
            entries,
            *,
            public_key=None,
        ):
            path = base_dir / name
            path.write_text(
                "\n".join(
                    json.dumps(entry)
                    for entry in entries
                )
                + "\n",
                encoding="utf-8",
            )
            ok, message = verify_chain(
                path,
                public_key
                or chain_key.public_key(),
            )
            return ok, message

        ok, message = _verify_entries(
            "control.jsonl",
            deepcopy(base_entries),
        )
        add_row(
            "T8-C01",
            "evidence_chain",
            "unmodified 3-entry signed chain verifies",
            control=True,
            expected_detected=False,
            observed_detected=not ok,
            detail=message,
        )

        edited = deepcopy(base_entries)
        edited[0]["manifest"]["actor"] = (
            "attacker"
        )
        ok, message = _verify_entries(
            "edited-manifest.jsonl",
            edited,
        )
        add_row(
            "T8-C02",
            "evidence_chain",
            "edit manifest payload in chain entry",
            expected_detected=True,
            observed_detected=not ok,
            detail=message,
        )

        edited_sig = deepcopy(base_entries)
        edited_sig[1]["signature"] = "00" * 64
        ok, message = _verify_entries(
            "edited-signature.jsonl",
            edited_sig,
        )
        add_row(
            "T8-C03",
            "evidence_chain",
            "replace signature in chain entry",
            expected_detected=True,
            observed_detected=not ok,
            detail=message,
        )

        deleted_middle = deepcopy(base_entries)
        deleted_middle.pop(1)
        ok, message = _verify_entries(
            "deleted-middle.jsonl",
            deleted_middle,
        )
        add_row(
            "T8-C04",
            "evidence_chain",
            "delete middle chain entry",
            expected_detected=True,
            observed_detected=not ok,
            detail=message,
        )

        deleted_first = deepcopy(base_entries)
        deleted_first.pop(0)
        ok, message = _verify_entries(
            "deleted-first.jsonl",
            deleted_first,
        )
        add_row(
            "T8-C05",
            "evidence_chain",
            "delete first chain entry",
            expected_detected=True,
            observed_detected=not ok,
            detail=message,
        )

        reordered = deepcopy(base_entries)
        reordered[0], reordered[1] = (
            reordered[1],
            reordered[0],
        )
        ok, message = _verify_entries(
            "reordered.jsonl",
            reordered,
        )
        add_row(
            "T8-C06",
            "evidence_chain",
            "reorder two chain entries",
            expected_detected=True,
            observed_detected=not ok,
            detail=message,
        )

        truncated = deepcopy(base_entries)[:-1]
        ok, message = _verify_entries(
            "truncated-tail.jsonl",
            truncated,
        )
        add_row(
            "T8-C07",
            "evidence_chain",
            "truncate last chain entry without external anchor",
            expected_detected=False,
            observed_detected=not ok,
            detail=(
                f"verify_chain={ok}, message='{message}'; "
                "an internally consistent prefix remains"
            ),
            limitation=(
                "A hash chain alone cannot detect tail "
                "truncation; an external checkpoint, "
                "expected length, or head-hash anchor "
                "is required."
            ),
        )

        truncated_with_anchor = deepcopy(
            base_entries
        )[:-1]
        ok_prefix, message_prefix = (
            _verify_entries(
                "truncated-tail-anchor.jsonl",
                truncated_with_anchor,
            )
        )
        anchor_detected = (
            not ok_prefix
            or len(truncated_with_anchor)
            != expected_entry_count
        )
        add_row(
            "T8-C08",
            "evidence_chain",
            "truncate last chain entry with external length anchor",
            expected_detected=True,
            observed_detected=anchor_detected,
            detail=(
                f"verify_chain={ok_prefix} ('{message_prefix}'), "
                f"entries={len(truncated_with_anchor)}/"
                f"{expected_entry_count}; "
                "detected by external expected-length check"
            ),
        )

        ok, message = _verify_entries(
            "wrong-key.jsonl",
            deepcopy(base_entries),
            public_key=other_key.public_key(),
        )
        add_row(
            "T8-C09",
            "evidence_chain",
            "verify chain with wrong public key",
            expected_detected=True,
            observed_detected=not ok,
            detail=message,
        )

        forged_path = base_dir / "forged.jsonl"
        forged_path.write_text(
            base_path.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        append_entry(
            forged_path,
            _chain_manifest("forged"),
            other_key,
        )
        ok, message = verify_chain(
            forged_path,
            chain_key.public_key(),
        )
        add_row(
            "T8-C10",
            "evidence_chain",
            "append forged entry signed with wrong key",
            expected_detected=True,
            observed_detected=not ok,
            detail=message,
        )

    tamper_cases = [
        row for row in rows if not row["control"]
    ]
    controls = [
        row for row in rows if row["control"]
    ]

    result = {
        "schema_version": "1.0",
        "matrix": "tamper_matrix",
        "key_material_note": (
            "Deterministic test-only Ed25519 seeds are used "
            "for reproducible verification vectors; they "
            "must not be used for production keys."
        ),
        "row_count": len(rows),
        "controls": len(controls),
        "controls_passed": sum(
            1 for row in controls if row["passed"]
        ),
        "tamper_cases": len(tamper_cases),
        "tamper_cases_expected_detected": sum(
            1
            for row in tamper_cases
            if row["expected_detected"]
        ),
        "tamper_cases_detected": sum(
            1
            for row in tamper_cases
            if row["observed_detected"]
        ),
        "expected_undetectable_limitations": sum(
            1
            for row in tamper_cases
            if not row["expected_detected"]
            and row.get("limitation")
        ),
        "passed_count": sum(
            1 for row in rows if row["passed"]
        ),
        "failed_count": sum(
            1 for row in rows if not row["passed"]
        ),
        "all_passed": all(
            row["passed"] for row in rows
        ),
        "rows": rows,
    }

    if write:
        write_json(
            Path(out_dir or DEFAULT_ARTIFACT_DIR)
            / "tamper_matrix.json",
            result,
        )

    return result


if __name__ == "__main__":
    summary = run_tamper_matrix(
        DEFAULT_ARTIFACT_DIR
    )
    print(
        "tamper_matrix:",
        summary["passed_count"],
        "/",
        summary["row_count"],
    )
