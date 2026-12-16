"""T9: quorum verification microbenchmark.

Splits verification latency into:
- full quorum verification (production entry point)
- per-approval Ed25519 / registry verification
- ledger validation + replay scans
- bipartite role-holder matching

All wall-clock values use time.perf_counter_ns. Timings are
machine-dependent; grid, seeds and fixture construction are
deterministic.
"""

import hashlib
from pathlib import Path
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from modules.approval_quorum import (
    resolve_role_holders,
    verify_rotation_approval_quorum,
)
from modules.approval_usage_ledger import (
    evaluate_approval_replay,
    validate_approval_usage_ledger,
)
from modules.approver_trust_registry import (
    create_approver_registry,
    register_approver,
    verify_rotation_approval_with_registry,
)
from modules.policy_manifest_signing import (
    public_key_to_base64,
)
from modules.rotation_approval import (
    sign_rotation_approval,
)

from experiments.common import (
    DEFAULT_ARTIFACT_DIR,
    sha256_bytes,
    summarize_samples,
    write_json,
)


CREATED_AT = "2026-10-03T10:00:00+00:00"
REGISTERED_AT = "2026-10-03T10:30:00+00:00"
APPROVED_AT = "2026-10-03T11:00:00+00:00"
REFERENCE_TIME = "2026-10-03T11:00:00+00:00"

REQUIRED_APPROVALS = 2
REQUIRED_ROLES = [
    "security-admin",
    "platform-owner",
]
MAX_APPROVAL_AGE_SECONDS = 3600
REQUIRED_SCOPE = "execute"

DEFAULT_M_VALUES = (1, 2, 4, 8, 16)
DEFAULT_LEDGER_SIZES = (0, 10, 100, 1000)
DEFAULT_REPS = 500
DEFAULT_WARMUP = 10


def _benchmark_plan():
    return {
        "rotation_version": "1.0",
        "rotation_id": "ROTATION-BENCH-001",
        "status": "planned",
        "requires_approval": True,
        "initiated_by": "security-operator",
        "rotated_at": "2026-10-03T13:00:00+00:00",
    }


def _deterministic_key(index):
    seed = hashlib.sha256(
        f"quorum-bench-approver-{index}".encode(
            "ascii"
        )
    ).digest()
    return Ed25519PrivateKey.from_private_bytes(
        seed
    )


def _build_ledger(ledger_size):
    consumed = []

    for index in range(ledger_size):
        consumed.append({
            "approval_id": (
                f"LEDGER-UNUSED-{index:05d}"
            ),
            "rotation_id": "ROTATION-BENCH-000",
            "approval_scope": "execute",
            "plan_sha256": "a" * 64,
            "approved_by": (
                f"ledger-approver-{index % 7}"
            ),
            "artifact_sha256": sha256_bytes(
                f"ledger-artifact-{index}".encode(
                    "ascii"
                )
            ),
            "action": "execute",
            "consumed_at": (
                "2026-10-03T09:59:00+00:00"
            ),
        })

    ledger = {
        "ledger_version": "1.0",
        "ledger_id": "LEDGER-BENCH-0001",
        "created_at": (
            "2026-10-03T08:00:00+00:00"
        ),
        "updated_at": (
            "2026-10-03T09:59:00+00:00"
        ),
        "consumed_approvals": consumed,
    }
    validate_approval_usage_ledger(ledger)
    return ledger


def build_fixture(m, ledger_size):
    """Build a valid quorum workload with m approvals and L ledger entries."""
    plan = _benchmark_plan()
    registry = create_approver_registry(
        created_at=CREATED_AT,
        registry_id="BENCH-REGISTRY-001",
    )
    approvals = []

    for index in range(m):
        key = _deterministic_key(index)
        approver_id = f"approver-{index:02d}"

        registry = register_approver(
            registry,
            approver_id=approver_id,
            key_id=f"bench-key-{index:03d}",
            public_key_b64=public_key_to_base64(
                key.public_key()
            ),
            registered_at=REGISTERED_AT,
            roles=list(REQUIRED_ROLES),
        )

        approvals.append(
            sign_rotation_approval(
                plan,
                key,
                initiated_by=plan[
                    "initiated_by"
                ],
                approved_by=approver_id,
                approved_at=APPROVED_AT,
                approval_scope=REQUIRED_SCOPE,
                approval_id=(
                    f"APPROVAL-BENCH-{index:03d}"
                ),
            )
        )

    ledger = _build_ledger(ledger_size)

    return {
        "plan": plan,
        "approvals": approvals,
        "registry": registry,
        "ledger": ledger,
    }


def _time_callable(function, *, warmup, reps):
    for _ in range(max(0, warmup)):
        function()

    samples = []

    for _ in range(reps):
        start = time.perf_counter_ns()
        function()
        end = time.perf_counter_ns()
        samples.append(end - start)

    return samples


def run_quorum_bench(
    out_dir=None,
    *,
    write=True,
    reps=DEFAULT_REPS,
    warmup=DEFAULT_WARMUP,
    m_values=DEFAULT_M_VALUES,
    ledger_sizes=DEFAULT_LEDGER_SIZES,
):
    if reps < 1:
        raise ValueError("reps must be >= 1")

    cells = []

    for m in m_values:
        for ledger_size in ledger_sizes:
            fixture = build_fixture(
                m,
                ledger_size,
            )
            plan = fixture["plan"]
            approvals = fixture["approvals"]
            registry = fixture["registry"]
            ledger = fixture["ledger"]

            def full_call():
                return verify_rotation_approval_quorum(
                    plan,
                    approvals,
                    registry,
                    required_approvals=(
                        REQUIRED_APPROVALS
                    ),
                    required_roles=list(
                        REQUIRED_ROLES
                    ),
                    require_distinct_role_holders=True,
                    max_approval_age_seconds=(
                        MAX_APPROVAL_AGE_SECONDS
                    ),
                    reference_time=REFERENCE_TIME,
                    required_scope=REQUIRED_SCOPE,
                    approval_usage_ledger=ledger,
                    require_unused_approvals=True,
                )

            def crypto_call():
                for approval in approvals:
                    verify_rotation_approval_with_registry(
                        plan,
                        approval,
                        registry,
                        required_scope=(
                            REQUIRED_SCOPE
                        ),
                    )

            def ledger_call():
                validate_approval_usage_ledger(
                    ledger
                )
                for approval in approvals:
                    evaluate_approval_replay(
                        ledger,
                        approval,
                    )

            baseline = full_call()
            accepted_items = baseline[
                "accepted_approvals"
            ]

            def role_call():
                return resolve_role_holders(
                    REQUIRED_ROLES,
                    accepted_items,
                    require_distinct_role_holders=True,
                )

            full_samples = _time_callable(
                full_call,
                warmup=warmup,
                reps=reps,
            )
            crypto_samples = _time_callable(
                crypto_call,
                warmup=warmup,
                reps=reps,
            )
            ledger_samples = _time_callable(
                ledger_call,
                warmup=warmup,
                reps=reps,
            )
            role_samples = _time_callable(
                role_call,
                warmup=warmup,
                reps=reps,
            )

            full_stats = summarize_samples(
                full_samples
            )
            crypto_stats = summarize_samples(
                crypto_samples
            )
            ledger_stats = summarize_samples(
                ledger_samples
            )
            role_stats = summarize_samples(
                role_samples
            )

            residual_median_ns = round(
                full_stats["median"]
                - crypto_stats["median"]
                - ledger_stats["median"]
                - role_stats["median"],
                3,
            )

            cells.append({
                "id": f"m{m}-L{ledger_size}",
                "m": m,
                "ledger_size": ledger_size,
                "reps": reps,
                "warmup": warmup,
                "baseline": {
                    "valid": baseline["valid"],
                    "status": baseline["status"],
                    "valid_approval_count": baseline[
                        "valid_approval_count"
                    ],
                    "total_approval_count": baseline[
                        "total_approval_count"
                    ],
                },
                "full_ns": full_stats,
                "crypto_verify_ns": crypto_stats,
                "ledger_scan_ns": ledger_stats,
                "role_matching_ns": role_stats,
                "residual_median_ns": (
                    residual_median_ns
                ),
            })

    result = {
        "schema_version": "1.0",
        "benchmark": (
            "quorum_verification_microbenchmark"
        ),
        "clock": "time.perf_counter_ns",
        "params": {
            "reps": reps,
            "warmup": warmup,
            "m_values": list(m_values),
            "ledger_sizes": list(
                ledger_sizes
            ),
            "required_approvals": (
                REQUIRED_APPROVALS
            ),
            "required_roles": list(
                REQUIRED_ROLES
            ),
            "require_distinct_role_holders": True,
            "required_scope": REQUIRED_SCOPE,
            "max_approval_age_seconds": (
                MAX_APPROVAL_AGE_SECONDS
            ),
            "reference_time": REFERENCE_TIME,
            "units": "ns",
            "sd_method": "sample_stdev",
            "percentile_method": (
                "linear_interpolation"
            ),
            "note": (
                "Wall-clock timings are hardware- and "
                "load-dependent. Fixture construction, "
                "approval seeds, and cell definitions "
                "are deterministic."
            ),
        },
        "cell_count": len(cells),
        "cells": cells,
    }

    if write:
        write_json(
            Path(out_dir or DEFAULT_ARTIFACT_DIR)
            / "quorum_bench.json",
            result,
        )

    return result


if __name__ == "__main__":
    summary = run_quorum_bench(
        DEFAULT_ARTIFACT_DIR
    )
    print(
        "quorum_bench cells:",
        summary["cell_count"],
        "reps:",
        summary["params"]["reps"],
    )
