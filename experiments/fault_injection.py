"""T13: seeded fault-injection runs over the hardened remediation path.

Injection modes:
- remediated (control success path)
- atomic_apply_fsync_failure (pre-commit I/O failure)
- atomic_apply_replace_failure (pre-commit replace failure)
- verification_returns_false -> verified byte-identical rollback
- verification_raises_error -> verified byte-identical rollback
- rollback_write_io_failure -> CRITICAL rollback_failed state
- rollback_readback_mismatch -> CRITICAL rollback_failed state
- seeded_mixed_fault_series -> seeded schedule across all modes
"""

from contextlib import ExitStack
import hashlib
import json
import random
import tempfile
from pathlib import Path

from modules import remediation as remediation_module

from experiments.common import (
    DEFAULT_ARTIFACT_DIR,
    DEFAULT_SEED,
    binomial_intervals,
    fixture_bytes,
    patch_attr,
    sha256_bytes,
    write_json,
)


DEFAULT_TRIALS_PER_CELL = 500
DEFAULT_MIXED_TRIALS = 2000

EXPECTED_OUTCOME = {
    "remediated": "remediated",
    "atomic_apply_fsync_failure": (
        "apply_failed_no_mutation"
    ),
    "atomic_apply_replace_failure": (
        "apply_failed_no_mutation"
    ),
    "verification_returns_false": (
        "verified_rollback"
    ),
    "verification_raises_error": (
        "verified_rollback"
    ),
    "rollback_write_io_failure": (
        "critical_rollback_failure"
    ),
    "rollback_readback_mismatch": (
        "critical_rollback_failure"
    ),
}

MIXED_SCHEDULE = [
    ("remediated", 0.25),
    ("atomic_apply_fsync_failure", 0.08),
    ("atomic_apply_replace_failure", 0.08),
    ("verification_returns_false", 0.20),
    ("verification_raises_error", 0.07),
    ("rollback_write_io_failure", 0.16),
    ("rollback_readback_mismatch", 0.16),
]

DETERMINISTIC_MODES = [
    "remediated",
    "atomic_apply_fsync_failure",
    "atomic_apply_replace_failure",
    "verification_returns_false",
    "verification_raises_error",
    "rollback_write_io_failure",
    "rollback_readback_mismatch",
]

MODE_DESCRIPTIONS = {
    "remediated": (
        "control: valid atomic apply and post-condition verification"
    ),
    "atomic_apply_fsync_failure": (
        "os.fsync raises during temp-file write before os.replace"
    ),
    "atomic_apply_replace_failure": (
        "os.replace raises before target replacement"
    ),
    "verification_returns_false": (
        "post-condition verifier returns False"
    ),
    "verification_raises_error": (
        "post-condition verifier raises OSError"
    ),
    "rollback_write_io_failure": (
        "atomic rollback restore raises OSError"
    ),
    "rollback_readback_mismatch": (
        "rollback write commits corrupted bytes, read-back differs from original"
    ),
    "seeded_mixed_fault_series": (
        "seeded per-trial schedule across all injection modes"
    ),
}

MODE_CRITERIA = {
    "remediated": (
        "no exception; status=remediated; applied=True; "
        "verified=True; rollback_performed=False; "
        "PermitRootLogin no present; audit ends "
        "[remediation_applied, verification_passed]"
    ),
    "atomic_apply_fsync_failure": (
        "RuntimeError('failed without modifying target'); "
        "bytes unchanged; status=approved; applied=False; "
        "audit=[remediation_apply_failed]"
    ),
    "atomic_apply_replace_failure": (
        "RuntimeError('failed without modifying target'); "
        "bytes unchanged; status=approved; applied=False; "
        "audit=[remediation_apply_failed]"
    ),
    "verification_returns_false": (
        "RuntimeError('rollback completed'); exact bytes restored; "
        "status=approved; applied=False; rollback_performed=True; "
        "rollback_verified=True; rollback_failed=False"
    ),
    "verification_raises_error": (
        "RuntimeError('rollback completed'); exact bytes restored; "
        "status=approved; applied=False; rollback_performed=True; "
        "rollback_verified=True; rollback_failed=False"
    ),
    "rollback_write_io_failure": (
        "RuntimeError('CRITICAL'); bytes remain mutated; "
        "status=approved; applied=True; rollback_performed=True; "
        "rollback_verified=False; rollback_failed=True; "
        "audit ends rollback_failed"
    ),
    "rollback_readback_mismatch": (
        "RuntimeError('CRITICAL'); bytes remain corrupted; "
        "status=approved; applied=True; rollback_performed=True; "
        "rollback_verified=False; rollback_failed=True; "
        "audit ends rollback_failed"
    ),
}


def _cell_rng(seed, key):
    digest = hashlib.sha256(
        f"{seed}:{key}".encode("utf-8")
    ).digest()
    return random.Random(
        int.from_bytes(digest[:8], "big")
    )


def _variant_bytes(rng, trial_index):
    base = fixture_bytes(
        normalized_lf=True
    ).decode("utf-8")

    leading = (
        f"# fault-injection trial={trial_index} "
        f"nonce={rng.getrandbits(32):08x}\n"
    )
    trailing = (
        f"# trailing-control nonce="
        f"{rng.getrandbits(32):08x}\n"
    )
    content = leading + base + trailing

    if rng.random() < 0.5:
        content = content.replace("\n", "\r\n")

    return content.encode("utf-8")


def _sample_finding():
    return {
        "finding_id": "SSH-002",
        "status": "approved",
        "remediation": {
            "recommendation": (
                "Disable direct SSH root login."
            ),
            "approval_status": "approved",
            "applied": False,
        },
    }


def _run_one(mode, original_bytes, workdir):
    workdir.mkdir(parents=True, exist_ok=True)
    target = workdir / "sshd_config"
    target.write_bytes(original_bytes)

    finding = _sample_finding()

    def _boom(*args, **kwargs):
        raise OSError(
            "simulated I/O failure"
        )

    def _verify_false(config_path):
        return False

    def _verify_raises(config_path):
        raise OSError(
            "simulated verifier crash"
        )

    raised = None

    with ExitStack() as stack:
        if mode == "atomic_apply_fsync_failure":
            stack.enter_context(
                patch_attr(
                    remediation_module.os,
                    "fsync",
                    _boom,
                )
            )
        elif (
            mode
            == "atomic_apply_replace_failure"
        ):
            stack.enter_context(
                patch_attr(
                    remediation_module.os,
                    "replace",
                    _boom,
                )
            )
        elif mode == "verification_returns_false":
            stack.enter_context(
                patch_attr(
                    remediation_module,
                    "verify_ssh_root_login_disabled",
                    _verify_false,
                )
            )
        elif mode == "verification_raises_error":
            stack.enter_context(
                patch_attr(
                    remediation_module,
                    "verify_ssh_root_login_disabled",
                    _verify_raises,
                )
            )
        elif mode == "rollback_write_io_failure":
            stack.enter_context(
                patch_attr(
                    remediation_module,
                    "verify_ssh_root_login_disabled",
                    _verify_false,
                )
            )
            real_atomic_write = (
                remediation_module._atomic_write_bytes
            )
            calls = {"count": 0}

            def _failing_second_write(
                path,
                data,
            ):
                calls["count"] += 1
                if calls["count"] == 2:
                    raise OSError(
                        "simulated rollback I/O failure"
                    )
                return real_atomic_write(
                    path,
                    data,
                )

            stack.enter_context(
                patch_attr(
                    remediation_module,
                    "_atomic_write_bytes",
                    _failing_second_write,
                )
            )
        elif (
            mode
            == "rollback_readback_mismatch"
        ):
            stack.enter_context(
                patch_attr(
                    remediation_module,
                    "verify_ssh_root_login_disabled",
                    _verify_false,
                )
            )
            real_atomic_write = (
                remediation_module._atomic_write_bytes
            )
            calls = {"count": 0}

            def _tampered_second_write(
                path,
                data,
            ):
                calls["count"] += 1
                if calls["count"] == 2:
                    return real_atomic_write(
                        path,
                        b"CorruptedConfig\n",
                    )
                return real_atomic_write(
                    path,
                    data,
                )

            stack.enter_context(
                patch_attr(
                    remediation_module,
                    "_atomic_write_bytes",
                    _tampered_second_write,
                )
            )
        elif mode != "remediated":
            raise ValueError(
                f"Unknown injection mode: {mode}"
            )

        try:
            remediation_module.safe_apply_ssh_root_login_remediation(
                finding,
                config_path=target,
                actor="fault-injector",
                timestamp=(
                    "2026-01-01T00:30:00Z"
                ),
                environment="lab",
            )
        except Exception as exc:
            raised = exc

    after_bytes = target.read_bytes()
    remed = finding.get("remediation", {})
    actions = [
        entry.get("action")
        for entry in finding.get(
            "audit_trail",
            [],
        )
    ]
    status = finding.get("status")

    if after_bytes == original_bytes:
        target_class = "original"
    elif after_bytes == b"CorruptedConfig\n":
        target_class = "corrupt"
    else:
        target_class = "modified"

    final_state = {
        "finding_status_after": status,
        "remediation_applied": bool(
            remed.get("applied", False)
        ),
        "remediation_verified": bool(
            remed.get("verified", False)
        ),
        "rollback_performed": bool(
            remed.get("rollback_performed", False)
        ),
        "rollback_verified": bool(
            remed.get("rollback_verified", False)
        ),
        "rollback_failed": bool(
            remed.get("rollback_failed", False)
        ),
        "target_class": target_class,
    }

    if actions and actions[-1] == "rollback_failed":
        observed = "critical_rollback_failure"
    elif "rollback_completed" in actions:
        observed = "verified_rollback"
    elif "remediation_apply_failed" in actions:
        observed = "apply_failed_no_mutation"
    elif status == "remediated":
        observed = "remediated"
    else:
        observed = "unexpected"

    checks = {}

    if mode == "remediated":
        checks = {
            "no_exception": raised is None,
            "status_remediated": (
                status == "remediated"
            ),
            "after_changed": (
                after_bytes != original_bytes
            ),
            "permit_root_login_no": (
                b"PermitRootLogin no" in after_bytes
            ),
            "applied_true": (
                remed.get("applied") is True
            ),
            "verified_true": (
                remed.get("verified") is True
            ),
            "no_rollback": (
                remed.get("rollback_performed")
                is False
                and remed.get("rollback_failed")
                is False
            ),
            "audit_tail": (
                actions[-2:]
                == [
                    "remediation_applied",
                    "verification_passed",
                ]
            ),
        }
    elif mode in {
        "atomic_apply_fsync_failure",
        "atomic_apply_replace_failure",
    }:
        checks = {
            "runtime_error": isinstance(
                raised,
                RuntimeError,
            ),
            "message": (
                "failed without modifying target"
                in str(raised)
            ),
            "bytes_unchanged": (
                after_bytes == original_bytes
            ),
            "status_approved": (
                status == "approved"
            ),
            "applied_false": not bool(
                remed.get("applied", False)
            ),
            "no_rollback": (
                remed.get("rollback_performed")
                is not True
            ),
            "audit": (
                actions
                == ["remediation_apply_failed"]
            ),
        }
    elif mode in {
        "verification_returns_false",
        "verification_raises_error",
    }:
        checks = {
            "runtime_error": isinstance(
                raised,
                RuntimeError,
            ),
            "message": (
                "rollback completed"
                in str(raised)
            ),
            "bytes_restored": (
                after_bytes == original_bytes
            ),
            "status_approved": (
                status == "approved"
            ),
            "applied_false": (
                remed.get("applied") is False
            ),
            "verified_false": (
                remed.get("verified") is False
            ),
            "rollback_performed": (
                remed.get("rollback_performed")
                is True
            ),
            "rollback_verified": (
                remed.get("rollback_verified")
                is True
            ),
            "rollback_failed_false": (
                remed.get("rollback_failed")
                is False
            ),
            "audit_tail": (
                actions[-3:]
                == [
                    "verification_failed",
                    "rollback_started",
                    "rollback_completed",
                ]
            ),
        }
    elif mode in {
        "rollback_write_io_failure",
        "rollback_readback_mismatch",
    }:
        checks = {
            "runtime_error": isinstance(
                raised,
                RuntimeError,
            ),
            "critical_message": (
                "CRITICAL" in str(raised)
            ),
            "bytes_not_restored": (
                after_bytes != original_bytes
            ),
            "status_approved": (
                status == "approved"
            ),
            "applied_true": (
                remed.get("applied") is True
            ),
            "verified_false": (
                remed.get("verified") is False
            ),
            "rollback_performed": (
                remed.get("rollback_performed")
                is True
            ),
            "rollback_verified_false": (
                remed.get("rollback_verified")
                is False
            ),
            "rollback_failed_true": (
                remed.get("rollback_failed")
                is True
            ),
            "audit_tail": (
                actions[-4:]
                == [
                    "remediation_applied",
                    "verification_failed",
                    "rollback_started",
                    "rollback_failed",
                ]
            ),
            "no_rollback_completed": (
                "rollback_completed"
                not in actions
            ),
        }

        if (
            mode
            == "rollback_readback_mismatch"
        ):
            checks["readback_mismatch_content"] = (
                after_bytes
                == b"CorruptedConfig\n"
            )

    passed = (
        observed == EXPECTED_OUTCOME[mode]
        and all(checks.values())
    )

    return {
        "mode": mode,
        "expected_outcome": EXPECTED_OUTCOME[
            mode
        ],
        "observed_outcome": observed,
        "passed": passed,
        "checks": checks,
        "audit_actions": actions,
        "final_state": final_state,
        "after_sha256": sha256_bytes(
            after_bytes
        ),
        "raised": (
            str(raised)
            if raised is not None
            else None
        ),
    }


def _summarize_cell(
    cell_id,
    mode,
    results,
    *,
    seed,
):
    trials = len(results)
    successes = sum(
        1 for result in results if result["passed"]
    )
    intervals = binomial_intervals(
        successes,
        trials,
    )
    observed_counts = {}

    for result in results:
        label = result["observed_outcome"]
        observed_counts[label] = (
            observed_counts.get(label, 0) + 1
        )

    failures = [
        {
            "observed_outcome": result[
                "observed_outcome"
            ],
            "expected_outcome": result[
                "expected_outcome"
            ],
            "failed_checks": sorted(
                name
                for name, ok in result[
                    "checks"
                ].items()
                if not ok
            ),
            "raised": result["raised"],
        }
        for result in results
        if not result["passed"]
    ][:5]

    cell = {
        "id": cell_id,
        "mode": mode,
        "injection": MODE_DESCRIPTIONS[mode],
        "seed": seed,
        "trials": trials,
        "successes": successes,
        "success_rate": intervals["rate"],
        "wilson_95": intervals["wilson_95"],
        "clopper_pearson_95": intervals[
            "clopper_pearson_95"
        ],
        "observed_outcome_counts": observed_counts,
        "all_passed": successes == trials,
        "criteria": MODE_CRITERIA.get(mode),
        "failure_examples": failures,
    }

    if mode == "seeded_mixed_fault_series":
        expected_counts = {}

        for result in results:
            label = result["expected_outcome"]
            expected_counts[label] = (
                expected_counts.get(label, 0) + 1
            )

        cell["expected_outcome_counts"] = (
            expected_counts
        )
        cell["criteria"] = (
            "every seeded trial matches the expected "
            "outcome class and control invariants for its "
            "drawn injection mode"
        )

    trace_counts = {}
    for result in results:
        trace_key = (
            tuple(result.get("audit_actions", [])),
            json.dumps(
                result.get("final_state", {}),
                sort_keys=True,
            ),
        )
        trace_counts[trace_key] = (
            trace_counts.get(trace_key, 0) + 1
        )
    if trace_counts:
        cell["observed_traces"] = [
            {
                "audit_actions": list(audit_actions),
                "final_state": json.loads(
                    final_state_json
                ),
                "count": count,
            }
            for (
                audit_actions,
                final_state_json,
            ), count in sorted(
                trace_counts.items()
            )
        ]

    return cell


def run_fault_injection(
    out_dir=None,
    *,
    write=True,
    trials=DEFAULT_TRIALS_PER_CELL,
    mixed_trials=DEFAULT_MIXED_TRIALS,
    seed=DEFAULT_SEED,
):
    if trials < 1 or mixed_trials < 1:
        raise ValueError(
            "trials and mixed_trials must be positive"
        )

    cells = []

    with tempfile.TemporaryDirectory(
        prefix="csl-fault-injection-"
    ) as temp_dir:
        run_root = Path(temp_dir)
        trial_counter = {"value": 0}

        def _next_workdir():
            index = trial_counter["value"]
            trial_counter["value"] += 1
            return run_root / f"trial-{index:05d}"

        for mode in DETERMINISTIC_MODES:
            cell_seed = (
                f"{seed}:{mode}"
            )
            rng = _cell_rng(seed, mode)
            results = []

            for trial_index in range(trials):
                original_bytes = _variant_bytes(
                    rng,
                    trial_index,
                )
                result = _run_one(
                    mode,
                    original_bytes,
                    _next_workdir(),
                )
                results.append(result)

            cells.append(
                _summarize_cell(
                    f"T13-{mode}",
                    mode,
                    results,
                    seed=cell_seed,
                )
            )

        mixed_seed = f"{seed}:mixed"
        mixed_rng = _cell_rng(
            seed,
            "mixed",
        )
        mixed_results = []

        modes = [entry[0] for entry in MIXED_SCHEDULE]
        weights = [entry[1] for entry in MIXED_SCHEDULE]

        for trial_index in range(mixed_trials):
            draw = mixed_rng.random()
            cumulative = 0.0
            chosen = modes[-1]

            for mode, weight in zip(
                modes,
                weights,
            ):
                cumulative += weight
                if draw < cumulative:
                    chosen = mode
                    break

            original_bytes = _variant_bytes(
                mixed_rng,
                trial_index,
            )
            result = _run_one(
                chosen,
                original_bytes,
                _next_workdir(),
            )
            mixed_results.append(result)

        mixed_cell = _summarize_cell(
            "T13-seeded_mixed_fault_series",
            "seeded_mixed_fault_series",
            mixed_results,
            seed=mixed_seed,
        )
        mixed_cell["schedule"] = [
            {
                "mode": mode,
                "weight": weight,
            }
            for mode, weight in MIXED_SCHEDULE
        ]
        cells.append(mixed_cell)

    total_trials = sum(
        cell["trials"] for cell in cells
    )
    total_successes = sum(
        cell["successes"] for cell in cells
    )
    overall = binomial_intervals(
        total_successes,
        total_trials,
    )

    result = {
        "schema_version": "1.0",
        "experiment": "fault_injection",
        "params": {
            "seed": seed,
            "trials_per_deterministic_cell": trials,
            "mixed_trials": mixed_trials,
            "interval_methods": [
                "wilson_95",
                "clopper_pearson_95",
            ],
            "content_variants": (
                "seeded per-trial comment nonces and "
                "LF/CRLF line-ending variants"
            ),
        },
        "cells": cells,
        "summary": {
            "cell_count": len(cells),
            "total_trials": total_trials,
            "total_successes": total_successes,
            "overall_rate": overall["rate"],
            "overall_wilson_95": overall[
                "wilson_95"
            ],
            "overall_clopper_pearson_95": (
                overall["clopper_pearson_95"]
            ),
            "all_passed": all(
                cell["all_passed"]
                for cell in cells
            ),
        },
    }

    if write:
        write_json(
            Path(out_dir or DEFAULT_ARTIFACT_DIR)
            / "fault_injection.json",
            result,
        )

    return result


if __name__ == "__main__":
    summary = run_fault_injection(
        DEFAULT_ARTIFACT_DIR
    )
    print(
        "fault_injection:",
        summary["summary"]["total_successes"],
        "/",
        summary["summary"]["total_trials"],
    )
