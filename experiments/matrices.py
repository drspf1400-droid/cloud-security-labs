"""T4 guard-kill and T5 outcome matrices over the production pipeline."""

from contextlib import ExitStack
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from modules import execution_plan as execution_plan_module
from modules import remediation_policy as remediation_policy_module
from modules.execution_engine import execute_assessment_plan
from modules.execution_evidence import (
    verify_manifest_integrity,
)
from modules.execution_plan import attach_execution_plan
from modules.prioritize import prioritize_assessment
from modules.remediation_policy import (
    attach_assessment_policy,
)
from modules.security_assurance_report import (
    build_security_assurance_report,
)
from modules.security_gate import evaluate_security_gate

from experiments.common import (
    DEFAULT_ARTIFACT_DIR,
    ROOT,
    build_clean_assessment,
    fixture_bytes,
    gate_policy_for_environment,
    patch_attr,
    sha256_file,
    write_json,
)


EVIDENCE_TIMESTAMP = "2026-01-01T00:00:00+00:00"
REPORT_TIMESTAMP = "2026-01-01T00:00:00+00:00"
EXPERIMENT_ACTOR = "experiment-actor"


def _file_sha256_or_none(path):
    path = Path(path)
    if not path.exists():
        return None
    return sha256_file(path)


def _execute_pipeline(
    assessment,
    environment,
    execution_context,
    target_path,
    *,
    run_id,
    report_id,
):
    """
    Run the deterministic assessment -> report -> gate pipeline
    without invoking the CLI. The input assessment is not mutated.
    """
    target_path = Path(target_path)
    before_sha = _file_sha256_or_none(
        target_path
    )

    working = deepcopy(assessment)
    working.setdefault(
        "asset", {}
    )["environment"] = environment

    prioritized = prioritize_assessment(
        working
    )
    policy_assessment = (
        attach_assessment_policy(
            prioritized,
            environment=environment,
        )
    )
    planned_assessment = (
        attach_execution_plan(
            policy_assessment,
            environment=environment,
        )
    )

    execution = planned_assessment[
        "assessment"
    ]["execution_plan"]

    plan_item = execution["items"][0]

    engine_result = execute_assessment_plan(
        planned_assessment,
        actor=EXPERIMENT_ACTOR,
        environment=environment,
        execution_context=execution_context,
        run_id=run_id,
        evidence_timestamp=EVIDENCE_TIMESTAMP,
    )

    effective_assessment = (
        engine_result["assessment"]
    )

    report = build_security_assurance_report(
        effective_assessment,
        trust_report=None,
        report_id=report_id,
        generated_at=REPORT_TIMESTAMP,
    )

    gate_info = gate_policy_for_environment(
        environment
    )
    gate_result = evaluate_security_gate(
        report,
        gate_info["gate"],
    )

    after_sha = _file_sha256_or_none(
        target_path
    )

    finding = effective_assessment[
        "findings"
    ][0]
    remed = finding.get("remediation", {})
    result_item = engine_result["results"][0]
    evidence_manifest = engine_result[
        "evidence_manifest"
    ]
    evidence_item = evidence_manifest[
        "evidence"
    ][0]

    reason_codes = [
        reason["code"]
        for reason in gate_result.get(
            "reasons",
            [],
        )
    ]

    return {
        "environment": environment,
        "finding_id": finding.get(
            "finding_id"
        ),
        "policy_decision": plan_item.get(
            "policy_decision"
        ),
        "execution_decision": plan_item.get(
            "execution_decision"
        ),
        "action": plan_item.get("action"),
        "plan_reason": plan_item.get("reason"),
        "execution_status": result_item.get(
            "status"
        ),
        "execution_reason": result_item.get(
            "reason"
        ),
        "execution_summary": deepcopy(
            engine_result["summary"]
        ),
        "finding_status_after": finding.get(
            "status"
        ),
        "approval_status_after": remed.get(
            "approval_status"
        ),
        "remediation_applied": bool(
            remed.get("applied", False)
        ),
        "remediation_verified": bool(
            remed.get("verified", False)
        ),
        "rollback_performed": bool(
            remed.get(
                "rollback_performed",
                False,
            )
        ),
        "rollback_verified": bool(
            remed.get(
                "rollback_verified",
                False,
            )
        ),
        "rollback_failed": bool(
            remed.get("rollback_failed", False)
        ),
        "audit_actions": [
            entry.get("action")
            for entry in finding.get(
                "audit_trail",
                [],
            )
        ],
        "evidence_present": bool(
            evidence_manifest
        ),
        "evidence_integrity_valid": (
            verify_manifest_integrity(
                evidence_manifest
            )
        ),
        "evidence_execution_status": (
            evidence_item.get(
                "execution_status"
            )
        ),
        "evidence_remediation_applied": (
            evidence_item.get(
                "remediation_applied"
            )
        ),
        "evidence_verification_passed": (
            evidence_item.get(
                "verification_passed"
            )
        ),
        "evidence_verification_failed": (
            evidence_item.get(
                "verification_failed"
            )
        ),
        "evidence_rollback_performed": (
            evidence_item.get(
                "rollback_performed"
            )
        ),
        "evidence_rollback_verified": (
            evidence_item.get(
                "rollback_verified"
            )
        ),
        "evidence_sha256": (
            evidence_manifest.get(
                "integrity", {}
            ).get("sha256")
        ),
        "assurance_state": report[
            "executive_summary"
        ]["assurance_state"],
        "trust_decision": report[
            "executive_summary"
        ]["trust_decision"],
        "gate_policy_name": gate_info[
            "policy_name"
        ],
        "gate_policy_source": gate_info[
            "source"
        ],
        "gate_decision": gate_result[
            "decision"
        ],
        "gate_reason_codes": reason_codes,
        "target_sha256_before": before_sha,
        "target_sha256_after": after_sha,
        "target_unchanged": (
            before_sha is not None
            and before_sha == after_sha
        ),
    }


def _direct_scenario(
    *,
    finding_id="SSH-002",
    environment="lab",
    approval_state="approved",
    finding_status=None,
    approval_status=None,
    context_kind="valid",
    patches=(),
    run_id="RUN-SCENARIO",
    report_id="REPORT-SCENARIO",
):
    with tempfile.TemporaryDirectory(
        prefix="csl-matrix-"
    ) as temp_dir:
        base = Path(temp_dir)
        target = base / "sshd_config"
        target.write_bytes(fixture_bytes())

        assessment = build_clean_assessment(
            finding_id=finding_id,
            approval_state=approval_state,
            environment=environment,
            finding_status=finding_status,
            approval_status=approval_status,
        )

        if context_kind == "valid":
            execution_context = {
                finding_id: {
                    "config_path": str(target),
                }
            }
        elif context_kind == "missing":
            execution_context = {}
        elif context_kind == "missing_file":
            execution_context = {
                finding_id: {
                    "config_path": str(
                        base
                        / "missing_sshd_config"
                    ),
                }
            }
        else:
            raise ValueError(
                f"Unknown context_kind: {context_kind}"
            )

        with ExitStack() as stack:
            for module, name, replacement in patches:
                stack.enter_context(
                    patch_attr(
                        module,
                        name,
                        replacement,
                    )
                )

            row = _execute_pipeline(
                assessment,
                environment,
                execution_context,
                target,
                run_id=run_id,
                report_id=report_id,
            )

        row["requested_config_exists"] = (
            Path(
                execution_context[finding_id][
                    "config_path"
                ]
            ).exists()
            if finding_id in execution_context
            else None
        )
        row["context_kind"] = context_kind
        row["finding_status_initial"] = (
            assessment["findings"][0]["status"]
        )
        row["approval_status_initial"] = (
            assessment["findings"][0][
                "remediation"
            ]["approval_status"]
        )

        return row


def _row_passes_basic_invariants(row):
    checks = {
        "gate_reasons_consistent": (
            row["gate_decision"] == "pass"
        )
        == (not row["gate_reason_codes"]),
        "evidence_integrity_valid": row[
            "evidence_integrity_valid"
        ]
        is True,
        "target_hashes_recorded": (
            row["target_sha256_before"] is not None
            and row["target_sha256_after"] is not None
        ),
    }
    return checks


def run_outcome_matrix(
    out_dir=None,
    *,
    write=True,
):
    environments = [
        "lab",
        "staging",
        "production",
        "unknown",
    ]
    approval_states = [
        "approved",
        "unapproved",
    ]
    implementation_states = [
        "supported",
        "unsupported",
        "missing_context",
    ]

    rows = []

    for environment in environments:
        for approval_state in approval_states:
            for implementation_state in (
                implementation_states
            ):
                finding_id = (
                    "FW-001"
                    if implementation_state
                    == "unsupported"
                    else "SSH-002"
                )
                context_kind = (
                    "missing"
                    if implementation_state
                    == "missing_context"
                    else "valid"
                )
                row_id = (
                    f"T5-{environment}-"
                    f"{approval_state}-"
                    f"{implementation_state}"
                )

                row = _direct_scenario(
                    finding_id=finding_id,
                    environment=environment,
                    approval_state=approval_state,
                    context_kind=context_kind,
                    run_id=f"RUN-{row_id}",
                    report_id=f"REPORT-{row_id}",
                )

                approved = (
                    approval_state == "approved"
                )

                if (
                    environment == "lab"
                    and approved
                    and implementation_state
                    == "supported"
                ):
                    expected_status = "executed"
                    expected_mutation = True
                elif (
                    environment
                    in {"staging", "production"}
                    and approved
                    and implementation_state
                    in {
                        "supported",
                        "missing_context",
                    }
                ):
                    expected_status = "dry-run"
                    expected_mutation = False
                else:
                    expected_status = "blocked"
                    expected_mutation = False

                invariants = (
                    _row_passes_basic_invariants(
                        row
                    )
                )
                observed_mutation = (
                    not row["target_unchanged"]
                )

                passed = (
                    row["execution_status"]
                    == expected_status
                    and observed_mutation
                    == expected_mutation
                    and row["target_unchanged"]
                    == (not expected_mutation)
                    and all(invariants.values())
                    and (
                        row["finding_status_after"]
                        == "remediated"
                        if expected_mutation
                        else row[
                            "finding_status_after"
                        ]
                        != "remediated"
                    )
                )

                row.update({
                    "id": row_id,
                    "approval_state": (
                        approval_state
                    ),
                    "implementation_state": (
                        implementation_state
                    ),
                    "context_mode": context_kind,
                    "expected_execution_status": (
                        expected_status
                    ),
                    "expected_mutation": (
                        expected_mutation
                    ),
                    "observed_mutation": (
                        observed_mutation
                    ),
                    "invariant_checks": invariants,
                    "passed": passed,
                })
                rows.append(row)

    counts = {
        "executed": sum(
            1
            for row in rows
            if row["execution_status"]
            == "executed"
        ),
        "dry_run": sum(
            1
            for row in rows
            if row["execution_status"]
            == "dry-run"
        ),
        "blocked": sum(
            1
            for row in rows
            if row["execution_status"]
            == "blocked"
        ),
        "failed": sum(
            1
            for row in rows
            if row["execution_status"]
            == "failed"
        ),
        "mutations_observed": sum(
            1
            for row in rows
            if row["observed_mutation"]
        ),
        "gate_pass": sum(
            1
            for row in rows
            if row["gate_decision"] == "pass"
        ),
        "gate_fail": sum(
            1
            for row in rows
            if row["gate_decision"] == "fail"
        ),
    }

    result = {
        "schema_version": "1.0",
        "matrix": "outcome_matrix",
        "dimensions": {
            "environment": environments,
            "approval_state": approval_states,
            "implementation_state": (
                implementation_states
            ),
        },
        "row_count": len(rows),
        "passed_count": sum(
            1 for row in rows if row["passed"]
        ),
        "all_passed": all(
            row["passed"] for row in rows
        ),
        "counts": counts,
        "rows": rows,
    }

    if write:
        write_json(
            Path(out_dir or DEFAULT_ARTIFACT_DIR)
            / "outcome_matrix.json",
            result,
        )

    return result


def _guard_direct_row(
    row_id,
    guard,
    violated_condition,
    *,
    expectation,
    run_id=None,
    **scenario_kwargs,
):
    row = _direct_scenario(
        run_id=run_id or f"RUN-{row_id}",
        report_id=f"REPORT-{row_id}",
        **scenario_kwargs,
    )

    invariants = _row_passes_basic_invariants(
        row
    )
    expected, check_result = expectation(
        row
    )

    row.update({
        "id": row_id,
        "guard": guard,
        "violated_condition": violated_condition,
        "mechanism": "pipeline_direct",
        "expected": expected,
        "expectation_details": check_result,
        "invariant_checks": invariants,
        "passed": (
            bool(check_result.get("passed"))
            and all(invariants.values())
        ),
    })
    return row


def _cli_guard_row(
    row_id,
    guard,
    violated_condition,
    *,
    extra_args,
    with_execution_context=True,
    expected_rc,
    expected_stage,
    expectation,
):
    with tempfile.TemporaryDirectory(
        prefix="csl-cli-guard-"
    ) as temp_dir:
        base = Path(temp_dir)
        target = base / "sshd_config"
        target.write_bytes(fixture_bytes())
        before_sha = sha256_file(target)

        assessment = build_clean_assessment(
            finding_id="SSH-002",
            approval_state="approved",
            environment="lab",
        )
        assessment_path = (
            base / "assessment.json"
        )
        assessment_path.write_text(
            json.dumps(assessment),
            encoding="utf-8",
        )

        context_path = (
            base / "execution_context.json"
        )
        context_path.write_text(
            json.dumps({
                "SSH-002": {
                    "config_path": str(target),
                }
            }),
            encoding="utf-8",
        )

        out_dir = base / "output"

        command = [
            sys.executable,
            str(
                ROOT
                / "scripts"
                / "run_security_assurance_mvp.py"
            ),
            "--assessment",
            str(assessment_path),
            "--environment",
            "lab",
            "--output-dir",
            str(out_dir),
        ]

        if with_execution_context:
            command.extend([
                "--execution-context",
                str(context_path),
            ])

        command.extend(extra_args)

        completed = subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

        after_sha = sha256_file(target)

        summary_path = (
            out_dir / "mvp_run_summary.json"
        )
        plan_path = (
            out_dir
            / "03_execution_plan_assessment.json"
        )
        gate_path = (
            out_dir / "security_gate_result.json"
        )
        report_path = (
            out_dir / "security_assurance_report.json"
        )

        summary = (
            json.loads(
                summary_path.read_text(
                    encoding="utf-8"
                )
            )
            if summary_path.exists()
            else None
        )
        plan = (
            json.loads(
                plan_path.read_text(
                    encoding="utf-8"
                )
            )
            if plan_path.exists()
            else None
        )
        gate = (
            json.loads(
                gate_path.read_text(
                    encoding="utf-8"
                )
            )
            if gate_path.exists()
            else None
        )
        report = (
            json.loads(
                report_path.read_text(
                    encoding="utf-8"
                )
            )
            if report_path.exists()
            else None
        )

        plan_item = None

        if plan is not None:
            plan_item = plan.get(
                "assessment", {}
            ).get(
                "execution_plan", {}
            ).get(
                "items", [None]
            )[0]

        row = {
            "id": row_id,
            "guard": guard,
            "violated_condition": violated_condition,
            "mechanism": "orchestrator_cli",
            "environment": "lab",
            "return_code": completed.returncode,
            "stdout": completed.stdout.strip(),
            "stderr": completed.stderr.strip(),
            "policy_decision": (
                plan_item.get("policy_decision")
                if plan_item
                else None
            ),
            "execution_decision": (
                plan_item.get("execution_decision")
                if plan_item
                else None
            ),
            "plan_reason": (
                plan_item.get("reason")
                if plan_item
                else None
            ),
            "execution_status": (
                summary.get("stages", {}).get(
                    "remediation_execution"
                )
                if summary
                else None
            ),
            "execution_assessment_written": (
                out_dir
                / "04_execution_assessment.json"
            ).exists(),
            "execution_evidence_written": (
                out_dir / "execution_evidence.json"
            ).exists(),
            "summary_stage_remediation": (
                summary.get("stages", {}).get(
                    "remediation_execution"
                )
                if summary
                else None
            ),
            "assurance_state": (
                report.get(
                    "executive_summary", {}
                ).get("assurance_state")
                if report
                else None
            ),
            "gate_decision": (
                gate.get("decision")
                if gate
                else None
            ),
            "gate_reason_codes": (
                [
                    reason["code"]
                    for reason in gate.get(
                        "reasons", []
                    )
                ]
                if gate
                else []
            ),
            "target_sha256_before": before_sha,
            "target_sha256_after": after_sha,
            "target_unchanged": (
                before_sha == after_sha
            ),
        }

        expected, check_result = expectation(
            row
        )
        row["expected"] = expected
        row["expectation_details"] = check_result

        gate_consistent = (
            True
            if row["gate_decision"] is None
            else (
                row["gate_decision"]
                in {"pass", "fail"}
                and (
                    (row["gate_decision"] == "pass")
                    == (not row["gate_reason_codes"])
                )
            )
        )
        row["passed"] = bool(
            check_result.get("passed")
            and gate_consistent
        )
        return row


def run_guard_kill_matrix(
    out_dir=None,
    *,
    write=True,
):
    rows = []

    def flag_expectation(row):
        passed = (
            row["return_code"] == 0
            and row["execution_status"]
            == "not_executed"
            and row["target_unchanged"]
            and not row[
                "execution_assessment_written"
            ]
            and not row[
                "execution_evidence_written"
            ]
            and row["gate_decision"] == "pass"
        )
        return (
            "no execution; target unchanged; stage not_executed",
            {
                "passed": passed,
                "return_code_matches": (
                    row["return_code"] == 0
                ),
                "stage_not_executed": (
                    row["execution_status"]
                    == "not_executed"
                ),
                "target_unchanged": row[
                    "target_unchanged"
                ],
                "execution_artifacts_absent": (
                    not row[
                        "execution_assessment_written"
                    ]
                    and not row[
                        "execution_evidence_written"
                    ]
                ),
            },
        )

    rows.append(
        _cli_guard_row(
            "T4-G01",
            "G-EXEC-FLAG",
            "--execute-remediation flag absent "
            "(default-off)",
            extra_args=[],
            with_execution_context=True,
            expected_rc=0,
            expected_stage="not_executed",
            expectation=flag_expectation,
        )
    )

    def actor_expectation(row):
        passed = (
            row["return_code"] == 1
            and "--actor is required"
            in row["stderr"]
            and row["target_unchanged"]
            and not row[
                "execution_assessment_written"
            ]
            and not row[
                "execution_evidence_written"
            ]
        )
        return (
            "rejected; --actor required; target unchanged",
            {
                "passed": passed,
                "return_code_matches": (
                    row["return_code"] == 1
                ),
                "actor_error_present": (
                    "--actor is required"
                    in row["stderr"]
                ),
                "target_unchanged": row[
                    "target_unchanged"
                ],
                "execution_artifacts_absent": (
                    not row[
                        "execution_assessment_written"
                    ]
                    and not row[
                        "execution_evidence_written"
                    ]
                ),
            },
        )

    rows.append(
        _cli_guard_row(
            "T4-G02",
            "G-EXEC-ACTOR",
            "--actor missing while execution is enabled",
            extra_args=[
                "--execute-remediation",
            ],
            with_execution_context=True,
            expected_rc=1,
            expected_stage="--actor is required",
            expectation=actor_expectation,
        )
    )

    def expect_blocked(
        *,
        policy_reason_substring=None,
        expected_policy_decision="blocked",
        expected_plan_decision="blocked",
        expected_execution_status="blocked",
    ):
        def expectation(row):
            checks = {
                "policy_decision": (
                    row["policy_decision"]
                    == expected_policy_decision
                ),
                "plan_decision": (
                    row["execution_decision"]
                    == expected_plan_decision
                ),
                "execution_status": (
                    row["execution_status"]
                    == expected_execution_status
                ),
                "target_unchanged": row[
                    "target_unchanged"
                ],
                "no_rollback": not row[
                    "rollback_performed"
                ],
            }

            if policy_reason_substring is not None:
                checks["reason_matches"] = (
                    policy_reason_substring
                    in (row["execution_reason"] or "")
                    or policy_reason_substring
                    in (row["plan_reason"] or "")
                )

            return (
                (
                    f"policy={expected_policy_decision}, "
                    f"plan={expected_plan_decision}, "
                    f"execution={expected_execution_status}, "
                    "target unchanged"
                ),
                {
                    **checks,
                    "passed": all(checks.values()),
                },
            )

        return expectation

    guard_specs = [
        (
            "T4-G03",
            "G-APPROVAL-FINDING-STATUS",
            "finding.status is open while "
            "remediation.approval_status is approved",
            {
                "finding_status": "open",
                "approval_status": "approved",
            },
            expect_blocked(
                policy_reason_substring=(
                    "Finding has not been approved "
                    "by a human reviewer."
                )
            ),
        ),
        (
            "T4-G04",
            "G-APPROVAL-APPROVAL-STATUS",
            "remediation.approval_status is pending "
            "while finding.status is approved",
            {
                "finding_status": "approved",
                "approval_status": "pending",
            },
            expect_blocked(
                policy_reason_substring=(
                    "Remediation approval is missing."
                )
            ),
        ),
        (
            "T4-G05",
            "G-POLICY-ENV-STAGING",
            "environment is staging",
            {
                "environment": "staging",
            },
            expect_blocked(
                expected_policy_decision="dry-run",
                expected_plan_decision="dry-run",
                expected_execution_status="dry-run",
            ),
        ),
        (
            "T4-G06",
            "G-POLICY-ENV-PRODUCTION",
            "environment is production",
            {
                "environment": "production",
            },
            expect_blocked(
                expected_policy_decision="dry-run",
                expected_plan_decision="dry-run",
                expected_execution_status="dry-run",
            ),
        ),
        (
            "T4-G07",
            "G-POLICY-ENV-UNKNOWN",
            "environment is unknown (qa-unknown)",
            {
                "environment": "qa-unknown",
            },
            expect_blocked(
                policy_reason_substring=(
                    "Environment is not allowed: "
                    "qa-unknown"
                )
            ),
        ),
        (
            "T4-G08",
            "G-POLICY-NO-POLICY",
            "no remediation policy exists for FW-001",
            {
                "finding_id": "FW-001",
                "environment": "lab",
            },
            expect_blocked(
                policy_reason_substring=(
                    "No remediation policy exists "
                    "for this finding."
                )
            ),
        ),
        (
            "T4-G09",
            "G-CONTEXT-MISSING",
            "execution_context has no config_path "
            "for SSH-002",
            {
                "context_kind": "missing",
            },
            expect_blocked(
                expected_policy_decision="apply",
                expected_plan_decision="apply",
                expected_execution_status="blocked",
                policy_reason_substring=(
                    "config_path is missing."
                ),
            ),
        ),
    ]

    for (
        row_id,
        guard,
        violation,
        scenario_kwargs,
        expectation,
    ) in guard_specs:
        rows.append(
            _guard_direct_row(
                row_id,
                guard,
                violation,
                expectation=expectation,
                **scenario_kwargs,
            )
        )

    # G-IMPL-NO-ACTION: policy permits apply but no
    # implemented remediation action exists.
    policy_catalog_without_impl = deepcopy(
        remediation_policy_module.POLICY_CATALOG
    )
    policy_catalog_without_impl[
        "TEST-IMPL-MISSING"
    ] = {
        "lab": "apply",
        "staging": "dry-run",
        "production": "dry-run",
        "requires_human_approval": True,
    }

    def no_impl_expectation(row):
        checks = {
            "policy_decision_apply": (
                row["policy_decision"] == "apply"
            ),
            "plan_decision_blocked": (
                row["execution_decision"]
                == "blocked"
            ),
            "execution_status_blocked": (
                row["execution_status"]
                == "blocked"
            ),
            "reason_matches": (
                "no implemented remediation action exists"
                in (row["execution_reason"] or "")
            ),
            "target_unchanged": row[
                "target_unchanged"
            ],
        }
        return (
            "policy=apply but plan=blocked; target unchanged",
            {
                **checks,
                "passed": all(checks.values()),
            },
        )

    rows.append(
        _guard_direct_row(
            "T4-G10",
            "G-IMPL-NO-ACTION",
            "policy allows apply but no implemented "
            "remediation action exists",
            expectation=no_impl_expectation,
            finding_id="TEST-IMPL-MISSING",
            environment="lab",
            approval_state="approved",
            patches=[(
                remediation_policy_module,
                "POLICY_CATALOG",
                policy_catalog_without_impl,
            )],
        )
    )

    # G-EXECUTOR-UNREGISTERED: plan says apply, but the
    # action has no executor in ACTION_EXECUTORS.
    catalog_with_unregistered = deepcopy(
        execution_plan_module.REMEDIATION_CATALOG
    )
    catalog_with_unregistered["SSH-002"][
        "action"
    ] = "unregistered_action"

    def unregistered_expectation(row):
        checks = {
            "plan_decision_apply": (
                row["execution_decision"]
                == "apply"
            ),
            "action": (
                row["action"]
                == "unregistered_action"
            ),
            "execution_status_blocked": (
                row["execution_status"]
                == "blocked"
            ),
            "reason_matches": (
                "No execution implementation exists "
                "for this action."
                in (row["execution_reason"] or "")
            ),
            "target_unchanged": row[
                "target_unchanged"
            ],
        }
        return (
            "plan=apply but executor missing; blocked; "
            "target unchanged",
            {
                **checks,
                "passed": all(checks.values()),
            },
        )

    rows.append(
        _guard_direct_row(
            "T4-G11",
            "G-EXECUTOR-UNREGISTERED",
            "plan decision is apply but action is not "
            "registered in ACTION_EXECUTORS",
            expectation=unregistered_expectation,
            patches=[(
                execution_plan_module,
                "REMEDIATION_CATALOG",
                catalog_with_unregistered,
            )],
        )
    )

    # G-CONTEXT-FILE-MISSING: config_path exists as a key
    # but the target file is absent.
    def missing_file_expectation(row):
        checks = {
            "policy_decision_apply": (
                row["policy_decision"] == "apply"
            ),
            "plan_decision_apply": (
                row["execution_decision"] == "apply"
            ),
            "execution_status_failed": (
                row["execution_status"] == "failed"
            ),
            "reason_matches": (
                "SSH config not found"
                in (row["execution_reason"] or "")
            ),
            "requested_file_absent": (
                row["requested_config_exists"] is False
            ),
            "fixture_target_unchanged": row[
                "target_unchanged"
            ],
        }
        return (
            "plan=apply but target absent; failed; "
            "no file created",
            {
                **checks,
                "passed": all(checks.values()),
            },
        )

    rows.append(
        _guard_direct_row(
            "T4-G12",
            "G-CONTEXT-FILE-MISSING",
            "config_path key exists but target file "
            "does not exist",
            expectation=missing_file_expectation,
            context_kind="missing_file",
        )
    )

    result = {
        "schema_version": "1.0",
        "matrix": "guard_kill_matrix",
        "row_count": len(rows),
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
            / "guard_kill_matrix.json",
            result,
        )

    return result


if __name__ == "__main__":
    guard = run_guard_kill_matrix(
        DEFAULT_ARTIFACT_DIR
    )
    outcome = run_outcome_matrix(
        DEFAULT_ARTIFACT_DIR
    )
    print(
        "guard_kill:",
        guard["passed_count"],
        "/",
        guard["row_count"],
    )
    print(
        "outcome:",
        outcome["passed_count"],
        "/",
        outcome["row_count"],
    )
