"""T3/T15: runtime trace replay conformance and control-objective traceability.

Runtime executions from the T4 guard-kill matrix, the T5 outcome matrix,
and the T13 fault-injection series are mapped onto the finite action
alphabet of ``formal/FailClosedRemediation.tla``. Every observed trace is
replayed against the identical Python transition relation used by
``experiments/formal_model.py`` (a single initial-state configuration is
selected from the scenario preconditions, while quorum-collector actions
are treated as silent internal events for the full-pipeline suites).
"""

from __future__ import annotations

from collections import deque
import hashlib
import json
from pathlib import Path
import time
import xml.etree.ElementTree as ET

from experiments.common import (
    DEFAULT_ARTIFACT_DIR,
    ROOT,
    read_json,
    sha256_file,
    write_json,
)
from experiments.formal_model import (
    APPROVAL_APPROVED,
    APPROVAL_PENDING,
    CompiledConfig,
    ENV_LAB,
    ENV_PRODUCTION,
    ENV_STAGING,
    ENV_UNKNOWN,
    EXEC_APPLY,
    EXEC_NONE,
    FINDING_AFTER_REMEDIATED,
    FINDING_AFTER_UNCHANGED,
    FINDING_APPROVED,
    FINDING_OPEN,
    IMPL_MISSING_CONTEXT,
    IMPL_SUPPORTED,
    IMPL_UNSUPPORTED,
    PHASE_INIT,
    PHASE_PLANNED,
    PLAN_APPLY,
    POLICY_APPLY,
    Q_VALID,
    REFERENCE_CONFIG,
    TARGET_CORRUPT,
    TARGET_MODIFIED,
    TARGET_ORIGINAL,
    TARGET_RESTORED,
    enabled_transitions,
    initial_states,
    state_to_dict,
)


QUORUM_SILENT_LABELS = frozenset({
    "submit_approval",
    "close_quorum",
    "expire_quorum",
})

CATALOG_MISS_REASON = (
    "No remediation policy exists for this finding."
)

SUITE_SOURCES = {
    "T4": "guard_kill_matrix.json",
    "T5": "outcome_matrix.json",
    "T13": "fault_injection.json",
}

_ENV_BY_NAME = {
    "lab": ENV_LAB,
    "staging": ENV_STAGING,
    "production": ENV_PRODUCTION,
    "unknown": ENV_UNKNOWN,
}

_POLICY_LABEL = {
    "blocked": "policy_block",
    "dry-run": "policy_dry_run",
    "apply": "policy_apply",
}
_PLAN_LABEL = {
    "blocked": "plan_block",
    "dry-run": "plan_dry_run",
    "apply": "plan_apply",
}
_EXEC_STATUS_LABEL = {
    "blocked": "exec_block",
    "dry-run": "exec_dry_run",
}


def _hash_seed(seed, key):
    digest = hashlib.sha256(
        f"{seed}:{key}".encode("utf-8")
    ).digest()
    return int.from_bytes(digest[:8], "big")


# ---------------------------------------------------------------------------
# Reachable LTS exploration (same transition relation as formal_model.py)
# ---------------------------------------------------------------------------


def explore_lts(config=REFERENCE_CONFIG):
    compiled = CompiledConfig(config)
    starts = list(initial_states())
    adjacency = {}
    queue = deque(starts)
    seen = set(starts)

    while queue:
        state = queue.popleft()
        transitions = list(
            enabled_transitions(state, compiled)
        )
        adjacency[state] = transitions
        for _, next_state in transitions:
            if next_state not in seen:
                seen.add(next_state)
                queue.append(next_state)

    labels = sorted({
        label
        for transitions in adjacency.values()
        for label, _ in transitions
    })
    return {
        "initial_states": starts,
        "states": sorted(seen),
        "adjacency": adjacency,
        "labels": labels,
        "compiled": compiled,
    }


def _epsilon_closure(frontier, adjacency, silent_labels):
    """Close a {state: (start_state, path)} map over silent actions."""
    queue = deque(frontier)
    while queue:
        state = queue.popleft()
        start_state, path = frontier[state]
        for label, next_state in adjacency[state]:
            if (
                label in silent_labels
                and next_state not in frontier
            ):
                frontier[next_state] = (
                    start_state,
                    path + (label,),
                )
                queue.append(next_state)
    return frontier


def replay_trace(
    lts,
    labels,
    start_states,
    *,
    silent_labels=QUORUM_SILENT_LABELS,
    terminal_predicate=None,
):
    """Replay an observed label sequence over the formal LTS.

    Returns inclusion status, a witnessing initial state and full action
    path (silent events included), and terminal-state agreement.
    """
    adjacency = lts["adjacency"]
    frontier = {}
    for state in start_states:
        frontier[state] = (state, ())
    frontier = _epsilon_closure(
        frontier,
        adjacency,
        silent_labels,
    )

    for label in labels:
        next_frontier = {}
        for state, (start_state, path) in frontier.items():
            for edge_label, next_state in adjacency[state]:
                if (
                    edge_label == label
                    and next_state not in next_frontier
                ):
                    next_frontier[next_state] = (
                        start_state,
                        path + (label,),
                    )
        if not next_frontier:
            frontier = {}
            break
        frontier = _epsilon_closure(
            next_frontier,
            adjacency,
            silent_labels,
        )

    if not frontier:
        return {
            "included": False,
            "witness_start": None,
            "witness_path": None,
            "end_state": None,
            "end_state_count": 0,
            "terminal_state_match": False,
        }

    matched_state = None
    if terminal_predicate is not None:
        for state in sorted(frontier):
            if terminal_predicate(state):
                matched_state = state
                break

    chosen = (
        matched_state
        if matched_state is not None
        else sorted(frontier)[0]
    )
    start_state, path = frontier[chosen]
    return {
        "included": True,
        "witness_start": state_to_dict(start_state),
        "witness_path": list(path),
        "end_state": state_to_dict(chosen),
        "end_state_count": len(frontier),
        "terminal_state_match": (
            matched_state is not None
            if terminal_predicate is not None
            else None
        ),
    }


# ---------------------------------------------------------------------------
# Runtime-to-formal mapping
# ---------------------------------------------------------------------------


def _formal_initial_state(fields):
    for state in initial_states():
        if (
            state.finding_status == fields["finding_status"]
            and state.approval_status
            == fields["approval_status"]
            and state.environment == fields["environment"]
            and state.impl == fields["impl"]
        ):
            return state
    raise ValueError(
        f"No formal initial state for {fields!r}"
    )


def _environment_code(environment):
    return _ENV_BY_NAME.get(
        str(environment or "unknown").lower(),
        ENV_UNKNOWN,
    )


def _execution_decision_labels(decision):
    if decision not in _POLICY_LABEL:
        raise ValueError(
            f"Unknown authorization decision: {decision!r}"
        )
    return _POLICY_LABEL[decision]


def _audit_to_formal_labels(audit_actions):
    """Map production audit actions to formal LTS labels.

    ``rollback_started`` is a progress marker; the formal model enters
    the rollback-pending phase on verify_fail and resolves it with
    rollback_ok / rollback_fail, so rollback_started is internal.
    """
    labels = []
    internal = []
    for action in audit_actions:
        if action == "remediation_applied":
            labels.append("apply_ok")
        elif action == "remediation_apply_failed":
            labels.append("apply_fail")
        elif action == "verification_passed":
            labels.append("verify_ok")
        elif action == "verification_failed":
            labels.append("verify_fail")
        elif action == "rollback_completed":
            labels.append("rollback_ok")
        elif action == "rollback_failed":
            labels.append("rollback_fail")
        elif action == "rollback_started":
            internal.append(action)
        else:
            raise ValueError(
                f"Unmapped audit action: {action!r}"
            )
    return labels, internal


def _scenario_fields(guard, outcome, suite, row):
    if suite == "T4":
        finding_status = (
            FINDING_APPROVED
            if row.get("finding_status_initial", "approved")
            == "approved"
            else FINDING_OPEN
        )
        approval_status = (
            APPROVAL_APPROVED
            if row.get(
                "approval_status_initial",
                "approved",
            )
            == "approved"
            else APPROVAL_PENDING
        )
        impl = IMPL_SUPPORTED
        if row["id"] == "T4-G09":
            impl = IMPL_MISSING_CONTEXT
        elif row["id"] in {"T4-G08", "T4-G10"}:
            impl = IMPL_UNSUPPORTED
        if row.get("mechanism") == "orchestrator_cli":
            finding_status = FINDING_APPROVED
            approval_status = APPROVAL_APPROVED
            impl = IMPL_SUPPORTED
        return {
            "finding_status": finding_status,
            "approval_status": approval_status,
            "environment": _environment_code(
                row.get("environment", "lab")
            ),
            "impl": impl,
        }

    listed = (
        row.get("implementation_state")
        or "supported"
    )
    impl = {
        "supported": IMPL_SUPPORTED,
        "unsupported": IMPL_UNSUPPORTED,
        "missing_context": IMPL_MISSING_CONTEXT,
    }.get(listed)
    if impl is None:
        raise ValueError(
            f"Unknown implementation state: {listed!r}"
        )
    approved = row.get("approval_state") == "approved"
    return {
        "finding_status": (
            FINDING_APPROVED if approved else FINDING_OPEN
        ),
        "approval_status": (
            APPROVAL_APPROVED
            if approved
            else APPROVAL_PENDING
        ),
        "environment": _environment_code(
            row.get("environment", "unknown")
        ),
        "impl": impl,
    }


def _map_pipeline_row(suite, row, fields):
    """Return (labels, internal_events, mapping_note)."""
    policy = row.get("policy_decision")
    plan = row.get("execution_decision")
    status = row.get("execution_status")
    audit = row.get("audit_actions") or []
    plan_reason = row.get("plan_reason") or ""
    catalog_miss = CATALOG_MISS_REASON in plan_reason

    approved = (
        fields["finding_status"] == FINDING_APPROVED
        and fields["approval_status"] == APPROVAL_APPROVED
    )

    if policy is None and plan is None and status is None:
        return (
            [],
            [],
            "CLI argument guard rejected before lifecycle entry",
        )

    if catalog_miss and approved:
        # The runtime policy catalog bundles finding applicability with
        # authorization. The formal LTS models catalog membership at the
        # plan layer (impl=unsupported), so map to the formal policy
        # decision implied by the approved scenario, then plan_block.
        formal_policy = {
            ENV_LAB: "policy_apply",
            ENV_STAGING: "policy_dry_run",
            ENV_PRODUCTION: "policy_dry_run",
            ENV_UNKNOWN: "policy_block",
        }[fields["environment"]]
        labels = [
            formal_policy,
            "plan_block",
            "exec_block",
        ]
        return (
            labels,
            [],
            "catalog-miss mapped to formal plan_block "
            "(impl=unsupported)",
        )

    labels = []
    if policy is not None:
        labels.append(_POLICY_LABEL[policy])
    if plan is not None:
        labels.append(_PLAN_LABEL[plan])

    internal = []
    note = "direct policy/plan/execution telemetry"

    if status == "blocked":
        labels.append("exec_block")
    elif status == "dry-run":
        labels.append("exec_dry_run")
    elif status == "executed":
        labels.append("exec_apply")
        audit_labels, internal = _audit_to_formal_labels(
            audit
        )
        labels.extend(audit_labels)
    elif status == "failed":
        labels.append("exec_apply")
        if not audit:
            # Pre-write failure (e.g. missing target file) raised before
            # any audit entry; the formal apply_fail action captures
            # failure-before-mutation containment.
            labels.append("apply_fail")
            note += "; pre-audit apply failure mapped to apply_fail"
        else:
            audit_labels, internal = (
                _audit_to_formal_labels(audit)
            )
            labels.extend(audit_labels)
    elif status == "not_executed":
        # Opt-in CLI flag absent: plan decisions recorded, engine not run.
        note = (
            "stage not_executed (execution opt-in flag absent); "
            "trace ends at plan decision"
        )
    else:
        raise ValueError(
            f"Unmapped execution status: {status!r}"
        )

    return labels, internal, note


def _runtime_terminal(suite, row):
    if (
        suite == "T4"
        and row.get("mechanism") == "orchestrator_cli"
    ):
        return {
            "finding_after": "remediated"
            if row.get("assurance_state") == "verified"
            and row.get("finding_status_after")
            == "remediated"
            else "unchanged",
            "remediation_applied": False,
            "remediation_verified": False,
            "rollback_performed": False,
            "rollback_verified": False,
            "rollback_failed": False,
            "target_class": (
                "original"
                if row.get("target_unchanged")
                else "modified"
            ),
        }

    return {
        "finding_after": (
            "remediated"
            if row.get("finding_status_after")
            == "remediated"
            else "unchanged"
        ),
        "remediation_applied": bool(
            row.get("remediation_applied", False)
        ),
        "remediation_verified": bool(
            row.get("remediation_verified", False)
        ),
        "rollback_performed": bool(
            row.get("rollback_performed", False)
        ),
        "rollback_verified": bool(
            row.get("rollback_verified", False)
        ),
        "rollback_failed": bool(
            row.get("rollback_failed", False)
        ),
        "target_class": (
            "original"
            if row.get("target_unchanged")
            else "modified"
        ),
    }


def _terminal_predicate(observed):
    target_class = observed["target_class"]
    expected_finding_after = (
        FINDING_AFTER_REMEDIATED
        if observed["finding_after"] == "remediated"
        else FINDING_AFTER_UNCHANGED
    )
    applied = int(observed["remediation_applied"])
    verified = int(observed["remediation_verified"])
    rollback_performed = int(
        observed["rollback_performed"]
    )
    rollback_verified = int(observed["rollback_verified"])
    rollback_failed = int(observed["rollback_failed"])

    def predicate(state):
        if state.finding_after != expected_finding_after:
            return False
        if state.applied != applied:
            return False
        if state.verified != verified:
            return False
        if state.rollback_performed != rollback_performed:
            return False
        if state.rollback_verified != rollback_verified:
            return False
        if state.rollback_failed != rollback_failed:
            return False
        if target_class == "original":
            return state.target in (
                TARGET_ORIGINAL,
                TARGET_RESTORED,
            )
        if target_class == "corrupt":
            return state.target == TARGET_CORRUPT
        return state.target == TARGET_MODIFIED

    return predicate


def _replay_suite_rows(lts, suite, rows, start_selector):
    replayed = []
    for row in rows:
        if suite == "T5":
            fields = _scenario_fields(
                None,
                rows,
                suite,
                row,
            )
        else:
            fields = _scenario_fields(
                None,
                None,
                suite,
                row,
            )
        labels, internal, note = _map_pipeline_row(
            suite,
            row,
            fields,
        )
        observed_terminal = _runtime_terminal(
            suite,
            row,
        )
        result = replay_trace(
            lts,
            labels,
            start_selector(row, fields),
            terminal_predicate=_terminal_predicate(
                observed_terminal
            ),
        )
        replayed.append({
            "suite": suite,
            "id": row["id"],
            "kind": (
                "cli_wrapper"
                if row.get("mechanism")
                == "orchestrator_cli"
                else "pipeline_row"
            ),
            "labels": labels,
            "internal_events": internal,
            "mapping_note": note,
            "scenario_fields": {
                "finding_status": (
                    "approved"
                    if fields["finding_status"]
                    == FINDING_APPROVED
                    else "open"
                ),
                "approval_status": (
                    "approved"
                    if fields["approval_status"]
                    == APPROVAL_APPROVED
                    else "pending"
                ),
                "environment": [
                    "lab",
                    "staging",
                    "production",
                    "unknown",
                ][fields["environment"]],
                "implementation_state": [
                    "supported",
                    "unsupported",
                    "missing_context",
                ][fields["impl"]],
            },
            "observed_terminal": observed_terminal,
            "replay": result,
        })
    return replayed


def _t13_start_states(lts):
    starts = [
        state
        for state in lts["states"]
        if state.phase == PHASE_PLANNED
        and state.policy == POLICY_APPLY
        and state.plan == PLAN_APPLY
        and state.exec == EXEC_APPLY
        and state.qphase == Q_VALID
        and state.impl == IMPL_SUPPORTED
        and state.environment == ENV_LAB
        and state.finding_status == FINDING_APPROVED
        and state.approval_status == APPROVAL_APPROVED
        and state.target == TARGET_ORIGINAL
        and state.applied == 0
        and state.verified == 0
        and state.rollback_performed == 0
        and state.rollback_verified == 0
        and state.rollback_failed == 0
        and state.finding_after
        == FINDING_AFTER_UNCHANGED
    ]
    if not starts:
        raise RuntimeError(
            "No reachable PLANNED states for T13 replay"
        )
    return starts


def _map_t13_signature(signature):
    labels, internal = _audit_to_formal_labels(
        signature["audit_actions"]
    )
    final_state = signature["final_state"]
    observed_terminal = {
        "finding_after": (
            "remediated"
            if final_state.get("finding_status_after")
            == "remediated"
            else "unchanged"
        ),
        "remediation_applied": bool(
            final_state.get("remediation_applied", False)
        ),
        "remediation_verified": bool(
            final_state.get("remediation_verified", False)
        ),
        "rollback_performed": bool(
            final_state.get("rollback_performed", False)
        ),
        "rollback_verified": bool(
            final_state.get("rollback_verified", False)
        ),
        "rollback_failed": bool(
            final_state.get("rollback_failed", False)
        ),
        "target_class": final_state.get(
            "target_class",
            "modified",
        ),
    }
    return labels, internal, observed_terminal


def _replay_fault_suite(lts, faults):
    starts = _t13_start_states(lts)
    replayed = []
    for cell in faults["cells"]:
        for index, signature in enumerate(
            cell.get("observed_traces", [])
        ):
            labels, internal, observed_terminal = (
                _map_t13_signature(signature)
            )
            result = replay_trace(
                lts,
                labels,
                starts,
                terminal_predicate=_terminal_predicate(
                    observed_terminal
                ),
            )
            replayed.append({
                "suite": "T13",
                "id": f"{cell['id']}#{index + 1}",
                "cell_id": cell["id"],
                "mode": cell["mode"],
                "kind": "fault_trace_signature",
                "trial_count": int(signature["count"]),
                "audit_actions": signature[
                    "audit_actions"
                ],
                "labels": labels,
                "internal_events": internal,
                "mapping_note": (
                    "apply-phase trace from reachable PLANNED "
                    "state; rollback_started is internal"
                ),
                "observed_terminal": observed_terminal,
                "replay": result,
            })
    return replayed, len(starts)


def _suite_summary(rows):
    total = len(rows)
    included = sum(
        1 for row in rows if row["replay"]["included"]
    )
    terminal_checked = sum(
        1
        for row in rows
        if row["replay"]["terminal_state_match"]
        is not None
    )
    terminal_matched = sum(
        1
        for row in rows
        if row["replay"]["terminal_state_match"]
        is True
    )
    trial_total = sum(
        int(row.get("trial_count", 1)) for row in rows
    )
    trial_included = sum(
        int(row.get("trial_count", 1))
        for row in rows
        if row["replay"]["included"]
    )
    return {
        "trace_count": total,
        "included_count": included,
        "inclusion_rate": (
            included / total if total else 1.0
        ),
        "terminal_checked": terminal_checked,
        "terminal_matched": terminal_matched,
        "terminal_match_rate": (
            terminal_matched / terminal_checked
            if terminal_checked
            else 1.0
        ),
        "trial_count": trial_total,
        "trial_included_count": trial_included,
        "trial_inclusion_rate": (
            trial_included / trial_total
            if trial_total
            else 1.0
        ),
        "all_included": included == total,
    }


# ---------------------------------------------------------------------------
# Control-objective traceability register (T3)
# ---------------------------------------------------------------------------


CONTROL_OBJECTIVES = [
    {
        "id": "CO-1",
        "objective": (
            "Unauthorized mutation is prevented: mutation requires "
            "human approval, policy apply, and a supported plan."
        ),
        "threat": "Premature or unapproved remediation mutation.",
        "formal_invariants": ["S1", "S2"],
        "implementation": [
            "modules/remediation_policy.py",
            "modules/execution_plan.py",
            "modules/execution_engine.py",
            "modules/remediation.py",
        ],
        "tests": [
            "tests/test_remediation_policy.py::test_unapproved_finding_is_blocked",
            "tests/test_remediation_policy.py::test_missing_remediation_approval_is_blocked",
            "tests/test_remediation_policy.py::test_production_is_dry_run_only",
            "tests/test_execution_plan.py::test_production_plan_is_dry_run",
            "tests/test_execution_plan.py::test_unknown_finding_is_blocked",
            "tests/test_remediation.py::test_apply_without_approval_is_blocked_and_file_unchanged",
            "tests/test_remediation.py::test_direct_apply_is_blocked_in_production",
            "tests/test_remediation.py::test_safe_apply_is_blocked_in_production",
            "tests/test_execution_engine.py::test_blocked_finding_is_never_executed",
            "tests/test_execution_engine.py::test_production_dry_run_does_not_modify_target",
        ],
    },
    {
        "id": "CO-2",
        "objective": (
            "Pre-commit atomic write failure leaves the target "
            "byte-identical with no temporary file residue."
        ),
        "threat": "Partial or torn target writes on I/O failure.",
        "formal_invariants": ["S4"],
        "implementation": ["modules/remediation.py"],
        "tests": [
            "tests/test_remediation.py::test_atomic_apply_failure_leaves_target_untouched[fsync]",
            "tests/test_remediation.py::test_atomic_apply_failure_leaves_target_untouched[replace]",
            "tests/test_remediation.py::test_successful_atomic_apply_leaves_no_temporary_files",
            "tests/test_execution_engine.py::test_engine_marks_failed_when_atomic_apply_raises",
        ],
    },
    {
        "id": "CO-3",
        "objective": (
            "Verified remediation success is reported only after "
            "post-condition verification passes."
        ),
        "threat": "False success reporting without verification.",
        "formal_invariants": ["S3"],
        "implementation": [
            "modules/remediation.py",
            "modules/execution_engine.py",
        ],
        "tests": [
            "tests/test_remediation.py::test_safe_apply_success_does_not_rollback",
            "tests/test_remediation.py::test_apply_remediation_updates_and_verifies_fixture",
            "tests/test_execution_engine.py::test_lab_apply_executes_supported_action",
            "tests/test_execution_engine.py::test_engine_generates_execution_evidence",
        ],
    },
    {
        "id": "CO-4",
        "objective": (
            "Post-apply verification failure or exception triggers "
            "verified byte-identical rollback."
        ),
        "threat": "Unverified changes left in place after failure.",
        "formal_invariants": ["S4"],
        "implementation": ["modules/remediation.py"],
        "tests": [
            "tests/test_remediation.py::test_verification_failure_triggers_verified_rollback",
            "tests/test_remediation.py::test_verification_exception_triggers_verified_rollback",
            "tests/test_execution_engine.py::test_engine_preserves_verified_rollback_on_failure",
        ],
    },
    {
        "id": "CO-5",
        "objective": (
            "Rollback restoration failure or read-back mismatch "
            "enters an explicit CRITICAL state with rollback_failed."
        ),
        "threat": "Silent unrecoverable modification after failed rollback.",
        "formal_invariants": ["S4"],
        "implementation": [
            "modules/remediation.py",
            "modules/execution_engine.py",
        ],
        "tests": [
            "tests/test_remediation.py::test_rollback_restoration_failure_records_critical_state",
            "tests/test_remediation.py::test_rollback_readback_mismatch_records_critical_state",
            "tests/test_execution_engine.py::test_engine_records_critical_rollback_failure_in_evidence",
        ],
    },
    {
        "id": "CO-6",
        "objective": (
            "Quorum soundness: unique, trusted, fresh, in-scope, "
            "role-covered and distinct-holder approvals."
        ),
        "threat": "Quorum forgery, replay, role collapse, or staleness.",
        "formal_invariants": ["S5"],
        "implementation": [
            "modules/approval_quorum.py",
            "modules/approval_usage_ledger.py",
        ],
        "tests": [
            "tests/test_approval_quorum.py::test_two_unique_approvals_satisfy_quorum",
            "tests/test_approval_quorum.py::test_one_approval_does_not_satisfy_two_person_quorum",
            "tests/test_approval_quorum.py::test_duplicate_approver_counts_once",
            "tests/test_approval_quorum.py::test_required_role_missing_rejects_quorum",
            "tests/test_approval_quorum.py::test_distinct_role_holders_are_satisfied",
            "tests/test_approval_quorum.py::test_one_multi_role_approver_cannot_cover_two_required_roles",
            "tests/test_approval_quorum.py::test_expired_approval_is_rejected",
            "tests/test_approval_quorum.py::test_replayed_approval_does_not_count_toward_quorum",
            "tests/test_approval_quorum.py::test_wrong_scope_does_not_count_toward_quorum",
            "tests/test_approval_quorum.py::test_invalid_signature_does_not_count",
            "tests/test_approval_quorum.py::test_untrusted_approver_does_not_count",
            "tests/test_approval_usage_ledger.py::test_replayed_approval_is_rejected",
            "tests/test_approval_usage_ledger.py::test_duplicate_approval_in_same_batch_is_rejected",
        ],
    },
    {
        "id": "CO-7",
        "objective": (
            "Evidence tampering is detected by SHA-256 manifests, "
            "Ed25519 signatures, and the hash-linked evidence chain."
        ),
        "threat": "Post-hoc modification or deletion of execution evidence.",
        "formal_invariants": ["S6"],
        "implementation": [
            "modules/evidence_signing.py",
            "modules/evidence_chain.py",
            "modules/execution_evidence.py",
        ],
        "tests": [
            "tests/test_evidence_signing.py::test_manifest_tampering_is_rejected",
            "tests/test_evidence_signing.py::test_signature_tampering_is_rejected",
            "tests/test_evidence_signing.py::test_wrong_public_key_is_rejected",
            "tests/test_evidence_chain.py::test_tampered_manifest_is_detected",
            "tests/test_evidence_chain.py::test_deleted_entry_is_detected",
            "tests/test_evidence_chain.py::test_wrong_key_is_rejected",
            "tests/test_execution_evidence.py::test_manifest_integrity_detects_tampering",
        ],
    },
    {
        "id": "CO-8",
        "objective": (
            "AI analysis is advisory only and cannot authorize, "
            "mutate, or inject execution control fields."
        ),
        "threat": "Model output crossing into authorization or mutation.",
        "formal_invariants": ["S7"],
        "implementation": ["modules/ai_analysis.py"],
        "tests": [
            "tests/test_ai_analysis.py::test_ai_analysis_is_advisory_only",
            "tests/test_ai_analysis.py::test_ai_analysis_does_not_mutate_assessment",
            "tests/test_ai_analysis.py::test_ai_cannot_inject_execution_authorization",
            "tests/test_ai_analysis.py::test_request_excludes_control_fields",
            "tests/test_ai_ollama_provider.py::test_ollama_cannot_authorize_execution",
            "tests/test_ai_ollama_provider.py::test_ollama_invalid_json_fails_closed",
            "tests/test_ai_ollama_provider.py::test_ollama_connection_failure_fails_closed",
        ],
    },
    {
        "id": "CO-9",
        "objective": (
            "Assurance reporting and security gates fail closed on "
            "blocked, failed, or attention-required outcomes."
        ),
        "threat": "Failed or blocked remediation silently passing the gate.",
        "formal_invariants": [],
        "implementation": [
            "modules/security_gate.py",
            "modules/security_gate_policy.py",
            "modules/security_assurance_report.py",
        ],
        "tests": [
            "tests/test_security_gate.py::test_attention_required_fails_gate",
            "tests/test_security_gate.py::test_verified_report_passes_default_gate",
            "tests/test_security_gate.py::test_failed_execution_fails_gate",
            "tests/test_security_gate.py::test_blocked_execution_fails_gate",
            "tests/test_assurance_report_cli.py::test_cli_gate_failure_returns_exit_code_2",
            "tests/test_assurance_report_cli.py::test_cli_defaults_to_production_gate_policy",
            "tests/test_mvp_orchestrator.py::test_production_mvp_gate_fails_closed",
            "tests/test_mvp_orchestrator.py::test_mvp_default_mode_never_executes_remediation",
            "tests/test_mvp_orchestrator.py::test_mvp_execution_requires_actor",
            "tests/test_security_gate_policy.py::test_unknown_environment_is_rejected",
        ],
    },
    {
        "id": "CO-10",
        "objective": (
            "Formal lifecycle specification, CTMC reliability models, "
            "and runtime trace replay are checked against the "
            "implemented control paths."
        ),
        "threat": "Specification, model, or runtime divergence.",
        "formal_invariants": [
            "S1",
            "S2",
            "S3",
            "S4",
            "S5",
            "S6",
            "S7",
        ],
        "implementation": [
            "formal/FailClosedRemediation.tla",
            "formal/FailClosedRemediation.cfg",
            "experiments/formal_model.py",
            "experiments/ctmc_models.py",
            "experiments/trace_replay.py",
        ],
        "tests": [
            "tests/test_formal_ctmc_trace.py::test_exhaustive_bfs_model_checking_invariants_and_determinism",
            "tests/test_formal_ctmc_trace.py::test_s7_ai_non_interference_ast_check",
            "tests/test_formal_ctmc_trace.py::test_ctmc_quorum_closed_form_and_seeded_monte_carlo_validation",
            "tests/test_formal_ctmc_trace.py::test_ctmc_rollback_validation_and_stationary_residual",
            "tests/test_formal_ctmc_trace.py::test_ctmc_parameter_register_provenance_tags",
            "tests/test_formal_ctmc_trace.py::test_trace_replay_includes_all_observed_traces",
            "tests/test_formal_ctmc_trace.py::test_traceability_node_ids_validate_against_junit_and_reject_missing",
            "tests/test_formal_ctmc_trace.py::test_formal_ctmc_trace_artifacts_are_deterministic",
        ],
    },
]


def junit_node_ids(junit_xml):
    root = ET.parse(junit_xml).getroot()
    node_ids = set()
    for testcase in root.iter("testcase"):
        classname = testcase.get("classname", "")
        file_attr = testcase.get("file")
        if file_attr:
            file_name = file_attr.replace("\\", "/")
        else:
            file_name = (
                classname.replace(".", "/") + ".py"
            )
        node_ids.add(
            f"{file_name}::{testcase.get('name', '')}"
        )
    return node_ids


def build_traceability(junit_xml):
    junit_xml = Path(junit_xml)
    if not junit_xml.exists():
        raise FileNotFoundError(
            "Missing JUnit XML for traceability validation: "
            f"{junit_xml}. Run pytest with "
            "`--junitxml=artifacts/paper/pytest_junit.xml` first."
        )

    available = junit_node_ids(junit_xml)
    objectives = []
    missing_all = []
    referenced = 0

    for entry in CONTROL_OBJECTIVES:
        missing = [
            node_id
            for node_id in entry["tests"]
            if node_id not in available
        ]
        missing_all.extend(missing)
        referenced += len(entry["tests"])
        objectives.append({
            **entry,
            "test_count": len(entry["tests"]),
            "resolved_test_count": (
                len(entry["tests"]) - len(missing)
            ),
            "missing_tests": missing,
            "validated": not missing,
        })

    unique_ids = sorted({
        node_id
        for entry in CONTROL_OBJECTIVES
        for node_id in entry["tests"]
    })
    resolved_unique = sum(
        1 for node_id in unique_ids if node_id in available
    )

    return {
        "schema_version": "1.0",
        "experiment": "control_objective_traceability",
        "junit": {
            "path": "artifacts/paper/pytest_junit.xml",
            "sha256": sha256_file(junit_xml),
            "testcase_count": len(available),
            "node_id_format": (
                "tests/test_file.py::test_name"
            ),
        },
        "objectives": objectives,
        "summary": {
            "objective_count": len(objectives),
            "referenced_test_entries": referenced,
            "unique_node_ids": len(unique_ids),
            "resolved_unique_node_ids": resolved_unique,
            "missing_node_ids": sorted(set(missing_all)),
            "all_resolved": not missing_all,
        },
        "all_passed": not missing_all,
    }


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def run_trace_replay(
    out_dir=None,
    *,
    write=True,
    junit_xml=None,
):
    start = time.perf_counter()
    out_dir = Path(out_dir or DEFAULT_ARTIFACT_DIR)
    source_paths = {
        suite: out_dir / name
        for suite, name in SUITE_SOURCES.items()
    }
    for path in source_paths.values():
        if not path.exists():
            raise FileNotFoundError(
                f"Missing trace source artifact: {path}"
            )

    guard = read_json(source_paths["T4"])
    outcome = read_json(source_paths["T5"])
    faults = read_json(source_paths["T13"])
    lts = explore_lts()

    def start_selector(row, fields):
        return [_formal_initial_state(fields)]

    t4_rows = _replay_suite_rows(
        lts,
        "T4",
        guard["rows"],
        start_selector,
    )
    t5_rows = _replay_suite_rows(
        lts,
        "T5",
        outcome["rows"],
        start_selector,
    )
    t13_rows, t13_start_count = _replay_fault_suite(
        lts,
        faults,
    )

    rows = t4_rows + t5_rows + t13_rows
    suites = {
        "T4": _suite_summary(t4_rows),
        "T5": _suite_summary(t5_rows),
        "T13": _suite_summary(t13_rows),
    }
    observed_labels = sorted({
        label for row in rows for label in row["labels"]
    })
    all_labels = lts["labels"]
    trace_total = len(rows)
    trace_included = sum(
        1 for row in rows if row["replay"]["included"]
    )
    trial_total = sum(
        int(row.get("trial_count", 1)) for row in rows
    )
    trial_included = sum(
        int(row.get("trial_count", 1))
        for row in rows
        if row["replay"]["included"]
    )
    terminal_checked = sum(
        1
        for row in rows
        if row["replay"]["terminal_state_match"]
        is not None
    )
    terminal_matched = sum(
        1
        for row in rows
        if row["replay"]["terminal_state_match"] is True
    )
    elapsed = time.perf_counter() - start

    replay_summary = {
        "schema_version": "1.0",
        "experiment": "trace_replay",
        "formal_model": "FailClosedRemediation",
        "lts": {
            "operator": (
                "enabled_transitions / initial_states from "
                "experiments.formal_model (identical to "
                "formal/FailClosedRemediation.tla)"
            ),
            "initial_state_count": len(
                lts["initial_states"]
            ),
            "reachable_state_count": len(lts["states"]),
            "action_label_count": len(all_labels),
            "action_labels": all_labels,
            "t13_planned_start_state_count": (
                t13_start_count
            ),
        },
        "observation_map": {
            "quorum_labels_silent_for_pipeline_suites": sorted(
                QUORUM_SILENT_LABELS
            ),
            "runtime_decisions": {
                "policy_decision": _POLICY_LABEL,
                "execution_decision": _PLAN_LABEL,
                "blocked_or_dry_run_status": (
                    _EXEC_STATUS_LABEL
                ),
                "executed_or_failed_status": (
                    "exec_apply then audit-derived apply/"
                    "verify/rollback labels"
                ),
            },
            "audit_actions": {
                "remediation_applied": "apply_ok",
                "remediation_apply_failed": "apply_fail",
                "verification_passed": "verify_ok",
                "verification_failed": "verify_fail",
                "rollback_started": (
                    "internal (formal rollback_pending phase)"
                ),
                "rollback_completed": "rollback_ok",
                "rollback_failed": "rollback_fail",
            },
            "catalog_miss_abstraction": (
                "Runtime policy rejection for a finding absent "
                "from the policy catalog under approved preconditions "
                "is mapped to the formal plan gate "
                "(policy decision implied by approval/environment, "
                "then plan_block, exec_block)."
            ),
            "pre_audit_failure_abstraction": (
                "Execution failures raised before any audit entry "
                "(missing target file) are mapped to apply_fail."
            ),
            "t13_entry_state": (
                "Reachable PHASE_PLANNED state with apply/apply/"
                "apply decisions, valid quorum, supported "
                "implementation, approved lab finding."
            ),
        },
        "replay_semantics": (
            "Each observed trace is replayed from the formal initial "
            "state matching its scenario preconditions (T4/T5) or from "
            "the reachable PLANNED entry state (T13). Quorum-collector "
            "actions are silent internal transitions for T4/T5. A trace "
            "is included iff the label sequence is accepted by the LTS; "
            "terminal-state agreement additionally compares target, "
            "applied, verified, rollback, and finding-outcome flags."
        ),
        "suites": suites,
        "summary": {
            "observed_trace_count": trace_total,
            "included_trace_count": trace_included,
            "inclusion_rate": (
                trace_included / trace_total
                if trace_total
                else 1.0
            ),
            "trial_weighted_trace_count": trial_total,
            "trial_weighted_included_count": (
                trial_included
            ),
            "trial_weighted_inclusion_rate": (
                trial_included / trial_total
                if trial_total
                else 1.0
            ),
            "terminal_state_checked": terminal_checked,
            "terminal_state_matched": terminal_matched,
            "terminal_state_match_rate": (
                terminal_matched / terminal_checked
                if terminal_checked
                else 1.0
            ),
            "observed_label_count": len(observed_labels),
            "observed_labels": observed_labels,
            "formal_labels_not_observed": sorted(
                set(all_labels) - set(observed_labels)
            ),
            "all_included": (
                trace_included == trace_total
            ),
            "all_terminal_states_matched": (
                terminal_matched == terminal_checked
            ),
            "all_passed": (
                trace_included == trace_total
                and terminal_matched == terminal_checked
            ),
            "runtime_seconds": round(elapsed, 6),
        },
        "rows": rows,
        "all_passed": (
            trace_included == trace_total
            and terminal_matched == terminal_checked
        ),
    }

    junit_path = Path(
        junit_xml
        or out_dir / "pytest_junit.xml"
    )
    traceability = build_traceability(junit_path)

    if write:
        write_json(
            out_dir / "trace_replay.json",
            replay_summary,
        )
        write_json(
            out_dir / "traceability.json",
            traceability,
        )

    return {
        "replay": replay_summary,
        "traceability": traceability,
        "all_passed": (
            replay_summary["all_passed"]
            and traceability["all_passed"]
        ),
    }


if __name__ == "__main__":
    result = run_trace_replay()
    replay = result["replay"]
    trace = result["traceability"]
    print(
        "trace_replay:",
        replay["summary"]["included_trace_count"],
        "/",
        replay["summary"]["observed_trace_count"],
        "traces;",
        replay["summary"]["trial_weighted_included_count"],
        "/",
        replay["summary"]["trial_weighted_trace_count"],
        "trials;",
        f"terminal={replay['summary']['terminal_state_matched']}"
        f"/{replay['summary']['terminal_state_checked']}",
    )
    print(
        "traceability:",
        trace["summary"]["resolved_unique_node_ids"],
        "/",
        trace["summary"]["unique_node_ids"],
        "unique pytest node IDs resolved;",
        f"missing={trace['summary']['missing_node_ids']}",
    )
