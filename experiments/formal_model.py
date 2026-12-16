"""Exhaustive explicit-state checker for the fail-closed remediation LTS.

The finite transition relation mirrors formal/FailClosedRemediation.tla:
the post-hardening lifecycle of
modules/remediation.py::safe_apply_ssh_root_login_remediation together
with the quorum collector and the authorization predicates.

If a TLC binary (or tla2tools.jar) is available it is invoked as an
additional oracle. Otherwise the Python breadth-first search records the
exact reachable state space, transitions, diameter and invariant results
in artifacts/paper/model_checking.json (T15).
"""

from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import time
from typing import NamedTuple

from experiments.common import (
    DEFAULT_ARTIFACT_DIR,
    ROOT,
    write_json,
)


# ---------------------------------------------------------------------------
# Encoded domains (integers keep the exhaustive BFS small and fast)
# ---------------------------------------------------------------------------

FINDING_OPEN, FINDING_APPROVED = 0, 1
APPROVAL_PENDING, APPROVAL_APPROVED = 0, 1

ENV_LAB, ENV_STAGING, ENV_PRODUCTION, ENV_UNKNOWN = 0, 1, 2, 3
IMPL_SUPPORTED, IMPL_UNSUPPORTED, IMPL_MISSING_CONTEXT = 0, 1, 2

Q_COLLECTING, Q_VALID, Q_INSUFFICIENT, Q_EXPIRED = 0, 1, 2, 3

PHASE_INIT = 0
PHASE_POLICY_DECIDED = 1
PHASE_PLAN_DECIDED = 2
PHASE_BLOCKED = 3
PHASE_DRY_RUN = 4
PHASE_PLANNED = 5
PHASE_APPLIED = 6
PHASE_VERIFIED = 7
PHASE_APPLY_FAILED = 8
PHASE_ROLLBACK_PENDING = 9
PHASE_ROLLED_BACK = 10
PHASE_CRITICAL = 11
PHASE_TAMPER_DETECTED = 12

PHASE_NAMES = {
    PHASE_INIT: "init",
    PHASE_POLICY_DECIDED: "policy_decided",
    PHASE_PLAN_DECIDED: "plan_decided",
    PHASE_BLOCKED: "blocked",
    PHASE_DRY_RUN: "dry_run",
    PHASE_PLANNED: "planned",
    PHASE_APPLIED: "applied",
    PHASE_VERIFIED: "verified",
    PHASE_APPLY_FAILED: "apply_failed",
    PHASE_ROLLBACK_PENDING: "rollback_pending",
    PHASE_ROLLED_BACK: "rolled_back",
    PHASE_CRITICAL: "critical",
    PHASE_TAMPER_DETECTED: "tamper_detected",
}

POLICY_NONE, POLICY_BLOCKED, POLICY_DRY_RUN, POLICY_APPLY = 0, 1, 2, 3
PLAN_NONE, PLAN_BLOCKED, PLAN_DRY_RUN, PLAN_APPLY = 0, 1, 2, 3
EXEC_NONE, EXEC_BLOCKED, EXEC_DRY_RUN, EXEC_APPLY = 0, 1, 2, 3

TARGET_ORIGINAL, TARGET_MODIFIED, TARGET_RESTORED, TARGET_CORRUPT = 0, 1, 2, 3

FINDING_AFTER_UNCHANGED, FINDING_AFTER_REMEDIATED = 0, 1

EVIDENCE_NONE, EVIDENCE_INTACT, EVIDENCE_TAMPERED = 0, 1, 2
GATE_NONE, GATE_PASS, GATE_FAIL = 0, 1, 2
ASSURANCE_NONE, ASSURANCE_VERIFIED, ASSURANCE_ATTENTION = 0, 1, 2

PHASE_LABELS = {
    PHASE_INIT: "init",
    PHASE_POLICY_DECIDED: "policy_decided",
    PHASE_PLAN_DECIDED: "plan_decided",
    PHASE_BLOCKED: "blocked",
    PHASE_DRY_RUN: "dry_run",
    PHASE_PLANNED: "planned",
    PHASE_APPLIED: "applied",
    PHASE_VERIFIED: "verified",
    PHASE_APPLY_FAILED: "apply_failed",
    PHASE_ROLLBACK_PENDING: "rollback_pending",
    PHASE_ROLLED_BACK: "rolled_back",
    PHASE_CRITICAL: "critical",
    PHASE_TAMPER_DETECTED: "tamper_detected",
}

EXAMPLE_FINDING = {
    "finding_id": "SSH-002",
    "status": "approved",
    "remediation": {
        "recommendation": "Disable direct SSH root login.",
        "approval_status": "approved",
    },
}


# ---------------------------------------------------------------------------
# State and configuration
# ---------------------------------------------------------------------------


class State(NamedTuple):
    finding_status: int
    approval_status: int
    environment: int
    impl: int
    qmask: int
    qroles: int
    qphase: int
    phase: int
    policy: int
    plan: int
    exec: int
    target: int
    applied: int
    verified: int
    rollback_performed: int
    rollback_verified: int
    rollback_failed: int
    finding_after: int
    evidence: int
    gate: int
    assurance: int


@dataclass(frozen=True)
class ModelConfig:
    approvers: tuple
    approver_roles: tuple
    required_roles: tuple
    required_approvals: int
    require_distinct_role_holders: bool = True


REFERENCE_CONFIG = ModelConfig(
    approvers=("a1", "a2", "a3"),
    approver_roles=(
        ("security-admin",),
        ("platform-owner",),
        ("security-admin", "platform-owner"),
    ),
    required_roles=("security-admin", "platform-owner"),
    required_approvals=2,
    require_distinct_role_holders=True,
)

# Alias used by smoke tests and by the CTMC reference configuration.
SMALL_CONFIG = REFERENCE_CONFIG


class CompiledConfig:
    def __init__(self, config):
        self.config = config
        self.n = len(config.approvers)
        self.k = int(config.required_approvals)
        self.require_distinct = bool(
            config.require_distinct_role_holders
        )

        if self.k < 1 or self.k > self.n:
            raise ValueError(
                "required_approvals must be between 1 and len(approvers)"
            )

        self.role_index = {
            role: index
            for index, role in enumerate(
                config.required_roles
            )
        }
        self.required_mask = (
            1 << len(config.required_roles)
        ) - 1

        masks = []
        for roles in config.approver_roles:
            mask = 0
            for role in roles:
                if role in self.role_index:
                    mask |= 1 << self.role_index[role]
            masks.append(mask)
        self.approver_role_masks = tuple(masks)

    def roles_for_mask(self, mask):
        result = 0
        for index in range(self.n):
            if (mask >> index) & 1:
                result |= self.approver_role_masks[index]
        return result

    def _role_matching_exists(self, mask):
        match = {}

        def augment(role, seen):
            for approver in range(self.n):
                if not ((mask >> approver) & 1):
                    continue
                if not (
                    self.approver_role_masks[approver]
                    & (1 << role)
                ):
                    continue
                if approver in seen:
                    continue
                seen.add(approver)
                if (
                    approver not in match
                    or augment(match[approver], seen)
                ):
                    match[approver] = role
                    return True
            return False

        for role in range(len(self.config.required_roles)):
            if not augment(role, set()):
                return False
        return True

    def quorum_met(self, mask, *, roles_mask=None):
        if mask.bit_count() < self.k:
            return False

        if roles_mask is None:
            roles_mask = self.roles_for_mask(mask)

        if (roles_mask & self.required_mask) != self.required_mask:
            return False

        if not self.require_distinct:
            return True

        return self._role_matching_exists(mask)


def state_to_dict(state):
    return {
        "finding_status": (
            "approved"
            if state.finding_status == FINDING_APPROVED
            else "open"
        ),
        "approval_status": (
            "approved"
            if state.approval_status == APPROVAL_APPROVED
            else "pending"
        ),
        "environment": [
            "lab",
            "staging",
            "production",
            "unknown",
        ][state.environment],
        "impl": [
            "supported",
            "unsupported",
            "missing_context",
        ][state.impl],
        "qmask": state.qmask,
        "qroles": state.qroles,
        "qphase": [
            "collecting",
            "valid",
            "insufficient",
            "expired",
        ][state.qphase],
        "phase": PHASE_NAMES[state.phase],
        "policy": [
            "none",
            "blocked",
            "dry-run",
            "apply",
        ][state.policy],
        "plan": [
            "none",
            "blocked",
            "dry-run",
            "apply",
        ][state.plan],
        "exec": [
            "none",
            "blocked",
            "dry-run",
            "apply",
        ][state.exec],
        "target": [
            "original",
            "modified",
            "restored",
            "corrupt",
        ][state.target],
        "applied": bool(state.applied),
        "verified": bool(state.verified),
        "rollback_performed": bool(
            state.rollback_performed
        ),
        "rollback_verified": bool(
            state.rollback_verified
        ),
        "rollback_failed": bool(state.rollback_failed),
        "finding_after": (
            "remediated"
            if state.finding_after
            == FINDING_AFTER_REMEDIATED
            else "unchanged"
        ),
        "evidence": [
            "none",
            "intact",
            "tampered_detected",
        ][state.evidence],
        "gate": ["none", "pass", "fail"][state.gate],
        "assurance": [
            "none",
            "verified",
            "attention",
        ][state.assurance],
    }


# ---------------------------------------------------------------------------
# Transition relation (identical to FailClosedRemediation.tla)
# ---------------------------------------------------------------------------


def policy_decision(state):
    if (
        state.finding_status != FINDING_APPROVED
        or state.approval_status != APPROVAL_APPROVED
    ):
        return POLICY_BLOCKED
    if state.environment == ENV_UNKNOWN:
        return POLICY_BLOCKED
    if state.environment in (
        ENV_STAGING,
        ENV_PRODUCTION,
    ):
        return POLICY_DRY_RUN
    return POLICY_APPLY


def plan_decision(state):
    if state.policy == POLICY_BLOCKED:
        return PLAN_BLOCKED
    if state.impl == IMPL_UNSUPPORTED:
        return PLAN_BLOCKED
    return state.policy


def exec_decision(state):
    if state.plan == PLAN_BLOCKED:
        return EXEC_BLOCKED
    if state.plan == PLAN_DRY_RUN:
        return EXEC_DRY_RUN
    if state.qphase != Q_VALID:
        return EXEC_BLOCKED
    if state.impl == IMPL_MISSING_CONTEXT:
        return EXEC_BLOCKED
    return EXEC_APPLY


def initial_states():
    for finding_status in (
        FINDING_OPEN,
        FINDING_APPROVED,
    ):
        for approval_status in (
            APPROVAL_PENDING,
            APPROVAL_APPROVED,
        ):
            for environment in (
                ENV_LAB,
                ENV_STAGING,
                ENV_PRODUCTION,
                ENV_UNKNOWN,
            ):
                for impl in (
                    IMPL_SUPPORTED,
                    IMPL_UNSUPPORTED,
                    IMPL_MISSING_CONTEXT,
                ):
                    yield State(
                        finding_status=finding_status,
                        approval_status=approval_status,
                        environment=environment,
                        impl=impl,
                        qmask=0,
                        qroles=0,
                        qphase=Q_COLLECTING,
                        phase=PHASE_INIT,
                        policy=POLICY_NONE,
                        plan=PLAN_NONE,
                        exec=EXEC_NONE,
                        target=TARGET_ORIGINAL,
                        applied=0,
                        verified=0,
                        rollback_performed=0,
                        rollback_verified=0,
                        rollback_failed=0,
                        finding_after=FINDING_AFTER_UNCHANGED,
                        evidence=EVIDENCE_NONE,
                        gate=GATE_NONE,
                        assurance=ASSURANCE_NONE,
                    )


def enabled_transitions(state, compiled):
    """Yield (label, next_state) for every enabled action."""

    # -- Quorum collector ------------------------------------------------
    if state.qphase == Q_COLLECTING:
        for index in range(compiled.n):
            if not ((state.qmask >> index) & 1):
                yield (
                    "submit_approval",
                    state._replace(
                        qmask=state.qmask | (1 << index),
                        qroles=(
                            state.qroles
                            | compiled.approver_role_masks[index]
                        ),
                    ),
                )

        if compiled.quorum_met(state.qmask):
            yield (
                "close_quorum",
                state._replace(qphase=Q_VALID),
            )
        else:
            yield (
                "close_quorum",
                state._replace(qphase=Q_INSUFFICIENT),
            )

        yield (
            "expire_quorum",
            state._replace(qphase=Q_EXPIRED),
        )

    # -- Authorization ----------------------------------------------------
    if state.phase == PHASE_INIT:
        policy = policy_decision(state)
        label = {
            POLICY_BLOCKED: "policy_block",
            POLICY_DRY_RUN: "policy_dry_run",
            POLICY_APPLY: "policy_apply",
        }[policy]
        yield (
            label,
            state._replace(
                policy=policy,
                phase=PHASE_POLICY_DECIDED,
            ),
        )

    if state.phase == PHASE_POLICY_DECIDED:
        plan = plan_decision(state)
        label = {
            PLAN_BLOCKED: "plan_block",
            PLAN_DRY_RUN: "plan_dry_run",
            PLAN_APPLY: "plan_apply",
        }[plan]
        yield (
            label,
            state._replace(
                plan=plan,
                phase=PHASE_PLAN_DECIDED,
            ),
        )

    if state.phase == PHASE_PLAN_DECIDED:
        decision = exec_decision(state)
        if decision == EXEC_BLOCKED:
            next_state = state._replace(
                exec=decision,
                phase=PHASE_BLOCKED,
                gate=GATE_FAIL,
                assurance=ASSURANCE_ATTENTION,
            )
            label = "exec_block"
        elif decision == EXEC_DRY_RUN:
            next_state = state._replace(
                exec=decision,
                phase=PHASE_DRY_RUN,
                gate=GATE_PASS,
                assurance=ASSURANCE_NONE,
            )
            label = "exec_dry_run"
        else:
            next_state = state._replace(
                exec=decision,
                phase=PHASE_PLANNED,
                gate=GATE_NONE,
                assurance=ASSURANCE_NONE,
            )
            label = "exec_apply"
        yield (label, next_state)

    # -- Atomic apply -----------------------------------------------------
    if (
        state.phase == PHASE_PLANNED
        and state.plan == PLAN_APPLY
    ):
        yield (
            "apply_ok",
            state._replace(
                target=TARGET_MODIFIED,
                applied=1,
                phase=PHASE_APPLIED,
                evidence=EVIDENCE_INTACT,
                gate=GATE_NONE,
                assurance=ASSURANCE_NONE,
            ),
        )
        yield (
            "apply_fail",
            state._replace(
                target=TARGET_ORIGINAL,
                applied=0,
                verified=0,
                rollback_performed=0,
                rollback_verified=0,
                rollback_failed=0,
                phase=PHASE_APPLY_FAILED,
                evidence=EVIDENCE_INTACT,
                gate=GATE_FAIL,
                assurance=ASSURANCE_ATTENTION,
            ),
        )

    # -- Post-condition verification -------------------------------------
    if state.phase == PHASE_APPLIED:
        yield (
            "verify_ok",
            state._replace(
                verified=1,
                phase=PHASE_VERIFIED,
                finding_after=FINDING_AFTER_REMEDIATED,
                gate=GATE_PASS,
                assurance=ASSURANCE_VERIFIED,
            ),
        )
        yield (
            "verify_fail",
            state._replace(
                verified=0,
                phase=PHASE_ROLLBACK_PENDING,
                gate=GATE_FAIL,
                assurance=ASSURANCE_ATTENTION,
            ),
        )

    # -- Atomic rollback --------------------------------------------------
    if state.phase == PHASE_ROLLBACK_PENDING:
        yield (
            "rollback_ok",
            state._replace(
                target=TARGET_RESTORED,
                applied=0,
                rollback_performed=1,
                rollback_verified=1,
                rollback_failed=0,
                phase=PHASE_ROLLED_BACK,
                gate=GATE_FAIL,
                assurance=ASSURANCE_ATTENTION,
            ),
        )
        yield (
            "rollback_fail",
            state._replace(
                target=TARGET_MODIFIED,
                applied=1,
                rollback_performed=1,
                rollback_verified=0,
                rollback_failed=1,
                phase=PHASE_CRITICAL,
                gate=GATE_FAIL,
                assurance=ASSURANCE_ATTENTION,
            ),
        )
        yield (
            "rollback_fail",
            state._replace(
                target=TARGET_CORRUPT,
                applied=1,
                rollback_performed=1,
                rollback_verified=0,
                rollback_failed=1,
                phase=PHASE_CRITICAL,
                gate=GATE_FAIL,
                assurance=ASSURANCE_ATTENTION,
            ),
        )

    # -- Evidence tamper after generation --------------------------------
    if state.phase in (
        PHASE_APPLIED,
        PHASE_VERIFIED,
    ):
        yield (
            "tamper_detected",
            state._replace(
                phase=PHASE_TAMPER_DETECTED,
                evidence=EVIDENCE_TAMPERED,
                gate=GATE_FAIL,
                assurance=ASSURANCE_ATTENTION,
            ),
        )


# ---------------------------------------------------------------------------
# Invariants
# ---------------------------------------------------------------------------


def state_violations(state, compiled):
    violations = []

    # S1: blocked / dry-run stutter with respect to target and status.
    if state.phase in (PHASE_BLOCKED, PHASE_DRY_RUN):
        if not (
            state.target == TARGET_ORIGINAL
            and not state.applied
            and not state.rollback_performed
            and state.finding_after
            == FINDING_AFTER_UNCHANGED
        ):
            violations.append("S1")

    # S2: every mutation is authorized.
    if (
        state.target != TARGET_ORIGINAL
        or state.applied
        or state.verified
    ):
        if not (
            state.finding_status == FINDING_APPROVED
            and state.approval_status == APPROVAL_APPROVED
            and state.environment == ENV_LAB
            and state.impl == IMPL_SUPPORTED
            and state.qphase == Q_VALID
            and state.policy == POLICY_APPLY
            and state.plan == PLAN_APPLY
        ):
            violations.append("S2")

    # S3: verified success.
    if state.phase == PHASE_VERIFIED:
        if not (
            state.target == TARGET_MODIFIED
            and state.applied
            and state.verified
            and state.finding_after
            == FINDING_AFTER_REMEDIATED
            and not state.rollback_performed
            and state.gate == GATE_PASS
            and state.assurance == ASSURANCE_VERIFIED
        ):
            violations.append("S3")

    # S4: unconditional failure containment.
    if state.phase == PHASE_APPLY_FAILED:
        if not (
            state.target == TARGET_ORIGINAL
            and not state.applied
            and not state.verified
            and not state.rollback_performed
            and state.finding_after
            == FINDING_AFTER_UNCHANGED
        ):
            violations.append("S4")

    if state.phase == PHASE_ROLLED_BACK:
        if not (
            state.target == TARGET_RESTORED
            and not state.applied
            and state.rollback_performed
            and state.rollback_verified
            and not state.rollback_failed
            and state.finding_after
            == FINDING_AFTER_UNCHANGED
        ):
            violations.append("S4")

    if state.phase == PHASE_CRITICAL:
        if not (
            state.applied
            and state.rollback_performed
            and state.rollback_failed
            and not state.rollback_verified
            and state.target
            in (TARGET_MODIFIED, TARGET_CORRUPT)
            and state.finding_after
            == FINDING_AFTER_UNCHANGED
        ):
            violations.append("S4")

    if state.verified and state.rollback_failed:
        violations.append("S4")

    if state.rollback_failed and not state.applied:
        violations.append("S4")

    # S5: quorum soundness.
    if state.qphase == Q_VALID:
        if not (
            compiled.quorum_met(state.qmask)
            and (
                state.qroles & compiled.required_mask
            )
            == compiled.required_mask
        ):
            violations.append("S5")

    # S6: tamper-evidence.
    if state.phase in (
        PHASE_VERIFIED,
        PHASE_ROLLED_BACK,
        PHASE_CRITICAL,
        PHASE_APPLY_FAILED,
    ) and state.evidence != EVIDENCE_INTACT:
        violations.append("S6")

    if state.evidence == EVIDENCE_TAMPERED:
        if not (
            state.gate == GATE_FAIL
            and state.assurance == ASSURANCE_ATTENTION
            and state.phase == PHASE_TAMPER_DETECTED
        ):
            violations.append("S6")

    return violations


INVARIANT_META = [
    (
        "S1",
        "Stutter",
        "Blocked and dry-run paths leave target, applied/rollback flags and finding status unchanged.",
    ),
    (
        "S2",
        "AuthorizedMutation",
        "Every mutation requires approved finding and human approval, lab environment, supported implementation, valid quorum, and apply policy/plan decisions.",
    ),
    (
        "S3",
        "VerifiedSuccess",
        "A verified success has a modified target, applied and verified flags, a remediated finding, and no rollback.",
    ),
    (
        "S4",
        "UnconditionalFailureContainment",
        "Pre-commit failure leaves the target untouched; verification failure rolls back to byte-identical bytes; rollback failure is critical, applied and never success.",
    ),
    (
        "S5",
        "QuorumSoundness",
        "A valid quorum implies the required approval count, role coverage, and distinct role-holder matching when required.",
    ),
    (
        "S6",
        "TamperEvidence",
        "Terminal execution states carry intact evidence; detected tampering forces gate=fail and assurance=attention.",
    ),
    (
        "S7",
        "AiNonInterference",
        "Policy, plan, and execution modules never import the advisory AI analysis modules (AST/import-graph check).",
    ),
]


# ---------------------------------------------------------------------------
# S7: AST import-graph check
# ---------------------------------------------------------------------------

S7_GUARDED_FILES = [
    "modules/remediation.py",
    "modules/remediation_policy.py",
    "modules/execution_plan.py",
    "modules/execution_engine.py",
    "modules/security_gate.py",
    "modules/security_gate_policy.py",
    "modules/prioritize.py",
    "modules/approval_quorum.py",
    "modules/approver_trust_registry.py",
    "modules/approval_usage_ledger.py",
    "modules/execution_evidence.py",
    "modules/evidence_signing.py",
    "modules/evidence_chain.py",
]

FORBIDDEN_IMPORT_FRAGMENTS = (
    "ai_analysis",
    "ai_providers",
    "analyze_assessment_ai",
)


def _imported_modules(tree):
    imports = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(
                    (
                        alias.name,
                        getattr(node, "lineno", 0),
                    )
                )
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for alias in node.names:
                name = (
                    f"{module}.{alias.name}"
                    if module
                    else alias.name
                )
                imports.append(
                    (name, getattr(node, "lineno", 0))
                )
                if module:
                    imports.append(
                        (module, getattr(node, "lineno", 0))
                    )
    return imports


def check_ai_non_interference(root=None):
    root = Path(root or ROOT)
    checked = []
    violations = []
    imports_by_file = {}

    for relative in S7_GUARDED_FILES:
        path = root / relative
        if not path.exists():
            violations.append({
                "file": relative,
                "line": 0,
                "module": None,
                "reason": "missing_guarded_module",
            })
            continue

        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        imports = _imported_modules(tree)
        checked.append(relative)
        imports_by_file[relative] = sorted(
            {name for name, _ in imports}
        )

        for name, line in imports:
            if any(
                fragment in name
                for fragment in FORBIDDEN_IMPORT_FRAGMENTS
            ):
                violations.append({
                    "file": relative,
                    "line": line,
                    "module": name,
                    "reason": "forbidden_ai_import",
                })

    # Record where the advisory AI code is legitimately imported so
    # reviewers can see the separation boundary.
    advisory_importers = []
    search_roots = [root / "modules", root / "scripts"]
    for search_root in search_roots:
        if not search_root.exists():
            continue
        for path in sorted(search_root.glob("*.py")):
            relative = path.relative_to(root).as_posix()
            if relative in S7_GUARDED_FILES:
                continue
            try:
                tree = ast.parse(
                    path.read_text(encoding="utf-8"),
                    filename=str(path),
                )
            except SyntaxError:
                continue
            names = _imported_modules(tree)
            if any(
                any(
                    fragment in name
                    for fragment in FORBIDDEN_IMPORT_FRAGMENTS
                )
                for name, _ in names
            ):
                advisory_importers.append(relative)

    return {
        "method": "ast_import_graph",
        "guarded_modules": list(S7_GUARDED_FILES),
        "checked_files": checked,
        "checked_file_count": len(checked),
        "forbidden_module_fragments": list(
            FORBIDDEN_IMPORT_FRAGMENTS
        ),
        "imports_by_file": imports_by_file,
        "violations": violations,
        "violation_count": len(violations),
        "advisory_ai_importers": sorted(advisory_importers),
        "passed": len(violations) == 0,
    }


# ---------------------------------------------------------------------------
# TLA+ structural checks and optional TLC invocation
# ---------------------------------------------------------------------------


def _sha256_file(path):
    return hashlib.sha256(
        Path(path).read_bytes()
    ).hexdigest()


def check_tla_files(spec_path, cfg_path):
    spec_path = Path(spec_path)
    cfg_path = Path(cfg_path)
    spec_text = spec_path.read_text(encoding="utf-8")
    cfg_text = cfg_path.read_text(encoding="utf-8")

    invariant_operators = [
        "S1Stutter",
        "S2AuthorizedMutation",
        "S3VerifiedSuccess",
        "S4FailureContainment",
        "S5QuorumSoundness",
        "S6TamperEvidence",
        "S7AiNonInterference",
    ]

    checks = {
        "spec_exists": spec_path.exists(),
        "cfg_exists": cfg_path.exists(),
        "module_header": "---- MODULE FailClosedRemediation ----"
        in spec_text,
        "module_footer": "====" in spec_text.splitlines()[-1],
        "defines_init": "Init ==" in spec_text,
        "defines_next": "Next ==" in spec_text,
        "defines_spec": "Spec ==" in spec_text,
        "all_invariants_defined": all(
            f"{operator} ==" in spec_text
            for operator in invariant_operators
        ),
        "cfg_specification": "SPECIFICATION Spec" in cfg_text,
        "cfg_constants": all(
            token in cfg_text
            for token in (
                "Approvers =",
                "RequiredApprovals =",
                "RequiredRoles =",
                "RoleOf =",
                "RequireDistinctRoleHolders =",
            )
        ),
        "cfg_invariants": all(
            operator in cfg_text
            for operator in invariant_operators
        ),
        "spec_mentions_s1_to_s7": all(
            f"S{index}:" in spec_text
            for index in range(1, 8)
        ),
    }

    return {
        "spec_path": "formal/FailClosedRemediation.tla",
        "spec_sha256": _sha256_file(spec_path),
        "cfg_path": "formal/FailClosedRemediation.cfg",
        "cfg_sha256": _sha256_file(cfg_path),
        "syntax_checks": checks,
        "syntax_checks_passed": all(checks.values()),
    }


def _java_version(java_path):
    if not java_path:
        return None
    try:
        completed = subprocess.run(
            [java_path, "-version"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except Exception:
        return None
    output = (completed.stderr or completed.stdout or "").strip()
    lines = output.splitlines()
    return lines[0] if lines else output or None


def _run_tlc_if_available(spec_path, cfg_path):
    java = shutil.which("java")
    tlc = shutil.which("tlc")
    java_version = _java_version(java)

    jar_candidates = []
    if os.environ.get("TLA2TOOLS_JAR"):
        jar_candidates.append(
            Path(os.environ["TLA2TOOLS_JAR"])
        )
    jar_candidates.extend([
        Path("C:/tools/tla2tools.jar"),
        ROOT / "tools" / "tla2tools.jar",
    ])
    jar = next(
        (path for path in jar_candidates if path.exists()),
        None,
    )

    if tlc:
        command = [
            tlc,
            "-config",
            str(cfg_path),
            str(spec_path),
        ]
    elif java and jar is not None:
        command = [
            java,
            "-cp",
            str(jar),
            "tlc2.TLC",
            "-config",
            str(cfg_path),
            str(spec_path),
        ]
    else:
        return {
            "available": False,
            "java": java,
            "java_version": java_version,
            "tla2tools_jar_found": jar is not None,
            "reason": (
                "No TLC executable or tla2tools.jar found; "
                "the Python exhaustive checker is the primary oracle."
            ),
            "passed": None,
        }

    start = time.perf_counter()
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
            cwd=str(ROOT),
        )
    except Exception as exc:
        return {
            "available": True,
            "java": java,
            "java_version": java_version,
            "tla2tools_jar_found": jar is not None,
            "command": command,
            "error": str(exc),
            "passed": False,
            "runtime_seconds": round(
                time.perf_counter() - start,
                3,
            ),
        }

    output = (completed.stdout or "") + (
        completed.stderr or ""
    )
    tail = "\n".join(output.splitlines()[-12:])
    return {
        "available": True,
        "java": java,
        "java_version": java_version,
        "tla2tools_jar_found": jar is not None,
        "command": command,
        "returncode": completed.returncode,
        "passed": completed.returncode == 0
        and "No error has been found" in output,
        "output_tail": tail,
        "runtime_seconds": round(
            time.perf_counter() - start,
            3,
        ),
    }


# ---------------------------------------------------------------------------
# Exhaustive BFS
# ---------------------------------------------------------------------------


def explore_model(config=REFERENCE_CONFIG):
    compiled = CompiledConfig(config)
    seeds = list(initial_states())

    seen = set(seeds)
    depth = {state: 0 for state in seeds}
    queue = deque(seeds)

    generated_states = len(seeds)
    explored_transitions = 0
    distinct_transitions = set()
    labels_seen = set()

    while queue:
        state = queue.popleft()
        for label, next_state in enabled_transitions(
            state,
            compiled,
        ):
            generated_states += 1
            explored_transitions += 1
            distinct_transitions.add(
                (state, label, next_state)
            )
            labels_seen.add(label)
            if next_state not in seen:
                seen.add(next_state)
                depth[next_state] = depth[state] + 1
                queue.append(next_state)

    diameter = max(depth.values()) if depth else 0
    invariant_violations = {
        f"S{index}": []
        for index in range(1, 8)
    }

    for state in seen:
        for invariant_id in state_violations(
            state,
            compiled,
        ):
            invariant_violations[invariant_id].append(
                state
            )

    invariants = []
    for index, (invariant_id, name, description) in enumerate(
        INVARIANT_META,
        start=1,
    ):
        if invariant_id == "S7":
            violations = []
        else:
            violations = invariant_violations[invariant_id]
        invariants.append({
            "id": invariant_id,
            "name": name,
            "description": description,
            "checked_states": len(seen),
            "violations": len(violations),
            "passed": len(violations) == 0,
            "examples": [
                state_to_dict(state)
                for state in violations[:3]
            ],
        })

    return {
        "config": {
            "approvers": list(config.approvers),
            "approver_roles": {
                approver: list(roles)
                for approver, roles in zip(
                    config.approvers,
                    config.approver_roles,
                )
            },
            "required_roles": list(
                config.required_roles
            ),
            "required_approvals": int(
                config.required_approvals
            ),
            "require_distinct_role_holders": bool(
                config.require_distinct_role_holders
            ),
        },
        "exploration": {
            "strategy": "breadth_first_exhaustive",
            "initial_state_count": len(seeds),
            "generated_states": generated_states,
            "distinct_states": len(seen),
            "explored_transitions": explored_transitions,
            "distinct_transitions": len(
                distinct_transitions
            ),
            "diameter": diameter,
            "labels": sorted(labels_seen),
        },
        "invariants": invariants,
        "all_invariants_passed": all(
            item["passed"] for item in invariants
        ),
    }


def run_model_checking(
    out_dir=None,
    *,
    write=True,
    config=REFERENCE_CONFIG,
):
    start = time.perf_counter()
    exploration = explore_model(config)
    s7 = check_ai_non_interference()
    spec_path = (
        ROOT / "formal" / "FailClosedRemediation.tla"
    )
    cfg_path = (
        ROOT / "formal" / "FailClosedRemediation.cfg"
    )
    tla = check_tla_files(spec_path, cfg_path)
    tlc = _run_tlc_if_available(spec_path, cfg_path)
    elapsed = time.perf_counter() - start

    invariants = exploration["invariants"]
    # S7 is external; inject the AST result onto its entry.
    for item in invariants:
        if item["id"] == "S7":
            item["checked_states"] = s7["checked_file_count"]
            item["violations"] = s7["violation_count"]
            item["passed"] = s7["passed"]
            item["examples"] = s7["violations"][:3]
            item["method"] = s7["method"]

    all_passed = all(
        item["passed"] for item in invariants
    ) and tla["syntax_checks_passed"]
    if tlc.get("available") is True:
        all_passed = all_passed and bool(
            tlc.get("passed")
        )

    result = {
        "schema_version": "1.0",
        "model": "FailClosedRemediation",
        "oracle": (
            "python_exhaustive_bfs"
            + (
                "+tlc"
                if tlc.get("available")
                else ""
            )
        ),
        "config": exploration["config"],
        "exploration": {
            **exploration["exploration"],
            "runtime_seconds": round(elapsed, 6),
        },
        "invariants": invariants,
        "invariant_count": len(invariants),
        "invariants_passed": sum(
            1 for item in invariants if item["passed"]
        ),
        "all_invariants_passed": all_passed,
        "s7_ai_non_interference": s7,
        "tla_specification": tla,
        "tlc": tlc,
    }

    if write:
        write_json(
            Path(out_dir or DEFAULT_ARTIFACT_DIR)
            / "model_checking.json",
            result,
        )

    return result


if __name__ == "__main__":
    summary = run_model_checking()
    exploration = summary["exploration"]
    print(
        "model_checking:",
        "distinct_states=",
        exploration["distinct_states"],
        "transitions=",
        exploration["explored_transitions"],
        "diameter=",
        exploration["diameter"],
        "invariants=",
        f"{summary['invariants_passed']}/{summary['invariant_count']}",
        "tlc=",
        summary["tlc"].get("available"),
    )
