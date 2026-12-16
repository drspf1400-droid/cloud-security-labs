---------------------------- MODULE FailClosedRemediation ----------------------------
\* Publication-ready TLA+ specification of the post-hardening remediation
\* lifecycle (Cloud Security Assurance MVP v1.2.0).
\*
\* The specification models the exact control flow of
\* modules/remediation.py::safe_apply_ssh_root_login_remediation:
\*
\*   authorize -> decide policy -> decide plan -> decide execution
\*     -> atomic apply (success | pre-commit failure)
\*     -> post-condition verification (pass | fail/raise)
\*     -> atomic byte-identical rollback (verified | write failure | readback mismatch)
\*
\* A pre-commit write failure leaves the target byte-identical and records
\* remediation_apply_failed. A verification failure/exception triggers an
\* atomic restoration of the exact pre-remediation bytes. If restoration
\* cannot be verified, the lifecycle enters a critical state with
\* applied = TRUE and rollback_failed = TRUE; it never reports success.
\*
\* S1-S6 are state invariants checked by TLC. S7 (AI non-interference) is a
\* static import-graph property of the Python implementation and is checked
\* by experiments/formal_model.py; TLA+ cannot inspect Python imports.
\*
\* The companion Python checker explores the same finite transition relation
\* exhaustively when a TLC binary is unavailable.
-------------------------------------------------------------------------------------

EXTENDS Naturals, FiniteSets

CONSTANTS
    Approvers,
    RequiredApprovals,
    RequiredRoles,
    RoleOf,
    RequireDistinctRoleHolders

VARIABLES
    finding_status,
    approval_status,
    environment,
    impl,
    qmask,
    qroles,
    qphase,
    phase,
    policy,
    plan,
    exec,
    target,
    applied,
    verified,
    rollback_performed,
    rollback_verified,
    rollback_failed,
    finding_after,
    evidence,
    gate,
    assurance

vars == <<
    finding_status, approval_status, environment, impl,
    qmask, qroles, qphase,
    phase, policy, plan, exec,
    target, applied, verified,
    rollback_performed, rollback_verified, rollback_failed,
    finding_after, evidence, gate, assurance
>>

\* ---------------------------------------------------------------------------
\* Quorum predicates
\* ---------------------------------------------------------------------------

QuorumRoleCoverage ==
    \A r \in RequiredRoles :
        \E a \in qmask : r \in RoleOf[a]

QuorumDistinctRoleHolders ==
    \E f \in [RequiredRoles -> qmask] :
        /\ \A r \in RequiredRoles : r \in RoleOf[f[r]]
        /\ \A r1, r2 \in RequiredRoles :
            r1 # r2 => f[r1] # f[r2]

QuorumMet ==
    /\ Cardinality(qmask) >= RequiredApprovals
    /\ QuorumRoleCoverage
    /\ (RequireDistinctRoleHolders => QuorumDistinctRoleHolders)

\* ---------------------------------------------------------------------------
\* Authorization predicates
\* ---------------------------------------------------------------------------

PolicyDecision ==
    IF finding_status = "approved" /\ approval_status = "approved"
    THEN IF environment = "unknown" THEN "blocked"
         ELSE IF environment \in {"staging", "production"} THEN "dry-run"
         ELSE "apply"
    ELSE "blocked"

PlanDecision ==
    IF PolicyDecision = "blocked" THEN "blocked"
    ELSE IF impl = "unsupported" THEN "blocked"
    ELSE PolicyDecision

ExecDecision ==
    IF PlanDecision = "blocked" THEN "blocked"
    ELSE IF PlanDecision = "dry-run" THEN "dry-run"
    ELSE IF qphase # "valid" THEN "blocked"
    ELSE IF impl = "missing_context" THEN "blocked"
    ELSE "apply"

\* ---------------------------------------------------------------------------
\* Initial states: every authorization/environment/implementation combination,
\* with an empty approval set and the quorum collector open.
\* ---------------------------------------------------------------------------

Init ==
    /\ finding_status \in {"open", "approved"}
    /\ approval_status \in {"pending", "approved"}
    /\ environment \in {"lab", "staging", "production", "unknown"}
    /\ impl \in {"supported", "unsupported", "missing_context"}
    /\ qmask = {}
    /\ qroles = {}
    /\ qphase = "collecting"
    /\ phase = "init"
    /\ policy = "none"
    /\ plan = "none"
    /\ exec = "none"
    /\ target = "original"
    /\ applied = FALSE
    /\ verified = FALSE
    /\ rollback_performed = FALSE
    /\ rollback_verified = FALSE
    /\ rollback_failed = FALSE
    /\ finding_after = "unchanged"
    /\ evidence = "none"
    /\ gate = "none"
    /\ assurance = "none"

\* ---------------------------------------------------------------------------
\* Quorum collection
\* ---------------------------------------------------------------------------

SubmitApproval(a) ==
    /\ qphase = "collecting"
    /\ a \in Approvers
    /\ a \notin qmask
    /\ qmask' = qmask \cup {a}
    /\ qroles' = qroles \cup RoleOf[a]
    /\ UNCHANGED <<
        finding_status, approval_status, environment, impl,
        qphase, phase, policy, plan, exec,
        target, applied, verified,
        rollback_performed, rollback_verified, rollback_failed,
        finding_after, evidence, gate, assurance
    >>

CloseQuorum ==
    /\ qphase = "collecting"
    /\ qphase' = IF QuorumMet THEN "valid" ELSE "insufficient"
    /\ UNCHANGED <<
        finding_status, approval_status, environment, impl,
        qmask, qroles, phase, policy, plan, exec,
        target, applied, verified,
        rollback_performed, rollback_verified, rollback_failed,
        finding_after, evidence, gate, assurance
    >>

ExpireQuorum ==
    /\ qphase = "collecting"
    /\ qphase' = "expired"
    /\ UNCHANGED <<
        finding_status, approval_status, environment, impl,
        qmask, qroles, phase, policy, plan, exec,
        target, applied, verified,
        rollback_performed, rollback_verified, rollback_failed,
        finding_after, evidence, gate, assurance
    >>

\* ---------------------------------------------------------------------------
\* Authorization: three explicit decisions so runtime traces map one-to-one.
\* ---------------------------------------------------------------------------

DecidePolicy ==
    /\ phase = "init"
    /\ policy' = PolicyDecision
    /\ phase' = "policy_decided"
    /\ UNCHANGED <<
        finding_status, approval_status, environment, impl,
        qmask, qroles, qphase, plan, exec,
        target, applied, verified,
        rollback_performed, rollback_verified, rollback_failed,
        finding_after, evidence, gate, assurance
    >>

DecidePlan ==
    /\ phase = "policy_decided"
    /\ plan' = PlanDecision
    /\ phase' = "plan_decided"
    /\ UNCHANGED <<
        finding_status, approval_status, environment, impl,
        qmask, qroles, qphase, policy, exec,
        target, applied, verified,
        rollback_performed, rollback_verified, rollback_failed,
        finding_after, evidence, gate, assurance
    >>

DecideExec ==
    /\ phase = "plan_decided"
    /\ exec' = ExecDecision
    /\ phase' =
        IF ExecDecision = "blocked" THEN "blocked"
        ELSE IF ExecDecision = "dry-run" THEN "dry_run"
        ELSE "planned"
    /\ gate' =
        IF ExecDecision = "blocked" THEN "fail"
        ELSE IF ExecDecision = "dry-run" THEN "pass"
        ELSE "none"
    /\ assurance' =
        IF ExecDecision = "blocked" THEN "attention"
        ELSE "none"
    /\ UNCHANGED <<
        finding_status, approval_status, environment, impl,
        qmask, qroles, qphase, policy, plan,
        target, applied, verified,
        rollback_performed, rollback_verified, rollback_failed,
        finding_after, evidence
    >>

\* ---------------------------------------------------------------------------
\* Atomic apply
\* ---------------------------------------------------------------------------

ApplyOk ==
    /\ phase = "planned"
    /\ plan = "apply"
    /\ target' = "modified"
    /\ applied' = TRUE
    /\ phase' = "applied"
    /\ evidence' = "intact"
    /\ gate' = "none"
    /\ assurance' = "none"
    /\ UNCHANGED <<
        finding_status, approval_status, environment, impl,
        qmask, qroles, qphase, policy, plan, exec,
        verified, rollback_performed, rollback_verified,
        rollback_failed, finding_after
    >>

ApplyFail ==
    /\ phase = "planned"
    /\ plan = "apply"
    /\ target' = "original"
    /\ applied' = FALSE
    /\ verified' = FALSE
    /\ rollback_performed' = FALSE
    /\ rollback_verified' = FALSE
    /\ rollback_failed' = FALSE
    /\ phase' = "apply_failed"
    /\ evidence' = "intact"
    /\ gate' = "fail"
    /\ assurance' = "attention"
    /\ UNCHANGED <<
        finding_status, approval_status, environment, impl,
        qmask, qroles, qphase, policy, plan, exec,
        finding_after
    >>

\* ---------------------------------------------------------------------------
\* Post-condition verification
\* ---------------------------------------------------------------------------

VerifyOk ==
    /\ phase = "applied"
    /\ verified' = TRUE
    /\ phase' = "verified"
    /\ finding_after' = "remediated"
    /\ gate' = "pass"
    /\ assurance' = "verified"
    /\ UNCHANGED <<
        finding_status, approval_status, environment, impl,
        qmask, qroles, qphase, policy, plan, exec,
        target, applied, rollback_performed, rollback_verified,
        rollback_failed, evidence
    >>

VerifyFail ==
    /\ phase = "applied"
    /\ verified' = FALSE
    /\ phase' = "rollback_pending"
    /\ gate' = "fail"
    /\ assurance' = "attention"
    /\ UNCHANGED <<
        finding_status, approval_status, environment, impl,
        qmask, qroles, qphase, policy, plan, exec,
        target, applied, rollback_performed, rollback_verified,
        rollback_failed, finding_after, evidence
    >>

\* ---------------------------------------------------------------------------
\* Atomic byte-identical rollback
\* ---------------------------------------------------------------------------

RollbackOk ==
    /\ phase = "rollback_pending"
    /\ target' = "restored"
    /\ applied' = FALSE
    /\ rollback_performed' = TRUE
    /\ rollback_verified' = TRUE
    /\ rollback_failed' = FALSE
    /\ phase' = "rolled_back"
    /\ gate' = "fail"
    /\ assurance' = "attention"
    /\ UNCHANGED <<
        finding_status, approval_status, environment, impl,
        qmask, qroles, qphase, policy, plan, exec,
        verified, finding_after, evidence
    >>

RollbackFail ==
    /\ phase = "rollback_pending"
    /\ target' \in {"modified", "corrupt"}
    /\ applied' = TRUE
    /\ rollback_performed' = TRUE
    /\ rollback_verified' = FALSE
    /\ rollback_failed' = TRUE
    /\ phase' = "critical"
    /\ gate' = "fail"
    /\ assurance' = "attention"
    /\ UNCHANGED <<
        finding_status, approval_status, environment, impl,
        qmask, qroles, qphase, policy, plan, exec,
        verified, finding_after, evidence
    >>

\* ---------------------------------------------------------------------------
\* Tamper detection after evidence generation
\* ---------------------------------------------------------------------------

DetectTamper ==
    /\ phase \in {"applied", "verified"}
    /\ phase' = "tamper_detected"
    /\ evidence' = "tampered_detected"
    /\ gate' = "fail"
    /\ assurance' = "attention"
    /\ UNCHANGED <<
        finding_status, approval_status, environment, impl,
        qmask, qroles, qphase, policy, plan, exec,
        target, applied, verified,
        rollback_performed, rollback_verified, rollback_failed,
        finding_after
    >>

Stutter == UNCHANGED vars

Next ==
    \/ \E a \in Approvers : SubmitApproval(a)
    \/ CloseQuorum
    \/ ExpireQuorum
    \/ DecidePolicy
    \/ DecidePlan
    \/ DecideExec
    \/ ApplyOk
    \/ ApplyFail
    \/ VerifyOk
    \/ VerifyFail
    \/ RollbackOk
    \/ RollbackFail
    \/ DetectTamper
    \/ Stutter

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety invariants
\* ---------------------------------------------------------------------------

\* S1: Blocked and dry-run paths are stutters with respect to the target,
\* the applied/rollback flags, and the finding status.
S1Stutter ==
    (phase \in {"blocked", "dry_run"}) =>
        /\ target = "original"
        /\ applied = FALSE
        /\ rollback_performed = FALSE
        /\ finding_after = finding_status

\* S2: Every mutation is authorized by an approved finding, an approved
\* human approval, a lab environment, a supported implementation, a valid
\* quorum, and apply decisions at both the policy and plan layers.
S2AuthorizedMutation ==
    (target # "original" \/ applied \/ verified) =>
        /\ finding_status = "approved"
        /\ approval_status = "approved"
        /\ environment = "lab"
        /\ impl = "supported"
        /\ qphase = "valid"
        /\ policy = "apply"
        /\ plan = "apply"

\* S3: A verified success has a modified target, applied and verified flags,
\* a remediated finding, and no rollback.
S3VerifiedSuccess ==
    phase = "verified" =>
        /\ target = "modified"
        /\ applied
        /\ verified
        /\ finding_after = "remediated"
        /\ rollback_performed = FALSE
        /\ gate = "pass"
        /\ assurance = "verified"

\* S4: Failure containment. Pre-commit failure leaves the target untouched;
\* verified rollback restores the exact bytes; rollback failure is critical,
\* remains applied, and is never reported as success.
S4FailureContainment ==
    /\ (phase = "apply_failed" =>
            /\ target = "original"
            /\ ~applied
            /\ ~verified
            /\ ~rollback_performed
            /\ finding_after = finding_status)
    /\ (phase = "rolled_back" =>
            /\ target = "restored"
            /\ ~applied
            /\ rollback_performed
            /\ rollback_verified
            /\ ~rollback_failed
            /\ finding_after = finding_status)
    /\ (phase = "critical" =>
            /\ applied
            /\ rollback_performed
            /\ rollback_failed
            /\ ~rollback_verified
            /\ target \in {"modified", "corrupt"}
            /\ finding_after = finding_status)
    /\ (verified => ~rollback_failed)
    /\ (rollback_failed => applied)

\* S5: A valid quorum implies the required approval count, role coverage,
\* and (when required) a matching of roles to distinct approvers.
S5QuorumSoundness ==
    qphase = "valid" => QuorumMet

\* S6: Successful/failed terminal states carry intact evidence; a detected
\* tamper forces a failed gate and attention-required assurance.
S6TamperEvidence ==
    /\ (phase \in {"verified", "rolled_back", "critical", "apply_failed"} =>
            evidence = "intact")
    /\ (evidence = "tampered_detected" =>
            /\ gate = "fail"
            /\ assurance = "attention"
            /\ phase = "tamper_detected")

\* S7: AI non-interference is a static property of the Python import graph.
\* The placeholder is TRUE so TLC can check the other invariants; the real
\* check is performed by experiments/formal_model.py.
S7AiNonInterference == TRUE

=============================================================================
