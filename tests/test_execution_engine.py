import importlib.util
from copy import deepcopy
from pathlib import Path


MODULE_PATH = Path("modules/execution_engine.py")

spec = importlib.util.spec_from_file_location(
    "execution_engine",
    MODULE_PATH,
)

engine = importlib.util.module_from_spec(spec)
spec.loader.exec_module(engine)


def approved_ssh_finding():
    return {
        "finding_id": "SSH-002",
        "status": "approved",
        "remediation": {
            "recommendation": "Disable direct SSH root login.",
            "approval_status": "approved",
            "applied": False,
        },
    }


def unknown_finding():
    return {
        "finding_id": "UNKNOWN-001",
        "status": "approved",
        "remediation": {
            "approval_status": "approved",
            "applied": False,
        },
    }


def make_assessment(
    finding,
    environment="lab",
):
    return {
        "asset": {
            "environment": environment,
        },
        "findings": [
            finding,
        ],
    }


def test_lab_apply_executes_supported_action(tmp_path):
    source = Path(
        "tests/fixtures/sshd_config.insecure"
    )

    target = tmp_path / "sshd_config"
    target.write_text(source.read_text())

    assessment = make_assessment(
        approved_ssh_finding(),
        environment="lab",
    )

    result = engine.execute_assessment_plan(
        assessment,
        actor="tester",
        execution_context={
            "SSH-002": {
                "config_path": target,
            }
        },
    )

    assert result["summary"] == {
        "executed": 1,
        "dry_run": 0,
        "blocked": 0,
        "failed": 0,
    }

    assert (
        result["results"][0]["status"]
        == "executed"
    )

    assert "PermitRootLogin no" in target.read_text()


def test_production_dry_run_does_not_modify_target(
    tmp_path,
):
    source = Path(
        "tests/fixtures/sshd_config.insecure"
    )

    target = tmp_path / "sshd_config"
    target.write_text(source.read_text())

    original = target.read_text()

    assessment = make_assessment(
        approved_ssh_finding(),
        environment="production",
    )

    result = engine.execute_assessment_plan(
        assessment,
        actor="tester",
        execution_context={
            "SSH-002": {
                "config_path": target,
            }
        },
    )

    assert result["summary"]["dry_run"] == 1
    assert result["summary"]["executed"] == 0
    assert target.read_text() == original


def test_blocked_finding_is_never_executed():
    assessment = make_assessment(
        unknown_finding(),
        environment="lab",
    )

    result = engine.execute_assessment_plan(
        assessment,
        actor="tester",
    )

    assert result["summary"]["blocked"] == 1
    assert result["summary"]["executed"] == 0

    assert (
        result["results"][0]["status"]
        == "blocked"
    )


def test_missing_execution_context_fails_closed():
    assessment = make_assessment(
        approved_ssh_finding(),
        environment="lab",
    )

    result = engine.execute_assessment_plan(
        assessment,
        actor="tester",
    )

    assert result["summary"]["blocked"] == 1
    assert result["summary"]["executed"] == 0

    assert (
        "config_path"
        in result["results"][0]["reason"]
    )


def test_original_assessment_is_not_mutated(tmp_path):
    source = Path(
        "tests/fixtures/sshd_config.insecure"
    )

    target = tmp_path / "sshd_config"
    target.write_text(source.read_text())

    assessment = make_assessment(
        approved_ssh_finding(),
        environment="lab",
    )

    original = deepcopy(assessment)

    engine.execute_assessment_plan(
        assessment,
        actor="tester",
        execution_context={
            "SSH-002": {
                "config_path": target,
            }
        },
    )

    assert assessment == original


def test_empty_assessment_executes_nothing():
    assessment = {
        "asset": {
            "environment": "lab",
        },
        "findings": [],
    }

    result = engine.execute_assessment_plan(
        assessment,
        actor="tester",
    )

    assert result["summary"] == {
        "executed": 0,
        "dry_run": 0,
        "blocked": 0,
        "failed": 0,
    }

    assert result["results"] == []


def test_execution_result_contains_audit_trail():
    assessment = make_assessment(
        unknown_finding(),
        environment="lab",
    )

    result = engine.execute_assessment_plan(
        assessment,
        actor="tester",
    )

    assert len(result["audit_trail"]) == 1

    audit = result["audit_trail"][0]

    assert audit["actor"] == "tester"
    assert audit["finding_id"] == "UNKNOWN-001"
    assert audit["status"] == "blocked"

    attached = (
        result["assessment"]
        ["assessment"]
        ["execution"]
    )

    assert attached["summary"]["blocked"] == 1
    assert len(attached["audit_trail"]) == 1


def test_engine_preserves_verified_rollback_on_failure(
    tmp_path,
):
    import modules.remediation as remediation_module

    source = Path(
        "tests/fixtures/sshd_config.insecure"
    )

    target = tmp_path / "sshd_config"
    original_content = source.read_text()
    target.write_text(original_content)

    assessment = make_assessment(
        approved_ssh_finding(),
        environment="lab",
    )

    original_verifier = (
        remediation_module
        .verify_ssh_root_login_disabled
    )

    try:
        remediation_module.verify_ssh_root_login_disabled = (
            lambda config_path: False
        )

        result = engine.execute_assessment_plan(
            assessment,
            actor="tester",
            execution_context={
                "SSH-002": {
                    "config_path": target,
                }
            },
        )

    finally:
        remediation_module.verify_ssh_root_login_disabled = (
            original_verifier
        )

    assert result["summary"] == {
        "executed": 0,
        "dry_run": 0,
        "blocked": 0,
        "failed": 1,
    }

    assert result["results"][0]["status"] == "failed"

    # Exact original file must be restored.
    assert target.read_text() == original_content

    executed_finding = (
        result["assessment"]["findings"][0]
    )

    assert (
        executed_finding["remediation"]
        ["rollback_performed"]
        is True
    )

    actions = [
        entry.get("action")
        for entry in executed_finding.get(
            "audit_trail",
            [],
        )
    ]

    assert "verification_failed" in actions
    assert "rollback_started" in actions
    assert "rollback_completed" in actions

    assert result["audit_trail"][0]["status"] == "failed"


def test_engine_generates_execution_evidence():
    assessment = make_assessment(
        unknown_finding(),
        environment="lab",
    )

    result = engine.execute_assessment_plan(
        assessment,
        actor="tester",
        run_id="RUN-ENGINE-001",
        evidence_timestamp=(
            "2026-09-29T10:00:00+00:00"
        ),
    )

    manifest = result["evidence_manifest"]

    assert manifest["run_id"] == "RUN-ENGINE-001"
    assert manifest["actor"] == "tester"
    assert manifest["environment"] == "lab"

    assert manifest["summary"] == {
        "executed": 0,
        "dry_run": 0,
        "blocked": 1,
        "failed": 0,
    }

    assert manifest["evidence"][0][
        "finding_id"
    ] == "UNKNOWN-001"

    assert manifest["evidence"][0][
        "execution_status"
    ] == "blocked"

    attached = (
        result["assessment"]
        ["assessment"]
        ["execution_evidence"]
    )

    assert attached == manifest


def test_engine_evidence_integrity_verifies():
    from modules.execution_evidence import (
        verify_manifest_integrity,
    )

    assessment = make_assessment(
        unknown_finding(),
        environment="lab",
    )

    result = engine.execute_assessment_plan(
        assessment,
        actor="tester",
        run_id="RUN-INTEGRITY-001",
        evidence_timestamp=(
            "2026-09-29T10:00:00+00:00"
        ),
    )

    assert verify_manifest_integrity(
        result["evidence_manifest"]
    )


def test_engine_remains_unsigned_without_signing_key():
    assessment = make_assessment(
        unknown_finding(),
        environment="lab",
    )

    result = engine.execute_assessment_plan(
        assessment,
        actor="tester",
        run_id="RUN-UNSIGNED-001",
        evidence_timestamp=(
            "2026-09-29T10:00:00+00:00"
        ),
    )

    assert (
        "provenance"
        not in result["evidence_manifest"]
    )


def test_engine_can_sign_execution_evidence():
    from modules.evidence_signing import (
        generate_ed25519_keypair,
        verify_signed_manifest,
    )

    private_key, public_key = (
        generate_ed25519_keypair()
    )

    assessment = make_assessment(
        unknown_finding(),
        environment="lab",
    )

    result = engine.execute_assessment_plan(
        assessment,
        actor="tester",
        run_id="RUN-SIGNED-ENGINE-001",
        evidence_timestamp=(
            "2026-09-29T10:00:00+00:00"
        ),
        signing_private_key=private_key,
    )

    manifest = result["evidence_manifest"]

    assert manifest["provenance"][
        "algorithm"
    ] == "ed25519"

    assert verify_signed_manifest(
        manifest,
        public_key,
    )


def test_engine_signed_evidence_is_attached_to_assessment():
    from modules.evidence_signing import (
        generate_ed25519_keypair,
    )

    private_key, _ = generate_ed25519_keypair()

    assessment = make_assessment(
        unknown_finding(),
        environment="lab",
    )

    result = engine.execute_assessment_plan(
        assessment,
        actor="tester",
        run_id="RUN-SIGNED-ATTACHED-001",
        signing_private_key=private_key,
    )

    attached = (
        result["assessment"]
        ["assessment"]
        ["execution_evidence"]
    )

    assert attached == result["evidence_manifest"]
    assert "provenance" in attached


def test_engine_marks_failed_when_atomic_apply_raises(
    tmp_path,
    monkeypatch,
):
    import modules.remediation as remediation_module

    source = Path(
        "tests/fixtures/sshd_config.insecure"
    )

    target = tmp_path / "sshd_config"
    target.write_text(source.read_text())
    original_bytes = target.read_bytes()

    assessment = make_assessment(
        approved_ssh_finding(),
        environment="lab",
    )

    def boom(*args, **kwargs):
        raise OSError(
            "simulated atomic replace failure"
        )

    monkeypatch.setattr(
        remediation_module.os,
        "replace",
        boom,
    )

    result = engine.execute_assessment_plan(
        assessment,
        actor="tester",
        execution_context={
            "SSH-002": {
                "config_path": target,
            }
        },
    )

    assert result["summary"] == {
        "executed": 0,
        "dry_run": 0,
        "blocked": 0,
        "failed": 1,
    }

    assert result["results"][0]["status"] == "failed"
    assert (
        "failed without modifying target"
        in result["results"][0]["reason"]
    )

    # The target must be byte-identical to its pre-apply state.
    assert target.read_bytes() == original_bytes

    finding = result["assessment"]["findings"][0]

    assert finding["status"] == "approved"
    assert finding["remediation"]["applied"] is False

    actions = [
        entry.get("action")
        for entry in finding.get("audit_trail", [])
    ]

    assert "remediation_apply_failed" in actions
    assert "remediation_applied" not in actions

    evidence_item = (
        result["evidence_manifest"]["evidence"][0]
    )

    assert evidence_item["execution_status"] == "failed"
    assert evidence_item["remediation_applied"] is False
    assert evidence_item["rollback_performed"] is False


def test_engine_records_critical_rollback_failure_in_evidence(
    tmp_path,
    monkeypatch,
):
    import modules.remediation as remediation_module

    source = Path(
        "tests/fixtures/sshd_config.insecure"
    )

    target = tmp_path / "sshd_config"
    target.write_text(source.read_text())
    original_bytes = target.read_bytes()

    assessment = make_assessment(
        approved_ssh_finding(),
        environment="lab",
    )

    monkeypatch.setattr(
        remediation_module,
        "verify_ssh_root_login_disabled",
        lambda config_path: False,
    )

    real_atomic_write = (
        remediation_module._atomic_write_bytes
    )
    calls = {"count": 0}

    def failing_second_write(path, data):
        calls["count"] += 1

        if calls["count"] == 2:
            raise OSError(
                "simulated rollback I/O failure"
            )

        return real_atomic_write(path, data)

    monkeypatch.setattr(
        remediation_module,
        "_atomic_write_bytes",
        failing_second_write,
    )

    result = engine.execute_assessment_plan(
        assessment,
        actor="tester",
        execution_context={
            "SSH-002": {
                "config_path": target,
            }
        },
    )

    assert calls["count"] == 2

    assert result["summary"] == {
        "executed": 0,
        "dry_run": 0,
        "blocked": 0,
        "failed": 1,
    }

    assert result["results"][0]["status"] == "failed"
    assert "CRITICAL" in result["results"][0]["reason"]

    # The unrecovered mutation is still visible in the target.
    mutated = target.read_bytes()

    assert mutated != original_bytes
    assert b"PermitRootLogin no" in mutated

    finding = result["assessment"]["findings"][0]

    assert finding["status"] == "approved"

    remed = finding["remediation"]

    assert remed["applied"] is True
    assert remed["rollback_performed"] is True
    assert remed["rollback_verified"] is False
    assert remed["rollback_failed"] is True

    actions = [
        entry.get("action")
        for entry in finding.get("audit_trail", [])
    ]

    assert actions[-3:] == [
        "verification_failed",
        "rollback_started",
        "rollback_failed",
    ]
    assert "rollback_completed" not in actions

    evidence_item = (
        result["evidence_manifest"]["evidence"][0]
    )

    assert evidence_item["execution_status"] == "failed"
    assert evidence_item["remediation_applied"] is True
    assert evidence_item["verification_failed"] is True
    assert evidence_item["rollback_performed"] is True
    assert evidence_item["rollback_verified"] is False
    assert "rollback_failed" in (
        evidence_item["finding_audit_events"]
    )
