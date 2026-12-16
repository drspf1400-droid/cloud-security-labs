"""Tests for formal model checking, CTMC models, trace replay, and traceability."""

import json
import math
from pathlib import Path
import shutil
import xml.etree.ElementTree as ET

import pytest

from experiments.common import (
    DEFAULT_SEED,
    read_json,
    write_json,
)
from experiments.ctmc_models import (
    CLOSED_FORM_THRESHOLD,
    VALID_TAGS,
    run_ctmc_models,
)
from experiments.fault_injection import run_fault_injection
from experiments.formal_model import (
    check_ai_non_interference,
    run_model_checking,
)
from experiments.matrices import (
    run_guard_kill_matrix,
    run_outcome_matrix,
)
from experiments.quorum_bench import run_quorum_bench
from experiments.trace_replay import (
    CONTROL_OBJECTIVES,
    build_traceability,
    junit_node_ids,
    run_trace_replay,
)


def _strip_runtime(value):
    if isinstance(value, dict):
        return {
            key: _strip_runtime(item)
            for key, item in value.items()
            if key != "runtime_seconds"
        }
    if isinstance(value, list):
        return [_strip_runtime(item) for item in value]
    return value


def _write_synthetic_junit(path, *, missing=frozenset()):
    referenced = sorted({
        node_id
        for objective in CONTROL_OBJECTIVES
        for node_id in objective["tests"]
        if node_id not in missing
    })
    root = ET.Element("testsuites")
    suite = ET.SubElement(
        root,
        "testsuite",
        name="pytest",
        tests=str(len(referenced)),
    )
    for node_id in referenced:
        file_name, test_name = node_id.split("::", 1)
        classname = (
            file_name.removesuffix(".py")
            .replace("/", ".")
        )
        ET.SubElement(
            suite,
            "testcase",
            classname=classname,
            name=test_name,
        )
    ET.ElementTree(root).write(
        Path(path),
        encoding="utf-8",
        xml_declaration=True,
    )


@pytest.fixture(scope="module")
def paper_pipeline(tmp_path_factory):
    out_dir = tmp_path_factory.mktemp("formal-paper")
    bench = run_quorum_bench(
        out_dir,
        reps=2,
        warmup=1,
        m_values=(2,),
        ledger_sizes=(0,),
    )
    faults = run_fault_injection(
        out_dir,
        trials=3,
        mixed_trials=60,
        seed=DEFAULT_SEED,
    )
    guard = run_guard_kill_matrix(out_dir)
    outcome = run_outcome_matrix(out_dir)
    _write_synthetic_junit(out_dir / "pytest_junit.xml")
    model = run_model_checking(out_dir)
    ctmc = run_ctmc_models(
        out_dir,
        quorum_mc_trials=4000,
        rollback_mc_trials=4000,
    )
    traces = run_trace_replay(out_dir)
    return {
        "dir": out_dir,
        "bench": bench,
        "faults": faults,
        "guard": guard,
        "outcome": outcome,
        "model": model,
        "ctmc": ctmc,
        "traces": traces,
    }


def test_exhaustive_bfs_model_checking_invariants_and_determinism(
    tmp_path,
):
    first = run_model_checking(tmp_path / "first")
    exploration = first["exploration"]

    assert first["model"] == "FailClosedRemediation"
    assert first["oracle"].startswith("python_exhaustive_bfs")
    assert exploration["strategy"] == "breadth_first_exhaustive"
    assert exploration["initial_state_count"] == 48
    assert exploration["generated_states"] == 8916
    assert exploration["distinct_states"] == 4648
    assert exploration["explored_transitions"] == 8868
    assert exploration["distinct_transitions"] == 8868
    assert exploration["diameter"] == 10
    assert len(exploration["labels"]) == 19

    assert first["invariant_count"] == 7
    assert first["invariants_passed"] == 7
    assert first["all_invariants_passed"] is True
    by_id = {
        item["id"]: item
        for item in first["invariants"]
    }
    for index in range(1, 7):
        invariant = by_id[f"S{index}"]
        assert invariant["checked_states"] == 4648
        assert invariant["violations"] == 0
        assert invariant["passed"] is True
    s7 = by_id["S7"]
    assert s7["passed"] is True
    assert s7["violations"] == 0
    assert s7["method"] == "ast_import_graph"

    tla = first["tla_specification"]
    assert tla["syntax_checks_passed"] is True
    assert tla["syntax_checks"]
    assert all(tla["syntax_checks"].values())
    assert len(tla["syntax_checks"]) == 12
    assert len(tla["spec_sha256"]) == 64
    assert len(tla["cfg_sha256"]) == 64
    tlc = first["tlc"]
    if tlc.get("available"):
        assert tlc.get("passed") is True
    else:
        assert tlc.get("passed") is None
        assert "tla2tools" in tlc.get("reason", "")

    artifact = tmp_path / "first" / "model_checking.json"
    assert artifact.exists()
    assert read_json(artifact)["all_invariants_passed"] is True

    second = run_model_checking(
        tmp_path / "second",
        write=False,
    )
    assert _strip_runtime(first) == _strip_runtime(second)


def test_s7_ai_non_interference_ast_check():
    result = check_ai_non_interference()
    assert result["method"] == "ast_import_graph"
    assert result["passed"] is True
    assert result["violation_count"] == 0
    assert result["violations"] == []
    assert result["checked_file_count"] == 13

    guarded = set(result["guarded_modules"])
    for expected in (
        "modules/remediation.py",
        "modules/remediation_policy.py",
        "modules/execution_plan.py",
        "modules/execution_engine.py",
        "modules/security_gate.py",
        "modules/security_gate_policy.py",
        "modules/approval_quorum.py",
        "modules/approver_trust_registry.py",
        "modules/approval_usage_ledger.py",
        "modules/execution_evidence.py",
        "modules/evidence_signing.py",
        "modules/evidence_chain.py",
        "modules/prioritize.py",
    ):
        assert expected in guarded

    for file_name, imports in result["imports_by_file"].items():
        assert file_name in guarded
        assert not any(
            "ai_analysis" in imported
            for imported in imports
        ), file_name

    advisory = set(result["advisory_ai_importers"])
    assert advisory
    assert advisory.isdisjoint(guarded)
    assert "scripts/run_security_assurance_mvp.py" in advisory


def test_ctmc_quorum_closed_form_and_seeded_monte_carlo_validation(
    paper_pipeline,
):
    out_dir = paper_pipeline["dir"]
    quorum = read_json(out_dir / "ctmc_quorum.json")
    assert paper_pipeline["ctmc"]["all_validation_passed"] is True

    assert quorum["model"] == "quorum_phase_type_ctmc"
    assert quorum["state_variables"] == [
        "accepted_approvers_mask",
        "covered_roles_mask",
    ]
    assert quorum["state_count"] == 7
    assert quorum["transient_state_count"] == 4
    assert quorum["generator_check"]["valid"] is True
    assert (
        quorum["generator_check"]["off_diagonal_nonnegative"]
        is True
    )
    assert (
        quorum["generator_check"]["max_abs_row_sum"]
        < 1e-12
    )

    outcomes = quorum["reference_outcomes"]
    total = (
        outcomes["QuorumValid"]
        + outcomes["BlockedInsufficient"]
        + outcomes["BlockedExpired"]
    )
    assert total == pytest.approx(1.0, abs=1e-12)
    assert all(
        0.0 <= outcomes[key] <= 1.0
        for key in (
            "QuorumValid",
            "BlockedInsufficient",
            "BlockedExpired",
        )
    )
    assert outcomes["expected_time_s"] > 0.0

    closed_form = quorum["validation"]["closed_form"]
    assert closed_form["threshold"] == CLOSED_FORM_THRESHOLD
    assert closed_form["passed"] is True
    assert closed_form["max_abs_error"] < CLOSED_FORM_THRESHOLD
    assert len(closed_form["cases"]) == 3
    for case in closed_form["cases"]:
        assert case["absorption_abs_error"] < CLOSED_FORM_THRESHOLD
        assert (
            case["expected_time_abs_error"]
            < CLOSED_FORM_THRESHOLD
        )
        assert case["cdf_max_abs_error"] < CLOSED_FORM_THRESHOLD

    mc = quorum["validation"]["monte_carlo"]
    assert mc["trials"] == 4000
    assert mc["seed"] == DEFAULT_SEED
    assert mc["passed"] is True
    assert mc["max_abs_error"] <= mc["tolerance_abs"]
    assert mc["max_z_score"] <= mc["z_threshold"] == 5.0
    assert sum(
        mc["simulation"]["counts"].values()
    ) == 4000
    for row in mc["rows"]:
        assert row["abs_error"] == pytest.approx(
            abs(
                row["exact_probability"]
                - row["mc_frequency"]
            ),
            abs=1e-15,
        )

    variants = {
        variant["label"]: variant
        for variant in quorum["variants"]
    }
    assert set(variants) == {
        "reference_distinct_roles",
        "distinct_roles_single_holder_layout",
        "role_coverage_only_single_holder_layout",
        "count_only_single_holder_layout",
        "homogeneous_3of5_analytic",
    }
    reference = variants[
        "reference_distinct_roles"
    ]["outcomes"]["QuorumValid"]
    distinct_overlap = variants[
        "distinct_roles_single_holder_layout"
    ]["outcomes"]["QuorumValid"]
    coverage_only = variants[
        "role_coverage_only_single_holder_layout"
    ]["outcomes"]["QuorumValid"]
    count_only = variants[
        "count_only_single_holder_layout"
    ]["outcomes"]["QuorumValid"]
    assert distinct_overlap < coverage_only < reference
    assert count_only == pytest.approx(reference, abs=1e-12)
    homogeneous = variants[
        "homogeneous_3of5_analytic"
    ]["outcomes"]["QuorumValid"]
    assert homogeneous > reference

    sensitivity = quorum["sensitivity"]
    assert len(sensitivity) == 5
    by_scenario = {
        row["scenario"]: row for row in sensitivity
    }
    assert (
        by_scenario["deadline_2x_faster"]["QuorumValid"]
        < by_scenario["baseline"]["QuorumValid"]
        < by_scenario["deadline_2x_slower"][
            "QuorumValid"
        ]
    )
    assert (
        by_scenario["approval_rates_2x_faster"][
            "QuorumValid"
        ]
        > by_scenario["baseline"]["QuorumValid"]
        > by_scenario["approval_rates_2x_slower"][
            "QuorumValid"
        ]
    )


def test_ctmc_rollback_validation_and_stationary_residual(
    paper_pipeline,
):
    out_dir = paper_pipeline["dir"]
    rollback = read_json(
        out_dir / "ctmc_rollback.json"
    )
    register = read_json(out_dir / "ctmc_params.json")

    assert rollback["model"] == "rollback_assurance_ctmc"
    assert len(rollback["states"]) == 6
    assert rollback["generator_check"]["valid"] is True
    assert (
        sum(rollback["initial_distribution"].values())
        == pytest.approx(1.0, abs=1e-12)
    )
    stress = register["rollback_reference"][
        "stress_outcome_probabilities"
    ]
    assert rollback["initial_distribution"]["Verified"] == (
        pytest.approx(stress["remediated"])
    )
    assert rollback["initial_distribution"]["ApplyFailed"] == (
        pytest.approx(stress["apply_failed"])
    )
    assert rollback["initial_distribution"]["RolledBack"] == (
        pytest.approx(stress["rolled_back"])
    )
    assert rollback["initial_distribution"]["Critical"] == (
        pytest.approx(stress["critical"])
    )

    assert len(rollback["distribution_rows"]) == 6
    for row in rollback["distribution_rows"]:
        assert sum(row["probabilities"].values()) == (
            pytest.approx(1.0, abs=1e-10)
        )
        assert all(
            value >= -1e-12
            for value in row["probabilities"].values()
        )
    limiting = rollback["limiting_distribution"]
    assert sum(limiting.values()) == pytest.approx(
        1.0, abs=1e-12
    )
    assert limiting["Critical"] == pytest.approx(0.0, abs=1e-12)
    assert limiting["Verified"] == pytest.approx(
        rollback["limiting_assurance_verified"],
        abs=1e-12,
    )
    recurrent_mass = (
        stress["remediated"] + stress["critical"]
    )
    assert sum(
        limiting[name]
        for name in (
            "Verified",
            "Drifted",
            "TamperDetected",
        )
    ) == pytest.approx(recurrent_mass, abs=1e-12)

    validation = rollback["validation"]
    assert (
        validation["stationary_residual_max_abs"]
        < 1e-12
    )
    assert rollback["stationary_residual_max_abs"] < 1e-12
    mc = validation["monte_carlo"]
    assert mc["trials"] == 4000
    assert mc["seed"] == DEFAULT_SEED
    assert mc["passed"] is True
    assert mc["max_abs_error"] <= mc["tolerance_abs"]
    assert mc["max_z_score"] <= 5.0
    assert validation["all_passed"] is True
    assert rollback["all_validation_passed"] is True

    last = rollback["distribution_rows"][-1][
        "probabilities"
    ]
    assert last["Verified"] == pytest.approx(
        limiting["Verified"], abs=1e-6
    )
    assert last["Critical"] == pytest.approx(
        0.0, abs=1e-9
    )
    assert last["ApplyFailed"] == pytest.approx(
        limiting["ApplyFailed"], abs=1e-9
    )
    assert last["RolledBack"] == pytest.approx(
        limiting["RolledBack"], abs=1e-9
    )

    sensitivity = {
        row["scenario"]: row
        for row in rollback["sensitivity"]
    }
    assert len(sensitivity) == 5
    assert (
        sensitivity["repair_2x_faster"]["limiting_verified"]
        > sensitivity["baseline"]["limiting_verified"]
        > sensitivity["repair_2x_slower"]["limiting_verified"]
    )
    assert (
        sensitivity["repair_2x_faster"]["p_critical_24h"]
        < sensitivity["baseline"]["p_critical_24h"]
        < sensitivity["repair_2x_slower"]["p_critical_24h"]
    )


def test_ctmc_parameter_register_provenance_tags(
    paper_pipeline,
):
    out_dir = paper_pipeline["dir"]
    register = read_json(out_dir / "ctmc_params.json")
    quorum = read_json(out_dir / "ctmc_quorum.json")
    rollback = read_json(out_dir / "ctmc_rollback.json")

    params = register["parameters"]
    assert register["symbol_count"] == len(params) == 25
    assert register["tag_counts"] == {
        "measured": 4,
        "assumed": 11,
        "derived": 10,
    }
    symbols = [item["symbol"] for item in params]
    assert len(set(symbols)) == len(symbols)

    by_symbol = {}
    for item in params:
        assert item["tag"] in VALID_TAGS
        assert item["source"]
        assert item["description"]
        assert item["unit"] in {
            "s",
            "s^-1",
            "dimensionless",
        }
        assert math.isfinite(item["value"])
        assert item["value"] > 0.0
        by_symbol[item["symbol"]] = item

    baseline = paper_pipeline["bench"]["cells"][0]
    assert register["baseline_cell"] == baseline["id"]
    expected_measured = {
        "T_full": baseline["full_ns"]["median"] / 1e9,
        "T_crypto": (
            baseline["crypto_verify_ns"]["median"]
            / 1e9
        ),
        "T_ledger": (
            baseline["ledger_scan_ns"]["median"]
            / 1e9
        ),
        "T_role": (
            baseline["role_matching_ns"]["median"]
            / 1e9
        ),
    }
    for symbol, value in expected_measured.items():
        assert by_symbol[symbol]["tag"] == "measured"
        assert by_symbol[symbol]["value"] == pytest.approx(
            value, rel=1e-12
        )
        assert baseline["id"] in by_symbol[symbol]["source"]

    assert by_symbol["mu_verify"]["value"] == pytest.approx(
        1.0 / by_symbol["T_full"]["value"],
        rel=1e-12,
    )
    for approver in ("a1", "a2", "a3"):
        rate = (
            by_symbol[f"lambda_{approver}"]["value"]
            * by_symbol[f"p_{approver}"]["value"]
        )
        assert by_symbol[f"r_{approver}"]["value"] == (
            pytest.approx(rate, rel=1e-12)
        )

    stress_sum = sum(
        by_symbol[symbol]["value"]
        for symbol in (
            "p_stress_remediated",
            "p_stress_apply_failed",
            "p_stress_rolled_back",
            "p_stress_critical",
        )
    )
    assert stress_sum == pytest.approx(1.0, abs=1e-12)
    for symbols_used in (
        quorum["symbols_used"],
        rollback["symbols_used"],
    ):
        assert symbols_used
        assert set(symbols_used) <= set(by_symbol)


def test_trace_replay_includes_all_observed_traces(
    paper_pipeline,
):
    out_dir = paper_pipeline["dir"]
    replay = read_json(out_dir / "trace_replay.json")
    traceability = read_json(
        out_dir / "traceability.json"
    )
    summary = replay["summary"]

    assert replay["formal_model"] == "FailClosedRemediation"
    assert replay["lts"]["initial_state_count"] == 48
    assert replay["lts"]["reachable_state_count"] == 4648
    assert replay["lts"]["action_label_count"] == 19
    assert replay["lts"]["t13_planned_start_state_count"] == 4

    assert replay["all_passed"] is True
    assert summary["all_included"] is True
    assert summary["all_terminal_states_matched"] is True
    assert (
        summary["included_trace_count"]
        == summary["observed_trace_count"]
    )
    assert summary["inclusion_rate"] == 1.0
    assert (
        summary["terminal_state_matched"]
        == summary["terminal_state_checked"]
    )
    assert (
        summary["trial_weighted_included_count"]
        == summary["trial_weighted_trace_count"]
    )
    assert summary["trial_weighted_inclusion_rate"] == 1.0

    suites = replay["suites"]
    assert suites["T4"]["trace_count"] == 12
    assert suites["T4"]["included_count"] == 12
    assert suites["T5"]["trace_count"] == 24
    assert suites["T5"]["included_count"] == 24
    assert suites["T13"]["trace_count"] >= 8
    assert (
        suites["T13"]["included_count"]
        == suites["T13"]["trace_count"]
    )
    assert suites["T13"]["trial_count"] == 81
    assert (
        suites["T13"]["trial_included_count"]
        == 81
    )

    observed_labels = set(summary["observed_labels"])
    assert len(observed_labels) == 15
    assert observed_labels == {
        "policy_apply",
        "policy_block",
        "policy_dry_run",
        "plan_apply",
        "plan_block",
        "plan_dry_run",
        "exec_apply",
        "exec_block",
        "exec_dry_run",
        "apply_ok",
        "apply_fail",
        "verify_ok",
        "verify_fail",
        "rollback_ok",
        "rollback_fail",
    }
    assert set(summary["formal_labels_not_observed"]) == {
        "submit_approval",
        "close_quorum",
        "expire_quorum",
        "tamper_detected",
    }

    for row in replay["rows"]:
        assert row["replay"]["included"] is True
        assert (
            row["replay"]["terminal_state_match"]
            is True
        )
        assert row["replay"]["witness_start"] is not None
        assert row["replay"]["end_state"] is not None

    by_id = {
        (row["suite"], row["id"]): row
        for row in replay["rows"]
    }
    assert by_id[("T4", "T4-G01")]["labels"] == [
        "policy_apply",
        "plan_apply",
    ]
    assert by_id[("T4", "T4-G02")]["labels"] == []
    assert by_id[("T4", "T4-G01")]["replay"]["included"]
    assert by_id[("T4", "T4-G02")]["replay"]["included"]
    assert by_id[("T4", "T4-G12")]["labels"] == [
        "policy_apply",
        "plan_apply",
        "exec_apply",
        "apply_fail",
    ]

    t13_rows = [
        row for row in replay["rows"] if row["suite"] == "T13"
    ]
    assert sum(
        row["trial_count"] for row in t13_rows
    ) == 81
    assert any(
        "rollback_fail" in row["labels"]
        for row in t13_rows
    )
    assert any(
        "rollback_ok" in row["labels"]
        for row in t13_rows
    )
    assert any(
        row["labels"] == ["apply_fail"]
        for row in t13_rows
    )
    assert all(
        row["replay"]["witness_start"]["phase"]
        == "planned"
        for row in t13_rows
    )

    assert traceability["all_passed"] is True
    assert traceability["summary"]["all_resolved"] is True
    assert traceability["summary"]["missing_node_ids"] == []
    assert traceability["summary"]["objective_count"] == 10
    assert traceability["summary"]["unique_node_ids"] == 69
    assert (
        traceability["summary"]["resolved_unique_node_ids"]
        == 69
    )
    assert traceability["junit"]["testcase_count"] == 69

    assert (out_dir / "trace_replay.json").exists()
    assert (out_dir / "traceability.json").exists()


def test_traceability_node_ids_validate_against_junit_and_reject_missing(
    tmp_path,
):
    complete = tmp_path / "complete.xml"
    _write_synthetic_junit(complete)
    available = junit_node_ids(complete)
    assert len(available) == 69

    complete_report = build_traceability(complete)
    assert complete_report["all_passed"] is True
    assert complete_report["summary"]["all_resolved"] is True
    assert complete_report["summary"]["missing_node_ids"] == []
    assert (
        complete_report["summary"]["referenced_test_entries"]
        == 69
    )

    missing_id = (
        "tests/test_remediation.py::"
        "test_atomic_apply_failure_leaves_target_untouched[fsync]"
    )
    incomplete = tmp_path / "incomplete.xml"
    _write_synthetic_junit(
        incomplete,
        missing={missing_id},
    )
    report = build_traceability(incomplete)
    assert report["all_passed"] is False
    assert report["summary"]["all_resolved"] is False
    assert report["summary"]["missing_node_ids"] == [
        missing_id
    ]
    assert (
        report["summary"]["resolved_unique_node_ids"]
        == 68
    )
    incomplete_objectives = [
        objective
        for objective in report["objectives"]
        if objective["id"] == "CO-2"
    ]
    assert len(incomplete_objectives) == 1
    objective = incomplete_objectives[0]
    assert objective["validated"] is False
    assert objective["missing_tests"] == [missing_id]
    assert objective["resolved_test_count"] == (
        objective["test_count"] - 1
    )

    with pytest.raises(FileNotFoundError):
        build_traceability(tmp_path / "missing.xml")


def test_formal_ctmc_trace_artifacts_are_deterministic(
    tmp_path,
    paper_pipeline,
):
    source_dir = paper_pipeline["dir"]
    model_first = run_model_checking(
        tmp_path / "model_first"
    )
    model_second = run_model_checking(
        tmp_path / "model_second"
    )
    assert _strip_runtime(model_first) == _strip_runtime(
        model_second
    )
    assert (
        (tmp_path / "model_first" / "model_checking.json")
        .exists()
    )
    assert (
        (tmp_path / "model_second" / "model_checking.json")
        .exists()
    )

    dirs = []
    for name in ("ctmc_first", "ctmc_second"):
        target = tmp_path / name
        target.mkdir()
        for artifact in (
            "quorum_bench.json",
            "fault_injection.json",
        ):
            shutil.copyfile(
                source_dir / artifact,
                target / artifact,
            )
        model = run_ctmc_models(
            target,
            quorum_mc_trials=600,
            rollback_mc_trials=600,
        )
        dirs.append(model)
        for artifact in (
            "ctmc_params.json",
            "ctmc_quorum.json",
            "ctmc_rollback.json",
        ):
            assert (target / artifact).exists()
    assert _strip_runtime(dirs[0]) == _strip_runtime(
        dirs[1]
    )
    for artifact in (
        "ctmc_params.json",
        "ctmc_quorum.json",
        "ctmc_rollback.json",
    ):
        assert read_json(
            tmp_path / "ctmc_first" / artifact
        ) and _strip_runtime(
            read_json(
                tmp_path / "ctmc_first" / artifact
            )
        ) == _strip_runtime(
            read_json(
                tmp_path / "ctmc_second" / artifact
            )
        )

    replay_first = run_trace_replay(
        source_dir,
        write=False,
    )
    replay_second = run_trace_replay(
        source_dir,
        write=False,
    )
    assert _strip_runtime(replay_first) == _strip_runtime(
        replay_second
    )
    assert replay_first["all_passed"] is True
