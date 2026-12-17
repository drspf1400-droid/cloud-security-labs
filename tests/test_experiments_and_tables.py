import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET

import pytest

from experiments.common import (
    ROOT,
    binomial_intervals,
    clopper_pearson_interval,
    percentile,
    summarize_samples,
    wilson_interval,
)
from experiments.ctmc_models import run_ctmc_models
from experiments.env_manifest import run as run_env_manifest
from experiments.fault_injection import run_fault_injection
from experiments.formal_model import run_model_checking
from experiments.matrices import (
    run_guard_kill_matrix,
    run_outcome_matrix,
)
from experiments.quorum_bench import run_quorum_bench
from experiments.tamper_matrix import run_tamper_matrix
from experiments.trace_replay import (
    CONTROL_OBJECTIVES,
    run_trace_replay,
)
from scripts.build_paper_tables import (
    build_paper_tables,
    parse_junit_inventory,
)


MINI_JUNIT = """<?xml version="1.0" encoding="utf-8"?>
<testsuites>
  <testsuite name="pytest" tests="3" failures="1" errors="0" skipped="1" time="0.123">
    <testcase classname="tests.test_demo" name="test_pass" time="0.01"/>
    <testcase classname="tests.test_demo" name="test_fail" time="0.02">
      <failure message="simulated failure">trace</failure>
    </testcase>
    <testcase classname="tests.test_matrix" name="test_skip" time="0.00">
      <skipped message="simulated skip"/>
    </testcase>
  </testsuite>
</testsuites>
"""


def test_interval_and_summary_helpers_known_values():
    assert percentile([1, 2, 3, 4], 0.5) == 2.5
    assert percentile([1, 2, 3, 4], 0.95) == pytest.approx(
        3.85
    )

    stats = summarize_samples([10, 20, 30])
    assert stats["reps"] == 3
    assert stats["median"] == 20.0
    assert stats["mean"] == 20.0
    assert stats["p95"] == 29.0
    assert stats["p99"] == 29.8

    # Exact two-sided Clopper-Pearson 95% lower bound
    # for 10/10 is (alpha/2)^(1/n) = 0.025^(1/10).
    lower, upper = clopper_pearson_interval(10, 10)
    assert lower == pytest.approx(
        0.025 ** (1 / 10),
        abs=1e-4,
    )
    assert upper == 1.0

    lower_zero, upper_zero = clopper_pearson_interval(
        0,
        10,
    )
    assert lower_zero == 0.0
    assert upper_zero == pytest.approx(
        1 - 0.025 ** (1 / 10),
        abs=1e-4,
    )

    intervals = binomial_intervals(9, 10)
    assert intervals["successes"] == 9
    assert intervals["trials"] == 10
    assert intervals["rate"] == 0.9
    assert (
        intervals["wilson_95"][0]
        < 0.9
        < intervals["wilson_95"][1]
    )
    assert (
        intervals["clopper_pearson_95"][0]
        < 0.9
        < intervals["clopper_pearson_95"][1]
    )

    # For 500/500 the Wilson lower bound is 1/(1+z^2/n).
    z = 1.959963984540054
    w_lower, w_upper = wilson_interval(500, 500)
    assert w_lower == pytest.approx(
        1.0 / (1.0 + z * z / 500),
        abs=1e-12,
    )
    assert w_upper == 1.0


@pytest.fixture(scope="module")
def paper_artifacts(tmp_path_factory):
    out_dir = tmp_path_factory.mktemp(
        "paper-artifacts"
    )

    guard = run_guard_kill_matrix(out_dir)
    outcome = run_outcome_matrix(out_dir)
    tamper = run_tamper_matrix(out_dir)
    bench = run_quorum_bench(
        out_dir,
        reps=3,
        warmup=1,
        m_values=(1, 2),
        ledger_sizes=(0, 3),
    )
    faults = run_fault_injection(
        out_dir,
        trials=3,
        mixed_trials=6,
        seed=20261216,
    )
    model_checking = run_model_checking(out_dir)
    ctmc = run_ctmc_models(
        out_dir,
        quorum_mc_trials=600,
        rollback_mc_trials=600,
    )

    referenced = sorted({
        node_id
        for objective in CONTROL_OBJECTIVES
        for node_id in objective["tests"]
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
        ET.SubElement(
            suite,
            "testcase",
            classname=file_name.removesuffix(".py")
            .replace("/", "."),
            name=test_name,
        )
    ET.ElementTree(root).write(
        out_dir / "pytest_junit.xml",
        encoding="utf-8",
        xml_declaration=True,
    )
    trace_replay = run_trace_replay(out_dir)
    env = run_env_manifest(
        out_dir,
        timestamp="2026-01-01T00:00:00Z",
    )

    return {
        "dir": out_dir,
        "guard": guard,
        "outcome": outcome,
        "tamper": tamper,
        "bench": bench,
        "faults": faults,
        "model_checking": model_checking,
        "ctmc": ctmc,
        "trace_replay": trace_replay,
        "env": env,
    }


def test_experiment_harnesses_smoke(paper_artifacts):
    guard = paper_artifacts["guard"]
    assert guard["row_count"] == 12
    assert guard["passed_count"] == 12
    assert guard["all_passed"] is True

    outcome = paper_artifacts["outcome"]
    assert outcome["row_count"] == 24
    assert outcome["passed_count"] == 24
    assert outcome["counts"]["executed"] == 1
    assert outcome["counts"]["dry_run"] == 4
    assert outcome["counts"]["blocked"] == 19
    assert (
        outcome["counts"]["mutations_observed"]
        == 1
    )

    tamper = paper_artifacts["tamper"]
    assert tamper["row_count"] == 34
    assert tamper["all_passed"] is True
    assert tamper["controls"] == 4
    assert tamper["expected_undetectable_limitations"] == 1
    truncation = [
        row
        for row in tamper["rows"]
        if row["id"] == "T8-C07"
    ][0]
    assert truncation["expected_detected"] is False
    assert truncation["observed_detected"] is False
    assert "limitation" in truncation

    bench = paper_artifacts["bench"]
    assert bench["cell_count"] == 4
    assert bench["params"]["reps"] == 3
    assert bench["params"]["warmup"] == 1
    for cell in bench["cells"]:
        for metrics_key in (
            "full_ns",
            "crypto_verify_ns",
            "ledger_scan_ns",
            "role_matching_ns",
        ):
            metrics = cell[metrics_key]
            assert metrics["reps"] == 3
            assert metrics["median"] >= 0
            assert metrics["p95"] >= metrics["median"]
            assert metrics["p99"] >= metrics["p95"]

    two_approval_cells = [
        cell
        for cell in bench["cells"]
        if cell["m"] == 2
    ]
    assert all(
        cell["baseline"]["valid"] is True
        for cell in two_approval_cells
    )

    faults = paper_artifacts["faults"]
    assert faults["summary"]["cell_count"] == 8
    assert faults["summary"]["total_trials"] == 27
    assert faults["summary"]["total_successes"] == 27
    assert faults["summary"]["all_passed"] is True
    for cell in faults["cells"]:
        assert cell["all_passed"] is True
        assert cell["success_rate"] == 1.0
        assert cell["wilson_95"][1] == 1.0
        assert cell["clopper_pearson_95"][1] == 1.0

    env = paper_artifacts["env"]
    assert env["generated_at_utc"] == "2026-01-01T00:00:00Z"
    assert env["inputs"]["file_count"] > 0
    assert len(env["inputs"]["inputs_digest_sha256"]) == 64

    for name in (
        "guard_kill_matrix.json",
        "outcome_matrix.json",
        "tamper_matrix.json",
        "quorum_bench.json",
        "fault_injection.json",
        "model_checking.json",
        "ctmc_params.json",
        "ctmc_quorum.json",
        "ctmc_rollback.json",
        "trace_replay.json",
        "traceability.json",
        "env_manifest.json",
    ):
        assert (paper_artifacts["dir"] / name).exists()

    assert (
        paper_artifacts["model_checking"][
            "all_invariants_passed"
        ]
        is True
    )
    assert paper_artifacts["ctmc"][
        "all_validation_passed"
    ] is True
    assert paper_artifacts["trace_replay"][
        "all_passed"
    ] is True


def test_seeded_fault_and_tamper_outputs_are_deterministic(
    tmp_path,
):
    first = run_fault_injection(
        tmp_path,
        write=False,
        trials=2,
        mixed_trials=3,
        seed=7,
    )
    second = run_fault_injection(
        tmp_path,
        write=False,
        trials=2,
        mixed_trials=3,
        seed=7,
    )
    assert first == second

    first_tamper = run_tamper_matrix(
        tmp_path,
        write=False,
    )
    second_tamper = run_tamper_matrix(
        tmp_path,
        write=False,
    )
    assert first_tamper == second_tamper


def test_build_paper_tables_smoke(
    paper_artifacts,
    tmp_path,
):
    junit_path = tmp_path / "mini_junit.xml"
    junit_path.write_text(MINI_JUNIT, encoding="utf-8")

    inventory = parse_junit_inventory(junit_path)
    assert inventory["totals"]["tests"] == 3
    assert inventory["totals"]["passed"] == 1
    assert inventory["totals"]["failed"] == 1
    assert inventory["totals"]["skipped"] == 1
    assert inventory["totals"]["file_count"] == 2

    output_dir = tmp_path / "latex"
    manifest = build_paper_tables(
        artifacts_dir=paper_artifacts["dir"],
        evaluation_summary=(
            ROOT
            / "evaluation"
            / "results"
            / "summary.json"
        ),
        junit_xml=junit_path,
        output_dir=output_dir,
    )

    assert manifest["table_count"] == 15
    assert manifest["macro_count"] > 100

    numbers_tex = (
        output_dir / "numbers.tex"
    ).read_text(encoding="utf-8")
    frozen_path = output_dir / "numbers_frozen.tex"
    env_path = output_dir / "numbers_env.tex"
    frozen_tex = frozen_path.read_text(encoding="utf-8")
    env_tex = env_path.read_text(encoding="utf-8")
    frozen_sha = (
        output_dir / "numbers_frozen.sha256"
    ).read_text(encoding="utf-8").split()[0]
    all_numbers_tex = numbers_tex + frozen_tex + env_tex
    tables_manifest = json.loads(
        (
            output_dir / "tables_manifest.json"
        ).read_text(encoding="utf-8")
    )

    assert "\\input{numbers_frozen.tex}" in numbers_tex
    assert "\\input{numbers_env.tex}" in numbers_tex
    assert hashlib.sha256(
        frozen_path.read_bytes()
    ).hexdigest() == frozen_sha
    assert tables_manifest["frozen_sha256"] == frozen_sha
    assert tables_manifest["macro_counts"]["frozen"] == len(
        tables_manifest["frozen_macros"]
    )
    assert tables_manifest["macro_counts"]["environment"] == len(
        tables_manifest["environment_macros"]
    )
    assert "\\newcommand{\\EnvGitCommitShort}" in env_tex
    assert "\\newcommand{\\EnvOsRelease}" in env_tex
    assert "\\newcommand{\\EnvGitCommitShort}" not in frozen_tex
    assert "MedianUs" not in frozen_tex
    assert "\\newcommand{\\NumFormalDistinctStates}{4648}" in frozen_tex
    assert "\\newcommand{\\NumFormalDistinctStates}" not in env_tex
    tables_tex = (
        output_dir / "tables_empirical.tex"
    ).read_text(encoding="utf-8")

    assert tables_manifest["table_count"] == 15
    summary_hash = tables_manifest["sources"][
        "evaluation/results/summary.json"
    ]["sha256"]
    assert len(summary_hash) == 64
    assert int(summary_hash, 16) >= 0

    for expected_macro in (
        r"\newcommand{\NumTestCollected}{3}",
        r"\newcommand{\NumTestPassed}{1}",
        r"\newcommand{\NumTestFailed}{1}",
        r"\newcommand{\NumTestSkipped}{1}",
        r"\newcommand{\NumGuardKillRows}{12}",
        r"\newcommand{\NumGuardKillPassed}{12}",
        r"\newcommand{\NumOutcomeRows}{24}",
        r"\newcommand{\NumOutcomePassed}{24}",
        r"\newcommand{\NumOutcomeExecuted}{1}",
        r"\newcommand{\NumOutcomeDryRun}{4}",
        r"\newcommand{\NumOutcomeBlocked}{19}",
        r"\newcommand{\NumTamperRows}{34}",
        r"\newcommand{\NumTamperPassed}{34}",
        r"\newcommand{\NumFaultTrials}{27}",
        r"\newcommand{\NumFaultSuccesses}{27}",
        r"\newcommand{\NumFaultOverallRate}{100.00\%}",
        r"\newcommand{\NumQuorumCells}{4}",
        r"\newcommand{\NumQuorumReps}{3}",
        r"\newcommand{\NumTraceObjectives}{10}",
        r"\newcommand{\NumTraceReferencedTests}{69}",
        r"\newcommand{\NumTraceUniqueNodeIds}{69}",
        r"\newcommand{\NumTraceResolvedUniqueNodeIds}{69}",
        r"\newcommand{\NumCtmcSymbols}{25}",
        r"\newcommand{\NumCtmcMeasured}{4}",
        r"\newcommand{\NumCtmcAssumed}{11}",
        r"\newcommand{\NumCtmcDerived}{10}",
        r"\newcommand{\NumQuorumCtmcStates}{7}",
        r"\newcommand{\NumQuorumCtmcTransientStates}{4}",
        r"\newcommand{\NumQuorumCtmcMcTrials}{600}",
        r"\newcommand{\NumQuorumCtmcMcMaxZ}{",
        r"\newcommand{\NumQuorumCtmcValidProb}{",
        r"\newcommand{\NumQuorumCtmcClosedFormMaxError}{",
        r"\newcommand{\NumQuorumCtmcVariants}{5}",
        r"\newcommand{\NumQuorumCtmcSensitivityScenarios}{5}",
        r"\newcommand{\NumRollbackCtmcStates}{6}",
        r"\newcommand{\NumRollbackCtmcMcTrials}{600}",
        r"\newcommand{\NumRollbackCtmcMcMaxZ}{",
        r"\newcommand{\NumRollbackCtmcLimitingVerified}{",
        r"\newcommand{\NumRollbackCtmcStationaryResidual}{",
        r"\newcommand{\NumRollbackCtmcSensitivityScenarios}{5}",
        r"\newcommand{\NumFormalInitialStates}{48}",
        r"\newcommand{\NumFormalGeneratedStates}{8916}",
        r"\newcommand{\NumFormalDistinctStates}{4648}",
        r"\newcommand{\NumFormalTransitions}{8868}",
        r"\newcommand{\NumFormalDistinctTransitions}{8868}",
        r"\newcommand{\NumFormalDiameter}{10}",
        r"\newcommand{\NumFormalActionLabels}{19}",
        r"\newcommand{\NumFormalInvariants}{7}",
        r"\newcommand{\NumFormalInvariantsPassed}{7}",
        r"\newcommand{\NumFormalAiGuardedFiles}{13}",
        r"\newcommand{\NumFormalTlaChecks}{12}",
        r"\newcommand{\NumFormalTlaChecksPassed}{12}",
        r"\newcommand{\NumTraceReplayObservedTraces}{46}",
        r"\newcommand{\NumTraceReplayIncludedTraces}{46}",
        r"\newcommand{\NumTraceReplayTerminalChecked}{46}",
        r"\newcommand{\NumTraceReplayTerminalMatched}{46}",
        r"\newcommand{\NumTraceReplayTrials}{63}",
        r"\newcommand{\NumTraceReplayTrialsIncluded}{63}",
        r"\newcommand{\NumTraceReplayObservedLabels}{15}",
        r"\newcommand{\NumTraceReplayGuardTraces}{12}",
        r"\newcommand{\NumTraceReplayOutcomeTraces}{24}",
        r"\newcommand{\NumTraceReplayFaultSignatures}{10}",
        r"\newcommand{\NumTraceReplayFaultStartStates}{4}",
    ):
        assert expected_macro in all_numbers_tex

    for expected_label in (
        r"\label{tab:t1-env-manifest}",
        r"\label{tab:t2-pytest-inventory}",
        r"\label{tab:t3-control-traceability}",
        r"\label{tab:t4-guard-kill-matrix}",
        r"\label{tab:t5-outcome-matrix}",
        r"\label{tab:t6-detection-eval}",
        r"\label{tab:t7-guardrails}",
        r"\label{tab:t8-tamper-matrix}",
        r"\label{tab:t9-quorum-benchmark}",
        r"\label{tab:t10-ctmc-parameters}",
        r"\label{tab:t11-quorum-ctmc}",
        r"\label{tab:t12-rollback-ctmc}",
        r"\label{tab:t13-fault-injection}",
        r"\label{tab:t14-ctmc-validation-sensitivity}",
        r"\label{tab:t15-formal-verification}",
    ):
        assert expected_label in tables_tex

    assert "T8-C07" in tables_tex
    assert "T8-C08" in tables_tex
    assert "G-EXEC-FLAG" in tables_tex
    assert "lab & approved & supported" in tables_tex
    assert "100.00\\%" in tables_tex
    assert "CO-10" in tables_tex
    assert "\\texttt{T\\_full}" in tables_tex
    assert "reference\\_distinct\\_roles" in tables_tex
    assert "homogeneous\\_3of5\\_analytic" in tables_tex
    assert "Panel A: solver validation" in tables_tex
    assert "Panel B: quorum sensitivity" in tables_tex
    assert "Panel C: rollback/assurance sensitivity" in tables_tex
    assert "python\\_exhaustive\\_bfs" in tables_tex
    assert "S7 AiNonInterference" in tables_tex


def test_build_paper_tables_reports_missing_inputs(
    tmp_path,
):
    with pytest.raises(FileNotFoundError):
        build_paper_tables(
            artifacts_dir=tmp_path / "missing",
            junit_xml=tmp_path / "missing.xml",
            output_dir=tmp_path / "out",
        )
