"""Run all paper experiment harnesses and write an artifact manifest."""

import argparse
import os
from pathlib import Path

from experiments.common import (
    DEFAULT_ARTIFACT_DIR,
    DEFAULT_SEED,
    sha256_file,
    write_json,
)
from experiments.ctmc_models import (
    DEFAULT_QUORUM_MC_TRIALS,
    DEFAULT_ROLLBACK_MC_TRIALS,
    run_ctmc_models,
)
from experiments.env_manifest import run as run_env_manifest
from experiments.fault_injection import (
    DEFAULT_MIXED_TRIALS,
    DEFAULT_TRIALS_PER_CELL,
    run_fault_injection,
)
from experiments.formal_model import run_model_checking
from experiments.matrices import (
    run_guard_kill_matrix,
    run_outcome_matrix,
)
from experiments.quorum_bench import (
    DEFAULT_LEDGER_SIZES,
    DEFAULT_M_VALUES,
    DEFAULT_REPS,
    DEFAULT_WARMUP,
    run_quorum_bench,
)
from experiments.tamper_matrix import (
    run_tamper_matrix,
)
from experiments.trace_replay import run_trace_replay


FAST_REPS = 100
FAST_WARMUP = 3
FAST_FAULT_TRIALS = 100
FAST_MIXED_TRIALS = 400
FAST_QUORUM_MC_TRIALS = 5_000
FAST_ROLLBACK_MC_TRIALS = 5_000


def fast_mode_enabled():
    """Return True when SECASSURANCE_FAST requests a smoke run."""
    return os.environ.get(
        "SECASSURANCE_FAST",
        "",
    ).strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def run_all(
    out_dir=None,
    *,
    reps=DEFAULT_REPS,
    warmup=DEFAULT_WARMUP,
    fault_trials=DEFAULT_TRIALS_PER_CELL,
    mixed_trials=DEFAULT_MIXED_TRIALS,
    seed=DEFAULT_SEED,
    m_values=DEFAULT_M_VALUES,
    ledger_sizes=DEFAULT_LEDGER_SIZES,
    quorum_mc_trials=DEFAULT_QUORUM_MC_TRIALS,
    rollback_mc_trials=DEFAULT_ROLLBACK_MC_TRIALS,
):
    out_dir = Path(
        out_dir or DEFAULT_ARTIFACT_DIR
    )
    out_dir.mkdir(parents=True, exist_ok=True)

    guard = run_guard_kill_matrix(
        out_dir
    )
    outcome = run_outcome_matrix(
        out_dir
    )
    tamper = run_tamper_matrix(out_dir)
    bench = run_quorum_bench(
        out_dir,
        reps=reps,
        warmup=warmup,
        m_values=tuple(m_values),
        ledger_sizes=tuple(ledger_sizes),
    )
    faults = run_fault_injection(
        out_dir,
        trials=fault_trials,
        mixed_trials=mixed_trials,
        seed=seed,
    )
    model_checking = run_model_checking(out_dir)
    ctmc = run_ctmc_models(
        out_dir,
        seed=seed,
        quorum_mc_trials=quorum_mc_trials,
        rollback_mc_trials=rollback_mc_trials,
    )
    traces = run_trace_replay(out_dir)
    env = run_env_manifest(out_dir)

    artifact_names = [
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
    ]

    manifest = {
        "schema_version": "1.0",
        "generator": "experiments.run_all",
        "params": {
            "reps": reps,
            "warmup": warmup,
            "fault_trials": fault_trials,
            "mixed_trials": mixed_trials,
            "seed": seed,
            "m_values": list(m_values),
            "ledger_sizes": list(
                ledger_sizes
            ),
            "quorum_mc_trials": quorum_mc_trials,
            "rollback_mc_trials": rollback_mc_trials,
        },
        "inputs_digest_sha256": env[
            "inputs"
        ]["inputs_digest_sha256"],
        "artifacts": {
            name: {
                "sha256": sha256_file(
                    out_dir / name
                ),
                "bytes": (
                    out_dir / name
                ).stat().st_size,
            }
            for name in artifact_names
        },
        "artifact_count": len(
            artifact_names
        ),
    }

    write_json(
        out_dir / "artifact_manifest.json",
        manifest,
    )

    return {
        "guard_kill": guard,
        "outcome": outcome,
        "tamper": tamper,
        "quorum_bench": bench,
        "fault_injection": faults,
        "model_checking": model_checking,
        "ctmc": ctmc,
        "trace_replay": traces,
        "env_manifest": env,
        "artifact_manifest": manifest,
        "out_dir": str(out_dir),
    }


def validate_results(result):
    """Raise when a safety or reproducibility check fails."""
    failures = []

    def require(condition, message):
        if not condition:
            failures.append(message)

    guard = result["guard_kill"]
    require(
        guard["passed_count"] == guard["row_count"],
        "guard-kill "
        f"{guard['passed_count']}/{guard['row_count']}",
    )

    outcome = result["outcome"]
    require(
        outcome["passed_count"] == outcome["row_count"],
        "outcome-matrix "
        f"{outcome['passed_count']}/{outcome['row_count']}",
    )

    tamper = result["tamper"]
    require(
        tamper["passed_count"] == tamper["row_count"],
        "tamper-matrix "
        f"{tamper['passed_count']}/{tamper['row_count']}",
    )

    faults = result["fault_injection"]["summary"]
    require(
        faults["total_successes"] == faults["total_trials"],
        "fault-injection "
        f"{faults['total_successes']}/{faults['total_trials']}",
    )

    model = result["model_checking"]
    require(
        model["invariants_passed"] == model["invariant_count"],
        "formal invariants "
        f"{model['invariants_passed']}/{model['invariant_count']}",
    )

    ctmc = result["ctmc"]
    require(
        bool(ctmc["all_validation_passed"]),
        "CTMC validation failed",
    )

    trace = result["trace_replay"]
    replay_summary = trace["replay"]["summary"]
    require(
        replay_summary["all_passed"],
        "trace replay "
        f"{replay_summary['included_trace_count']}/"
        f"{replay_summary['observed_trace_count']} included, "
        f"{replay_summary['terminal_state_matched']}/"
        f"{replay_summary['terminal_state_checked']} terminal",
    )

    traceability = trace["traceability"]
    require(
        traceability["all_passed"],
        "traceability "
        f"{traceability['summary']['resolved_unique_node_ids']}/"
        f"{traceability['summary']['unique_node_ids']} resolved",
    )

    if failures:
        raise RuntimeError(
            "paper experiment validation failed: "
            + "; ".join(failures)
        )


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Run all reproducible paper experiment "
            "harnesses."
        )
    )
    parser.add_argument(
        "--out-dir",
        default=str(DEFAULT_ARTIFACT_DIR),
    )
    parser.add_argument(
        "--reps",
        type=int,
        default=None,
        help=(
            "Quorum benchmark repetitions per cell "
            f"(default: {DEFAULT_REPS}; "
            f"SECASSURANCE_FAST=1 uses {FAST_REPS})."
        ),
    )
    parser.add_argument(
        "--warmup",
        type=int,
        default=None,
        help=(
            "Warmup iterations per quorum cell "
            f"(default: {DEFAULT_WARMUP}; "
            f"SECASSURANCE_FAST=1 uses {FAST_WARMUP})."
        ),
    )
    parser.add_argument(
        "--fault-trials",
        type=int,
        default=None,
        help=(
            "Fault-injection trials per deterministic cell "
            f"(default: {DEFAULT_TRIALS_PER_CELL}; "
            f"SECASSURANCE_FAST=1 uses {FAST_FAULT_TRIALS})."
        ),
    )
    parser.add_argument(
        "--mixed-trials",
        type=int,
        default=None,
        help=(
            "Trials for the seeded mixed fault series "
            f"(default: {DEFAULT_MIXED_TRIALS}; "
            f"SECASSURANCE_FAST=1 uses {FAST_MIXED_TRIALS})."
        ),
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
    )
    parser.add_argument(
        "--quorum-mc-trials",
        type=int,
        default=None,
        help=(
            "Quorum Monte Carlo trials "
            f"(default: {DEFAULT_QUORUM_MC_TRIALS}; "
            f"SECASSURANCE_FAST=1 uses "
            f"{FAST_QUORUM_MC_TRIALS})."
        ),
    )
    parser.add_argument(
        "--rollback-mc-trials",
        type=int,
        default=None,
        help=(
            "Rollback Monte Carlo trials "
            f"(default: {DEFAULT_ROLLBACK_MC_TRIALS}; "
            f"SECASSURANCE_FAST=1 uses "
            f"{FAST_ROLLBACK_MC_TRIALS})."
        ),
    )
    return parser.parse_args()


def main():
    args = parse_args()
    fast = fast_mode_enabled()

    reps = (
        args.reps
        if args.reps is not None
        else (FAST_REPS if fast else DEFAULT_REPS)
    )
    warmup = (
        args.warmup
        if args.warmup is not None
        else (FAST_WARMUP if fast else DEFAULT_WARMUP)
    )
    fault_trials = (
        args.fault_trials
        if args.fault_trials is not None
        else (
            FAST_FAULT_TRIALS
            if fast
            else DEFAULT_TRIALS_PER_CELL
        )
    )
    mixed_trials = (
        args.mixed_trials
        if args.mixed_trials is not None
        else (
            FAST_MIXED_TRIALS
            if fast
            else DEFAULT_MIXED_TRIALS
        )
    )
    quorum_mc_trials = (
        args.quorum_mc_trials
        if args.quorum_mc_trials is not None
        else (
            FAST_QUORUM_MC_TRIALS
            if fast
            else DEFAULT_QUORUM_MC_TRIALS
        )
    )
    rollback_mc_trials = (
        args.rollback_mc_trials
        if args.rollback_mc_trials is not None
        else (
            FAST_ROLLBACK_MC_TRIALS
            if fast
            else DEFAULT_ROLLBACK_MC_TRIALS
        )
    )

    print(
        "fast_mode: "
        + (
            "enabled (SECASSURANCE_FAST)"
            if fast
            else "disabled (full paper settings)"
        )
    )

    result = run_all(
        args.out_dir,
        reps=reps,
        warmup=warmup,
        fault_trials=fault_trials,
        mixed_trials=mixed_trials,
        seed=args.seed,
        quorum_mc_trials=quorum_mc_trials,
        rollback_mc_trials=rollback_mc_trials,
    )
    validate_results(result)

    print(
        "guard_kill: "
        f"{result['guard_kill']['passed_count']}"
        f"/{result['guard_kill']['row_count']}"
    )
    print(
        "outcome: "
        f"{result['outcome']['passed_count']}"
        f"/{result['outcome']['row_count']} "
        f"rows; mutations="
        f"{result['outcome']['counts']['mutations_observed']}"
    )
    print(
        "tamper: "
        f"{result['tamper']['passed_count']}"
        f"/{result['tamper']['row_count']}"
    )
    print(
        "quorum_bench: "
        f"{result['quorum_bench']['cell_count']} cells "
        f"x {result['quorum_bench']['params']['reps']} reps"
    )
    print(
        "fault_injection: "
        f"{result['fault_injection']['summary']['total_successes']}"
        f"/{result['fault_injection']['summary']['total_trials']}"
    )
    print(
        "model_checking: "
        f"{result['model_checking']['exploration']['distinct_states']} "
        "states; invariants "
        f"{result['model_checking']['invariants_passed']}"
        f"/{result['model_checking']['invariant_count']}"
    )
    print(
        "ctmc_validation: "
        f"{result['ctmc']['all_validation_passed']}"
    )
    print(
        "trace_replay: "
        f"{result['trace_replay']['replay']['summary']['included_trace_count']}"
        f"/{result['trace_replay']['replay']['summary']['observed_trace_count']} "
        "traces; traceability "
        f"{result['trace_replay']['traceability']['summary']['resolved_unique_node_ids']}"
        f"/{result['trace_replay']['traceability']['summary']['unique_node_ids']}"
    )
    print(
        f"artifacts: {result['out_dir']}"
    )


if __name__ == "__main__":
    main()
