"""T10-T12/T14: parameterized CTMC models for quorum and rollback assurance.

Pure-Python continuous-time Markov chain solver:
- dense uniformization with a Poisson-series tail bound;
- Gaussian elimination for absorption probabilities and stationary laws;
- exact hypoexponential validation for homogeneous k-of-n quorum;
- seeded Monte Carlo validation for the phase-type quorum chain and the
  rollback/assurance fault model.

All model parameters are written to artifacts/paper/ctmc_params.json and
strictly tagged as one of: measured, assumed, derived.
"""

from __future__ import annotations

from copy import deepcopy
import hashlib
import math
from pathlib import Path
import random
import time

from experiments.common import (
    DEFAULT_ARTIFACT_DIR,
    DEFAULT_SEED,
    binomial_intervals,
    read_json,
    write_json,
)
from experiments.formal_model import (
    CompiledConfig,
    ModelConfig,
    REFERENCE_CONFIG,
)


DEFAULT_QUORUM_MC_TRIALS = 50_000
DEFAULT_ROLLBACK_MC_TRIALS = 50_000
CLOSED_FORM_THRESHOLD = 1e-9
MC_Z_THRESHOLD = 5.0
VALID_TAGS = {"measured", "assumed", "derived"}


# ---------------------------------------------------------------------------
# Linear algebra and CTMC solvers
# ---------------------------------------------------------------------------


def solve_linear_system(matrix, rhs, *, tolerance=1e-15):
    """Solve A x = b by Gaussian elimination with partial pivoting."""
    n = len(matrix)
    if n == 0:
        return []
    if len(rhs) != n or any(len(row) != n for row in matrix):
        raise ValueError("dimension mismatch in linear system")

    augmented = [
        [float(value) for value in matrix[i]]
        + [float(rhs[i])]
        for i in range(n)
    ]

    for column in range(n):
        pivot_row = max(
            range(column, n),
            key=lambda row: abs(augmented[row][column]),
        )
        pivot = augmented[pivot_row][column]
        if abs(pivot) <= tolerance:
            raise ValueError("singular linear system")
        if pivot_row != column:
            augmented[column], augmented[pivot_row] = (
                augmented[pivot_row],
                augmented[column],
            )

        pivot = augmented[column][column]
        for row in range(column + 1, n):
            factor = augmented[row][column] / pivot
            if factor == 0.0:
                continue
            augmented[row][column] = 0.0
            for k in range(column + 1, n + 1):
                augmented[row][k] -= (
                    factor * augmented[column][k]
                )

    solution = [0.0] * n
    for row in range(n - 1, -1, -1):
        total = augmented[row][n] - math.fsum(
            augmented[row][k] * solution[k]
            for k in range(row + 1, n)
        )
        solution[row] = total / augmented[row][row]

    return solution


def _vector_matrix(vector, matrix):
    n = len(vector)
    result = [0.0] * n
    for i, value in enumerate(vector):
        if value == 0.0:
            continue
        row = matrix[i]
        for j in range(n):
            if row[j] != 0.0:
                result[j] += value * row[j]
    return result


def _uniformized_matrix(generator):
    n = len(generator)
    nu = max(
        (max(0.0, -generator[i][i]) for i in range(n)),
        default=0.0,
    )
    if nu <= 0.0:
        return nu, None
    transition = [
        [
            (1.0 if i == j else 0.0)
            + generator[i][j] / nu
            for j in range(n)
        ]
        for i in range(n)
    ]
    # Remove tiny negative round-off caused by subtracting diagonal terms.
    for row in transition:
        for j, value in enumerate(row):
            if value < 0.0 and value > -1e-14:
                row[j] = 0.0
    return nu, transition


def uniformize(generator, initial, time_s, *, tolerance=1e-16):
    """Return p(t) = p(0) exp(Q t) by uniformization."""
    if time_s < 0.0:
        raise ValueError("time must be non-negative")

    n = len(generator)
    if len(initial) != n:
        raise ValueError("initial distribution dimension mismatch")

    if time_s == 0.0:
        return [float(value) for value in initial]

    nu, transition = _uniformized_matrix(generator)
    if nu == 0.0:
        return [float(value) for value in initial]

    lam = nu * time_s
    weight = math.exp(-lam)
    current = [float(value) for value in initial]
    result = [weight * value for value in current]

    max_iterations = 100_000
    k = 0
    while k < max_iterations:
        k += 1
        current = _vector_matrix(current, transition)
        weight *= lam / k
        for j in range(n):
            result[j] += weight * current[j]
        if k > lam and weight < tolerance:
            break

    total = math.fsum(result)
    if total <= 0.0:
        raise ArithmeticError("uniformization produced zero mass")
    # Renormalization removes accumulated Poisson-tail round-off and is
    # far below the 1e-9 validation threshold.
    return [value / total for value in result]


def _transient_matrix(generator, transient_indices):
    return [
        [generator[i][j] for j in transient_indices]
        for i in transient_indices
    ]


def absorption_probabilities(
    generator,
    transient_indices,
    absorbing_indices,
    start_index,
):
    """Return {absorbing index: probability} from start_index."""
    q_tt = _transient_matrix(generator, transient_indices)
    start_position = transient_indices.index(start_index)
    result = {}
    for absorbing in absorbing_indices:
        rhs = [-generator[i][absorbing] for i in transient_indices]
        solution = solve_linear_system(q_tt, rhs)
        result[absorbing] = max(
            0.0,
            min(1.0, solution[start_position]),
        )
    return result


def expected_absorption_time(
    generator,
    transient_indices,
    start_index,
):
    q_tt = _transient_matrix(generator, transient_indices)
    rhs = [-1.0] * len(transient_indices)
    solution = solve_linear_system(q_tt, rhs)
    return solution[transient_indices.index(start_index)]


def stationary_distribution(generator):
    """Stationary law of an irreducible generator (row convention)."""
    n = len(generator)
    if n == 0:
        return []
    if n == 1:
        return [1.0]

    # Solve Q^T pi = 0 with sum(pi) = 1; replace the last equation.
    matrix = [
        [generator[j][i] for j in range(n)]
        for i in range(n)
    ]
    rhs = [0.0] * n
    matrix[-1] = [1.0] * n
    rhs[-1] = 1.0
    solution = solve_linear_system(matrix, rhs)
    total = math.fsum(solution)
    return [max(0.0, value / total) for value in solution]


def _check_generator(generator, *, tolerance=1e-12):
    row_sums = [math.fsum(row) for row in generator]
    off_diagonal_nonnegative = all(
        value >= -tolerance
        for i, row in enumerate(generator)
        for j, value in enumerate(row)
        if i != j
    )
    return {
        "max_abs_row_sum": max(
            (abs(value) for value in row_sums),
            default=0.0,
        ),
        "off_diagonal_nonnegative": off_diagonal_nonnegative,
        "valid": (
            off_diagonal_nonnegative
            and all(
                abs(value) <= tolerance
                for value in row_sums
            )
        ),
    }


# ---------------------------------------------------------------------------
# Parameter register (T10)
# ---------------------------------------------------------------------------


def _find_cell(bench, *, m, ledger_size):
    for cell in bench["cells"]:
        if (
            cell["m"] == m
            and cell["ledger_size"] == ledger_size
        ):
            return cell
    return None


def _stress_outcome_probabilities(faults):
    cells = faults.get("cells", [])
    mixed = next(
        (
            cell
            for cell in cells
            if cell.get("mode")
            == "seeded_mixed_fault_series"
        ),
        None,
    )
    if mixed is None:
        raise ValueError(
            "fault_injection artifact lacks mixed-series cell"
        )
    counts = mixed.get("observed_outcome_counts", {})
    total = sum(counts.values())
    if total <= 0:
        raise ValueError(
            "mixed-series outcome counts are empty"
        )
    mapping = {
        "remediated": "apply_success_verified",
        "atomic_apply_fsync_failure": None,
    }
    # Outcome classes emitted by experiments/fault_injection.py.
    classes = {
        "remediated": "remediated",
        "apply_failed_no_mutation": "apply_failed",
        "verified_rollback": "rolled_back",
        "critical_rollback_failure": "critical",
    }
    probabilities = {
        label: 0.0
        for label in classes.values()
    }
    for key, value in counts.items():
        if key not in classes:
            raise ValueError(
                f"unexpected mixed-series outcome: {key}"
            )
        probabilities[classes[key]] = value / total
    if abs(math.fsum(probabilities.values()) - 1.0) > 1e-12:
        raise ValueError("stress outcome probabilities do not sum to 1")
    return probabilities, counts


def build_parameter_register(bench, faults):
    """Collect every CTMC symbol with strict provenance tags."""
    baseline = _find_cell(bench, m=2, ledger_size=0)
    if baseline is None:
        baseline = bench["cells"][0]

    def measured_latency_s(metric):
        return float(baseline[metric]["median"]) / 1e9

    t_full = measured_latency_s("full_ns")
    t_crypto = measured_latency_s("crypto_verify_ns")
    t_ledger = measured_latency_s("ledger_scan_ns")
    t_role = measured_latency_s("role_matching_ns")

    if t_full <= 0.0:
        raise ValueError("baseline full latency must be positive")

    stress, stress_counts = _stress_outcome_probabilities(faults)

    # Assumed human approval response rates (mean 4, 6, and 5 minutes
    # respectively), per-approver acceptance probabilities, freshness /
    # execution-request deadline, and early quorum close/abort rate.
    lambda_values = {
        "a1": 1.0 / 240.0,
        "a2": 1.0 / 360.0,
        "a3": 1.0 / 300.0,
    }
    p_values = {
        "a1": 0.95,
        "a2": 0.92,
        "a3": 0.90,
    }
    delta = 1.0 / 600.0
    gamma_close = 1.0 / 900.0

    drift_rate = 1.0 / (7.0 * 24.0 * 3600.0)
    detection_rate = 1.0 / 3600.0
    repair_rate = 1.0 / (24.0 * 3600.0)

    parameters = []

    def add(
        symbol,
        value,
        unit,
        tag,
        source,
        description,
    ):
        if tag not in VALID_TAGS:
            raise ValueError(f"invalid provenance tag: {tag}")
        parameters.append({
            "symbol": symbol,
            "value": float(value),
            "unit": unit,
            "tag": tag,
            "source": source,
            "description": description,
        })

    baseline_source = (
        "artifacts/paper/quorum_bench.json:"
        f"{baseline['id']}"
    )

    add(
        "T_full",
        t_full,
        "s",
        "measured",
        baseline_source + ".full_ns.median",
        "Median full quorum verification latency at m=2, L=0.",
    )
    add(
        "T_crypto",
        t_crypto,
        "s",
        "measured",
        baseline_source + ".crypto_verify_ns.median",
        "Median per-approval Ed25519/registry verification latency.",
    )
    add(
        "T_ledger",
        t_ledger,
        "s",
        "measured",
        baseline_source + ".ledger_scan_ns.median",
        "Median approval-ledger validation and replay-scan latency.",
    )
    add(
        "T_role",
        t_role,
        "s",
        "measured",
        baseline_source + ".role_matching_ns.median",
        "Median bipartite role-holder matching latency.",
    )
    add(
        "mu_verify",
        1.0 / t_full,
        "s^-1",
        "derived",
        "1 / T_full",
        "Machine quorum-verification service rate.",
    )
    add(
        "verify_deadline_fraction",
        t_full * delta,
        "dimensionless",
        "derived",
        "T_full * delta",
        "Fraction of the freshness window consumed by one verification.",
    )

    for approver in ("a1", "a2", "a3"):
        add(
            f"lambda_{approver}",
            lambda_values[approver],
            "s^-1",
            "assumed",
            "human-response assumption",
            f"Human approval submission rate for approver {approver}.",
        )
        add(
            f"p_{approver}",
            p_values[approver],
            "dimensionless",
            "assumed",
            "approval-validity assumption",
            f"Probability an approval from {approver} is valid and in scope.",
        )
        add(
            f"r_{approver}",
            lambda_values[approver] * p_values[approver],
            "s^-1",
            "derived",
            f"lambda_{approver} * p_{approver}",
            f"Effective accepted-approval arrival rate for {approver}.",
        )

    r_bar = math.fsum(
        lambda_values[a] * p_values[a]
        for a in lambda_values
    ) / len(lambda_values)
    add(
        "r_bar",
        r_bar,
        "s^-1",
        "derived",
        "mean(r_a1, r_a2, r_a3)",
        "Homogeneous effective rate used in closed-form validation.",
    )
    add(
        "delta",
        delta,
        "s^-1",
        "assumed",
        "freshness-window assumption",
        "Execution-arrival / freshness-deadline rate (mean 600 s).",
    )
    add(
        "gamma_close",
        gamma_close,
        "s^-1",
        "assumed",
        "quorum-collector assumption",
        "Early close/abort rate without a valid quorum (mean 900 s).",
    )

    stress_source = (
        "artifacts/paper/fault_injection.json:"
        "T13-seeded_mixed_fault_series.observed_outcome_counts"
    )
    for key, description in (
        ("remediated", "Verified remediation branch."),
        ("apply_failed", "Pre-commit apply-failure branch."),
        ("rolled_back", "Verification-failure verified-rollback branch."),
        ("critical", "Rollback-failure critical branch."),
    ):
        add(
            f"p_stress_{key}",
            stress[key],
            "dimensionless",
            "derived",
            stress_source,
            "Reference stress-profile branch probability: " + description,
        )

    add(
        "drift_rate",
        drift_rate,
        "s^-1",
        "assumed",
        "drift assumption",
        "Configuration drift rate from verified state (mean 7 days).",
    )
    add(
        "detection_rate",
        detection_rate,
        "s^-1",
        "assumed",
        "detection assumption",
        "Detection rate after drift (mean 1 hour).",
    )
    add(
        "repair_rate",
        repair_rate,
        "s^-1",
        "assumed",
        "human-repair assumption",
        "Human repair/re-verification rate from critical/detected states (mean 24 hours).",
    )

    register = {
        "schema_version": "1.0",
        "model": "ctmc_parameter_register",
        "selection_rule": (
            "measured values are taken from the baseline m=2, L=0 "
            "quorum_bench cell (fallback: first cell); stress-profile "
            "branches are derived from the T13 mixed series; remaining "
            "human, freshness, drift, detection, and repair rates are "
            "explicitly assumed."
        ),
        "baseline_cell": baseline["id"],
        "fault_mix_outcome_counts": stress_counts,
        "parameters": parameters,
        "symbol_count": len(parameters),
        "tag_counts": {
            tag: sum(
                1
                for item in parameters
                if item["tag"] == tag
            )
            for tag in ("measured", "assumed", "derived")
        },
        "quorum_reference": {
            "approvers": list(REFERENCE_CONFIG.approvers),
            "required_approvals": REFERENCE_CONFIG.required_approvals,
            "required_roles": list(
                REFERENCE_CONFIG.required_roles
            ),
            "require_distinct_role_holders": (
                REFERENCE_CONFIG.require_distinct_role_holders
            ),
            "lambda": lambda_values,
            "p": p_values,
            "effective_rates": {
                a: lambda_values[a] * p_values[a]
                for a in lambda_values
            },
            "delta": delta,
            "gamma_close": gamma_close,
        },
        "rollback_reference": {
            "stress_outcome_probabilities": stress,
            "drift_rate": drift_rate,
            "detection_rate": detection_rate,
            "repair_rate": repair_rate,
        },
    }
    return register


# ---------------------------------------------------------------------------
# Quorum phase-type CTMC (T11)
# ---------------------------------------------------------------------------


def _build_quorum_chain(
    config,
    rates,
    delta,
    gamma_close,
):
    compiled = CompiledConfig(config)
    if len(rates) != len(config.approvers):
        raise ValueError("rates must match approvers")

    n = len(config.approvers)
    transient_masks = []
    seen = set()
    queue = [0]

    while queue:
        mask = queue.pop(0)
        if mask in seen:
            continue
        if compiled.quorum_met(mask):
            continue
        seen.add(mask)
        transient_masks.append(mask)
        for index in range(n):
            if (mask >> index) & 1:
                continue
            next_mask = mask | (1 << index)
            if (
                next_mask not in seen
                and not compiled.quorum_met(next_mask)
            ):
                queue.append(next_mask)

    transient_masks.sort()
    state_names = (
        [f"mask_{mask:0{n}b}" for mask in transient_masks]
        + ["QuorumValid", "BlockedInsufficient", "BlockedExpired"]
    )
    index_of = {
        mask: idx
        for idx, mask in enumerate(transient_masks)
    }
    valid_idx = len(transient_masks)
    insufficient_idx = valid_idx + 1
    expired_idx = valid_idx + 2
    total_states = len(state_names)

    generator = [
        [0.0] * total_states
        for _ in range(total_states)
    ]

    state_meta = []

    for mask in transient_masks:
        i = index_of[mask]
        roles_mask = compiled.roles_for_mask(mask)
        state_meta.append({
            "index": i,
            "accepted_approvers_mask": mask,
            "covered_roles_mask": roles_mask,
            "quorum_met": False,
            "name": state_names[i],
        })
        for approver_index in range(n):
            if (mask >> approver_index) & 1:
                continue
            rate = float(rates[approver_index])
            if rate <= 0.0:
                continue
            next_mask = mask | (1 << approver_index)
            if compiled.quorum_met(next_mask):
                target = valid_idx
            else:
                target = index_of[next_mask]
            generator[i][target] += rate
            generator[i][i] -= rate

        if delta > 0.0:
            generator[i][expired_idx] += delta
            generator[i][i] -= delta
        if gamma_close > 0.0:
            generator[i][insufficient_idx] += gamma_close
            generator[i][i] -= gamma_close

    for idx, name in zip(
        (valid_idx, insufficient_idx, expired_idx),
        ("QuorumValid", "BlockedInsufficient", "BlockedExpired"),
    ):
        state_meta.append({
            "index": idx,
            "accepted_approvers_mask": None,
            "covered_roles_mask": None,
            "quorum_met": idx == valid_idx,
            "name": name,
        })

    return {
        "compiled": compiled,
        "transient_masks": transient_masks,
        "state_names": state_names,
        "state_meta": state_meta,
        "transient_indices": list(range(len(transient_masks))),
        "absorbing_indices": [
            valid_idx,
            insufficient_idx,
            expired_idx,
        ],
        "valid_index": valid_idx,
        "insufficient_index": insufficient_idx,
        "expired_index": expired_idx,
        "start_index": index_of[0],
        "generator": generator,
    }


def _quorum_outcomes(chain):
    raw = absorption_probabilities(
        chain["generator"],
        chain["transient_indices"],
        chain["absorbing_indices"],
        chain["start_index"],
    )
    valid = raw[chain["valid_index"]]
    insufficient = raw[chain["insufficient_index"]]
    expired = raw[chain["expired_index"]]
    total = valid + insufficient + expired
    if total > 0.0:
        valid, insufficient, expired = (
            valid / total,
            insufficient / total,
            expired / total,
        )
    expected_time = expected_absorption_time(
        chain["generator"],
        chain["transient_indices"],
        chain["start_index"],
    )
    return {
        "QuorumValid": valid,
        "BlockedInsufficient": insufficient,
        "BlockedExpired": expired,
        "expected_time_s": expected_time,
    }


def _quorum_distribution_at(chain, time_s):
    initial = [0.0] * len(chain["state_names"])
    initial[chain["start_index"]] = 1.0
    vector = uniformize(
        chain["generator"],
        initial,
        time_s,
    )
    return {
        chain["state_names"][i]: vector[i]
        for i in range(len(vector))
        if vector[i] != 0.0
    }


def _hypoexponential_cdf(time_s, rates):
    """Closed-form CDF of a sum of independent exponentials."""
    if time_s <= 0.0:
        return 0.0
    if len(rates) == 1:
        return 1.0 - math.exp(-rates[0] * time_s)

    coefficients = []
    for i, rate_i in enumerate(rates):
        numerator = 1.0
        denominator = 1.0
        for j, rate_j in enumerate(rates):
            if i == j:
                continue
            numerator *= rate_j
            denominator *= rate_j - rate_i
        coefficients.append(numerator / denominator)

    survival = math.fsum(
        coefficient * math.exp(-rate * time_s)
        for coefficient, rate in zip(coefficients, rates)
    )
    return max(0.0, min(1.0, 1.0 - survival))


def _make_no_role_config(n, required_approvals):
    return ModelConfig(
        approvers=tuple(f"h{i}" for i in range(n)),
        approver_roles=tuple(() for _ in range(n)),
        required_roles=(),
        required_approvals=int(required_approvals),
        require_distinct_role_holders=False,
    )


def _validate_quorum_closed_form(register, cases=None):
    params = {
        item["symbol"]: item["value"]
        for item in register["parameters"]
    }
    r_bar = params["r_bar"]
    delta = params["delta"]

    if cases is None:
        cases = [
            {"n": 3, "k": 2},
            {"n": 4, "k": 2},
            {"n": 5, "k": 3},
        ]

    results = []
    max_cdf_error = 0.0
    max_absorption_error = 0.0
    max_time_error = 0.0

    for case in cases:
        n = int(case["n"])
        k = int(case["k"])
        rate = float(case.get("rate", r_bar))
        case_delta = float(case.get("delta", delta))
        config = _make_no_role_config(n, k)
        rates = [rate] * n
        # Absorption probability with an exponential freshness deadline.
        chain_with_deadline = _build_quorum_chain(
            config,
            rates,
            case_delta,
            0.0,
        )
        exact = _quorum_outcomes(chain_with_deadline)
        # Time-to-quorum law: pure k-of-n race without a competing
        # deadline, so the absorption time is a hypoexponential sum.
        chain_pure = _build_quorum_chain(
            config,
            rates,
            0.0,
            0.0,
        )
        pure_outcomes = _quorum_outcomes(chain_pure)
        hypo_rates = [
            (n - index) * rate
            for index in range(k)
        ]
        analytic_absorption = math.prod(
            r / (r + case_delta)
            for r in hypo_rates
        )
        analytic_absorption_error = abs(
            exact["QuorumValid"] - analytic_absorption
        )
        analytic_time = math.fsum(
            1.0 / r for r in hypo_rates
        )
        time_error = abs(
            pure_outcomes["expected_time_s"] - analytic_time
        )

        times = [
            0.0,
            0.25 / rate,
            0.5 / rate,
            1.0 / rate,
            2.0 / rate,
            4.0 / rate,
        ]
        cdf_rows = []
        for time_s in times:
            initial = [0.0] * len(chain_pure["state_names"])
            initial[chain_pure["start_index"]] = 1.0
            distribution = uniformize(
                chain_pure["generator"],
                initial,
                time_s,
            )
            ctmc_cdf = distribution[chain_pure["valid_index"]]
            closed_cdf = _hypoexponential_cdf(
                time_s,
                hypo_rates,
            )
            error = abs(ctmc_cdf - closed_cdf)
            max_cdf_error = max(max_cdf_error, error)
            cdf_rows.append({
                "time_s": time_s,
                "ctmc_cdf": ctmc_cdf,
                "closed_form_cdf": closed_cdf,
                "abs_error": error,
            })

        max_absorption_error = max(
            max_absorption_error,
            analytic_absorption_error,
        )
        max_time_error = max(max_time_error, time_error)
        results.append({
            "n": n,
            "k": k,
            "rate_s_inv": rate,
            "delta_s_inv": case_delta,
            "transient_state_count": len(
                chain_with_deadline["transient_masks"]
            ),
            "hypoexponential_rates_s_inv": hypo_rates,
            "ctmc_absorption_probability": exact[
                "QuorumValid"
            ],
            "closed_form_absorption_probability": (
                analytic_absorption
            ),
            "absorption_abs_error": analytic_absorption_error,
            "ctmc_expected_time_s": pure_outcomes[
                "expected_time_s"
            ],
            "closed_form_expected_time_s": analytic_time,
            "expected_time_abs_error": time_error,
            "cdf_checks": cdf_rows,
            "cdf_max_abs_error": max(
                row["abs_error"] for row in cdf_rows
            ),
        })
        max_cdf_error = max(
            max_cdf_error,
            max(row["abs_error"] for row in cdf_rows),
        )

    return {
        "method": (
            "homogeneous k-of-n without role constraints; "
            "uniformization vs closed-form hypoexponential CDF, "
            "absorption probability product, and mean time"
        ),
        "threshold": CLOSED_FORM_THRESHOLD,
        "cases": results,
        "max_abs_error_cdf": max_cdf_error,
        "max_abs_error_absorption": max_absorption_error,
        "max_abs_error_expected_time": max_time_error,
        "max_abs_error": max(
            max_cdf_error,
            max_absorption_error,
            max_time_error,
        ),
        "passed": (
            max(
                max_cdf_error,
                max_absorption_error,
                max_time_error,
            )
            < CLOSED_FORM_THRESHOLD
        ),
    }


def _rng_for(seed, key):
    digest = hashlib.sha256(
        f"{seed}:{key}".encode("utf-8")
    ).digest()
    return random.Random(int.from_bytes(digest[:8], "big"))


def _monte_carlo_quorum_chain(
    config,
    rates,
    delta,
    gamma_close,
    *,
    trials,
    seed,
):
    compiled = CompiledConfig(config)
    n = len(config.approvers)
    rng = _rng_for(seed, "ctmc-quorum-reference")
    counts = {
        "QuorumValid": 0,
        "BlockedInsufficient": 0,
        "BlockedExpired": 0,
    }
    event_counts = {"approval": 0, "expired": 0, "insufficient": 0}

    for _ in range(trials):
        mask = 0
        while True:
            candidates = []
            for index in range(n):
                if not ((mask >> index) & 1):
                    rate = float(rates[index])
                    if rate > 0.0:
                        candidates.append((
                            rng.expovariate(rate),
                            "approval",
                            index,
                        ))
            if delta > 0.0:
                candidates.append((
                    rng.expovariate(delta),
                    "expired",
                    None,
                ))
            if gamma_close > 0.0:
                candidates.append((
                    rng.expovariate(gamma_close),
                    "insufficient",
                    None,
                ))
            if not candidates:
                counts["BlockedInsufficient"] += 1
                break
            _, event, index = min(candidates)
            event_counts[event] += 1
            if event == "expired":
                counts["BlockedExpired"] += 1
                break
            if event == "insufficient":
                counts["BlockedInsufficient"] += 1
                break
            mask |= 1 << index
            if compiled.quorum_met(mask):
                counts["QuorumValid"] += 1
                break

    frequencies = {
        key: value / trials
        for key, value in counts.items()
    }
    return {
        "trials": trials,
        "seed": seed,
        "counts": counts,
        "frequencies": frequencies,
        "event_counts": event_counts,
        "confidence_intervals_95": {
            key: binomial_intervals(value, trials)["wilson_95"]
            for key, value in counts.items()
        },
    }


def _quorum_monte_carlo_validation(
    chain,
    config,
    rates,
    delta,
    gamma_close,
    *,
    trials,
    seed,
):
    exact = _quorum_outcomes(chain)
    simulation = _monte_carlo_quorum_chain(
        config,
        rates,
        delta,
        gamma_close,
        trials=trials,
        seed=seed,
    )
    rows = []
    max_abs_error = 0.0
    max_se = 0.0
    max_z = 0.0
    for outcome in (
        "QuorumValid",
        "BlockedInsufficient",
        "BlockedExpired",
    ):
        p_exact = exact[outcome]
        p_mc = simulation["frequencies"][outcome]
        abs_error = abs(p_exact - p_mc)
        se = math.sqrt(
            max(p_exact * (1.0 - p_exact), 1e-12)
            / trials
        )
        z_score = abs_error / se
        max_abs_error = max(max_abs_error, abs_error)
        max_se = max(max_se, se)
        max_z = max(max_z, z_score)
        rows.append({
            "outcome": outcome,
            "exact_probability": p_exact,
            "mc_frequency": p_mc,
            "abs_error": abs_error,
            "standard_error": se,
            "z_score": z_score,
        })

    tolerance_abs = max(0.01, 5.0 * max_se)
    return {
        "method": (
            "seeded first-event Monte Carlo over the same "
            "phase-type generator"
        ),
        "trials": trials,
        "seed": seed,
        "rows": rows,
        "max_abs_error": max_abs_error,
        "max_standard_error": max_se,
        "tolerance_abs": tolerance_abs,
        "max_z_score": max_z,
        "z_threshold": MC_Z_THRESHOLD,
        "passed": (
            max_abs_error <= tolerance_abs
            and max_z <= MC_Z_THRESHOLD
        ),
        "simulation": simulation,
    }


def _quorum_variant(
    label,
    rules,
    config,
    rates,
    delta,
    gamma_close,
):
    chain = _build_quorum_chain(
        config,
        rates,
        delta,
        gamma_close,
    )
    outcomes = _quorum_outcomes(chain)
    distribution = _quorum_distribution_at(chain, 3600.0)
    return {
        "label": label,
        "rules": rules,
        "approver_roles": {
            approver: list(roles)
            for approver, roles in zip(
                config.approvers,
                config.approver_roles,
            )
        },
        "approver_count": len(config.approvers),
        "required_approvals": (
            config.required_approvals
        ),
        "required_roles": list(
            config.required_roles
        ),
        "require_distinct_role_holders": bool(
            config.require_distinct_role_holders
        ),
        "transient_state_count": len(chain["transient_masks"]),
        "total_state_count": len(chain["state_names"]),
        "outcomes": {
            "QuorumValid": outcomes["QuorumValid"],
            "BlockedInsufficient": outcomes[
                "BlockedInsufficient"
            ],
            "BlockedExpired": outcomes["BlockedExpired"],
            "expected_time_s": outcomes[
                "expected_time_s"
            ],
        },
        "distribution_at_3600s": distribution,
    }


def _quorum_sensitivity(
    base_config,
    base_rates,
    delta,
    gamma_close,
):
    rows = []

    def add(label, changed_symbol, config, rates, d, g):
        chain = _build_quorum_chain(
            config,
            rates,
            d,
            g,
        )
        outcomes = _quorum_outcomes(chain)
        rows.append({
            "scenario": label,
            "changed_symbol": changed_symbol,
            "delta_s_inv": d,
            "gamma_close_s_inv": g,
            "rates_s_inv": list(rates),
            "QuorumValid": outcomes["QuorumValid"],
            "BlockedInsufficient": outcomes[
                "BlockedInsufficient"
            ],
            "BlockedExpired": outcomes["BlockedExpired"],
            "expected_time_s": outcomes["expected_time_s"],
        })

    add(
        "baseline",
        "none",
        base_config,
        base_rates,
        delta,
        gamma_close,
    )
    add(
        "deadline_2x_faster",
        "delta x 2",
        base_config,
        base_rates,
        delta * 2.0,
        gamma_close,
    )
    add(
        "deadline_2x_slower",
        "delta x 0.5",
        base_config,
        base_rates,
        delta * 0.5,
        gamma_close,
    )
    add(
        "approval_rates_2x_faster",
        "lambda_j x 2",
        base_config,
        [rate * 2.0 for rate in base_rates],
        delta,
        gamma_close,
    )
    add(
        "approval_rates_2x_slower",
        "lambda_j x 0.5",
        base_config,
        [rate * 0.5 for rate in base_rates],
        delta,
        gamma_close,
    )
    return rows


def build_quorum_model(
    register,
    *,
    mc_trials=DEFAULT_QUORUM_MC_TRIALS,
    seed=DEFAULT_SEED,
):
    quorum = register["quorum_reference"]
    params = {
        item["symbol"]: item["value"]
        for item in register["parameters"]
    }
    rates = [
        quorum["effective_rates"][a]
        for a in REFERENCE_CONFIG.approvers
    ]
    delta = quorum["delta"]
    gamma_close = quorum["gamma_close"]

    reference_chain = _build_quorum_chain(
        REFERENCE_CONFIG,
        rates,
        delta,
        gamma_close,
    )
    generator_check = _check_generator(
        reference_chain["generator"]
    )
    closed_form = _validate_quorum_closed_form(register)
    mc = _quorum_monte_carlo_validation(
        reference_chain,
        REFERENCE_CONFIG,
        rates,
        delta,
        gamma_close,
        trials=mc_trials,
        seed=seed,
    )

    # Single-holder overlap layout: a1 alone holds both required roles,
    # a2 holds only security-admin, and a3 holds neither. This separates
    # count-only, role-coverage-only, and distinct-holder semantics.
    overlap_roles = (
        ("security-admin", "platform-owner"),
        ("security-admin",),
        (),
    )
    distinct_overlap_config = ModelConfig(
        approvers=REFERENCE_CONFIG.approvers,
        approver_roles=overlap_roles,
        required_roles=REFERENCE_CONFIG.required_roles,
        required_approvals=(
            REFERENCE_CONFIG.required_approvals
        ),
        require_distinct_role_holders=True,
    )
    coverage_overlap_config = ModelConfig(
        approvers=REFERENCE_CONFIG.approvers,
        approver_roles=overlap_roles,
        required_roles=REFERENCE_CONFIG.required_roles,
        required_approvals=(
            REFERENCE_CONFIG.required_approvals
        ),
        require_distinct_role_holders=False,
    )
    count_overlap_config = ModelConfig(
        approvers=REFERENCE_CONFIG.approvers,
        approver_roles=overlap_roles,
        required_roles=(),
        required_approvals=(
            REFERENCE_CONFIG.required_approvals
        ),
        require_distinct_role_holders=False,
    )
    variants = [
        _quorum_variant(
            "reference_distinct_roles",
            "k=2, role coverage, distinct role holders",
            REFERENCE_CONFIG,
            rates,
            delta,
            gamma_close,
        ),
        _quorum_variant(
            "distinct_roles_single_holder_layout",
            "k=2, same k/roles, roles overlapped on a1",
            distinct_overlap_config,
            rates,
            delta,
            gamma_close,
        ),
        _quorum_variant(
            "role_coverage_only_single_holder_layout",
            "k=2, role coverage without distinct holders",
            coverage_overlap_config,
            rates,
            delta,
            gamma_close,
        ),
        _quorum_variant(
            "count_only_single_holder_layout",
            "k=2, no role coverage requirement",
            count_overlap_config,
            rates,
            delta,
            gamma_close,
        ),
    ]

    # Homogeneous analytical reference variant for the results table.
    homo_config = _make_no_role_config(5, 3)
    homo_rates = [params["r_bar"]] * 5
    homo_chain = _build_quorum_chain(
        homo_config,
        homo_rates,
        delta,
        0.0,
    )
    homo_outcomes = _quorum_outcomes(homo_chain)
    variants.append({
        "label": "homogeneous_3of5_analytic",
        "rules": "k=3 of n=5, homogeneous rate r_bar, no early close",
        "approver_count": 5,
        "required_approvals": 3,
        "required_roles": [],
        "require_distinct_role_holders": False,
        "transient_state_count": len(
            homo_chain["transient_masks"]
        ),
        "total_state_count": len(
            homo_chain["state_names"]
        ),
        "outcomes": {
            "QuorumValid": homo_outcomes[
                "QuorumValid"
            ],
            "BlockedInsufficient": homo_outcomes[
                "BlockedInsufficient"
            ],
            "BlockedExpired": homo_outcomes[
                "BlockedExpired"
            ],
            "expected_time_s": homo_outcomes[
                "expected_time_s"
            ],
        },
        "distribution_at_3600s": (
            _quorum_distribution_at(homo_chain, 3600.0)
        ),
    })

    reference_outcomes = _quorum_outcomes(
        reference_chain
    )
    return {
        "schema_version": "1.0",
        "model": "quorum_phase_type_ctmc",
        "state_variables": [
            "accepted_approvers_mask",
            "covered_roles_mask",
        ],
        "description": (
            "Transient states record the accepted approver mask and "
            "covered role mask. Each missing approver j is accepted "
            "at rate lambda_j * p_j; deadline expiry at rate delta "
            "enters BlockedExpired, early quorum close at rate "
            "gamma_close enters BlockedInsufficient, and satisfying "
            "the count/role/distinct-holder predicate enters "
            "QuorumValid."
        ),
        "symbols_used": [
            "lambda_a1",
            "lambda_a2",
            "lambda_a3",
            "p_a1",
            "p_a2",
            "p_a3",
            "r_a1",
            "r_a2",
            "r_a3",
            "r_bar",
            "delta",
            "gamma_close",
        ],
        "reference_config": {
            "approvers": list(REFERENCE_CONFIG.approvers),
            "approver_roles": {
                approver: list(roles)
                for approver, roles in zip(
                    REFERENCE_CONFIG.approvers,
                    REFERENCE_CONFIG.approver_roles,
                )
            },
            "required_roles": list(
                REFERENCE_CONFIG.required_roles
            ),
            "required_approvals": int(
                REFERENCE_CONFIG.required_approvals
            ),
            "require_distinct_role_holders": True,
            "rates_s_inv": {
                approver: rate
                for approver, rate in zip(
                    REFERENCE_CONFIG.approvers,
                    rates,
                )
            },
            "delta_s_inv": delta,
            "gamma_close_s_inv": gamma_close,
        },
        "transient_states": [
            {
                **meta,
                "accepted_approvers": [
                    REFERENCE_CONFIG.approvers[i]
                    for i in range(
                        len(REFERENCE_CONFIG.approvers)
                    )
                    if (
                        meta["accepted_approvers_mask"]
                        >> i
                    )
                    & 1
                ],
            }
            for meta in reference_chain["state_meta"]
            if meta["accepted_approvers_mask"] is not None
        ],
        "state_count": len(reference_chain["state_names"]),
        "transient_state_count": len(
            reference_chain["transient_masks"]
        ),
        "absorbing_outcomes": [
            "QuorumValid",
            "BlockedInsufficient",
            "BlockedExpired",
        ],
        "reference_outcomes": reference_outcomes,
        "generator_check": generator_check,
        "validation": {
            "closed_form": closed_form,
            "monte_carlo": mc,
        },
        "variants": variants,
        "sensitivity": _quorum_sensitivity(
            REFERENCE_CONFIG,
            rates,
            delta,
            gamma_close,
        ),
        "all_validation_passed": (
            generator_check["valid"]
            and closed_form["passed"]
            and mc["passed"]
        ),
    }


# ---------------------------------------------------------------------------
# Rollback / assurance CTMC (T12)
# ---------------------------------------------------------------------------


ROLLBACK_STATES = [
    "Verified",
    "Drifted",
    "TamperDetected",
    "Critical",
    "ApplyFailed",
    "RolledBack",
]
ROLLBACK_INDEX = {
    name: index for index, name in enumerate(ROLLBACK_STATES)
}
ASSURANCE_LABEL = {
    "Verified": "verified",
    "Drifted": "attention",
    "TamperDetected": "attention",
    "Critical": "attention",
    "ApplyFailed": "attention",
    "RolledBack": "attention",
}


def _build_rollback_generator(
    drift_rate,
    detection_rate,
    repair_rate,
):
    n = len(ROLLBACK_STATES)
    q = [[0.0] * n for _ in range(n)]

    def transition(source, target, rate):
        i = ROLLBACK_INDEX[source]
        j = ROLLBACK_INDEX[target]
        q[i][j] += rate
        q[i][i] -= rate

    transition("Verified", "Drifted", drift_rate)
    transition("Drifted", "TamperDetected", detection_rate)
    transition("TamperDetected", "Verified", repair_rate)
    transition("Critical", "Verified", repair_rate)
    return q


def _rollback_initial(stress):
    initial = [0.0] * len(ROLLBACK_STATES)
    initial[ROLLBACK_INDEX["Verified"]] = stress[
        "remediated"
    ]
    initial[ROLLBACK_INDEX["Critical"]] = stress[
        "critical"
    ]
    initial[ROLLBACK_INDEX["ApplyFailed"]] = stress[
        "apply_failed"
    ]
    initial[ROLLBACK_INDEX["RolledBack"]] = stress[
        "rolled_back"
    ]
    return initial


def _rollback_limiting(generator, initial):
    recurrent_names = ["Verified", "Drifted", "TamperDetected"]
    recurrent_idx = [
        ROLLBACK_INDEX[name] for name in recurrent_names
    ]
    q_rr = [
        [generator[i][j] for j in recurrent_idx]
        for i in recurrent_idx
    ]
    stationary = stationary_distribution(q_rr)
    mass = math.fsum(
        initial[ROLLBACK_INDEX[name]]
        for name in recurrent_names
        + ["Critical"]
    )
    limiting = [0.0] * len(ROLLBACK_STATES)
    for name, prob in zip(recurrent_names, stationary):
        limiting[ROLLBACK_INDEX[name]] = mass * prob
    # Absorbing safe states retain the initial branch probability.
    limiting[ROLLBACK_INDEX["ApplyFailed"]] = initial[
        ROLLBACK_INDEX["ApplyFailed"]
    ]
    limiting[ROLLBACK_INDEX["RolledBack"]] = initial[
        ROLLBACK_INDEX["RolledBack"]
    ]
    limiting[ROLLBACK_INDEX["Critical"]] = 0.0
    total = math.fsum(limiting)
    return [value / total for value in limiting]


def _simulate_rollback_fault_model(
    generator,
    initial,
    times_s,
    *,
    trials,
    seed,
):
    """Seeded first-event simulation of the same fault/assurance chain."""
    rng = _rng_for(seed, "ctmc-rollback-fault-model")
    n = len(ROLLBACK_STATES)
    snapshots = {
        time_s: [0] * n
        for time_s in times_s
    }
    cumulative = []
    running = 0.0
    for value in initial:
        running += value
        cumulative.append(running)
    cumulative[-1] = 1.0

    transient_indices = [
        ROLLBACK_INDEX[name]
        for name in (
            "Verified",
            "Drifted",
            "TamperDetected",
            "Critical",
        )
    ]
    transition_rates = {}
    for i in transient_indices:
        transitions = []
        for j in range(n):
            if i != j and generator[i][j] > 0.0:
                transitions.append((j, generator[i][j]))
        transition_rates[i] = transitions

    sorted_times = sorted(times_s)
    total_events = 0

    for _ in range(trials):
        draw = rng.random()
        state = n - 1
        for index, threshold in enumerate(cumulative):
            if draw <= threshold:
                state = index
                break

        current_time = 0.0
        for observed_time in sorted_times:
            while current_time < observed_time:
                transitions = transition_rates.get(state)
                if not transitions:
                    current_time = observed_time
                    break
                wait = rng.expovariate(
                    math.fsum(rate for _, rate in transitions)
                )
                if current_time + wait > observed_time:
                    current_time = observed_time
                    break
                current_time += wait
                total_events += 1
                draw_transition = rng.random()
                cumulative_prob = 0.0
                total_rate = math.fsum(
                    rate for _, rate in transitions
                )
                for target, rate in transitions:
                    cumulative_prob += rate / total_rate
                    if draw_transition <= cumulative_prob:
                        state = target
                        break
            snapshots[observed_time][state] += 1

    distributions = {
        time_s: [
            count / trials
            for count in snapshots[time_s]
        ]
        for time_s in times_s
    }
    return {
        "trials": trials,
        "seed": seed,
        "distributions": distributions,
        "total_events": total_events,
    }


def _rollback_validation(
    generator,
    initial,
    times_s,
    *,
    trials,
    seed,
):
    exact_distributions = {
        time_s: uniformize(generator, initial, time_s)
        for time_s in times_s
    }
    simulation = _simulate_rollback_fault_model(
        generator,
        initial,
        times_s,
        trials=trials,
        seed=seed,
    )

    rows = []
    max_abs_error = 0.0
    max_se = 0.0
    max_z = 0.0
    for time_s in times_s:
        exact = exact_distributions[time_s]
        mc = simulation["distributions"][time_s]
        time_row = {
            "time_s": time_s,
            "states": {},
        }
        for index, name in enumerate(ROLLBACK_STATES):
            p_exact = exact[index]
            p_mc = mc[index]
            error = abs(p_exact - p_mc)
            se = math.sqrt(
                max(p_exact * (1.0 - p_exact), 1e-12)
                / trials
            )
            z_score = error / se
            max_abs_error = max(max_abs_error, error)
            max_se = max(max_se, se)
            max_z = max(max_z, z_score)
            time_row["states"][name] = {
                "exact_probability": p_exact,
                "mc_frequency": p_mc,
                "abs_error": error,
                "standard_error": se,
                "z_score": z_score,
            }
        rows.append(time_row)

    tolerance_abs = max(0.01, 5.0 * max_se)
    return {
        "method": (
            "seeded first-event fault-model simulation over the "
            "same generator and stress-profile initial distribution"
        ),
        "trials": trials,
        "seed": seed,
        "times_s": list(times_s),
        "rows": rows,
        "max_abs_error": max_abs_error,
        "max_standard_error": max_se,
        "tolerance_abs": tolerance_abs,
        "max_z_score": max_z,
        "z_threshold": MC_Z_THRESHOLD,
        "passed": (
            max_abs_error <= tolerance_abs
            and max_z <= MC_Z_THRESHOLD
        ),
    }


def _rollback_sensitivity(register):
    params = {
        item["symbol"]: item["value"]
        for item in register["parameters"]
    }
    base_drift = params["drift_rate"]
    base_detect = params["detection_rate"]
    base_repair = params["repair_rate"]
    stress = register["rollback_reference"][
        "stress_outcome_probabilities"
    ]
    initial = _rollback_initial(stress)
    rows = []

    def add(label, changed_symbol, drift, detect, repair):
        generator = _build_rollback_generator(
            drift,
            detect,
            repair,
        )
        limiting = _rollback_limiting(
            generator,
            initial,
        )
        at_24h = uniformize(
            generator,
            initial,
            24.0 * 3600.0,
        )
        rows.append({
            "scenario": label,
            "changed_symbol": changed_symbol,
            "drift_rate_s_inv": drift,
            "detection_rate_s_inv": detect,
            "repair_rate_s_inv": repair,
            "limiting_verified": limiting[
                ROLLBACK_INDEX["Verified"]
            ],
            "limiting_attention": 1.0
            - limiting[ROLLBACK_INDEX["Verified"]],
            "limiting_drifted": limiting[
                ROLLBACK_INDEX["Drifted"]
            ],
            "limiting_tamper_detected": limiting[
                ROLLBACK_INDEX["TamperDetected"]
            ],
            "p_verified_24h": at_24h[
                ROLLBACK_INDEX["Verified"]
            ],
            "p_critical_24h": at_24h[
                ROLLBACK_INDEX["Critical"]
            ],
        })

    add(
        "baseline",
        "none",
        base_drift,
        base_detect,
        base_repair,
    )
    add(
        "repair_2x_faster",
        "repair_rate x 2",
        base_drift,
        base_detect,
        base_repair * 2.0,
    )
    add(
        "repair_2x_slower",
        "repair_rate x 0.5",
        base_drift,
        base_detect,
        base_repair * 0.5,
    )
    add(
        "drift_2x_faster",
        "drift_rate x 2",
        base_drift * 2.0,
        base_detect,
        base_repair,
    )
    add(
        "detection_2x_slower",
        "detection_rate x 0.5",
        base_drift,
        base_detect * 0.5,
        base_repair,
    )
    return rows


def build_rollback_model(
    register,
    *,
    mc_trials=DEFAULT_ROLLBACK_MC_TRIALS,
    seed=DEFAULT_SEED,
):
    params = {
        item["symbol"]: item["value"]
        for item in register["parameters"]
    }
    stress = register["rollback_reference"][
        "stress_outcome_probabilities"
    ]
    generator = _build_rollback_generator(
        params["drift_rate"],
        params["detection_rate"],
        params["repair_rate"],
    )
    initial = _rollback_initial(stress)
    generator_check = _check_generator(generator)
    times_s = [
        0.0,
        3600.0,
        6.0 * 3600.0,
        24.0 * 3600.0,
        7.0 * 24.0 * 3600.0,
        30.0 * 24.0 * 3600.0,
    ]
    validation = _rollback_validation(
        generator,
        initial,
        times_s,
        trials=mc_trials,
        seed=seed,
    )
    limiting = _rollback_limiting(generator, initial)

    distributions = {}
    distribution_rows = []
    for time_s in times_s:
        vector = uniformize(
            generator,
            initial,
            time_s,
        )
        distributions[str(time_s)] = {
            name: vector[index]
            for index, name in enumerate(ROLLBACK_STATES)
        }
        distribution_rows.append({
            "time_s": time_s,
            "probabilities": distributions[str(time_s)],
        })

    # Residual for the limiting recurrent-class stationary solution.
    recurrent_names = ["Verified", "Drifted", "TamperDetected"]
    recurrent_idx = [
        ROLLBACK_INDEX[name] for name in recurrent_names
    ]
    q_rr = [
        [generator[i][j] for j in recurrent_idx]
        for i in recurrent_idx
    ]
    stationary = stationary_distribution(q_rr)
    residuals = []
    for i in range(len(q_rr)):
        residuals.append(abs(math.fsum(
            stationary[row] * q_rr[row][i]
            for row in range(len(q_rr))
        )))
    stationary_residual = max(residuals)

    return {
        "schema_version": "1.0",
        "model": "rollback_assurance_ctmc",
        "state_variables": ["fault_stage", "assurance_state"],
        "description": (
            "Initial post-attempt distribution uses the T13 mixed-series "
            "stress profile (remediated, apply-failed, rolled-back, "
            "critical). Verified configurations drift at drift_rate, "
            "are detected at detection_rate, and return to Verified "
            "through human repair at repair_rate; Critical also repairs "
            "at repair_rate. ApplyFailed and RolledBack are absorbing "
            "safe containment outcomes."
        ),
        "symbols_used": [
            "p_stress_remediated",
            "p_stress_apply_failed",
            "p_stress_rolled_back",
            "p_stress_critical",
            "drift_rate",
            "detection_rate",
            "repair_rate",
        ],
        "states": [
            {
                "index": index,
                "name": name,
                "assurance_state": ASSURANCE_LABEL[name],
                "absorbing": name in {
                    "ApplyFailed",
                    "RolledBack",
                },
            }
            for index, name in enumerate(ROLLBACK_STATES)
        ],
        "initial_distribution": {
            name: initial[index]
            for index, name in enumerate(ROLLBACK_STATES)
        },
        "generator": generator,
        "generator_check": generator_check,
        "distributions": distributions,
        "distribution_rows": distribution_rows,
        "limiting_distribution": {
            name: limiting[index]
            for index, name in enumerate(ROLLBACK_STATES)
        },
        "limiting_assurance_verified": limiting[
            ROLLBACK_INDEX["Verified"]
        ],
        "limiting_assurance_attention": 1.0 - limiting[
            ROLLBACK_INDEX["Verified"]
        ],
        "eventual_absorption_probabilities": {
            "ApplyFailed": initial[
                ROLLBACK_INDEX["ApplyFailed"]
            ],
            "RolledBack": initial[
                ROLLBACK_INDEX["RolledBack"]
            ],
        },
        "stationary_residual_max_abs": stationary_residual,
        "validation": {
            "monte_carlo": validation,
            "stationary_residual_max_abs": stationary_residual,
            "all_passed": (
                generator_check["valid"]
                and validation["passed"]
                and stationary_residual < 1e-12
            ),
        },
        "sensitivity": _rollback_sensitivity(register),
        "all_validation_passed": (
            generator_check["valid"]
            and validation["passed"]
            and stationary_residual < 1e-12
        ),
    }


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def run_ctmc_models(
    out_dir=None,
    *,
    write=True,
    seed=DEFAULT_SEED,
    quorum_mc_trials=DEFAULT_QUORUM_MC_TRIALS,
    rollback_mc_trials=DEFAULT_ROLLBACK_MC_TRIALS,
):
    start = time.perf_counter()
    out_dir = Path(out_dir or DEFAULT_ARTIFACT_DIR)

    bench_path = out_dir / "quorum_bench.json"
    faults_path = out_dir / "fault_injection.json"
    if not bench_path.exists():
        raise FileNotFoundError(
            f"Missing quorum benchmark artifact: {bench_path}"
        )
    if not faults_path.exists():
        raise FileNotFoundError(
            f"Missing fault-injection artifact: {faults_path}"
        )

    bench = read_json(bench_path)
    faults = read_json(faults_path)
    register = build_parameter_register(bench, faults)
    quorum = build_quorum_model(
        register,
        mc_trials=quorum_mc_trials,
        seed=seed,
    )
    rollback = build_rollback_model(
        register,
        mc_trials=rollback_mc_trials,
        seed=seed,
    )

    elapsed = time.perf_counter() - start
    quorum["runtime_seconds"] = round(elapsed, 6)
    rollback["runtime_seconds"] = round(elapsed, 6)

    if write:
        write_json(out_dir / "ctmc_params.json", register)
        write_json(out_dir / "ctmc_quorum.json", quorum)
        write_json(out_dir / "ctmc_rollback.json", rollback)

    return {
        "params": register,
        "quorum": quorum,
        "rollback": rollback,
        "all_validation_passed": (
            quorum["all_validation_passed"]
            and rollback["all_validation_passed"]
        ),
    }


if __name__ == "__main__":
    summary = run_ctmc_models()
    quorum = summary["quorum"]
    rollback = summary["rollback"]
    print(
        "ctmc_params:",
        summary["params"]["symbol_count"],
        summary["params"]["tag_counts"],
    )
    print(
        "ctmc_quorum:",
        f"closed_form_err={quorum['validation']['closed_form']['max_abs_error']:.3e}",
        f"mc_err={quorum['validation']['monte_carlo']['max_abs_error']:.4f}",
        f"passed={quorum['all_validation_passed']}",
    )
    print(
        "ctmc_rollback:",
        f"mc_err={rollback['validation']['monte_carlo']['max_abs_error']:.4f}",
        f"passed={rollback['all_validation_passed']}",
    )
