"""Shared deterministic utilities for the paper experiment harnesses."""

from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import statistics
import sys

from modules.security_gate import DEFAULT_GATE_POLICY
from modules.security_gate_policy import load_security_gate_policy


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ARTIFACT_DIR = ROOT / "artifacts" / "paper"
FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "sshd_config.insecure"
)
EXAMPLE_ASSESSMENT_PATH = (
    ROOT / "schemas" / "finding-example.json"
)

DEFAULT_SEED = 20261216

WILSON_Z = 1.959963984540054


def utc_now_iso(timestamp=None):
    if timestamp is not None:
        return timestamp
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def canonical_json_bytes(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(
            lambda: handle.read(65536),
            b"",
        ):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            value,
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    return path


def read_json(path):
    return json.loads(
        Path(path).read_text(encoding="utf-8")
    )


def percentile(sorted_values, fraction):
    """Linear-interpolation percentile on a pre-sorted list."""
    if not sorted_values:
        raise ValueError(
            "percentile requires at least one value"
        )
    if len(sorted_values) == 1:
        return float(sorted_values[0])

    position = (len(sorted_values) - 1) * fraction
    lower = math.floor(position)
    upper = math.ceil(position)

    if lower == upper:
        return float(sorted_values[lower])

    weight = position - lower
    return (
        sorted_values[lower] * (1.0 - weight)
        + sorted_values[upper] * weight
    )


def summarize_samples(values, *, digits=3):
    """Return distribution statistics for a list of numeric samples."""
    samples = sorted(float(value) for value in values)

    if not samples:
        raise ValueError(
            "summarize_samples requires at least one value"
        )

    return {
        "reps": len(samples),
        "median": round(statistics.median(samples), digits),
        "mean": round(statistics.fmean(samples), digits),
        "sd": round(
            statistics.stdev(samples)
            if len(samples) > 1
            else 0.0,
            digits,
        ),
        "p95": round(
            percentile(samples, 0.95),
            digits,
        ),
        "p99": round(
            percentile(samples, 0.99),
            digits,
        ),
        "min": round(samples[0], digits),
        "max": round(samples[-1], digits),
    }


def wilson_interval(successes, trials, z=WILSON_Z):
    if trials <= 0:
        return [None, None]

    p = successes / trials
    denominator = 1.0 + (z * z) / trials
    centre = (
        p + (z * z) / (2.0 * trials)
    ) / denominator
    half = (
        z
        * math.sqrt(
            (p * (1.0 - p)) / trials
            + (z * z) / (4.0 * trials * trials)
        )
        / denominator
    )

    return [
        max(0.0, centre - half),
        min(1.0, centre + half),
    ]


def _log_binomial_coefficient(n, k):
    return (
        math.lgamma(n + 1)
        - math.lgamma(k + 1)
        - math.lgamma(n - k + 1)
    )


def _binomial_cdf(k, n, p):
    """Exact P(X <= k) for X ~ Binomial(n, p), via log-sum-exp."""
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    if p <= 0.0:
        return 1.0
    if p >= 1.0:
        return 0.0

    log_p = math.log(p)
    log_q = math.log1p(-p)

    terms = [
        _log_binomial_coefficient(n, i)
        + i * log_p
        + (n - i) * log_q
        for i in range(0, k + 1)
    ]
    maximum = max(terms)
    total = math.fsum(
        math.exp(term - maximum)
        for term in terms
    )
    return min(1.0, max(0.0, math.exp(maximum) * total))


def _solve_cdf(target, n, k, alpha_probability=0.0):
    """Bisection for p with F(k; n, p) = target."""
    low = 0.0
    high = 1.0

    for _ in range(70):
        mid = (low + high) / 2.0
        value = _binomial_cdf(k, n, mid)

        # For fixed k < n, F(k; n, p) is strictly
        # decreasing in p.
        if value > target:
            low = mid
        else:
            high = mid

    return (low + high) / 2.0


def clopper_pearson_interval(
    successes,
    trials,
    *,
    confidence=0.95,
):
    """Exact two-sided Clopper-Pearson binomial interval."""
    if trials <= 0:
        return [None, None]

    alpha = 1.0 - confidence
    k = int(successes)
    n = int(trials)

    if k == 0:
        lower = 0.0
    else:
        lower = _solve_cdf(
            1.0 - alpha / 2.0,
            n,
            k - 1,
        )

    if k == n:
        upper = 1.0
    else:
        upper = _solve_cdf(
            alpha / 2.0,
            n,
            k,
        )

    return [lower, upper]


def binomial_intervals(successes, trials):
    """
    Return exact counts, rate, Wilson and Clopper-Pearson
    95% intervals.
    """
    if trials <= 0:
        raise ValueError("trials must be positive")

    return {
        "successes": int(successes),
        "trials": int(trials),
        "rate": (
            successes / trials
            if trials
            else None
        ),
        "wilson_95": wilson_interval(
            successes,
            trials,
        ),
        "clopper_pearson_95": (
            clopper_pearson_interval(
                successes,
                trials,
            )
        ),
    }


@contextmanager
def patch_attr(target, name, replacement):
    original = getattr(target, name)
    setattr(target, name, replacement)

    try:
        yield
    finally:
        setattr(target, name, original)


def fixture_bytes(*, normalized_lf=False):
    raw = FIXTURE_PATH.read_bytes()

    if normalized_lf:
        return raw.replace(b"\r\n", b"\n")

    return raw


def build_clean_assessment(
    *,
    finding_id="SSH-002",
    approval_state="approved",
    environment="lab",
    finding_status=None,
    approval_status=None,
):
    """
    Build a schema-shaped single-finding assessment from the
    repository example without mutating the source fixture.
    """
    example = read_json(EXAMPLE_ASSESSMENT_PATH)
    findings_by_id = {
        finding["finding_id"]: finding
        for finding in example["findings"]
    }

    if finding_id in findings_by_id:
        finding = deepcopy(
            findings_by_id[finding_id]
        )
    else:
        template_id = (
            "SSH-001"
            if finding_id == "SSH-002"
            else "FW-001"
        )
        finding = deepcopy(
            findings_by_id[template_id]
        )
        finding["finding_id"] = finding_id

    if finding_status is None:
        finding_status = (
            "approved"
            if approval_state == "approved"
            else "open"
        )

    if approval_status is None:
        approval_status = (
            "approved"
            if approval_state == "approved"
            else "pending"
        )

    finding["status"] = finding_status
    finding["remediation"]["approval_status"] = (
        approval_status
    )

    return {
        "schema_version": "1.0",
        "assessment": {
            "assessment_id": "ASM-EXP-001",
            "timestamp": "2026-01-01T00:00:00+00:00",
            "scanner": deepcopy(
                example["assessment"]["scanner"]
            ),
            "score": example["assessment"]["score"],
            "risk_level": (
                example["assessment"]["risk_level"]
            ),
        },
        "asset": {
            "asset_id": "LAB-SRV-001",
            "hostname": "ubuntu-lab",
            "asset_type": "linux_server",
            "environment": environment,
        },
        "findings": [finding],
    }


def gate_policy_for_environment(environment):
    """
    Load the environment gate policy; unknown environments
    fall back explicitly to the fail-closed default gate.
    """
    if environment in {
        "lab",
        "staging",
        "production",
    }:
        loaded = load_security_gate_policy(
            environment
        )
        return {
            "gate": deepcopy(loaded["gate"]),
            "policy_name": loaded[
                "document"
            ].get("policy_name"),
            "policy_path": loaded["path"],
            "source": "environment_policy",
        }

    return {
        "gate": deepcopy(DEFAULT_GATE_POLICY),
        "policy_name": "default-fail-closed-gate",
        "policy_path": None,
        "source": "default_fallback",
    }
