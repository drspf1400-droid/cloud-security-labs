#!/usr/bin/env python3
"""Build publication-ready LaTeX tables and number macros from JSON artifacts.

Every value emitted by this script is read from:
- artifacts/paper/*.json (T1, T3-T5, T8-T15)
- evaluation/results/summary.json (T6, T7)
- artifacts/paper/pytest_junit.xml (T2, T3)

No metric is hand-typed.
"""

import argparse
import hashlib
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ARTIFACT_DIR = ROOT / "artifacts" / "paper"
DEFAULT_EVALUATION_SUMMARY = (
    ROOT / "evaluation" / "results" / "summary.json"
)
DEFAULT_JUNIT_XML = (
    DEFAULT_ARTIFACT_DIR / "pytest_junit.xml"
)
DEFAULT_OUTPUT_DIR = (
    DEFAULT_ARTIFACT_DIR / "latex"
)

REQUIRED_ARTIFACTS = [
    "env_manifest.json",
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
]


def _read_json(path):
    return json.loads(
        Path(path).read_text(encoding="utf-8")
    )


def _sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(
            lambda: handle.read(65536),
            b"",
        ):
            digest.update(chunk)
    return digest.hexdigest()


_LATEX_ESCAPES = {
    "\\": r"\textbackslash{}",
    "&": r"\&",
    "%": r"\%",
    "$": r"\$",
    "#": r"\#",
    "_": r"\_",
    "{": r"\{",
    "}": r"\}",
    "~": r"\textasciitilde{}",
    "^": r"\textasciicircum{}",
}


def latex_escape(value):
    return "".join(
        _LATEX_ESCAPES.get(character, character)
        for character in str(value)
    )


def fmt_int(value):
    return str(int(value))


def fmt_float(value, digits=3):
    return f"{float(value):.{digits}f}"


def fmt_pct(value, digits=1):
    return f"{100.0 * float(value):.{digits}f}\\%"


def fmt_ci_pct(interval, digits=2):
    low, high = interval
    return (
        f"[{100.0 * float(low):.{digits}f}, "
        f"{100.0 * float(high):.{digits}f}]"
    )


def fmt_us(ns):
    return f"{float(ns) / 1000.0:.2f}"


def fmt_yes_no(value):
    return "yes" if value else "no"


def fmt_cell(value, digits=None):
    if value is None:
        return "--"
    if digits is not None:
        return fmt_float(value, digits)
    return latex_escape(str(value))


def fmt_sci(value, digits=3):
    """Format a float in LaTeX scientific notation."""
    number = float(value)
    if number == 0.0:
        return "0"
    mantissa, exponent = f"{number:.{max(digits - 1, 0)}e}".split(
        "e"
    )
    exponent_int = int(exponent)
    return (
        f"${mantissa}\\times10^{{{exponent_int}}}$"
    )


def fmt_param(value):
    number = float(value)
    magnitude = abs(number)
    if number == 0.0:
        return "0"
    if magnitude < 1e-2 or magnitude >= 1e4:
        return fmt_sci(number, 3)
    if magnitude >= 100.0:
        return fmt_float(number, 2)
    return fmt_float(number, 5)


def parse_junit_inventory(junit_xml):
    tree = ET.parse(junit_xml)
    root = tree.getroot()

    files = {}
    totals = {
        "tests": 0,
        "passed": 0,
        "failed": 0,
        "errors": 0,
        "skipped": 0,
        "duration_seconds": 0.0,
    }

    for testcase in root.iter("testcase"):
        classname = testcase.get(
            "classname",
            "",
        )
        file_attr = testcase.get("file")

        if file_attr:
            file_name = file_attr.replace(
                "\\", "/"
            )
        else:
            file_name = (
                classname.replace(".", "/")
                + ".py"
            )

        if (
            testcase.find("failure")
            is not None
        ):
            status = "failed"
        elif (
            testcase.find("error")
            is not None
        ):
            status = "errors"
        elif (
            testcase.find("skipped")
            is not None
        ):
            status = "skipped"
        else:
            status = "passed"

        duration = float(
            testcase.get("time", "0") or 0
        )

        entry = files.setdefault(
            file_name,
            {
                "file": file_name,
                "tests": 0,
                "passed": 0,
                "failed": 0,
                "errors": 0,
                "skipped": 0,
                "duration_seconds": 0.0,
            },
        )

        entry["tests"] += 1
        entry[status] += 1
        entry["duration_seconds"] += duration

        totals["tests"] += 1
        totals[status] += 1
        totals["duration_seconds"] += duration

    file_rows = sorted(
        files.values(),
        key=lambda item: item["file"],
    )

    for entry in file_rows:
        entry["duration_seconds"] = round(
            entry["duration_seconds"],
            3,
        )

    totals["duration_seconds"] = round(
        totals["duration_seconds"],
        3,
    )
    totals["file_count"] = len(file_rows)

    return {
        "totals": totals,
        "files": file_rows,
    }


# ---------------------------------------------------------------------------
# LaTeX table builders
# ---------------------------------------------------------------------------


def table_t1(env):
    repository = env["repository"]
    platform = env["platform"]
    runtime = env["runtime"]
    tools = env["tools"]
    inputs = env["inputs"]

    rows = [
        (
            "Git commit (short)",
            f"\\texttt{{{latex_escape(repository.get('git_commit_short') or 'unknown')}}}",
        ),
        (
            "Working tree dirty",
            (
                fmt_yes_no(
                    repository["working_tree_dirty"]
                )
                + f" ({repository['dirty_entry_count']} entries)"
            ),
        ),
        (
            "Version",
            latex_escape(
                repository.get("version_file")
                or "unknown"
            ),
        ),
        (
            "OS / release",
            latex_escape(
                f"{platform['system']} {platform['release']}"
            ),
        ),
        (
            "Python",
            latex_escape(runtime["python_version"]),
        ),
        (
            "pytest / cryptography",
            latex_escape(
                f"{tools.get('pytest') or 'n/a'} / {tools.get('cryptography') or 'n/a'}"
            ),
        ),
        (
            "CPU logical cores",
            fmt_int(platform["cpu_logical_count"]),
        ),
        (
            "Memory (GiB)",
            (
                fmt_float(
                    platform["memory_total_gib"],
                    2,
                )
                if platform.get("memory_total_gib")
                is not None
                else "n/a"
            ),
        ),
        (
            "Input files hashed",
            fmt_int(inputs["file_count"]),
        ),
        (
            "Inputs digest (first 16 hex)",
            f"\\texttt{{{latex_escape(inputs['inputs_digest_sha256'][:16])}}}",
        ),
        (
            "Generated at (UTC)",
            latex_escape(env["generated_at_utc"]),
        ),
    ]

    body = "\n".join(
        f"{label} & {value} \\\\"
        for label, value in rows
    )

    return (
        "\\begin{table}[htbp]\n"
        "\\centering\n"
        "\\caption{Reproducible environment and input manifest (T1). "
        "The working-tree dirty flag records the artifact-build state; "
        "dirty paths are enumerated in \\texttt{env\\_manifest.json}.}\n"
        "\\label{tab:t1-env-manifest}\n"
        "\\footnotesize\n"
        "\\begin{tabular}{@{}ll@{}}\n"
        "\\toprule\n"
        "Field & Value \\\\\n"
        "\\midrule\n"
        f"{body}\n"
        "\\bottomrule\n"
        "\\end{tabular}\n"
        "\\end{table}"
    )


def table_t2(inventory):
    totals = inventory["totals"]

    lines = [
        "\\begingroup",
        "\\footnotesize",
        "\\begin{longtable}{@{}lrrrrrr@{}}",
        "\\caption{Test-suite inventory and outcomes by test file (T2). "
        f"Parsed from the pytest JUnit XML artifact ({fmt_int(totals['tests'])} tests, "
        f"{fmt_int(totals['file_count'])} files).}}\\label{{tab:t2-pytest-inventory}}\\\\",
        "\\toprule",
        "Test file & Tests & Passed & Failed & Skipped & Errors & Time (s) \\\\",
        "\\midrule",
        "\\endfirsthead",
        "\\toprule",
        "Test file & Tests & Passed & Failed & Skipped & Errors & Time (s) \\\\",
        "\\midrule",
        "\\endhead",
        "\\bottomrule",
        "\\endfoot",
    ]

    for entry in inventory["files"]:
        lines.append(
            "\\texttt{"
            + latex_escape(entry["file"])
            + "} & "
            + f"{fmt_int(entry['tests'])} & "
            + f"{fmt_int(entry['passed'])} & "
            + f"{fmt_int(entry['failed'])} & "
            + f"{fmt_int(entry['skipped'])} & "
            + f"{fmt_int(entry['errors'])} & "
            + f"{fmt_float(entry['duration_seconds'], 3)} \\\\"
        )

    lines.append("\\midrule")
    lines.append(
        "\\textbf{Total} & "
        f"\\textbf{{{fmt_int(totals['tests'])}}} & "
        f"\\textbf{{{fmt_int(totals['passed'])}}} & "
        f"\\textbf{{{fmt_int(totals['failed'])}}} & "
        f"\\textbf{{{fmt_int(totals['skipped'])}}} & "
        f"\\textbf{{{fmt_int(totals['errors'])}}} & "
        f"\\textbf{{{fmt_float(totals['duration_seconds'], 3)}}} \\\\"
    )
    lines.append("\\end{longtable}")
    lines.append("\\endgroup")
    return "\n".join(lines)


def table_t4(guard):
    lines = [
        "\\begin{table*}[t]",
        "\\centering",
        "\\caption{Guard-kill matrix (T4): each guard is violated while the "
        "remaining prerequisites hold. ``SHA unchanged'' compares target "
        "SHA-256 before and after execution. Gate reason codes are from the "
        "deterministic security gate.}",
        "\\label{tab:t4-guard-kill-matrix}",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{4pt}",
        "\\begin{tabular}{@{}l p{0.25\\textwidth} l l l c l p{0.16\\textwidth} c@{}}",
        "\\toprule",
        "ID & Guard: violated condition & Policy & Plan & Exec. & SHA unchanged & Assurance & Gate (reason codes) & Pass \\\\",
        "\\midrule",
    ]

    for row in guard["rows"]:
        gate_text = "--"
        if row.get("gate_decision") is not None:
            gate_text = row["gate_decision"]
            if row.get("gate_reason_codes"):
                gate_text += (
                    ": "
                    + ", ".join(
                        row["gate_reason_codes"]
                    )
                )

        guard_text = (
            f"{row['guard']}: "
            f"{row['violated_condition']}"
        )
        lines.append(
            f"{latex_escape(row['id'])} & "
            f"{latex_escape(guard_text)} & "
            f"{fmt_cell(row.get('policy_decision'))} & "
            f"{fmt_cell(row.get('execution_decision'))} & "
            f"{fmt_cell(row.get('execution_status'))} & "
            f"{fmt_yes_no(row['target_unchanged'])} & "
            f"{fmt_cell(row.get('assurance_state'))} & "
            f"{latex_escape(gate_text)} & "
            f"{fmt_yes_no(row['passed'])} \\\\"
        )

    lines.extend([
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table*}",
    ])
    return "\n".join(lines)


def table_t5(outcome):
    lines = [
        "\\begingroup",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{3pt}",
        "\\begin{longtable}{@{}l l l l l l c l l p{0.18\\textwidth}@{}}",
        "\\caption{Environment $\\times$ authorization $\\times$ implementation/context "
        "outcome matrix (T5). Only lab + approved + supported + valid context "
        "mutates the target; all other cells fail closed or dry-run. Target "
        "unchanged is verified by pre/post SHA-256 comparison.}",
        "\\label{tab:t5-outcome-matrix}\\\\",
        "\\toprule",
        "Env. & Approval & Impl./ctx. & Policy & Plan & Exec. & SHA unchanged & Assurance & Gate & Reason codes \\\\",
        "\\midrule",
        "\\endfirsthead",
        "\\toprule",
        "Env. & Approval & Impl./ctx. & Policy & Plan & Exec. & SHA unchanged & Assurance & Gate & Reason codes \\\\",
        "\\midrule",
        "\\endhead",
        "\\bottomrule",
        "\\endfoot",
    ]

    for row in outcome["rows"]:
        reason_codes = ", ".join(
            row.get("gate_reason_codes", [])
        ) or "--"
        lines.append(
            f"{latex_escape(row['environment'])} & "
            f"{latex_escape(row['approval_state'])} & "
            f"{latex_escape(row['implementation_state'])} & "
            f"{fmt_cell(row.get('policy_decision'))} & "
            f"{fmt_cell(row.get('execution_decision'))} & "
            f"{fmt_cell(row.get('execution_status'))} & "
            f"{fmt_yes_no(row['target_unchanged'])} & "
            f"{fmt_cell(row.get('assurance_state'))} & "
            f"{fmt_cell(row.get('gate_decision'))} & "
            f"{latex_escape(reason_codes)} \\\\"
        )

    lines.extend([
        "\\end{longtable}",
        "\\endgroup",
    ])
    return "\n".join(lines)


def table_t6(evaluation):
    detection = evaluation["detection"]

    lines = [
        "\\begin{table}[htbp]",
        "\\centering",
        "\\caption{Input-layer detection evaluation on the deterministic synthetic "
        "corpus (T6). Uncovered cases carry a deliberately unimplemented "
        "violation and are reported, not excluded.}",
        "\\label{tab:t6-detection-eval}",
        "\\footnotesize",
        "\\begin{tabular}{@{}lrrrr@{}}",
        "\\toprule",
        "Check & TP & FP & TN & FN \\\\",
        "\\midrule",
    ]

    totals = {
        "tp": 0,
        "fp": 0,
        "tn": 0,
        "fn": 0,
    }

    for check_name, counts in sorted(
        detection["per_check"].items()
    ):
        for key in totals:
            totals[key] += int(counts.get(key, 0))

        label = latex_escape(
            check_name.replace("_", " ")
        )
        lines.append(
            f"{label} & {fmt_int(counts['tp'])} & "
            f"{fmt_int(counts['fp'])} & "
            f"{fmt_int(counts['tn'])} & "
            f"{fmt_int(counts['fn'])} \\\\"
        )

    lines.extend([
        "\\midrule",
        (
            "\\textbf{Total} & "
            f"\\textbf{{{fmt_int(totals['tp'])}}} & "
            f"\\textbf{{{fmt_int(totals['fp'])}}} & "
            f"\\textbf{{{fmt_int(totals['tn'])}}} & "
            f"\\textbf{{{fmt_int(totals['fn'])}}} \\\\"
        ),
        "\\bottomrule",
        "\\end{tabular}",
        "",
        "\\vspace{1.5mm}",
        "\\begin{tabular}{@{}lr@{}}",
        "\\toprule",
        "Metric & Value \\\\",
        "\\midrule",
        f"Scenarios & {fmt_int(detection['scenarios'])} \\\\",
        f"Condition evaluations & {fmt_int(detection['condition_evaluations'])} \\\\",
        f"Injected misconfigurations & {fmt_int(detection['injected_misconfigurations'])} \\\\",
        f"In-scope false negatives & {fmt_int(detection['false_negatives_in_scope'])} \\\\",
        f"Uncovered cases & {fmt_int(detection['uncovered_cases'])} \\\\",
        f"Precision & {fmt_pct(detection['precision'])} \\\\",
        f"Recall (in scope) & {fmt_pct(detection['recall_in_scope'])} \\\\",
        f"Recall (corpus) & {fmt_pct(detection['recall_corpus'])} \\\\",
        f"F1 (in scope) & {fmt_pct(detection['f1_in_scope'])} \\\\",
        f"False-positive rate & {fmt_pct(detection['false_positive_rate'])} \\\\",
        f"Specificity & {fmt_pct(detection['specificity'])} \\\\",
        f"Accuracy & {fmt_pct(detection['accuracy'])} \\\\",
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table}",
    ])
    return "\n".join(lines)


def table_t7(evaluation):
    guardrails = evaluation["guardrails"]

    lines = [
        "\\begin{table}[htbp]",
        "\\centering",
        "\\caption{Policy guardrail evaluation (T7): "
        f"{fmt_int(guardrails['passed'])}/{fmt_int(guardrails['cases'])} "
        "cases match the expected policy decision.}",
        "\\label{tab:t7-guardrails}",
        "\\footnotesize",
        "\\begin{tabular}{@{}llllc@{}}",
        "\\toprule",
        "Case & Environment & Expected & Actual & Pass \\\\",
        "\\midrule",
    ]

    for item in guardrails["results"]:
        lines.append(
            f"{latex_escape(item['case'])} & "
            f"{latex_escape(item['environment'])} & "
            f"{latex_escape(item['expected'])} & "
            f"{latex_escape(item['actual'])} & "
            f"{fmt_yes_no(item['passed'])} \\\\"
        )

    lines.extend([
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table}",
    ])
    return "\n".join(lines)


def table_t8(tamper):
    lines = [
        "\\begingroup",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{3pt}",
        "\\begin{longtable}{@{}l l p{0.42\\textwidth} c c c p{0.18\\textwidth}@{}}",
        "\\caption{Expanded tamper-evidence matrix (T8) across SHA-256 manifests, "
        "Ed25519 signatures, replay-protection ledger, and signed hash-chained "
        "evidence. ``Detected'' is the observed verifier rejection.}",
        "\\label{tab:t8-tamper-matrix}\\\\",
        "\\toprule",
        "ID & Category & Case & Exp. det. & Obs. det. & Pass & Note \\\\",
        "\\midrule",
        "\\endfirsthead",
        "\\toprule",
        "ID & Category & Case & Exp. det. & Obs. det. & Pass & Note \\\\",
        "\\midrule",
        "\\endhead",
        "\\bottomrule",
        "\\endfoot",
    ]

    for row in tamper["rows"]:
        note = row.get("limitation") or ""
        category = row["category"].replace(
            "_", " "
        )
        lines.append(
            f"{latex_escape(row['id'])} & "
            f"{latex_escape(category)} & "
            f"{latex_escape(row['description'])} & "
            f"{fmt_yes_no(row['expected_detected'])} & "
            f"{fmt_yes_no(row['observed_detected'])} & "
            f"{fmt_yes_no(row['passed'])} & "
            f"{latex_escape(note) if note else '--'} \\\\"
        )

    lines.extend([
        "\\end{longtable}",
        "\\endgroup",
    ])
    return "\n".join(lines)


def table_t9(bench):
    params = bench["params"]

    lines = [
        "\\begin{table*}[t]",
        "\\centering",
        "\\caption{Quorum verification microbenchmark (T9). "
        f"{fmt_int(params['reps'])} timed repetitions after "
        f"{fmt_int(params['warmup'])} warm-up iterations per cell; "
        "wall-clock values in microseconds from "
        "\\texttt{time.perf\\_counter\\_ns}. All values are "
        "machine-dependent.}",
        "\\label{tab:t9-quorum-benchmark}",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{3.5pt}",
        "\\begin{tabular}{@{}rrrrrrrrrrr@{}}",
        "\\toprule",
        " & & & \\multicolumn{5}{c}{Full quorum verification ($\\mu$s)} & "
        "\\multicolumn{3}{c}{Component medians ($\\mu$s)} \\\\",
        "\\cmidrule(lr){4-8}\\cmidrule(lr){9-11}",
        "$m$ & $L$ & $R$ & Median & Mean & SD & p95 & p99 & Crypto & Ledger & Role match \\\\",
        "\\midrule",
    ]

    for cell in bench["cells"]:
        full = cell["full_ns"]
        lines.append(
            f"{fmt_int(cell['m'])} & "
            f"{fmt_int(cell['ledger_size'])} & "
            f"{fmt_int(cell['reps'])} & "
            f"{fmt_us(full['median'])} & "
            f"{fmt_us(full['mean'])} & "
            f"{fmt_us(full['sd'])} & "
            f"{fmt_us(full['p95'])} & "
            f"{fmt_us(full['p99'])} & "
            f"{fmt_us(cell['crypto_verify_ns']['median'])} & "
            f"{fmt_us(cell['ledger_scan_ns']['median'])} & "
            f"{fmt_us(cell['role_matching_ns']['median'])} \\\\"
        )

    lines.extend([
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table*}",
    ])
    return "\n".join(lines)


def table_t13(faults):
    lines = [
        "\\begingroup",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{3pt}",
        "\\begin{longtable}{@{}l p{0.25\\textwidth} r r r c c p{0.23\\textwidth}@{}}",
        "\\caption{Seeded fault-injection results (T13). Intervals are two-sided "
        "95\\% Wilson and exact Clopper--Pearson intervals over independent "
        "seeded trials. The final row is a seeded mixed-injection series.}",
        "\\label{tab:t13-fault-injection}\\\\",
        "\\toprule",
        "Cell & Injection mode & $N$ & Succ. & Rate & Wilson 95\\% & CP 95\\% & Observed outcome counts \\\\",
        "\\midrule",
        "\\endfirsthead",
        "\\toprule",
        "Cell & Injection mode & $N$ & Succ. & Rate & Wilson 95\\% & CP 95\\% & Observed outcome counts \\\\",
        "\\midrule",
        "\\endhead",
        "\\bottomrule",
        "\\endfoot",
    ]

    for cell in faults["cells"]:
        outcomes = ", ".join(
            f"{key}: {value}"
            for key, value in sorted(
                cell.get(
                    "observed_outcome_counts",
                    {},
                ).items()
            )
        )
        lines.append(
            f"{latex_escape(cell['mode'])} & "
            f"{latex_escape(cell['injection'])} & "
            f"{fmt_int(cell['trials'])} & "
            f"{fmt_int(cell['successes'])} & "
            f"{fmt_pct(cell['success_rate'], 2)} & "
            f"{fmt_ci_pct(cell['wilson_95'], 2)} & "
            f"{fmt_ci_pct(cell['clopper_pearson_95'], 2)} & "
            f"{latex_escape(outcomes)} \\\\"
        )

    lines.extend([
        "\\end{longtable}",
        "\\endgroup",
    ])
    return "\n".join(lines)


def table_t3(traceability):
    summary = traceability["summary"]
    lines = [
        "\\begingroup",
        "\\footnotesize",
        "\\setlength{\\tabcolsep}{4pt}",
        "\\begin{longtable}{@{}l p{0.47\\textwidth} l c c@{}}",
        "\\caption{Control-objective traceability matrix (T3). Every listed "
        "pytest node ID is validated against the JUnit XML artifact: "
        f"{fmt_int(summary['resolved_unique_node_ids'])}/"
        f"{fmt_int(summary['unique_node_ids'])} unique node IDs resolved "
        f"across {fmt_int(summary['objective_count'])} control objectives.}}",
        "\\label{tab:t3-control-traceability}\\\\",
        "\\toprule",
        "ID & Control objective & Formal invariants & Tests & Validated \\\\",
        "\\midrule",
        "\\endfirsthead",
        "\\toprule",
        "ID & Control objective & Formal invariants & Tests & Validated \\\\",
        "\\midrule",
        "\\endhead",
        "\\bottomrule",
        "\\endfoot",
    ]
    for objective in traceability["objectives"]:
        invariants = ", ".join(
            objective.get("formal_invariants", [])
        ) or "--"
        status = fmt_yes_no(objective["validated"])
        lines.append(
            f"{latex_escape(objective['id'])} & "
            f"{latex_escape(objective['objective'])} & "
            f"{latex_escape(invariants)} & "
            f"{fmt_int(objective['resolved_test_count'])}/"
            f"{fmt_int(objective['test_count'])} & "
            f"{status} \\\\"
        )
    lines.append("\\midrule")
    lines.append(
        "\\textbf{Total} & "
        f"{fmt_int(summary['objective_count'])} objectives & "
        "-- & "
        f"{fmt_int(summary['resolved_unique_node_ids'])}/"
        f"{fmt_int(summary['unique_node_ids'])} & "
        f"{fmt_yes_no(summary['all_resolved'])} \\\\"
    )
    lines.extend([
        "\\end{longtable}",
        "\\endgroup",
    ])
    return "\n".join(lines)


_UNIT_LATEX = {
    "s": "$\\mathrm{s}$",
    "s^-1": "$\\mathrm{s}^{-1}$",
    "dimensionless": "--",
}


def table_t10(params):
    tag_counts = params["tag_counts"]
    lines = [
        "\\begingroup",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{3pt}",
        "\\begin{longtable}{@{}l l l l p{0.45\\textwidth}@{}}",
        "\\caption{CTMC parameter register (T10): "
        f"{fmt_int(params['symbol_count'])} symbols, each tagged with "
        "strict provenance. Measured: "
        f"{fmt_int(tag_counts['measured'])}; assumed: "
        f"{fmt_int(tag_counts['assumed'])}; derived: "
        f"{fmt_int(tag_counts['derived'])}. The measured latencies come "
        f"from the baseline \\texttt{{{latex_escape(params['baseline_cell'])}}} "
        "quorum benchmark cell; the stress-profile branch probabilities "
        "come from the T13 mixed-injection series.}",
        "\\label{tab:t10-ctmc-parameters}\\\\",
        "\\toprule",
        "Symbol & Value & Unit & Tag & Description / source \\\\",
        "\\midrule",
        "\\endfirsthead",
        "\\toprule",
        "Symbol & Value & Unit & Tag & Description / source \\\\",
        "\\midrule",
        "\\endhead",
        "\\bottomrule",
        "\\endfoot",
    ]
    for item in params["parameters"]:
        unit = _UNIT_LATEX.get(
            item["unit"],
            latex_escape(item["unit"]),
        )
        lines.append(
            "\\texttt{"
            + latex_escape(item["symbol"])
            + "} & "
            + fmt_param(item["value"])
            + " & "
            + unit
            + " & "
            + latex_escape(item["tag"])
            + " & "
            + latex_escape(
                f"{item['description']} ({item['source']})"
            )
            + " \\\\"
        )
    lines.extend([
        "\\end{longtable}",
        "\\endgroup",
    ])
    return "\n".join(lines)


def table_t11(quorum):
    reference = quorum["reference_config"]
    lines = [
        "\\begin{table*}[t]",
        "\\centering",
        "\\caption{Quorum phase-type CTMC outcomes and role-semantics "
        "variants (T11). The reference transient state space tracks the "
        "accepted-approver mask and covered-role mask; absorbing outcomes "
        "are \\texttt{QuorumValid}, \\texttt{BlockedInsufficient}, and "
        "\\texttt{BlockedExpired}. The homogeneous 3-of-5 variant is "
        "included as the analytical comparison point. Validation errors "
        "are reported in T14.}",
        "\\label{tab:t11-quorum-ctmc}",
        "\\scriptsize",
        "\\begin{tabular}{@{}p{0.25\\textwidth} p{0.25\\textwidth} r r r r r@{}}",
        "\\toprule",
        "Variant & Quorum rule & States & $P_{\\mathrm{valid}}$ & "
        "$P_{\\mathrm{insuff}}$ & $P_{\\mathrm{expired}}$ & $E[T]$ (s) \\\\",
        "\\midrule",
    ]

    def outcome_row(label, rule, states, outcomes):
        return (
            f"{latex_escape(label)} & "
            f"{latex_escape(rule)} & "
            f"{latex_escape(states)} & "
            f"{fmt_float(outcomes['QuorumValid'], 4)} & "
            f"{fmt_float(outcomes['BlockedInsufficient'], 4)} & "
            f"{fmt_float(outcomes['BlockedExpired'], 4)} & "
            f"{fmt_float(outcomes['expected_time_s'], 2)} \\\\"
        )

    reference_states = (
        f"{fmt_int(quorum['transient_state_count'])}/"
        f"{fmt_int(quorum['state_count'])}"
    )
    lines.append(
        outcome_row(
            "reference_distinct_roles",
            "k="
            f"{fmt_int(reference['required_approvals'])}, roles="
            f"{','.join(reference['required_roles'])}",
            reference_states,
            quorum["reference_outcomes"],
        )
    )
    for variant in quorum["variants"]:
        if variant["label"] == "reference_distinct_roles":
            continue
        states = (
            f"{fmt_int(variant['transient_state_count'])}/"
            f"{fmt_int(variant['total_state_count'])}"
        )
        lines.append(
            outcome_row(
                variant["label"],
                variant["rules"],
                states,
                variant["outcomes"],
            )
        )
    lines.extend([
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table*}",
    ])
    return "\n".join(lines)


_HORIZON_LABELS = {
    0.0: "0",
    3600.0: "1 h",
    21600.0: "6 h",
    86400.0: "24 h",
    604800.0: "7 d",
    2592000.0: "30 d",
}


def table_t12(rollback):
    mc = rollback["validation"]["monte_carlo"]
    lines = [
        "\\begin{table*}[t]",
        "\\centering",
        "\\caption{Rollback/assurance CTMC state distributions over time "
        "(T12). Initial mass uses the T13 mixed-series stress profile "
        "(remediated, apply-failed, rolled-back, critical); "
        "\\texttt{ApplyFailed} and \\texttt{RolledBack} are absorbing safe "
        "containment states. The limiting row is the recurrent-class "
        "stationary limit plus absorbing mass. Seeded Monte Carlo "
        f"validation ({fmt_int(mc['trials'])} trials): max absolute error "
        f"{fmt_sci(mc['max_abs_error'], 3)}, tolerance "
        f"{fmt_sci(mc['tolerance_abs'], 3)}, max $z$ "
        f"{fmt_float(mc['max_z_score'], 3)}.}}",
        "\\label{tab:t12-rollback-ctmc}",
        "\\scriptsize",
        "\\begin{tabular}{@{}l r r r r r r@{}}",
        "\\toprule",
        "Horizon & Verified & Drifted & TamperDet. & Critical & "
        "ApplyFailed & RolledBack \\\\",
        "\\midrule",
    ]
    for row in rollback["distribution_rows"]:
        probabilities = row["probabilities"]
        horizon = _HORIZON_LABELS.get(
            float(row["time_s"]),
            f"{float(row['time_s']):g} s",
        )
        lines.append(
            f"{latex_escape(horizon)} & "
            + " & ".join(
                fmt_float(probabilities[state], 4)
                for state in (
                    "Verified",
                    "Drifted",
                    "TamperDetected",
                    "Critical",
                    "ApplyFailed",
                    "RolledBack",
                )
            )
            + " \\\\"
        )
    limiting = rollback["limiting_distribution"]
    lines.append("\\midrule")
    lines.append(
        "Limiting & "
        + " & ".join(
            fmt_float(limiting[state], 4)
            for state in (
                "Verified",
                "Drifted",
                "TamperDetected",
                "Critical",
                "ApplyFailed",
                "RolledBack",
            )
        )
        + " \\\\"
    )
    lines.extend([
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table*}",
    ])
    return "\n".join(lines)


def table_t14(quorum, rollback):
    closed_form = quorum["validation"]["closed_form"]
    quorum_mc = quorum["validation"]["monte_carlo"]
    rollback_mc = rollback["validation"]["monte_carlo"]
    residual = rollback["validation"][
        "stationary_residual_max_abs"
    ]

    validation_rows = [
        (
            "Quorum closed-form max $|\\mathrm{error}|$",
            fmt_sci(closed_form["max_abs_error"], 3),
            fmt_yes_no(closed_form["passed"]),
        ),
        (
            "Quorum closed-form threshold",
            fmt_sci(closed_form["threshold"], 1),
            "--",
        ),
        (
            "Quorum MC max $|\\mathrm{error}|$",
            fmt_sci(quorum_mc["max_abs_error"], 3),
            fmt_yes_no(quorum_mc["passed"]),
        ),
        (
            "Quorum MC tolerance",
            fmt_sci(quorum_mc["tolerance_abs"], 3),
            f"$z_{{\\max}}={fmt_float(quorum_mc['max_z_score'], 3)}$",
        ),
        (
            "Rollback MC max $|\\mathrm{error}|$",
            fmt_sci(rollback_mc["max_abs_error"], 3),
            fmt_yes_no(rollback_mc["passed"]),
        ),
        (
            "Rollback MC tolerance",
            fmt_sci(rollback_mc["tolerance_abs"], 3),
            f"$z_{{\\max}}={fmt_float(rollback_mc['max_z_score'], 3)}$",
        ),
        (
            "Rollback stationary residual",
            fmt_sci(residual, 3),
            fmt_yes_no(
                rollback["validation"]["all_passed"]
            ),
        ),
    ]

    lines = [
        "\\begin{table*}[t]",
        "\\centering",
        "\\caption{CTMC validation and parameter sensitivity (T14). "
        "Panel A checks the pure-Python uniformization/linear solver "
        "against closed-form k-of-n expressions and seeded Monte Carlo "
        f"simulations (quorum: {fmt_int(quorum_mc['trials'])} trials; "
        f"rollback: {fmt_int(rollback_mc['trials'])} trials). Panels B "
        "and C vary one symbol at a time around the assumed reference "
        "rates in the parameter register (T10).}",
        "\\label{tab:t14-ctmc-validation-sensitivity}",
        "\\scriptsize",
        "\\begin{tabular}{@{}l r l@{}}",
        "\\toprule",
        "\\multicolumn{3}{@{}l}{\\textbf{Panel A: solver validation}} \\\\",
        "\\midrule",
        "Check & Value & Status \\\\",
        "\\midrule",
    ]
    for check, value, status in validation_rows:
        lines.append(f"{check} & {value} & {status} \\\\")

    lines.extend([
        "\\bottomrule",
        "\\end{tabular}",
        "\\par\\vspace{4pt}",
        "\\begin{tabular}{@{}l p{0.16\\textwidth} r r r r@{}}",
        "\\toprule",
        "\\multicolumn{6}{@{}l}{\\textbf{Panel B: quorum sensitivity}} \\\\",
        "\\midrule",
        "Scenario & Change & $P_{\\mathrm{valid}}$ & "
        "$P_{\\mathrm{insuff}}$ & $P_{\\mathrm{expired}}$ & $E[T]$ (s) \\\\",
        "\\midrule",
    ])
    for row in quorum["sensitivity"]:
        lines.append(
            f"{latex_escape(row['scenario'])} & "
            f"{latex_escape(row['changed_symbol'])} & "
            f"{fmt_float(row['QuorumValid'], 4)} & "
            f"{fmt_float(row['BlockedInsufficient'], 4)} & "
            f"{fmt_float(row['BlockedExpired'], 4)} & "
            f"{fmt_float(row['expected_time_s'], 2)} \\\\"
        )

    lines.extend([
        "\\bottomrule",
        "\\end{tabular}",
        "\\par\\vspace{4pt}",
        "\\begin{tabular}{@{}l p{0.17\\textwidth} r r r r@{}}",
        "\\toprule",
        "\\multicolumn{6}{@{}l}{\\textbf{Panel C: rollback/assurance sensitivity}} \\\\",
        "\\midrule",
        "Scenario & Change & Limiting verified & Limiting attention & "
        "$P_{\\mathrm{verified}}(24\\mathrm{h})$ & "
        "$P_{\\mathrm{critical}}(24\\mathrm{h})$ \\\\",
        "\\midrule",
    ])
    for row in rollback["sensitivity"]:
        lines.append(
            f"{latex_escape(row['scenario'])} & "
            f"{latex_escape(row['changed_symbol'])} & "
            f"{fmt_float(row['limiting_verified'], 4)} & "
            f"{fmt_float(row['limiting_attention'], 4)} & "
            f"{fmt_float(row['p_verified_24h'], 4)} & "
            f"{fmt_float(row['p_critical_24h'], 4)} \\\\"
        )

    lines.extend([
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table*}",
    ])
    return "\n".join(lines)


def table_t15(model_checking, trace_replay, traceability):
    exploration = model_checking["exploration"]
    trace_summary = trace_replay["summary"]
    suites = trace_replay["suites"]
    tla = model_checking["tla_specification"]
    tlc = model_checking["tlc"]
    tla_checks = tla["syntax_checks"]
    traceability_summary = traceability["summary"]

    rows = [
        (
            "Model",
            "Identifier / primary oracle",
            f"{model_checking['model']} / {model_checking['oracle']}",
        ),
        (
            "Explore",
            "Initial states",
            fmt_int(exploration["initial_state_count"]),
        ),
        (
            "Explore",
            "Generated states",
            fmt_int(exploration["generated_states"]),
        ),
        (
            "Explore",
            "Distinct reachable states",
            fmt_int(exploration["distinct_states"]),
        ),
        (
            "Explore",
            "Transitions (explored / distinct)",
            f"{fmt_int(exploration['explored_transitions'])}/"
            f"{fmt_int(exploration['distinct_transitions'])}",
        ),
        (
            "Explore",
            "Diameter (BFS depth)",
            fmt_int(exploration["diameter"]),
        ),
        (
            "Explore",
            "Action labels",
            fmt_int(len(exploration["labels"])),
        ),
    ]
    for invariant in model_checking["invariants"]:
        rows.append((
            "Invariant",
            f"{invariant['id']} {invariant['name']} "
            f"({fmt_int(invariant['checked_states'])} checked, "
            f"{fmt_int(invariant['violations'])} violations)",
            "pass" if invariant["passed"] else "FAIL",
        ))
    rows.extend([
        (
            "TLA+",
            "Structural syntax checks passed",
            f"{sum(1 for value in tla_checks.values() if value)}/"
            f"{len(tla_checks)}",
        ),
        (
            "TLC",
            "Available / validation passed",
            (
                "yes / "
                + fmt_yes_no(tlc.get("passed") is True)
                if tlc.get("available")
                else "no (Python BFS primary oracle)"
            ),
        ),
        (
            "Replay",
            "Observed traces included in LTS",
            f"{fmt_int(trace_summary['included_trace_count'])}/"
            f"{fmt_int(trace_summary['observed_trace_count'])}",
        ),
        (
            "Replay",
            "T4 guard-kill traces included",
            f"{fmt_int(suites['T4']['included_count'])}/"
            f"{fmt_int(suites['T4']['trace_count'])}",
        ),
        (
            "Replay",
            "T5 outcome traces included",
            f"{fmt_int(suites['T5']['included_count'])}/"
            f"{fmt_int(suites['T5']['trace_count'])}",
        ),
        (
            "Replay",
            "T13 fault-cell trace signatures included",
            f"{fmt_int(suites['T13']['included_count'])}/"
            f"{fmt_int(suites['T13']['trace_count'])}",
        ),
        (
            "Replay",
            "Trial-weighted traces included",
            f"{fmt_int(trace_summary['trial_weighted_included_count'])}/"
            f"{fmt_int(trace_summary['trial_weighted_trace_count'])}",
        ),
        (
            "Replay",
            "Terminal states matched",
            f"{fmt_int(trace_summary['terminal_state_matched'])}/"
            f"{fmt_int(trace_summary['terminal_state_checked'])}",
        ),
        (
            "Replay",
            "Observed action labels",
            f"{fmt_int(trace_summary['observed_label_count'])}/"
            f"{fmt_int(len(model_checking['exploration']['labels']))}",
        ),
        (
            "Traceability",
            "Control objectives validated",
            f"{fmt_int(traceability_summary['objective_count'])}/"
            f"{fmt_int(traceability_summary['objective_count'])}",
        ),
        (
            "Traceability",
            "Unique pytest node IDs resolved",
            f"{fmt_int(traceability_summary['resolved_unique_node_ids'])}/"
            f"{fmt_int(traceability_summary['unique_node_ids'])}",
        ),
    ])

    lines = [
        "\\begingroup",
        "\\scriptsize",
        "\\setlength{\\tabcolsep}{3pt}",
        "\\begin{longtable}{@{}l p{0.48\\textwidth} p{0.3\\textwidth}@{}}",
        "\\caption{Formal verification and runtime trace-replay conformance "
        "(T15). The Python explicit-state checker explores the exact "
        "fail-closed transition relation breadth-first and reports the "
        "reachable state space, diameter, and invariant results; if TLC is "
        "unavailable the BFS oracle is authoritative. Runtime traces from "
        "T4, T5, and T13 are replayed against the same labeled transition "
        "system with quorum-collector actions treated as silent internal "
        "events.}",
        "\\label{tab:t15-formal-verification}\\\\",
        "\\toprule",
        "Group & Check & Result \\\\",
        "\\midrule",
        "\\endfirsthead",
        "\\toprule",
        "Group & Check & Result \\\\",
        "\\midrule",
        "\\endhead",
        "\\bottomrule",
        "\\endfoot",
    ]
    for group, check, result in rows:
        lines.append(
            f"{latex_escape(group)} & "
            f"{latex_escape(check)} & "
            f"{latex_escape(result)} \\\\"
        )
    lines.extend([
        "\\end{longtable}",
        "\\endgroup",
    ])
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# numbers*.tex macros
# ---------------------------------------------------------------------------


def build_macros(
    env,
    inventory,
    evaluation,
    guard,
    outcome,
    tamper,
    bench,
    faults,
    model_checking,
    ctmc_params,
    ctmc_quorum,
    ctmc_rollback,
    trace_replay,
    traceability,
):
    macros = {}

    def add(name, value):
        if not name.isalpha():
            raise ValueError(
                f"LaTeX macro name must contain letters only: {name}"
            )
        macros[name] = str(value)

    totals = inventory["totals"]
    add("NumTestCollected", fmt_int(totals["tests"]))
    add("NumTestPassed", fmt_int(totals["passed"]))
    add("NumTestFailed", fmt_int(totals["failed"]))
    add("NumTestSkipped", fmt_int(totals["skipped"]))
    add("NumTestErrors", fmt_int(totals["errors"]))
    add("NumTestFiles", fmt_int(totals["file_count"]))
    add(
        "NumTestDurationSeconds",
        fmt_float(totals["duration_seconds"], 3),
    )

    repository = env["repository"]
    platform = env["platform"]
    runtime = env["runtime"]
    add(
        "EnvGitCommitShort",
        latex_escape(
            repository.get("git_commit_short")
            or "unknown"
        ),
    )
    add(
        "EnvWorkingTreeDirty",
        fmt_yes_no(
            repository["working_tree_dirty"]
        ),
    )
    add(
        "NumEnvDirtyEntries",
        fmt_int(repository["dirty_entry_count"]),
    )
    add(
        "EnvPythonVersion",
        latex_escape(runtime["python_version"]),
    )
    add(
        "EnvOsRelease",
        latex_escape(
            f'{platform["system"]} {platform["release"]}'
        ),
    )
    add(
        "NumEnvCpuLogical",
        fmt_int(platform["cpu_logical_count"]),
    )
    if platform.get("memory_total_gib") is not None:
        add(
            "NumEnvMemoryGiB",
            fmt_float(
                platform["memory_total_gib"],
                2,
            ),
        )
    add(
        "NumEnvInputFiles",
        fmt_int(env["inputs"]["file_count"]),
    )

    detection = evaluation["detection"]
    add("NumEvalScenarios", fmt_int(detection["scenarios"]))
    add(
        "NumEvalConditionEvaluations",
        fmt_int(
            detection["condition_evaluations"]
        ),
    )
    add(
        "NumEvalTruePositives",
        fmt_int(detection["true_positives"]),
    )
    add(
        "NumEvalFalsePositives",
        fmt_int(detection["false_positives"]),
    )
    add(
        "NumEvalTrueNegatives",
        fmt_int(detection["true_negatives"]),
    )
    add(
        "NumEvalInScopeFalseNegatives",
        fmt_int(
            detection[
                "false_negatives_in_scope"
            ]
        ),
    )
    add(
        "NumEvalUncoveredCases",
        fmt_int(detection["uncovered_cases"]),
    )
    add(
        "NumEvalInjectedMisconfigurations",
        fmt_int(
            detection[
                "injected_misconfigurations"
            ]
        ),
    )
    add(
        "NumEvalPrecision",
        fmt_pct(detection["precision"]),
    )
    add(
        "NumEvalRecallInScope",
        fmt_pct(detection["recall_in_scope"]),
    )
    add(
        "NumEvalRecallCorpus",
        fmt_pct(detection["recall_corpus"]),
    )
    add(
        "NumEvalFOneInScope",
        fmt_pct(detection["f1_in_scope"]),
    )
    add(
        "NumEvalFalsePositiveRate",
        fmt_pct(detection["false_positive_rate"]),
    )
    add(
        "NumEvalSpecificity",
        fmt_pct(detection["specificity"]),
    )
    add(
        "NumEvalAccuracy",
        fmt_pct(detection["accuracy"]),
    )

    guardrails = evaluation["guardrails"]
    add(
        "NumGuardrailCases",
        fmt_int(guardrails["cases"]),
    )
    add(
        "NumGuardrailPassed",
        fmt_int(guardrails["passed"]),
    )

    evidence = evaluation["evidence"]
    evidence_checks = [
        "signature_valid",
        "tamper_detected",
        "wrong_key_rejected",
        "chain_valid",
        "deletion_detected",
    ]
    add(
        "NumEvidenceChecksPassed",
        fmt_int(
            sum(
                1
                for key in evidence_checks
                if evidence.get(key) is True
            )
        ),
    )
    add(
        "NumEvidenceChecksTotal",
        fmt_int(len(evidence_checks)),
    )

    add("NumGuardKillRows", fmt_int(guard["row_count"]))
    add(
        "NumGuardKillPassed",
        fmt_int(guard["passed_count"]),
    )

    add("NumOutcomeRows", fmt_int(outcome["row_count"]))
    add(
        "NumOutcomePassed",
        fmt_int(outcome["passed_count"]),
    )
    counts = outcome["counts"]
    add(
        "NumOutcomeExecuted",
        fmt_int(counts["executed"]),
    )
    add("NumOutcomeDryRun", fmt_int(counts["dry_run"]))
    add("NumOutcomeBlocked", fmt_int(counts["blocked"]))
    add(
        "NumOutcomeMutations",
        fmt_int(counts["mutations_observed"]),
    )
    add(
        "NumOutcomeGatePass",
        fmt_int(counts["gate_pass"]),
    )
    add(
        "NumOutcomeGateFail",
        fmt_int(counts["gate_fail"]),
    )

    add("NumTamperRows", fmt_int(tamper["row_count"]))
    add(
        "NumTamperPassed",
        fmt_int(tamper["passed_count"]),
    )
    add(
        "NumTamperControls",
        fmt_int(tamper["controls"]),
    )
    add(
        "NumTamperCases",
        fmt_int(tamper["tamper_cases"]),
    )
    add(
        "NumTamperExpectedDetected",
        fmt_int(
            tamper[
                "tamper_cases_expected_detected"
            ]
        ),
    )
    add(
        "NumTamperDetected",
        fmt_int(
            tamper["tamper_cases_detected"]
        ),
    )
    add(
        "NumTamperLimitations",
        fmt_int(
            tamper[
                "expected_undetectable_limitations"
            ]
        ),
    )

    params = bench["params"]
    add("NumQuorumCells", fmt_int(bench["cell_count"]))
    add("NumQuorumReps", fmt_int(params["reps"]))
    add("NumQuorumWarmup", fmt_int(params["warmup"]))

    def _find_cell(predicate):
        for cell in bench["cells"]:
            if predicate(cell):
                return cell
        return None

    baseline_cell = _find_cell(
        lambda cell: cell["m"] == 2
        and cell["ledger_size"] == 0
    ) or bench["cells"][0]
    worst_cell = max(
        bench["cells"],
        key=lambda cell: (
            cell["m"],
            cell["ledger_size"],
        ),
    )

    add(
        "NumQuorumBaselineFullMedianUs",
        fmt_us(baseline_cell["full_ns"]["median"]),
    )
    add(
        "NumQuorumBaselineCryptoMedianUs",
        fmt_us(
            baseline_cell[
                "crypto_verify_ns"
            ]["median"]
        ),
    )
    add(
        "NumQuorumBaselineLedgerMedianUs",
        fmt_us(
            baseline_cell["ledger_scan_ns"][
                "median"
            ]
        ),
    )
    add(
        "NumQuorumBaselineRoleMedianUs",
        fmt_us(
            baseline_cell[
                "role_matching_ns"
            ]["median"]
        ),
    )
    add(
        "NumQuorumWorstFullMedianUs",
        fmt_us(worst_cell["full_ns"]["median"]),
    )
    add(
        "NumQuorumWorstLedgerMedianUs",
        fmt_us(
            worst_cell["ledger_scan_ns"][
                "median"
            ]
        ),
    )

    add(
        "NumFaultCells",
        fmt_int(faults["summary"]["cell_count"]),
    )
    add(
        "NumFaultTrials",
        fmt_int(faults["summary"]["total_trials"]),
    )
    add(
        "NumFaultSuccesses",
        fmt_int(
            faults["summary"]["total_successes"]
        ),
    )
    add(
        "NumFaultOverallRate",
        fmt_pct(
            faults["summary"]["overall_rate"],
            2,
        ),
    )
    add(
        "NumFaultOverallWilsonLow",
        fmt_pct(
            faults["summary"][
                "overall_wilson_95"
            ][0],
            2,
        ),
    )
    add(
        "NumFaultOverallWilsonHigh",
        fmt_pct(
            faults["summary"][
                "overall_wilson_95"
            ][1],
            2,
        ),
    )
    add(
        "NumFaultOverallCPLow",
        fmt_pct(
            faults["summary"][
                "overall_clopper_pearson_95"
            ][0],
            2,
        ),
    )
    add(
        "NumFaultOverallCPHigh",
        fmt_pct(
            faults["summary"][
                "overall_clopper_pearson_95"
            ][1],
            2,
        ),
    )

    cells_by_mode = {
        cell["mode"]: cell
        for cell in faults["cells"]
    }

    for macro_prefix, mode in [
        ("NumFaultRollback", "verification_returns_false"),
        ("NumFaultApplyFail", "atomic_apply_replace_failure"),
        (
            "NumFaultCritical",
            "rollback_write_io_failure",
        ),
        (
            "NumFaultMixed",
            "seeded_mixed_fault_series",
        ),
    ]:
        cell = cells_by_mode.get(mode)
        if cell is None:
            continue

        add(
            macro_prefix + "Trials",
            fmt_int(cell["trials"]),
        )
        add(
            macro_prefix + "Successes",
            fmt_int(cell["successes"]),
        )
        add(
            macro_prefix + "Rate",
            fmt_pct(cell["success_rate"], 2),
        )
        add(
            macro_prefix + "WilsonLow",
            fmt_pct(cell["wilson_95"][0], 2),
        )
        add(
            macro_prefix + "WilsonHigh",
            fmt_pct(cell["wilson_95"][1], 2),
        )
        add(
            macro_prefix + "CPLow",
            fmt_pct(
                cell["clopper_pearson_95"][0],
                2,
            ),
        )
        add(
            macro_prefix + "CPHigh",
            fmt_pct(
                cell["clopper_pearson_95"][1],
                2,
            ),
        )

    # T3 traceability
    trace_summary = traceability["summary"]
    add(
        "NumTraceObjectives",
        fmt_int(trace_summary["objective_count"]),
    )
    add(
        "NumTraceReferencedTests",
        fmt_int(trace_summary["referenced_test_entries"]),
    )
    add(
        "NumTraceUniqueNodeIds",
        fmt_int(trace_summary["unique_node_ids"]),
    )
    add(
        "NumTraceResolvedUniqueNodeIds",
        fmt_int(
            trace_summary["resolved_unique_node_ids"]
        ),
    )

    # T10 CTMC parameter register
    add(
        "NumCtmcSymbols",
        fmt_int(ctmc_params["symbol_count"]),
    )
    add(
        "NumCtmcMeasured",
        fmt_int(ctmc_params["tag_counts"]["measured"]),
    )
    add(
        "NumCtmcAssumed",
        fmt_int(ctmc_params["tag_counts"]["assumed"]),
    )
    add(
        "NumCtmcDerived",
        fmt_int(ctmc_params["tag_counts"]["derived"]),
    )

    # T11 quorum CTMC
    quorum_outcomes = ctmc_quorum["reference_outcomes"]
    add(
        "NumQuorumCtmcStates",
        fmt_int(ctmc_quorum["state_count"]),
    )
    add(
        "NumQuorumCtmcTransientStates",
        fmt_int(ctmc_quorum["transient_state_count"]),
    )
    add(
        "NumQuorumCtmcValidProb",
        fmt_float(quorum_outcomes["QuorumValid"], 4),
    )
    add(
        "NumQuorumCtmcInsufficientProb",
        fmt_float(
            quorum_outcomes["BlockedInsufficient"],
            4,
        ),
    )
    add(
        "NumQuorumCtmcExpiredProb",
        fmt_float(
            quorum_outcomes["BlockedExpired"],
            4,
        ),
    )
    add(
        "NumQuorumCtmcExpectedTimeS",
        fmt_float(quorum_outcomes["expected_time_s"], 2),
    )
    quorum_cf = ctmc_quorum["validation"]["closed_form"]
    add(
        "NumQuorumCtmcClosedFormMaxError",
        fmt_sci(quorum_cf["max_abs_error"], 3),
    )
    add(
        "NumQuorumCtmcClosedFormThreshold",
        fmt_sci(quorum_cf["threshold"], 1),
    )
    quorum_mc = ctmc_quorum["validation"]["monte_carlo"]
    add(
        "NumQuorumCtmcMcTrials",
        fmt_int(quorum_mc["trials"]),
    )
    add(
        "NumQuorumCtmcMcMaxError",
        fmt_sci(quorum_mc["max_abs_error"], 3),
    )
    add(
        "NumQuorumCtmcMcTolerance",
        fmt_sci(quorum_mc["tolerance_abs"], 3),
    )
    add(
        "NumQuorumCtmcMcMaxZ",
        fmt_float(quorum_mc["max_z_score"], 3),
    )
    add(
        "NumQuorumCtmcVariants",
        fmt_int(len(ctmc_quorum["variants"])),
    )
    add(
        "NumQuorumCtmcSensitivityScenarios",
        fmt_int(len(ctmc_quorum["sensitivity"])),
    )

    # T12 rollback/assurance CTMC
    add(
        "NumRollbackCtmcStates",
        fmt_int(len(ctmc_rollback["states"])),
    )
    add(
        "NumRollbackCtmcLimitingVerified",
        fmt_float(
            ctmc_rollback["limiting_assurance_verified"],
            4,
        ),
    )
    add(
        "NumRollbackCtmcLimitingAttention",
        fmt_float(
            ctmc_rollback["limiting_assurance_attention"],
            4,
        ),
    )
    rollback_mc = ctmc_rollback["validation"][
        "monte_carlo"
    ]
    add(
        "NumRollbackCtmcMcTrials",
        fmt_int(rollback_mc["trials"]),
    )
    add(
        "NumRollbackCtmcMcMaxError",
        fmt_sci(rollback_mc["max_abs_error"], 3),
    )
    add(
        "NumRollbackCtmcMcTolerance",
        fmt_sci(rollback_mc["tolerance_abs"], 3),
    )
    add(
        "NumRollbackCtmcMcMaxZ",
        fmt_float(rollback_mc["max_z_score"], 3),
    )
    add(
        "NumRollbackCtmcStationaryResidual",
        fmt_sci(
            ctmc_rollback["validation"][
                "stationary_residual_max_abs"
            ],
            3,
        ),
    )
    add(
        "NumRollbackCtmcSensitivityScenarios",
        fmt_int(len(ctmc_rollback["sensitivity"])),
    )

    # T15 model checking and trace replay
    exploration = model_checking["exploration"]
    add(
        "NumFormalInitialStates",
        fmt_int(exploration["initial_state_count"]),
    )
    add(
        "NumFormalGeneratedStates",
        fmt_int(exploration["generated_states"]),
    )
    add(
        "NumFormalDistinctStates",
        fmt_int(exploration["distinct_states"]),
    )
    add(
        "NumFormalTransitions",
        fmt_int(exploration["explored_transitions"]),
    )
    add(
        "NumFormalDistinctTransitions",
        fmt_int(exploration["distinct_transitions"]),
    )
    add(
        "NumFormalDiameter",
        fmt_int(exploration["diameter"]),
    )
    add(
        "NumFormalActionLabels",
        fmt_int(len(exploration["labels"])),
    )
    add(
        "NumFormalInvariants",
        fmt_int(model_checking["invariant_count"]),
    )
    add(
        "NumFormalInvariantsPassed",
        fmt_int(model_checking["invariants_passed"]),
    )
    add(
        "NumFormalAiGuardedFiles",
        fmt_int(
            model_checking["s7_ai_non_interference"][
                "checked_file_count"
            ]
        ),
    )
    tla_checks = model_checking["tla_specification"][
        "syntax_checks"
    ]
    add(
        "NumFormalTlaChecks",
        fmt_int(len(tla_checks)),
    )
    add(
        "NumFormalTlaChecksPassed",
        fmt_int(
            sum(
                1
                for value in tla_checks.values()
                if value
            )
        ),
    )
    replay_summary = trace_replay["summary"]
    add(
        "NumTraceReplayObservedTraces",
        fmt_int(replay_summary["observed_trace_count"]),
    )
    add(
        "NumTraceReplayIncludedTraces",
        fmt_int(replay_summary["included_trace_count"]),
    )
    add(
        "NumTraceReplayTerminalChecked",
        fmt_int(replay_summary["terminal_state_checked"]),
    )
    add(
        "NumTraceReplayTerminalMatched",
        fmt_int(replay_summary["terminal_state_matched"]),
    )
    add(
        "NumTraceReplayTrials",
        fmt_int(
            replay_summary["trial_weighted_trace_count"]
        ),
    )
    add(
        "NumTraceReplayTrialsIncluded",
        fmt_int(
            replay_summary[
                "trial_weighted_included_count"
            ]
        ),
    )
    add(
        "NumTraceReplayObservedLabels",
        fmt_int(replay_summary["observed_label_count"]),
    )
    suites = trace_replay["suites"]
    add(
        "NumTraceReplayGuardTraces",
        fmt_int(suites["T4"]["trace_count"]),
    )
    add(
        "NumTraceReplayOutcomeTraces",
        fmt_int(suites["T5"]["trace_count"]),
    )
    add(
        "NumTraceReplayFaultSignatures",
        fmt_int(suites["T13"]["trace_count"]),
    )
    add(
        "NumTraceReplayFaultStartStates",
        fmt_int(
            trace_replay["lts"][
                "t13_planned_start_state_count"
            ]
        ),
    )

    return macros


ENVIRONMENT_MACRO_NAMES = frozenset(
    {
        "EnvGitCommitShort",
        "EnvOsRelease",
        "EnvPythonVersion",
        "EnvWorkingTreeDirty",
        "NumEnvCpuLogical",
        "NumEnvDirtyEntries",
        "NumEnvInputFiles",
        "NumEnvMemoryGiB",
        "NumTestDurationSeconds",
        "NumTestPassed",
        "NumTestSkipped",
    }
)


def is_environment_macro(name):
    """Return True when a macro legitimately varies by host or platform."""
    return (
        name in ENVIRONMENT_MACRO_NAMES
        or name.startswith("Env")
        or name.startswith("NumEnv")
        or "MedianUs" in name
        or "P95" in name
        or "P99" in name
        or name.endswith("DurationSeconds")
    )


def split_macros(macros):
    """Partition macros into deterministic (frozen) and environment sets."""
    frozen = {
        name: value
        for name, value in macros.items()
        if not is_environment_macro(name)
    }
    environment = {
        name: value
        for name, value in macros.items()
        if is_environment_macro(name)
    }
    if (
        set(frozen) & set(environment)
        or (set(frozen) | set(environment)) != set(macros)
    ):
        raise ValueError(
            "Frozen and environment macro sets must partition "
            "the generated macros"
        )
    return frozen, environment


def render_macro_tex(macros, header):
    lines = list(header)
    for name in sorted(macros):
        lines.append(
            f"\\newcommand{{\\{name}}}{{{macros[name]}}}"
        )
    return "\n".join(lines) + "\n"


def render_numbers_tex():
    return (
        "% Generated by scripts/build_paper_tables.py -- do not edit by hand.\n"
        "% numbers_frozen.tex is hash-pinned in numbers_frozen.sha256.\n"
        "% numbers_env.tex carries host- and platform-dependent values.\n"
        "\\input{numbers_frozen.tex}\n"
        "\\input{numbers_env.tex}\n"
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def build_paper_tables(
    *,
    artifacts_dir=None,
    evaluation_summary=None,
    junit_xml=None,
    output_dir=None,
):
    artifacts_dir = Path(
        artifacts_dir or DEFAULT_ARTIFACT_DIR
    )
    evaluation_summary = Path(
        evaluation_summary
        or DEFAULT_EVALUATION_SUMMARY
    )
    junit_xml = Path(
        junit_xml or DEFAULT_JUNIT_XML
    )
    output_dir = Path(
        output_dir or DEFAULT_OUTPUT_DIR
    )

    missing = [
        str(artifacts_dir / name)
        for name in REQUIRED_ARTIFACTS
        if not (artifacts_dir / name).exists()
    ]

    if missing:
        raise FileNotFoundError(
            "Missing experiment artifacts:\n  "
            + "\n  ".join(missing)
            + "\nRun `python -m experiments.run_all` first."
        )

    if not evaluation_summary.exists():
        raise FileNotFoundError(
            "Missing evaluation summary: "
            f"{evaluation_summary}. "
            "Run `python -m evaluation.run_all` first."
        )

    if not junit_xml.exists():
        raise FileNotFoundError(
            "Missing JUnit XML: "
            f"{junit_xml}. Run pytest with "
            "`--junitxml=artifacts/paper/pytest_junit.xml` first."
        )

    env = _read_json(
        artifacts_dir / "env_manifest.json"
    )
    guard = _read_json(
        artifacts_dir / "guard_kill_matrix.json"
    )
    outcome = _read_json(
        artifacts_dir / "outcome_matrix.json"
    )
    tamper = _read_json(
        artifacts_dir / "tamper_matrix.json"
    )
    bench = _read_json(
        artifacts_dir / "quorum_bench.json"
    )
    faults = _read_json(
        artifacts_dir / "fault_injection.json"
    )
    model_checking = _read_json(
        artifacts_dir / "model_checking.json"
    )
    ctmc_params = _read_json(
        artifacts_dir / "ctmc_params.json"
    )
    ctmc_quorum = _read_json(
        artifacts_dir / "ctmc_quorum.json"
    )
    ctmc_rollback = _read_json(
        artifacts_dir / "ctmc_rollback.json"
    )
    trace_replay = _read_json(
        artifacts_dir / "trace_replay.json"
    )
    traceability = _read_json(
        artifacts_dir / "traceability.json"
    )
    evaluation = _read_json(evaluation_summary)
    inventory = parse_junit_inventory(junit_xml)

    tables = [
        ("T1", "tab:t1-env-manifest", table_t1(env), 11),
        (
            "T2",
            "tab:t2-pytest-inventory",
            table_t2(inventory),
            inventory["totals"]["file_count"] + 1,
        ),
        (
            "T3",
            "tab:t3-control-traceability",
            table_t3(traceability),
            traceability["summary"]["objective_count"] + 1,
        ),
        (
            "T4",
            "tab:t4-guard-kill-matrix",
            table_t4(guard),
            guard["row_count"],
        ),
        (
            "T5",
            "tab:t5-outcome-matrix",
            table_t5(outcome),
            outcome["row_count"],
        ),
        ("T6", "tab:t6-detection-eval", table_t6(evaluation), 5 + 1 + 12),
        (
            "T7",
            "tab:t7-guardrails",
            table_t7(evaluation),
            len(
                evaluation["guardrails"][
                    "results"
                ]
            ),
        ),
        (
            "T8",
            "tab:t8-tamper-matrix",
            table_t8(tamper),
            tamper["row_count"],
        ),
        (
            "T9",
            "tab:t9-quorum-benchmark",
            table_t9(bench),
            bench["cell_count"],
        ),
        (
            "T10",
            "tab:t10-ctmc-parameters",
            table_t10(ctmc_params),
            ctmc_params["symbol_count"],
        ),
        (
            "T11",
            "tab:t11-quorum-ctmc",
            table_t11(ctmc_quorum),
            len(ctmc_quorum["variants"]),
        ),
        (
            "T12",
            "tab:t12-rollback-ctmc",
            table_t12(ctmc_rollback),
            len(ctmc_rollback["distribution_rows"]) + 1,
        ),
        (
            "T13",
            "tab:t13-fault-injection",
            table_t13(faults),
            len(faults["cells"]),
        ),
        (
            "T14",
            "tab:t14-ctmc-validation-sensitivity",
            table_t14(ctmc_quorum, ctmc_rollback),
            7
            + len(ctmc_quorum["sensitivity"])
            + len(ctmc_rollback["sensitivity"]),
        ),
        (
            "T15",
            "tab:t15-formal-verification",
            table_t15(
                model_checking,
                trace_replay,
                traceability,
            ),
            len(model_checking["invariants"]) + 23,
        ),
    ]

    macros = build_macros(
        env,
        inventory,
        evaluation,
        guard,
        outcome,
        tamper,
        bench,
        faults,
        model_checking,
        ctmc_params,
        ctmc_quorum,
        ctmc_rollback,
        trace_replay,
        traceability,
    )

    frozen_macros, env_macros = split_macros(macros)

    output_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    numbers_path = output_dir / "numbers.tex"
    frozen_path = output_dir / "numbers_frozen.tex"
    env_path = output_dir / "numbers_env.tex"
    frozen_sha_path = output_dir / "numbers_frozen.sha256"
    tables_path = (
        output_dir / "tables_empirical.tex"
    )

    numbers_path.write_text(
        render_numbers_tex(),
        encoding="utf-8",
        newline="\n",
    )

    frozen_path.write_text(
        render_macro_tex(
            frozen_macros,
            (
                "% Generated by scripts/build_paper_tables.py "
                "-- deterministic macros.",
                "% Hash-pinned by numbers_frozen.sha256; do not edit by hand.",
            ),
        ),
        encoding="utf-8",
        newline="\n",
    )
    frozen_sha256 = _sha256_file(frozen_path)
    frozen_sha_path.write_text(
        f"{frozen_sha256}  numbers_frozen.tex\n",
        encoding="utf-8",
        newline="\n",
    )

    env_path.write_text(
        render_macro_tex(
            env_macros,
            (
                "% Generated by scripts/build_paper_tables.py "
                "-- host/platform macros.",
                "% Not covered by numbers_frozen.sha256; regenerate per host.",
            ),
        ),
        encoding="utf-8",
        newline="\n",
    )

    header = (
        "% Generated by scripts/build_paper_tables.py -- do not edit by hand.\n"
        "% Requires: \\usepackage{booktabs}\n"
        "% Requires: \\usepackage{longtable}\n"
    )
    tables_tex = (
        header
        + "\n\n".join(
            table_latex
            for _, _, table_latex, _ in tables
        )
        + "\n"
    )
    tables_path.write_text(
        tables_tex,
        encoding="utf-8",
        newline="\n",
    )

    source_paths = {
        **{
            f"artifacts/paper/{name}": (
                artifacts_dir / name
            )
            for name in REQUIRED_ARTIFACTS
        },
        "evaluation/results/summary.json": (
            evaluation_summary
        ),
        "artifacts/paper/pytest_junit.xml": (
            junit_xml
        ),
    }

    manifest = {
        "schema_version": "1.0",
        "generator": (
            "scripts/build_paper_tables.py"
        ),
        "tables": [
            {
                "id": table_id,
                "label": label,
                "rows": rows,
            }
            for table_id, label, _, rows in tables
        ],
        "table_count": len(tables),
        "macro_count": len(macros),
        "macro_counts": {
            "frozen": len(frozen_macros),
            "environment": len(env_macros),
        },
        "macros": sorted(macros),
        "frozen_macros": sorted(frozen_macros),
        "environment_macros": sorted(env_macros),
        "frozen_sha256": frozen_sha256,
        "sources": {
            name: {
                "sha256": _sha256_file(path),
                "bytes": Path(path)
                .stat()
                .st_size,
            }
            for name, path in sorted(
                source_paths.items()
            )
        },
        "outputs": {
            "numbers.tex": {
                "sha256": _sha256_file(
                    numbers_path
                ),
                "bytes": numbers_path.stat().st_size,
            },
            "numbers_frozen.tex": {
                "sha256": frozen_sha256,
                "bytes": frozen_path.stat().st_size,
            },
            "numbers_env.tex": {
                "sha256": _sha256_file(
                    env_path
                ),
                "bytes": env_path.stat().st_size,
            },
            "numbers_frozen.sha256": {
                "sha256": _sha256_file(
                    frozen_sha_path
                ),
                "bytes": frozen_sha_path.stat().st_size,
            },
            "tables_empirical.tex": {
                "sha256": _sha256_file(
                    tables_path
                ),
                "bytes": tables_path.stat().st_size,
            },
        },
    }

    (output_dir / "tables_manifest.json").write_text(
        json.dumps(
            manifest,
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )

    return manifest


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Build LaTeX tables and number macros from "
            "experiment JSON artifacts."
        )
    )
    parser.add_argument(
        "--artifacts-dir",
        default=str(DEFAULT_ARTIFACT_DIR),
    )
    parser.add_argument(
        "--evaluation-summary",
        default=str(DEFAULT_EVALUATION_SUMMARY),
    )
    parser.add_argument(
        "--junit-xml",
        default=str(DEFAULT_JUNIT_XML),
    )
    parser.add_argument(
        "--output-dir",
        default=str(DEFAULT_OUTPUT_DIR),
    )
    return parser.parse_args()


def main():
    args = parse_args()

    try:
        manifest = build_paper_tables(
            artifacts_dir=args.artifacts_dir,
            evaluation_summary=(
                args.evaluation_summary
            ),
            junit_xml=args.junit_xml,
            output_dir=args.output_dir,
        )
    except (FileNotFoundError, ValueError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        "Wrote LaTeX outputs to "
        f"{args.output_dir}"
    )
    print(
        f"Tables: {manifest['table_count']}, "
        f"macros: {manifest['macro_count']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
