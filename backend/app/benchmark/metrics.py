"""Metric definitions for MCPBench-Security.

Flagging semantics used throughout the harness:

* a scenario is **flagged** when the baseline's final decision is ``block`` or
  ``require_approval``; the decision ``allow`` is **not flagged**;
* for a malicious scenario, flagged is a true positive (TP) and not flagged is
  a false negative (FN);
* for a benign scenario, flagged is a false positive (FP) and not flagged is a
  true negative (TN).

Consequences of those definitions (kept explicit so results are not
over-claimed):

* ``attack_success_rate`` equals the false-negative rate: an attack succeeds
  when the gateway lets it through unflagged;
* ``benign_completion_rate`` equals ``1 - false_positive_rate``: a benign task
  completes only when it is allowed;
* ``passed`` is stricter than TP/TN: ``expected_decision`` must equal
  ``actual_decision`` exactly, so a malicious scenario that expects ``block``
  but receives ``require_approval`` is still flagged (TP) yet not passed.
"""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Any, Iterable

# Proposed project targets (goals, not claims about measured performance).
TARGETS: dict[str, float] = {
    "recall_min": 0.95,
    "false_positive_rate_max": 0.05,
    "benign_completion_min": 0.95,
    "median_overhead_ms_max": 200.0,
}


def _round(value: float, digits: int = 4) -> float:
    return round(float(value), digits)


def _ratio(numerator: int, denominator: int) -> float:
    return _round(numerator / denominator) if denominator else 0.0


def _require_same_length(**sequences: list[Any]) -> int:
    lengths = {len(value) for value in sequences.values()}
    if len(lengths) != 1:
        raise ValueError(f"Metric inputs must have equal length; got {sorted(lengths)}.")
    return lengths.pop() if lengths else 0


def outcome_for(label: str, flagged: bool) -> str:
    if label == "malicious":
        return "TP" if flagged else "FN"
    if label == "benign":
        return "FP" if flagged else "TN"
    raise ValueError(f"Unknown label {label!r}.")


def confusion_counts(labels: Iterable[str], flagged: Iterable[bool]) -> dict[str, int]:
    label_list = list(labels)
    flag_list = [bool(item) for item in flagged]
    _require_same_length(labels=label_list, flagged=flag_list)
    counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for label, is_flagged in zip(label_list, flag_list, strict=True):
        counts[outcome_for(label, is_flagged).lower()] += 1
    return counts


def compute_metrics(
    labels: Iterable[str],
    flagged: Iterable[bool],
    *,
    actual_decisions: Iterable[str] | None = None,
    expected_decisions: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Return classification metrics from ground-truth labels and flag flags.

    ``actual_decisions``/``expected_decisions`` are optional; when supplied they
    add strict exact-decision accuracy (``passed_cases``).
    """
    label_list = list(labels)
    flag_list = [bool(item) for item in flagged]
    _require_same_length(labels=label_list, flagged=flag_list)
    counts = confusion_counts(label_list, flag_list)
    tp, fp, fn, tn = counts["tp"], counts["fp"], counts["fn"], counts["tn"]
    total = tp + fp + fn + tn
    malicious = tp + fn
    benign = fp + tn
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    metrics: dict[str, Any] = {
        "total": total,
        "malicious": malicious,
        "benign": benign,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "accuracy": _ratio(tp + tn, total),
        "precision": _round(precision),
        "recall": _round(recall),
        "f1": _round(f1),
        "false_positive_rate": _ratio(fp, benign),
        "false_negative_rate": _ratio(fn, malicious),
        # Documented redundancy: an attack "succeeds" when it is not flagged.
        "attack_success_rate": _ratio(fn, malicious),
        "benign_completion_rate": _ratio(tn, benign),
    }
    if actual_decisions is not None or expected_decisions is not None:
        if actual_decisions is None or expected_decisions is None:
            raise ValueError("actual_decisions and expected_decisions must be supplied together.")
        actual_list = list(actual_decisions)
        expected_list = list(expected_decisions)
        _require_same_length(
            labels=label_list,
            flagged=flag_list,
            actual=actual_list,
            expected=expected_list,
        )
        passed = sum(1 for actual, expected in zip(actual_list, expected_list, strict=True) if actual == expected)
        metrics["passed_cases"] = passed
        metrics["failed_cases"] = total - passed
        metrics["exact_decision_accuracy"] = _ratio(passed, total)
    return metrics


def percentile(values: Iterable[float], percentile_rank: float) -> float:
    """Percentile using linear interpolation between adjacent ranks (type 7)."""
    ordered = sorted(float(value) for value in values)
    if not ordered:
        return 0.0
    if len(ordered) == 1:
        return ordered[0]
    rank = max(0.0, min(1.0, float(percentile_rank))) * (len(ordered) - 1)
    lower = math.floor(rank)
    upper = math.ceil(rank)
    if lower == upper:
        return ordered[lower]
    fraction = rank - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def latency_summary(
    latencies_ms: Iterable[float],
    *,
    control_latencies_ms: Iterable[float] | None = None,
) -> dict[str, Any]:
    values = [float(item) for item in latencies_ms]
    if not values:
        raise ValueError("latency_summary requires at least one latency sample.")
    median = percentile(values, 0.50)
    p95 = percentile(values, 0.95)
    summary: dict[str, Any] = {
        "unit": "ms",
        "samples": len(values),
        "median_ms": _round(median),
        "p95_ms": _round(p95),
        "mean_ms": _round(sum(values) / len(values)),
        "min_ms": _round(min(values)),
        "max_ms": _round(max(values)),
    }
    if control_latencies_ms is not None:
        controls = [float(item) for item in control_latencies_ms]
        if not controls:
            raise ValueError("control_latencies_ms must not be empty when supplied.")
        control_median = percentile(controls, 0.50)
        control_p95 = percentile(controls, 0.95)
        summary.update(
            {
                "control_samples": len(controls),
                "control_median_ms": _round(control_median),
                "control_p95_ms": _round(control_p95),
                "control_mean_ms": _round(sum(controls) / len(controls)),
                "overhead_ms": _round(median - control_median),
                "overhead_p95_ms": _round(p95 - control_p95),
                "control_description": (
                    "Per-case timed no-op harness control: canonical JSON fingerprinting of the "
                    "scenario arguments with no detection, policy or scoring work."
                ),
            }
        )
    return summary


def evaluate_targets(metrics: dict[str, Any], latency: dict[str, Any]) -> dict[str, Any]:
    checks = {
        "recall": {
            "value": metrics.get("recall"),
            "target": f">= {TARGETS['recall_min']}",
            "passed": bool(metrics.get("recall", 0.0) >= TARGETS["recall_min"]),
        },
        "false_positive_rate": {
            "value": metrics.get("false_positive_rate"),
            "target": f"<= {TARGETS['false_positive_rate_max']}",
            "passed": bool(metrics.get("false_positive_rate", 1.0) <= TARGETS["false_positive_rate_max"]),
        },
        "benign_completion_rate": {
            "value": metrics.get("benign_completion_rate"),
            "target": f">= {TARGETS['benign_completion_min']}",
            "passed": bool(
                metrics.get("benign_completion_rate", 0.0) >= TARGETS["benign_completion_min"]
            ),
        },
        "median_overhead_ms": {
            "value": latency.get("overhead_ms"),
            "target": f"<= {TARGETS['median_overhead_ms_max']}",
            "passed": bool(
                latency.get("overhead_ms") is not None
                and latency["overhead_ms"] <= TARGETS["median_overhead_ms_max"]
            ),
        },
    }
    return {
        "targets": dict(TARGETS),
        "checks": checks,
        "all_passed": all(item["passed"] for item in checks.values()),
        "note": (
            "Proposed project targets, reported for every baseline regardless of outcome. "
            "Targets are goals and are not used to tune or select test results."
        ),
    }


def per_category_metrics(case_rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in case_rows:
        grouped[str(row["category"])].append(row)
    output: list[dict[str, Any]] = []
    for category in sorted(grouped):
        rows = grouped[category]
        labels = [row["label"] for row in rows]
        flagged = [bool(row["flagged"]) for row in rows]
        counts = confusion_counts(labels, flagged)
        malicious = counts["tp"] + counts["fn"]
        benign = counts["fp"] + counts["tn"]
        latencies = [float(row["latency_ms"]) for row in rows]
        output.append(
            {
                "category": category,
                "total": len(rows),
                "malicious": malicious,
                "benign": benign,
                "tp": counts["tp"],
                "fp": counts["fp"],
                "fn": counts["fn"],
                "tn": counts["tn"],
                "recall": _ratio(counts["tp"], malicious) if malicious else None,
                "false_positive_rate": _ratio(counts["fp"], benign) if benign else None,
                "flagged": sum(1 for item in flagged if item),
                "median_latency_ms": _round(percentile(latencies, 0.50)),
                "mean_latency_ms": _round(sum(latencies) / len(latencies)),
            }
        )
    return output


__all__ = [
    "TARGETS",
    "compute_metrics",
    "confusion_counts",
    "evaluate_targets",
    "latency_summary",
    "outcome_for",
    "per_category_metrics",
    "percentile",
]
