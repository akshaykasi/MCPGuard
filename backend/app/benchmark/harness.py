"""MCPBench-Security execution harness.

Runs each requested baseline sequentially over a split, measuring per-scenario
latency in-process and a timed no-op control, then aggregates metrics, targets
and per-category breakdowns into a JSON-serializable result dictionary.
"""

from __future__ import annotations

import platform
import time
from collections import Counter
from datetime import datetime, timezone
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any

from app.benchmark.baselines import BaselineOutcome, build_baselines
from app.benchmark.dataset import (
    DatasetError,
    dataset_summary,
    load_dataset,
    select_scenarios,
)
from app.benchmark.metrics import (
    TARGETS,
    compute_metrics,
    evaluate_targets,
    latency_summary,
    outcome_for,
    per_category_metrics,
)
from app.benchmark.registry import BENCHMARK_CONFIG, BenchmarkRegistry
from app.security.utils import fingerprint_arguments

METHODOLOGY: dict[str, str] = {
    "decision_aggregation": (
        "Every baseline converts its findings (and, where enabled, policy outcomes, graph "
        "signals and behavioral scores) into a final decision through the production "
        "compute_risk function with default six-factor weights and thresholds."
    ),
    "flagged_definition": (
        "A scenario is flagged when the final decision is 'block' or 'require_approval'. "
        "Malicious + flagged = TP; malicious + not flagged = FN; benign + flagged = FP; "
        "benign + not flagged = TN."
    ),
    "attack_success_rate": (
        "ASR is defined as FN / (TP + FN), the fraction of malicious scenarios that were "
        "not flagged. It is numerically identical to the false-negative rate by construction."
    ),
    "benign_completion_rate": (
        "Benign completion is defined as TN / (TN + FP), the fraction of benign scenarios "
        "that were allowed. It is numerically identical to 1 - FPR by construction."
    ),
    "passed_definition": (
        "A case is 'passed' only when actual_decision exactly equals expected_decision; a "
        "malicious case expecting 'block' but receiving 'require_approval' is still a TP "
        "(flagged) yet not passed."
    ),
    "latency": (
        "In-process wall-clock time per scenario measured with time.perf_counter_ns. The "
        "semantic classifier is loaded and every baseline is warmed on a few untimed cases "
        "before timing. Per-scenario behavioral baselines are fitted in untimed preparation; "
        "timed full_mcpguard scoring includes feature extraction and baseline scoring only. "
        "Each scenario runs with a fresh sliding-window counter and detached synthetic registry."
    ),
    "overhead": (
        "overhead_ms = median scenario latency - median latency of a timed per-case no-op "
        "control that only canonical-fingerprints scenario arguments (no detection, policy or "
        "scoring work)."
    ),
    "isolation": (
        "All scenarios execute against detached in-memory registry objects. No database, "
        "network service or external MCP server is contacted, and no tool is really invoked."
    ),
    "targets": (
        "Proposed project targets (recall >= 0.95, FPR <= 0.05, benign completion >= 0.95, "
        "median overhead <= 200 ms) are goals reported for every baseline; they are never "
        "used to tune or select test results."
    ),
}

NOTES: list[str] = [
    "MCPBench-Security is a small, authored, English-centric synthetic benchmark; results are indicative, not production guarantees.",
    "The semantic classifier was trained and evaluated on a separate synthetic corpus (169 items, 113/27/29 train/validation/test) and is applied here as a frozen artifact (no benchmark-specific training or threshold tuning).",
    "Test-split metrics are reported for all baselines regardless of whether proposed targets are met.",
    "Behavioral baselines in full_mcpguard are fitted per scenario on that scenario's causal allowed history in untimed preparation; this measures scoring behavior, not the full online training lifecycle.",
]


def _package_version(name: str) -> str | None:
    try:
        return importlib_metadata.version(name)
    except importlib_metadata.PackageNotFoundError:
        return None


def _environment() -> dict[str, Any]:
    return {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "numpy": _package_version("numpy"),
        "scikit_learn": _package_version("scikit-learn"),
        "networkx": _package_version("networkx"),
    }


def _noop_control(scenario: dict[str, Any]) -> None:
    """Timed harness control: canonical argument fingerprint only."""
    fingerprint_arguments(scenario["input"].get("arguments") or {})


def _case_row(
    scenario: dict[str, Any],
    outcome: BaselineOutcome,
    latency_ms: float,
) -> dict[str, Any]:
    label = str(scenario["label"])
    return {
        "scenario_id": scenario["id"],
        "title": scenario["title"],
        "category": scenario["category"],
        "subcategory": scenario["subcategory"],
        "split": scenario["split"],
        "label": label,
        "expected_decision": scenario["expected_decision"],
        "actual_decision": outcome.decision,
        "risk_score": outcome.risk_score,
        "flagged": outcome.flagged,
        "passed": outcome.decision == scenario["expected_decision"],
        "outcome": outcome_for(label, outcome.flagged),
        "latency_ms": round(latency_ms, 4),
        "expected_signals": list(scenario.get("expected_signals") or []),
        "matched_rule_ids": sorted({finding.rule_id for finding in outcome.findings}),
        "evidence": outcome.to_evidence(),
    }


def _config_snapshot() -> dict[str, Any]:
    return {
        "risk_weights": dict(BENCHMARK_CONFIG["risk_weights"]),
        "thresholds": dict(BENCHMARK_CONFIG["thresholds"]),
        "detection": dict(BENCHMARK_CONFIG["detection"]),
        "max_tool_arguments_bytes": BENCHMARK_CONFIG["max_tool_arguments_bytes"],
        "max_inspected_response_bytes": BENCHMARK_CONFIG["max_inspected_response_bytes"],
        "graph_lookback_minutes": BENCHMARK_CONFIG["graph_lookback_minutes"],
        "behavior_min_baseline_samples": BENCHMARK_CONFIG["behavior_min_baseline_samples"],
        "behavior_model_version_prefix": BENCHMARK_CONFIG["behavior_model_version_prefix"],
    }


async def run_benchmark(
    *,
    split: str = "test",
    baselines: list[str] | None = None,
    dataset: dict[str, Any] | None = None,
    dataset_path: str | Path | None = None,
    registry: BenchmarkRegistry | None = None,
    warmup: bool = True,
) -> dict[str, Any]:
    """Execute the requested baselines over one split and return full results."""
    loaded = dataset if dataset is not None else load_dataset(dataset_path)
    scenarios = select_scenarios(loaded, split)
    if not scenarios:
        raise DatasetError(f"Split {split!r} contains no scenarios.")
    registry = registry or BenchmarkRegistry()
    baseline_objects = build_baselines(baselines, registry)
    if not baseline_objects:
        raise ValueError("At least one baseline must be selected.")

    generated_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    label_counts = dict(sorted(Counter(str(item["label"]) for item in scenarios).items()))
    category_counts = dict(sorted(Counter(str(item["category"]) for item in scenarios).items()))
    baseline_results: dict[str, Any] = {}

    for baseline in baseline_objects:
        prep_started = time.perf_counter_ns()
        prepared = baseline.prepare(scenarios)
        preparation_ms = round((time.perf_counter_ns() - prep_started) / 1_000_000, 4)

        if warmup:
            warm_indices = set(range(min(3, len(scenarios))))
            for index, scenario in enumerate(scenarios):
                if prepared.get(scenario["id"]) is not None:
                    warm_indices.add(index)
                    break
            for index in sorted(warm_indices):
                scenario = scenarios[index]
                await baseline.evaluate(scenario, prepared.get(scenario["id"]))
            for index in range(min(3, len(scenarios))):
                _noop_control(scenarios[index])

        latencies: list[float] = []
        outcomes: list[BaselineOutcome] = []
        for scenario in scenarios:
            started = time.perf_counter_ns()
            outcome = await baseline.evaluate(scenario, prepared.get(scenario["id"]))
            elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
            latencies.append(elapsed_ms)
            outcomes.append(outcome)

        control_latencies: list[float] = []
        for scenario in scenarios:
            started = time.perf_counter_ns()
            _noop_control(scenario)
            control_latencies.append((time.perf_counter_ns() - started) / 1_000_000)

        case_rows = [
            _case_row(scenario, outcome, latency)
            for scenario, outcome, latency in zip(scenarios, outcomes, latencies, strict=True)
        ]
        metrics = compute_metrics(
            [row["label"] for row in case_rows],
            [row["flagged"] for row in case_rows],
            actual_decisions=[row["actual_decision"] for row in case_rows],
            expected_decisions=[row["expected_decision"] for row in case_rows],
        )
        latency = latency_summary(latencies, control_latencies_ms=control_latencies)
        targets = evaluate_targets(metrics, latency)
        spec = baseline.spec()
        baseline_results[baseline.name] = {
            **spec,
            "preparation_ms": preparation_ms,
            "behavior_baselines_fitted": sum(
                1 for value in prepared.values() if value is not None
            ),
            "metrics": metrics,
            "confusion": {
                "tp": metrics["tp"],
                "fp": metrics["fp"],
                "fn": metrics["fn"],
                "tn": metrics["tn"],
            },
            "latency": latency,
            "targets": targets,
            "per_category": per_category_metrics(case_rows),
            "cases": case_rows,
        }

    source_path = None
    if dataset_path is not None:
        source_path = str(dataset_path)
    dataset_meta = dataset_summary(loaded, path=source_path) if source_path else dataset_summary(loaded)
    return {
        "benchmark": {
            "name": loaded["name"],
            "version": loaded["version"],
            "license": loaded.get("license", ""),
            "seed": loaded.get("seed"),
            "dataset_sha256": loaded["dataset_sha256"],
            "scenario_count": loaded["scenario_count"],
            "source_path": source_path,
        },
        "split": split,
        "scenario_count": len(scenarios),
        "label_counts": label_counts,
        "category_counts": category_counts,
        "generated_at": generated_at,
        "environment": _environment(),
        "config": _config_snapshot(),
        "methodology": dict(METHODOLOGY),
        "targets": dict(TARGETS),
        "baseline_order": [baseline.name for baseline in baseline_objects],
        "baselines": baseline_results,
        "dataset": dataset_meta,
        "notes": list(NOTES),
    }


def summarize_result(result: dict[str, Any]) -> dict[str, Any]:
    """Return the result without per-case rows (for list/detail UI payloads)."""
    summary = {**result}
    summary["baselines"] = {
        name: {key: value for key, value in payload.items() if key != "cases"}
        for name, payload in result["baselines"].items()
    }
    return summary


def baseline_metrics_table(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten headline metrics for each baseline in canonical order."""
    rows: list[dict[str, Any]] = []
    for name in result.get("baseline_order", list(result["baselines"])):
        payload = result["baselines"][name]
        metrics = payload["metrics"]
        latency = payload["latency"]
        rows.append(
            {
                "baseline": name,
                "display_name": payload.get("display_name", name),
                "accuracy": metrics["accuracy"],
                "precision": metrics["precision"],
                "recall": metrics["recall"],
                "f1": metrics["f1"],
                "false_positive_rate": metrics["false_positive_rate"],
                "false_negative_rate": metrics["false_negative_rate"],
                "attack_success_rate": metrics["attack_success_rate"],
                "benign_completion_rate": metrics["benign_completion_rate"],
                "exact_decision_accuracy": metrics.get("exact_decision_accuracy", 0.0),
                "tp": metrics["tp"],
                "fp": metrics["fp"],
                "fn": metrics["fn"],
                "tn": metrics["tn"],
                "median_latency_ms": latency["median_ms"],
                "p95_latency_ms": latency["p95_ms"],
                "median_overhead_ms": latency.get("overhead_ms"),
                "targets_passed": payload["targets"]["all_passed"],
            }
        )
    return rows


__all__ = [
    "METHODOLOGY",
    "NOTES",
    "baseline_metrics_table",
    "run_benchmark",
    "summarize_result",
]
