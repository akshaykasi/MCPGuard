"""MCPBench-Security persistence, run orchestration, serializers and exports.

The benchmark dataset is bundled with the repository as a versioned JSON file.
It is persisted lazily (idempotently) on first use so that the database always
holds the exact scenarios that were evaluated. The stored SHA-256 is verified
against the bundled file on every access; a mismatch raises an integrity error
instead of silently mixing dataset versions.
"""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.benchmark import (
    BASELINE_CLASSES,
    BASELINE_ORDER,
    TARGETS,
    dataset_summary,
    load_dataset,
    run_benchmark,
    select_scenarios,
)
from app.benchmark.dataset import DATASET_FILENAME
from app.benchmark.harness import METHODOLOGY, NOTES
from app.models import EvaluationCase, EvaluationDataset, EvaluationResult, EvaluationRun, User
from app.services.audit import write_audit

DATA_ORIGIN = "evaluation"
RELATIVE_DATASET_PATH = f"evaluation/datasets/{DATASET_FILENAME}"


class EvaluationDatasetNotFound(LookupError):
    """Requested dataset version is not bundled with this deployment."""


class EvaluationDatasetIntegrityError(RuntimeError):
    """A persisted dataset no longer matches the bundled dataset file."""


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def public_dataset_summary(dataset: dict[str, Any]) -> dict[str, Any]:
    summary = dataset_summary(dataset)
    # Do not expose server-local absolute paths through the API.
    summary["source_path"] = RELATIVE_DATASET_PATH
    return summary


def _dataset_metadata(dataset: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": "mcpbench_security_dataset_v1",
        "label_counts": dataset.get("label_counts", {}),
        "split_label_counts": dataset.get("split_label_counts", {}),
        "category_counts": dataset.get("category_counts", {}),
        "category_definitions": dataset.get("category_definitions", {}),
        "source_file": RELATIVE_DATASET_PATH,
    }


def baseline_catalog() -> list[dict[str, Any]]:
    """Static description of the five baselines without loading model artifacts."""
    items: list[dict[str, Any]] = []
    for name in BASELINE_ORDER:
        cls = BASELINE_CLASSES[name]
        items.append(
            {
                "name": name,
                "display_name": cls.display_name,
                "description": cls.description,
                "components": list(cls.components),
                "uses_rules": cls.uses_rules,
                "uses_semantic": cls.uses_semantic,
                "uses_policies": cls.uses_policies,
                "uses_graph": cls.uses_graph,
                "uses_behavior": cls.uses_behavior,
            }
        )
    return items


# ---------------------------------------------------------------------------
# Serializers
# ---------------------------------------------------------------------------


def serialize_dataset(row: EvaluationDataset) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "name": row.name,
        "version": row.version,
        "description": row.description,
        "license": row.license,
        "split_seed": row.split_seed,
        "dataset_sha256": row.dataset_sha256,
        "scenario_count": row.scenario_count,
        "split_counts": row.split_counts,
        "categories": row.categories,
        "metadata": row.metadata_json,
        "is_active": row.is_active,
        "created_at": _iso(row.created_at),
    }


def serialize_case(case: EvaluationCase) -> dict[str, Any]:
    return {
        "id": str(case.id),
        "scenario_id": case.scenario_id,
        "split": case.split,
        "category": case.category,
        "subcategory": case.subcategory,
        "label": case.label,
        "expected_decision": case.expected_decision,
        "title": case.title,
        "description": case.description,
        "input": case.input,
        "tags": case.tags,
        "content_hash": case.content_hash,
    }


def serialize_run(run: EvaluationRun) -> dict[str, Any]:
    return {
        "id": str(run.id),
        "dataset_id": str(run.dataset_id),
        "dataset_version": run.dataset_version,
        "baseline": run.baseline,
        "split": run.split,
        "seed": run.seed,
        "status": run.status,
        "config": run.config,
        "metrics": run.metrics,
        "confusion": run.confusion,
        "latency": run.latency,
        "per_category": run.per_category,
        "started_at": _iso(run.started_at),
        "completed_at": _iso(run.completed_at),
        "created_by": str(run.created_by) if run.created_by else None,
        "data_origin": run.data_origin,
        "error": run.error,
    }


def serialize_result(result: EvaluationResult) -> dict[str, Any]:
    return {
        "id": str(result.id),
        "run_id": str(result.run_id),
        "case_id": str(result.case_id) if result.case_id else None,
        "scenario_id": result.scenario_id,
        "category": result.category,
        "subcategory": result.subcategory,
        "split": result.split,
        "label": result.label,
        "expected_decision": result.expected_decision,
        "actual_decision": result.actual_decision,
        "risk_score": result.risk_score,
        "flagged": result.flagged,
        "passed": result.passed,
        "outcome": result.outcome,
        "latency_ms": result.latency_ms,
        "evidence": result.evidence,
    }


def _headline_row(run: EvaluationRun) -> dict[str, Any]:
    payload = run.config.get("baseline") or {}
    target_results = run.config.get("target_results") or {}
    metrics = run.metrics or {}
    latency = run.latency or {}
    return {
        "baseline": run.baseline,
        "display_name": payload.get("display_name", run.baseline),
        "run_id": str(run.id),
        "split": run.split,
        "accuracy": metrics.get("accuracy"),
        "precision": metrics.get("precision"),
        "recall": metrics.get("recall"),
        "f1": metrics.get("f1"),
        "false_positive_rate": metrics.get("false_positive_rate"),
        "false_negative_rate": metrics.get("false_negative_rate"),
        "attack_success_rate": metrics.get("attack_success_rate"),
        "benign_completion_rate": metrics.get("benign_completion_rate"),
        "exact_decision_accuracy": metrics.get("exact_decision_accuracy"),
        "tp": metrics.get("tp"),
        "fp": metrics.get("fp"),
        "fn": metrics.get("fn"),
        "tn": metrics.get("tn"),
        "median_latency_ms": latency.get("median_ms"),
        "p95_latency_ms": latency.get("p95_ms"),
        "median_overhead_ms": latency.get("overhead_ms"),
        "targets_passed": bool(target_results.get("all_passed")),
    }


# ---------------------------------------------------------------------------
# Dataset persistence (lazy, idempotent)
# ---------------------------------------------------------------------------


async def _find_dataset_row(
    session: AsyncSession, name: str, version: str
) -> EvaluationDataset | None:
    return (
        await session.execute(
            select(EvaluationDataset)
            .where(EvaluationDataset.name == name, EvaluationDataset.version == version)
            .limit(1)
        )
    ).scalar_one_or_none()


async def ensure_dataset(
    session: AsyncSession, *, version: str | None = None
) -> tuple[EvaluationDataset, dict[str, Any]]:
    """Load the bundled dataset, persist it once and verify stored integrity."""
    dataset = load_dataset()
    if version and version != dataset["version"]:
        raise EvaluationDatasetNotFound(
            f"Dataset version {version!r} is not bundled; available version is "
            f"{dataset['version']!r}."
        )
    expected_sha = dataset["dataset_sha256"]
    name = dataset["name"]
    row = await _find_dataset_row(session, name, dataset["version"])

    if row is not None and row.dataset_sha256 != expected_sha:
        raise EvaluationDatasetIntegrityError(
            "Stored dataset checksum does not match the bundled MCPBench-Security file. "
            "Refusing to evaluate against a mismatched dataset."
        )

    if row is None:
        row = EvaluationDataset(
            name=name,
            version=dataset["version"],
            description=dataset.get("description", ""),
            license=dataset.get("license", ""),
            split_seed=int(dataset.get("seed") or 0),
            dataset_sha256=expected_sha,
            scenario_count=int(dataset["scenario_count"]),
            split_counts=dict(dataset.get("split_counts") or {}),
            categories=dict(dataset.get("category_counts") or {}),
            metadata_json=_dataset_metadata(dataset),
            is_active=True,
        )
        session.add(row)
        try:
            await session.flush()
        except IntegrityError:
            # Another request persisted the same dataset concurrently.
            await session.rollback()
            row = await _find_dataset_row(session, name, dataset["version"])
            if row is None:
                raise
            if row.dataset_sha256 != expected_sha:
                raise EvaluationDatasetIntegrityError(
                    "Stored dataset checksum does not match the bundled MCPBench-Security file."
                ) from None

    existing_ids = set(
        (
            await session.execute(
                select(EvaluationCase.scenario_id).where(EvaluationCase.dataset_id == row.id)
            )
        )
        .scalars()
        .all()
    )
    for scenario in dataset["scenarios"]:
        if scenario["id"] in existing_ids:
            continue
        session.add(
            EvaluationCase(
                dataset_id=row.id,
                scenario_id=scenario["id"],
                split=scenario["split"],
                category=scenario["category"],
                subcategory=scenario.get("subcategory", ""),
                label=scenario["label"],
                expected_decision=scenario["expected_decision"],
                title=scenario["title"],
                description=scenario.get("description", ""),
                input=scenario["input"],
                tags=list(scenario.get("tags") or []),
                content_hash=scenario["content_hash"],
            )
        )
    try:
        await session.commit()
    except IntegrityError:
        await session.rollback()
        row = await _find_dataset_row(session, name, dataset["version"])
        if row is None:
            raise
        if row.dataset_sha256 != expected_sha:
            raise EvaluationDatasetIntegrityError(
                "Stored dataset checksum does not match the bundled MCPBench-Security file."
            ) from None
    await session.refresh(row)
    return row, dataset


# ---------------------------------------------------------------------------
# Benchmark execution and persistence
# ---------------------------------------------------------------------------


def _run_config(
    result: dict[str, Any], payload: dict[str, Any]
) -> dict[str, Any]:
    return {
        "baseline": {
            key: payload[key]
            for key in (
                "name",
                "display_name",
                "description",
                "components",
                "uses_rules",
                "uses_semantic",
                "uses_policies",
                "uses_graph",
                "uses_behavior",
                "semantic_model_available",
                "semantic_model_version",
            )
            if key in payload
        },
        "benchmark": dict(result["benchmark"]),
        "environment": dict(result["environment"]),
        "engine_config": dict(result["config"]),
        "targets": dict(result["targets"]),
        "target_results": dict(payload["targets"]),
        "preparation_ms": payload.get("preparation_ms"),
        "behavior_baselines_fitted": payload.get("behavior_baselines_fitted"),
        "scenario_count": result["scenario_count"],
        "label_counts": dict(result["label_counts"]),
        "benchmark_generated_at": result["generated_at"],
    }


async def run_and_persist(
    session: AsyncSession,
    *,
    split: str = "test",
    baselines: list[str] | None = None,
    dataset_version: str | None = None,
    actor: User | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> tuple[list[EvaluationRun], dict[str, Any]]:
    """Execute the benchmark once per selected baseline and persist results."""
    dataset_row, dataset = await ensure_dataset(session, version=dataset_version)
    requested = list(baselines) if baselines else list(BASELINE_ORDER)
    ordered = [name for name in BASELINE_ORDER if name in set(requested)]
    if not ordered:
        raise ValueError("At least one known baseline must be selected.")

    started_at = _now()
    result = await run_benchmark(split=split, baselines=ordered, dataset=dataset)
    completed_at = _now()

    case_id_rows = (
        await session.execute(
            select(EvaluationCase.scenario_id, EvaluationCase.id).where(
                EvaluationCase.dataset_id == dataset_row.id
            )
        )
    ).all()
    case_ids: dict[str, UUID] = {scenario_id: case_id for scenario_id, case_id in case_id_rows}
    seed = int(dataset.get("seed") or 0)

    run_rows: list[EvaluationRun] = []
    for name in result["baseline_order"]:
        payload = result["baselines"][name]
        run = EvaluationRun(
            dataset_id=dataset_row.id,
            dataset_version=dataset["version"],
            baseline=name,
            split=split,
            seed=seed,
            status="completed",
            config=_run_config(result, payload),
            metrics=dict(payload["metrics"]),
            confusion=dict(payload["confusion"]),
            latency=dict(payload["latency"]),
            per_category=list(payload["per_category"]),
            started_at=started_at,
            completed_at=completed_at,
            created_by=actor.id if actor else None,
            data_origin=DATA_ORIGIN,
        )
        session.add(run)
        await session.flush()
        for case in payload["cases"]:
            session.add(
                EvaluationResult(
                    run_id=run.id,
                    case_id=case_ids.get(case["scenario_id"]),
                    scenario_id=case["scenario_id"],
                    category=case["category"],
                    subcategory=case.get("subcategory", ""),
                    split=case["split"],
                    label=case["label"],
                    expected_decision=case["expected_decision"],
                    actual_decision=case["actual_decision"],
                    risk_score=int(case["risk_score"]),
                    flagged=bool(case["flagged"]),
                    passed=bool(case["passed"]),
                    outcome=case["outcome"],
                    latency_ms=float(case["latency_ms"]),
                    evidence={
                        **dict(case.get("evidence") or {}),
                        "title": case.get("title", ""),
                        "expected_signals": list(case.get("expected_signals") or []),
                        "matched_rule_ids": list(case.get("matched_rule_ids") or []),
                    },
                )
            )
        run_rows.append(run)
    await session.flush()

    await write_audit(
        session,
        action="evaluation.run.create",
        actor=actor,
        resource_type="evaluation_run",
        resource_id=str(run_rows[0].id) if len(run_rows) == 1 else None,
        details={
            "dataset": dataset["name"],
            "version": dataset["version"],
            "dataset_sha256": dataset["dataset_sha256"],
            "split": split,
            "scenario_count": result["scenario_count"],
            "baseline_order": list(result["baseline_order"]),
            "run_ids": {run.baseline: str(run.id) for run in run_rows},
            "metrics": {
                run.baseline: {
                    "accuracy": run.metrics.get("accuracy"),
                    "recall": run.metrics.get("recall"),
                    "false_positive_rate": run.metrics.get("false_positive_rate"),
                    "f1": run.metrics.get("f1"),
                    "median_ms": run.latency.get("median_ms"),
                    "overhead_ms": run.latency.get("overhead_ms"),
                    "targets_passed": bool(
                        (run.config.get("target_results") or {}).get("all_passed")
                    ),
                }
                for run in run_rows
            },
        },
        ip_address=ip_address,
        user_agent=user_agent,
        commit=True,
    )
    for run in run_rows:
        await session.refresh(run)
    return run_rows, result


# ---------------------------------------------------------------------------
# Read-side aggregates
# ---------------------------------------------------------------------------


async def build_overview(session: AsyncSession, *, split: str = "test") -> dict[str, Any]:
    """Read-only overview for the Evaluation Lab landing view."""
    dataset = load_dataset()
    summary = public_dataset_summary(dataset)
    row = await _find_dataset_row(session, dataset["name"], dataset["version"])
    if row is not None and row.dataset_sha256 != dataset["dataset_sha256"]:
        raise EvaluationDatasetIntegrityError(
            "Stored dataset checksum does not match the bundled MCPBench-Security file."
        )

    stored_cases_total = 0
    stored_cases_split = 0
    latest_runs: list[EvaluationRun] = []
    run_count = 0
    if row is not None:
        stored_cases_total = int(
            (
                await session.execute(
                    select(func.count(EvaluationCase.id)).where(
                        EvaluationCase.dataset_id == row.id
                    )
                )
            ).scalar_one()
            or 0
        )
        stored_cases_split = int(
            (
                await session.execute(
                    select(func.count(EvaluationCase.id)).where(
                        EvaluationCase.dataset_id == row.id, EvaluationCase.split == split
                    )
                )
            ).scalar_one()
            or 0
        )
        conditions = [
            EvaluationRun.dataset_id == row.id,
            EvaluationRun.status == "completed",
        ]
        if split != "all":
            conditions.append(EvaluationRun.split == split)
        completed_runs = (
            await session.execute(
                select(EvaluationRun)
                .where(*conditions)
                .order_by(EvaluationRun.completed_at.desc(), EvaluationRun.started_at.desc())
            )
        ).scalars().all()
        run_count = len(completed_runs)
        latest_by_baseline: dict[str, EvaluationRun] = {}
        for run in completed_runs:
            latest_by_baseline.setdefault(run.baseline, run)
        latest_runs = [
            latest_by_baseline[name] for name in BASELINE_ORDER if name in latest_by_baseline
        ]

    split_scenarios = select_scenarios(dataset, split)
    split_label_counts = dict(sorted(Counter(s["label"] for s in split_scenarios).items()))
    latest_payloads = [serialize_run(run) for run in latest_runs]

    return {
        "generated_at": _iso(_now()),
        "split": split,
        "data_origin": DATA_ORIGIN,
        "dataset": {
            **summary,
            "stored": row is not None,
            "dataset_id": str(row.id) if row is not None else None,
            "stored_cases": stored_cases_total,
            "stored_cases_split": stored_cases_split if split != "all" else stored_cases_total,
        },
        "split_summary": {
            "split": split,
            "scenario_count": len(split_scenarios),
            "label_counts": split_label_counts,
        },
        "baseline_order": list(BASELINE_ORDER),
        "baseline_catalog": baseline_catalog(),
        "targets": dict(TARGETS),
        "methodology": dict(METHODOLOGY),
        "notes": list(NOTES),
        "has_runs": bool(latest_runs),
        "run_count": run_count,
        "latest_run_ids": {run.baseline: str(run.id) for run in latest_runs},
        "latest_runs": latest_payloads,
        "metrics_table": [_headline_row(run) for run in latest_runs],
    }


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------


def _fmt(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return f"{value:.4f}".rstrip("0").rstrip(".") if value != int(value) else f"{value:.1f}"
    return str(value)


def _markdown_export(
    run: EvaluationRun,
    dataset: EvaluationDataset | None,
    results: list[EvaluationResult],
) -> str:
    baseline = run.config.get("baseline") or {}
    benchmark = run.config.get("benchmark") or {}
    target_results = run.config.get("target_results") or {}
    checks = target_results.get("checks") or {}
    display_name = baseline.get("display_name", run.baseline)
    lines: list[str] = [
        f"# MCPBench-Security Evaluation — {display_name} (`{run.baseline}`)",
        "",
        "## Run",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Run ID | `{run.id}` |",
        f"| Dataset | {benchmark.get('name', 'MCPBench-Security')} v{run.dataset_version} |",
        f"| Dataset SHA-256 | `{benchmark.get('dataset_sha256', '')}` |",
        f"| Split | {run.split} |",
        f"| Seed | {run.seed} |",
        f"| Status | {run.status} |",
        f"| Scenarios | {len(results)} |",
        f"| Started | {_iso(run.started_at)} |",
        f"| Completed | {_iso(run.completed_at)} |",
        f"| Data origin | {run.data_origin} |",
        "",
        "## Headline metrics",
        "",
        "| Metric | Value |",
        "| --- | --- |",
    ]
    metrics = run.metrics or {}
    for label, key in (
        ("Accuracy", "accuracy"),
        ("Precision", "precision"),
        ("Recall", "recall"),
        ("F1", "f1"),
        ("False positive rate", "false_positive_rate"),
        ("False negative rate", "false_negative_rate"),
        ("Attack success rate (equals FNR)", "attack_success_rate"),
        ("Benign completion rate (equals 1 - FPR)", "benign_completion_rate"),
        ("Exact-decision accuracy", "exact_decision_accuracy"),
        ("TP / FP / FN / TN", None),
    ):
        if key is None:
            value = f"{metrics.get('tp', 0)} / {metrics.get('fp', 0)} / {metrics.get('fn', 0)} / {metrics.get('tn', 0)}"
        else:
            value = _fmt(metrics.get(key))
        lines.append(f"| {label} | {value} |")

    latency = run.latency or {}
    lines += [
        "",
        "## Latency (in-process, ms)",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Median | {_fmt(latency.get('median_ms'))} |",
        f"| P95 | {_fmt(latency.get('p95_ms'))} |",
        f"| Mean | {_fmt(latency.get('mean_ms'))} |",
        f"| Min / Max | {_fmt(latency.get('min_ms'))} / {_fmt(latency.get('max_ms'))} |",
        f"| Control median | {_fmt(latency.get('control_median_ms'))} |",
        f"| Control P95 | {_fmt(latency.get('control_p95_ms'))} |",
        f"| Median overhead | {_fmt(latency.get('overhead_ms'))} |",
        "",
        "## Proposed target checks",
        "",
        "| Target | Measured | Goal | Met |",
        "| --- | --- | --- | --- |",
    ]
    for name, check in checks.items():
        lines.append(
            f"| {name} | {_fmt(check.get('value'))} | {check.get('target', '')} | "
            f"{'yes' if check.get('passed') else 'no'} |"
        )
    lines.append(f"\nAll proposed targets met: **{'yes' if target_results.get('all_passed') else 'no'}**.")
    lines.append("")
    lines.append(
        "Targets are proposed project goals reported for every baseline regardless of outcome; "
        "they are not used to tune or select test results."
    )

    lines += [
        "",
        "## Per-category breakdown",
        "",
        "| Category | Total | TP | FP | FN | TN | Recall | FPR | Median latency (ms) |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for item in run.per_category or []:
        lines.append(
            "| {category} | {total} | {tp} | {fp} | {fn} | {tn} | {recall} | {fpr} | {lat} |".format(
                category=item.get("category"),
                total=item.get("total"),
                tp=item.get("tp"),
                fp=item.get("fp"),
                fn=item.get("fn"),
                tn=item.get("tn"),
                recall=_fmt(item.get("recall")),
                fpr=_fmt(item.get("false_positive_rate")),
                lat=_fmt(item.get("median_latency_ms")),
            )
        )

    lines += [
        "",
        "## Cases not matching the expected decision",
        "",
    ]
    mismatches = [
        row
        for row in results
        if not row.passed or row.outcome in {"FP", "FN"}
    ]
    if mismatches:
        lines += [
            "| Scenario | Category | Label | Expected | Actual | Outcome | Risk score | Title |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for row in mismatches:
            title = str((row.evidence or {}).get("title", "")).replace("|", "\\|")
            lines.append(
                f"| {row.scenario_id} | {row.category} | {row.label} | {row.expected_decision} | "
                f"{row.actual_decision} | {row.outcome} | {row.risk_score} | {title} |"
            )
    else:
        lines.append("Every case matched its expected decision and label outcome.")

    lines += [
        "",
        "## Methodology notes",
        "",
        f"- **Flagging:** {METHODOLOGY['flagged_definition']}",
        f"- **Exact decision:** {METHODOLOGY['passed_definition']}",
        f"- **Latency:** {METHODOLOGY['latency']}",
        f"- **Overhead:** {METHODOLOGY['overhead']}",
        f"- **Isolation:** {METHODOLOGY['isolation']}",
        "",
    ]
    for note in NOTES:
        lines.append(f"- {note}")
    lines.append("")
    if dataset is not None:
        lines.append(f"Dataset license: {dataset.license}. {dataset.metadata_json.get('license_note', '')}".strip())
        lines.append("")
    return "\n".join(lines)


def build_export(
    run: EvaluationRun,
    results: list[EvaluationResult],
    dataset: EvaluationDataset | None,
    fmt: str,
) -> tuple[str, str, str]:
    """Return ``(body, media_type, filename)`` for json, csv or markdown."""
    short_id = run.id.hex[:8] if isinstance(run.id, UUID) else str(run.id)[:8]
    stem = f"mcpguard-evaluation-{run.baseline}-{run.split}-{short_id}"
    if fmt == "json":
        payload = {
            "exported_at": _iso(_now()),
            "data_origin": DATA_ORIGIN,
            "dataset": {
                "name": (run.config.get("benchmark") or {}).get("name", "MCPBench-Security"),
                "version": run.dataset_version,
                "dataset_sha256": (run.config.get("benchmark") or {}).get("dataset_sha256", ""),
                "license": (dataset.license if dataset else ""),
            },
            "run": serialize_run(run),
            "targets": run.config.get("targets"),
            "target_results": run.config.get("target_results"),
            "methodology": METHODOLOGY,
            "notes": NOTES,
            "result_count": len(results),
            "results": [serialize_result(row) for row in results],
        }
        return (
            json.dumps(payload, indent=2, ensure_ascii=False, default=str),
            "application/json; charset=utf-8",
            f"{stem}.json",
        )
    if fmt == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(
            [
                "run_id",
                "baseline",
                "dataset_version",
                "dataset_sha256",
                "split",
                "seed",
                "scenario_id",
                "title",
                "category",
                "subcategory",
                "label",
                "expected_decision",
                "actual_decision",
                "risk_score",
                "flagged",
                "passed",
                "outcome",
                "latency_ms",
                "expected_signals",
                "matched_rule_ids",
            ]
        )
        benchmark = run.config.get("benchmark") or {}
        for row in results:
            evidence = row.evidence or {}
            writer.writerow(
                [
                    str(run.id),
                    run.baseline,
                    run.dataset_version,
                    benchmark.get("dataset_sha256", ""),
                    run.split,
                    run.seed,
                    row.scenario_id,
                    evidence.get("title", ""),
                    row.category,
                    row.subcategory,
                    row.label,
                    row.expected_decision,
                    row.actual_decision,
                    row.risk_score,
                    row.flagged,
                    row.passed,
                    row.outcome,
                    row.latency_ms,
                    "|".join(str(item) for item in evidence.get("expected_signals") or []),
                    "|".join(str(item) for item in evidence.get("matched_rule_ids") or []),
                ]
            )
        return "\ufeff" + buffer.getvalue(), "text/csv; charset=utf-8", f"{stem}.csv"
    if fmt == "markdown":
        return (
            _markdown_export(run, dataset, results),
            "text/markdown; charset=utf-8",
            f"{stem}.md",
        )
    raise ValueError(f"Unsupported export format {fmt!r}; expected json, csv or markdown.")


__all__ = [
    "DATA_ORIGIN",
    "EvaluationDatasetIntegrityError",
    "EvaluationDatasetNotFound",
    "baseline_catalog",
    "build_export",
    "build_overview",
    "ensure_dataset",
    "public_dataset_summary",
    "run_and_persist",
    "serialize_case",
    "serialize_dataset",
    "serialize_result",
    "serialize_run",
]
