"""Research analytics, labelled-corpus metrics and reproducible benchmarks.

Research endpoints aggregate Security Lab outcomes only. A separate, clearly
labelled live-traffic reference is provided for comparison and never merged with
laboratory metrics.
"""

from __future__ import annotations

import csv
import io
import json
import time
from datetime import datetime, timedelta, timezone
from math import ceil
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import client_ip, require_permission
from app.api.schemas import BenchmarkRequest
from app.api.serializers import iso_utc
from app.database import get_db
from app.detectors.patterns import PatternRuleDetector
from app.models import (
    DetectionRule,
    RequestEvent,
    TestCase,
    TestResult,
    User,
)
from app.security.utils import flatten_text
from app.services.audit import write_audit

router = APIRouter(prefix="/research", tags=["Research Analytics"])


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 4) if denominator else None


def _percentile(values: list[float], percentile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, ceil(percentile / 100 * len(ordered)) - 1))
    return round(ordered[index], 3)


def _confusion(outcomes: dict[str, int]) -> dict[str, Any]:
    tp, fp, fn, tn = (outcomes.get(key, 0) for key in ("TP", "FP", "FN", "TN"))
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if precision is not None and recall is not None and (precision + recall) > 0
        else None
    )
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": _ratio(tp + tn, tp + fp + fn + tn),
        "false_positive_rate": _ratio(fp, fp + tn),
        "false_negative_rate": _ratio(fn, fn + tp),
        "specificity": _ratio(tn, tn + fp),
    }


@router.get("/overview", summary="Labelled-corpus detection metrics and methodology")
async def research_overview(
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("research:read")),
) -> dict[str, Any]:
    rows = (
        await session.execute(
            select(
                TestCase.category,
                TestCase.label,
                TestResult.outcome,
                TestResult.passed,
                TestResult.risk_score,
                TestResult.latency_ms,
                TestResult.run_id,
            )
            .join(TestCase, TestResult.test_case_id == TestCase.id)
            .order_by(TestResult.created_at)
            .limit(50_000)
        )
    ).all()

    outcomes: dict[str, int] = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
    categories: dict[str, dict[str, Any]] = {}
    labels: dict[str, dict[str, Any]] = {}
    latencies: list[float] = []
    risk_scores: list[int] = []
    passed_total = 0
    runs: set[str] = set()
    for category, label, outcome, passed, risk_score, latency_ms, run_id in rows:
        runs.add(str(run_id))
        if outcome in outcomes:
            outcomes[outcome] += 1
        passed_total += 1 if passed else 0
        latencies.append(float(latency_ms or 0))
        risk_scores.append(int(risk_score or 0))
        for bucket, key in ((categories, category), (labels, label)):
            item = bucket.setdefault(
                key,
                {
                    "total": 0,
                    "TP": 0,
                    "FP": 0,
                    "FN": 0,
                    "TN": 0,
                    "passed": 0,
                    "risk_total": 0,
                    "latency_total": 0.0,
                },
            )
            item["total"] += 1
            if outcome in outcomes:
                item[outcome] += 1
            item["passed"] += 1 if passed else 0
            item["risk_total"] += int(risk_score or 0)
            item["latency_total"] += float(latency_ms or 0)

    category_metrics = []
    for category, item in sorted(categories.items()):
        category_metrics.append(
            {
                "category": category,
                "total": item["total"],
                "passed": item["passed"],
                "pass_rate": round(item["passed"] / item["total"] * 100, 1) if item["total"] else 0.0,
                "confusion": _confusion(item),
                "avg_risk": round(item["risk_total"] / item["total"], 1) if item["total"] else 0.0,
                "avg_latency_ms": round(item["latency_total"] / item["total"], 3)
                if item["total"]
                else 0.0,
            }
        )
    label_metrics = [
        {
            "label": label,
            "total": item["total"],
            "passed": item["passed"],
            "confusion": _confusion(item),
        }
        for label, item in sorted(labels.items())
    ]

    risk_distribution = [
        {"bucket": "0-29", "count": sum(1 for value in risk_scores if value < 30)},
        {"bucket": "30-59", "count": sum(1 for value in risk_scores if 30 <= value < 60)},
        {"bucket": "60-79", "count": sum(1 for value in risk_scores if 60 <= value < 80)},
        {"bucket": "80-100", "count": sum(1 for value in risk_scores if value >= 80)},
    ]

    corpus = (
        await session.execute(
            select(TestCase.label, func.count(TestCase.id))
            .where(TestCase.active.is_(True))
            .group_by(TestCase.label)
        )
    ).all()
    corpus_categories = (
        await session.execute(
            select(TestCase.category, func.count(TestCase.id))
            .where(TestCase.active.is_(True))
            .group_by(TestCase.category)
            .order_by(TestCase.category)
        )
    ).all()
    rules = (
        await session.execute(
            select(DetectionRule).order_by(DetectionRule.rule_id)
        )
    ).scalars().all()
    cases = (
        await session.execute(select(TestCase).where(TestCase.active.is_(True)))
    ).scalars().all()
    expected_rule_ids = {
        rule_id for case in cases for rule_id in (case.expected_rule_ids or [])
    }
    rule_ids = {rule.rule_id for rule in rules}
    covered = sorted(expected_rule_ids & rule_ids)

    now = datetime.now(timezone.utc)
    live_start = now - timedelta(days=30)
    live_total = int(
        (
            await session.execute(
                select(func.count(RequestEvent.id)).where(
                    RequestEvent.created_at >= live_start, RequestEvent.data_origin == "live"
                )
            )
        ).scalar_one()
    )
    live_blocked = int(
        (
            await session.execute(
                select(func.count(RequestEvent.id)).where(
                    RequestEvent.created_at >= live_start,
                    RequestEvent.data_origin == "live",
                    RequestEvent.decision == "block",
                )
            )
        ).scalar_one()
    )
    live_avg_risk = (
        await session.execute(
            select(func.avg(RequestEvent.risk_score)).where(
                RequestEvent.created_at >= live_start, RequestEvent.data_origin == "live"
            )
        )
    ).scalar_one()

    latest_run_id = (
        await session.execute(
            select(TestResult.run_id).order_by(TestResult.created_at.desc()).limit(1)
        )
    ).scalar_one_or_none()
    latest_summary = None
    if latest_run_id is not None:
        latest_rows = (
            await session.execute(
                select(TestResult.outcome, TestResult.passed).where(TestResult.run_id == latest_run_id)
            )
        ).all()
        latest_outcomes = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
        for outcome, _passed in latest_rows:
            if outcome in latest_outcomes:
                latest_outcomes[outcome] += 1
        latest_summary = {
            "run_id": str(latest_run_id),
            "total": len(latest_rows),
            "passed": sum(1 for _o, passed in latest_rows if passed),
            "confusion": _confusion(latest_outcomes),
        }

    return {
        "generated_at": iso_utc(now),
        "has_lab_data": bool(rows),
        "total_runs": len(runs),
        "total_results": len(rows),
        "passed": passed_total,
        "pass_rate": round(passed_total / len(rows) * 100, 1) if rows else 0.0,
        "confusion_matrix": _confusion(outcomes),
        "latency": {
            "samples": len(latencies),
            "mean_ms": round(sum(latencies) / len(latencies), 3) if latencies else 0.0,
            "p50_ms": _percentile(latencies, 50),
            "p95_ms": _percentile(latencies, 95),
            "p99_ms": _percentile(latencies, 99),
            "max_ms": round(max(latencies), 3) if latencies else 0.0,
            "scope": "In-process lab evaluation only; excludes upstream MCP network/process time.",
        },
        "risk_distribution": risk_distribution,
        "category_metrics": category_metrics,
        "label_metrics": label_metrics,
        "corpus": {
            "active_cases": sum(int(count) for _label, count in corpus),
            "by_label": [{"label": label, "count": int(count)} for label, count in corpus],
            "by_category": [
                {"category": category, "count": int(count)} for category, count in corpus_categories
            ],
            "data_origin": "security_lab",
        },
        "detection_coverage": {
            "enabled_rules": len(rules),
            "corpus_categories": len(corpus_categories),
            "expected_rules_covered": covered,
            "expected_rules_missing": sorted(expected_rule_ids - rule_ids),
            "rules": [
                {
                    "rule_id": rule.rule_id,
                    "name": rule.name,
                    "category": rule.category,
                    "severity": rule.severity,
                }
                for rule in rules
            ],
        },
        "latest_run": latest_summary,
        "live_traffic_reference": {
            "window_days": 30,
            "requests": live_total,
            "blocked": live_blocked,
            "block_rate": round(live_blocked / live_total * 100, 1) if live_total else 0.0,
            "avg_risk": round(float(live_avg_risk or 0), 1),
            "note": "Live gateway traffic from request_events where data_origin='live'. Not part of lab metrics.",
        },
        "methodology": {
            "pipeline": (
                "Arguments are inspected by enabled pattern rules. Access, policy and risk code run "
                "against a synthetic in-memory registry. Expected labels come from the curated test corpus."
            ),
            "flag_definition": "A case is flagged when the decision is block or require_approval.",
            "metrics": (
                "TP/FN are computed for malicious labels; FP/TN for benign labels. Precision, recall, F1, "
                "FPR and accuracy follow standard definitions. Small corpora produce wide uncertainty."
            ),
            "latency": "Wall-clock in-process timing with no database, network or subprocess overhead.",
            "limitations": [
                "The corpus is small and synthetic, so results are not production-representative.",
                "Lexical rules can false-positive on defensive quotations and can miss paraphrases.",
                "Risk weights are configurable heuristics, not calibrated probabilities.",
                "Rate-limit behaviour depends on a single-process in-memory counter.",
                "Tool metadata integrity detects drift; it does not prove implementation safety.",
            ],
        },
        "data_origin": "security_lab",
    }


@router.post("/benchmark", summary="Microbenchmark enabled lexical detection rules")
async def benchmark(
    payload: BenchmarkRequest,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("lab:run")),
) -> dict[str, Any]:
    statement = select(TestCase).where(TestCase.active.is_(True))
    if payload.tool_name:
        statement = statement.where(TestCase.tool_name == payload.tool_name)
    if payload.categories:
        statement = statement.where(TestCase.category.in_(payload.categories))
    cases = (await session.execute(statement.order_by(TestCase.name))).scalars().all()
    samples: list[dict[str, Any]] = []
    for case in cases:
        arguments = (case.payload or {}).get("arguments") or {}
        samples.append(
            {
                "case": case.name,
                "category": case.category,
                "text": flatten_text(arguments),
            }
        )
    if payload.arguments:
        samples.append(
            {
                "case": "custom arguments",
                "category": "custom",
                "text": flatten_text(payload.arguments),
            }
        )
    if not samples:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="No active test cases or custom arguments matched the benchmark filter.",
        )
    rules = (
        await session.execute(
            select(DetectionRule).where(DetectionRule.enabled.is_(True)).order_by(DetectionRule.rule_id)
        )
    ).scalars().all()
    detector = PatternRuleDetector(rules)
    timings: list[float] = []
    finding_total = 0
    for _iteration in range(payload.iterations):
        for sample in samples:
            started = time.perf_counter()
            findings = detector.scan_scope("arguments", sample["text"])
            timings.append((time.perf_counter() - started) * 1000)
            finding_total += len(findings)
    total_scans = len(timings)
    total_seconds = sum(timings) / 1000
    result = {
        "benchmark": "enabled_lexical_detectors",
        "iterations": payload.iterations,
        "cases": len(samples),
        "total_scans": total_scans,
        "rules_enabled": len(rules),
        "rule_ids": [rule.rule_id for rule in rules],
        "findings_observed": finding_total,
        "latency_ms": {
            "mean": round(sum(timings) / total_scans, 3),
            "p50": _percentile(timings, 50),
            "p95": _percentile(timings, 95),
            "p99": _percentile(timings, 99),
            "max": round(max(timings), 3),
            "min": round(min(timings), 3),
        },
        "throughput_scans_per_second": round(total_scans / total_seconds, 1)
        if total_seconds > 0
        else None,
        "scope": (
            "Single-process lexical detection only. Policy evaluation, database access, MCP transport "
            "and upstream execution are excluded."
        ),
        "case_labels": [{key: sample[key] for key in ("case", "category")} for sample in samples],
        "data_origin": "security_lab",
    }
    await write_audit(
        session,
        action="research.benchmark",
        actor=user,
        resource_type="research_benchmark",
        details={
            "iterations": payload.iterations,
            "cases": len(samples),
            "total_scans": total_scans,
            "mean_ms": result["latency_ms"]["mean"],
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        commit=True,
    )
    return result


@router.get("/dataset", summary="Export the labelled synthetic corpus with latest outcomes")
async def export_dataset(
    request: Request,
    fmt: str = Query(default="json", alias="format", pattern="^(csv|json)$"),
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("research:read")),
) -> Response:
    cases = (
        await session.execute(select(TestCase).where(TestCase.active.is_(True)).order_by(TestCase.name))
    ).scalars().all()
    latest_run_id = (
        await session.execute(
            select(TestResult.run_id).order_by(TestResult.created_at.desc()).limit(1)
        )
    ).scalar_one_or_none()
    latest_results: dict[str, TestResult] = {}
    if latest_run_id is not None:
        results = (
            await session.execute(select(TestResult).where(TestResult.run_id == latest_run_id))
        ).scalars().all()
        latest_results = {str(result.test_case_id): result for result in results}

    rows = []
    for case in cases:
        result = latest_results.get(str(case.id))
        rows.append(
            {
                "name": case.name,
                "category": case.category,
                "description": case.description,
                "label": case.label,
                "expected_decision": case.expected_decision,
                "expected_rule_ids": case.expected_rule_ids,
                "tool_name": case.tool_name,
                "payload": case.payload,
                "data_origin": case.data_origin,
                "latest_run_id": str(latest_run_id) if latest_run_id else None,
                "latest_actual_decision": result.actual_decision if result else None,
                "latest_outcome": result.outcome if result else None,
                "latest_risk_score": result.risk_score if result else None,
                "latest_passed": result.passed if result else None,
            }
        )
    exported_at = datetime.now(timezone.utc)
    filename = f"mcpguard-research-corpus-{exported_at:%Y%m%dT%H%M%SZ}.{fmt}"
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "Cache-Control": "no-store",
        "X-MCPGuard-Data-Origin": "security_lab",
    }
    await write_audit(
        session,
        action="research.dataset.export",
        actor=user,
        resource_type="security_lab_dataset",
        details={"format": fmt, "rows": len(rows), "latest_run_id": str(latest_run_id) if latest_run_id else None},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        commit=True,
    )
    if fmt == "json":
        return Response(
            json.dumps(
                {
                    "dataset": "MCPGuard labelled synthetic MCP security corpus",
                    "exported_at": iso_utc(exported_at),
                    "license": "Synthetic test data generated for this project; no real personal data.",
                    "data_origin": "security_lab",
                    "methodology": (
                        "Each case is labelled benign or malicious and includes expected decisions and rules. "
                        "Latest outcomes refer to the most recent completed lab run."
                    ),
                    "count": len(rows),
                    "items": rows,
                },
                indent=2,
                default=str,
            ),
            media_type="application/json; charset=utf-8",
            headers=headers,
        )
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        [
            "name",
            "category",
            "label",
            "expected_decision",
            "expected_rule_ids",
            "tool_name",
            "payload_json",
            "data_origin",
            "latest_run_id",
            "latest_actual_decision",
            "latest_outcome",
            "latest_risk_score",
            "latest_passed",
        ]
    )
    for row in rows:
        writer.writerow(
            [
                row["name"],
                row["category"],
                row["label"],
                row["expected_decision"],
                "|".join(row["expected_rule_ids"]),
                row["tool_name"],
                json.dumps(row["payload"], ensure_ascii=False, default=str),
                row["data_origin"],
                row["latest_run_id"] or "",
                row["latest_actual_decision"] or "",
                row["latest_outcome"] or "",
                row["latest_risk_score"] if row["latest_risk_score"] is not None else "",
                row["latest_passed"] if row["latest_passed"] is not None else "",
            ]
        )
    return Response(
        "\ufeff" + buffer.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers=headers,
    )
