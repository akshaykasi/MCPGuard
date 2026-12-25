"""Real, database-backed operational dashboard aggregates.

Live metrics only include gateway request events. Security Lab results are
reported separately and are never blended into traffic or threat totals.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from math import ceil
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_permission
from app.api.pagination import bounded_hours, ensure_utc, utcnow
from app.api.serializers import iso_utc, serialize_event, serialize_threat
from app.database import get_db
from app.models import (
    ApprovalRequest,
    McpServer,
    McpTool,
    RequestEvent,
    SecurityAlert,
    TestResult,
    ThreatEvent,
    User,
)

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


def _percentile(values: list[float], percentile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, ceil(percentile / 100 * len(ordered)) - 1))
    return round(ordered[index], 2)


def _bucket_plan(hours: int) -> tuple[timedelta, str]:
    if hours <= 24:
        return timedelta(hours=1), "hour"
    if hours <= 72:
        return timedelta(hours=3), "3-hour"
    if hours <= 24 * 14:
        return timedelta(hours=6), "6-hour"
    return timedelta(days=1), "day"


def _floor_to_bucket(value: datetime, bucket: timedelta, unit: str) -> datetime:
    value = ensure_utc(value) or value
    if unit == "day":
        return value.replace(hour=0, minute=0, second=0, microsecond=0)
    hours = int(bucket.total_seconds() // 3600)
    floored_hour = (value.hour // hours) * hours
    return value.replace(hour=floored_hour, minute=0, second=0, microsecond=0)


async def _window_metrics(
    session: AsyncSession,
    start: datetime,
    end: datetime,
) -> dict[str, Any]:
    row = (
        await session.execute(
            select(
                func.count(RequestEvent.id),
                func.count(case((RequestEvent.decision == "allow", 1))),
                func.count(case((RequestEvent.decision == "block", 1))),
                func.count(case((RequestEvent.decision == "require_approval", 1))),
                func.avg(RequestEvent.risk_score),
                func.avg(RequestEvent.latency_ms),
            ).where(RequestEvent.created_at >= start, RequestEvent.created_at < end)
        )
    ).one()
    total = int(row[0] or 0)
    allowed = int(row[1] or 0)
    blocked = int(row[2] or 0)
    approval = int(row[3] or 0)
    return {
        "requests": total,
        "allowed": allowed,
        "blocked": blocked,
        "approval_required": approval,
        "avg_risk": round(float(row[4] or 0), 1),
        "avg_latency_ms": round(float(row[5] or 0), 1),
        "block_rate": round(blocked / total * 100, 1) if total else 0.0,
        "approval_rate": round(approval / total * 100, 1) if total else 0.0,
    }


@router.get("/overview", summary="Operational overview with live traffic aggregates")
async def overview(
    hours: int = bounded_hours(24),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("dashboard:read")),
) -> dict[str, Any]:
    now = utcnow()
    start = now - timedelta(hours=hours)
    prior_start = start - timedelta(hours=hours)
    metrics = await _window_metrics(session, start, now)
    prior = await _window_metrics(session, prior_start, start)

    raw = (
        await session.execute(
            select(
                RequestEvent.created_at,
                RequestEvent.decision,
                RequestEvent.risk_score,
                RequestEvent.latency_ms,
            )
            .where(RequestEvent.created_at >= start, RequestEvent.created_at < now)
            .order_by(RequestEvent.created_at)
            .limit(50_000)
        )
    ).all()
    latencies = [float(row[3] or 0) for row in raw]
    metrics["p95_latency_ms"] = _percentile(latencies, 95)
    prior_raw = (
        await session.execute(
            select(RequestEvent.latency_ms).where(
                RequestEvent.created_at >= prior_start, RequestEvent.created_at < start
            )
        )
    ).scalars().all()
    prior["p95_latency_ms"] = _percentile([float(value or 0) for value in prior_raw], 95)

    bucket, unit = _bucket_plan(hours)
    bucket_start = _floor_to_bucket(start, bucket, unit)
    buckets: dict[datetime, dict[str, Any]] = {}
    cursor = bucket_start
    while cursor <= now:
        buckets[cursor] = {
            "bucket": iso_utc(cursor),
            "total": 0,
            "allowed": 0,
            "blocked": 0,
            "require_approval": 0,
            "risk_total": 0.0,
            "risk_samples": 0,
        }
        cursor += bucket
    for created_at, decision, risk_score, _latency in raw:
        key = _floor_to_bucket(created_at, bucket, unit)
        target = buckets.get(key)
        if target is None:
            continue
        target["total"] += 1
        decision_key = {
            "allow": "allowed",
            "block": "blocked",
            "require_approval": "require_approval",
        }.get(decision)
        if decision_key:
            target[decision_key] += 1
        target["risk_total"] += float(risk_score or 0)
        target["risk_samples"] += 1
    trend = []
    for value in buckets.values():
        samples = value.pop("risk_samples")
        total_risk = value.pop("risk_total")
        value["avg_risk"] = round(total_risk / samples, 1) if samples else 0.0
        trend.append(value)

    decision_rows = (
        await session.execute(
            select(RequestEvent.decision, func.count(RequestEvent.id))
            .where(RequestEvent.created_at >= start, RequestEvent.created_at < now)
            .group_by(RequestEvent.decision)
        )
    ).all()
    risk_rows = (
        await session.execute(
            select(RequestEvent.risk_level, func.count(RequestEvent.id))
            .where(RequestEvent.created_at >= start, RequestEvent.created_at < now)
            .group_by(RequestEvent.risk_level)
        )
    ).all()
    category_rows = (
        await session.execute(
            select(RequestEvent.primary_category, func.count(RequestEvent.id))
            .where(
                RequestEvent.created_at >= start,
                RequestEvent.created_at < now,
                RequestEvent.primary_category.is_not(None),
            )
            .group_by(RequestEvent.primary_category)
            .order_by(func.count(RequestEvent.id).desc())
            .limit(10)
        )
    ).all()
    tool_rows = (
        await session.execute(
            select(
                RequestEvent.tool_name,
                RequestEvent.server_name,
                func.count(RequestEvent.id),
                func.count(case((RequestEvent.decision == "block", 1))),
                func.avg(RequestEvent.risk_score),
            )
            .where(RequestEvent.created_at >= start, RequestEvent.created_at < now)
            .group_by(RequestEvent.tool_name, RequestEvent.server_name)
            .order_by(func.count(RequestEvent.id).desc())
            .limit(6)
        )
    ).all()
    distinct_clients = int(
        (
            await session.execute(
                select(func.count(func.distinct(RequestEvent.client_identity))).where(
                    RequestEvent.created_at >= start, RequestEvent.created_at < now
                )
            )
        ).scalar_one()
    )

    open_threats = int(
        (
            await session.execute(
                select(func.count(ThreatEvent.id)).where(
                    ThreatEvent.status.in_(["open", "investigating"])
                )
            )
        ).scalar_one()
    )
    critical_threats = int(
        (
            await session.execute(
                select(func.count(ThreatEvent.id)).where(
                    ThreatEvent.status.in_(["open", "investigating"]),
                    ThreatEvent.severity == "critical",
                )
            )
        ).scalar_one()
    )
    open_alerts = int(
        (
            await session.execute(
                select(func.count(SecurityAlert.id)).where(SecurityAlert.status == "open")
            )
        ).scalar_one()
    )
    pending_approvals = int(
        (
            await session.execute(
                select(func.count(ApprovalRequest.id)).where(ApprovalRequest.status == "pending")
            )
        ).scalar_one()
    )
    servers_total = int((await session.execute(select(func.count(McpServer.id)))).scalar_one())
    servers_enabled = int(
        (
            await session.execute(
                select(func.count(McpServer.id)).where(McpServer.enabled.is_(True))
            )
        ).scalar_one()
    )
    servers_trusted = int(
        (
            await session.execute(
                select(func.count(McpServer.id)).where(McpServer.trust_status == "trusted")
            )
        ).scalar_one()
    )
    exposed_tools = int(
        (
            await session.execute(
                select(func.count(McpTool.id))
                .join(McpServer, McpTool.server_id == McpServer.id)
                .where(
                    McpTool.enabled.is_(True),
                    McpTool.is_approved.is_(True),
                    McpServer.enabled.is_(True),
                    McpServer.trust_status == "trusted",
                )
            )
        ).scalar_one()
    )
    health_rows = (
        await session.execute(
            select(McpServer.health_status, func.count(McpServer.id)).group_by(McpServer.health_status)
        )
    ).all()

    recent_events = (
        await session.execute(select(RequestEvent).order_by(RequestEvent.created_at.desc()).limit(8))
    ).scalars().all()
    recent_threats = (
        await session.execute(
            select(ThreatEvent).order_by(ThreatEvent.last_observed.desc()).limit(5)
        )
    ).scalars().all()

    lab_summary: dict[str, Any] | None = None
    latest_run = (
        await session.execute(
            select(TestResult.run_id).order_by(TestResult.created_at.desc()).limit(1)
        )
    ).scalar_one_or_none()
    if latest_run is not None:
        aggregate = (
            await session.execute(
                select(
                    func.min(TestResult.created_at),
                    func.count(TestResult.id),
                    func.count(case((TestResult.passed.is_(True), 1))),
                    func.count(case((TestResult.outcome == "TP", 1))),
                    func.count(case((TestResult.outcome == "FP", 1))),
                    func.count(case((TestResult.outcome == "FN", 1))),
                    func.count(case((TestResult.outcome == "TN", 1))),
                ).where(TestResult.run_id == latest_run)
            )
        ).one()
        lab_summary = {
            "run_id": str(latest_run),
            "executed_at": iso_utc(aggregate[0]),
            "total": int(aggregate[1] or 0),
            "passed": int(aggregate[2] or 0),
            "tp": int(aggregate[3] or 0),
            "fp": int(aggregate[4] or 0),
            "fn": int(aggregate[5] or 0),
            "tn": int(aggregate[6] or 0),
            "data_origin": "security_lab",
        }

    return {
        "generated_at": iso_utc(now),
        "window": {"hours": hours, "from": iso_utc(start), "to": iso_utc(now)},
        "has_traffic": metrics["requests"] > 0,
        "metrics": {
            **metrics,
            "active_clients": distinct_clients,
            "open_threats": open_threats,
            "critical_threats": critical_threats,
            "open_alerts": open_alerts,
            "pending_approvals": pending_approvals,
            "servers_total": servers_total,
            "servers_enabled": servers_enabled,
            "servers_trusted": servers_trusted,
            "exposed_tools": exposed_tools,
        },
        "prior_period": prior,
        "trend": trend,
        "trend_granularity": unit,
        "decision_breakdown": [
            {"decision": decision, "count": int(count)} for decision, count in decision_rows
        ],
        "risk_breakdown": [
            {"level": level, "count": int(count)} for level, count in risk_rows
        ],
        "category_breakdown": [
            {"category": category, "count": int(count)} for category, count in category_rows
        ],
        "top_tools": [
            {
                "tool": tool,
                "server": server,
                "calls": int(calls),
                "blocks": int(blocks),
                "avg_risk": round(float(avg_risk or 0), 1),
            }
            for tool, server, calls, blocks, avg_risk in tool_rows
        ],
        "server_health": [
            {"status": health, "count": int(count)} for health, count in health_rows
        ],
        "recent_events": [serialize_event(event) for event in recent_events],
        "recent_threats": [serialize_threat(threat) for threat in recent_threats],
        "latest_lab_run": lab_summary,
        "data_notes": {
            "live_metrics": "Derived only from gateway request_events with data_origin='live'.",
            "lab_metrics": "Security Lab outcomes are reported separately and excluded from live traffic.",
            "methodology": "Rate and p95 values are observational summaries, not calibrated security probabilities.",
        },
    }
