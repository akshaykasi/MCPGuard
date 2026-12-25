"""Threat intelligence aggregation and triage endpoints."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import client_ip, require_permission
from app.api.pagination import count_statement, ensure_utc, paginated
from app.api.schemas import ThreatStatusUpdate
from app.api.serializers import iso_utc, serialize_threat
from app.database import get_db
from app.models import ThreatEvent, User
from app.services.audit import write_audit

router = APIRouter(prefix="/threats", tags=["Threat Intelligence"])


@router.get("", summary="List aggregated threat findings")
async def list_threats(
    status_filter: str | None = Query(default=None, alias="status", max_length=25),
    severity: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
    category: str | None = Query(default=None, max_length=60),
    rule_id: str | None = Query(default=None, max_length=40),
    q: str | None = Query(default=None, max_length=200),
    start: datetime | None = None,
    end: datetime | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("threats:read")),
) -> dict[str, Any]:
    statement = select(ThreatEvent)
    if status_filter:
        statement = statement.where(ThreatEvent.status == status_filter)
    if severity:
        statement = statement.where(ThreatEvent.severity == severity)
    if category:
        statement = statement.where(ThreatEvent.category == category)
    if rule_id:
        statement = statement.where(ThreatEvent.rule_id == rule_id)
    if q:
        pattern = f"%{q.strip()}%"
        statement = statement.where(
            or_(
                ThreatEvent.title.ilike(pattern),
                ThreatEvent.rule_name.ilike(pattern),
                ThreatEvent.tool_name.ilike(pattern),
                ThreatEvent.server_name.ilike(pattern),
                ThreatEvent.client_identity.ilike(pattern),
            )
        )
    if start:
        statement = statement.where(ThreatEvent.last_observed >= ensure_utc(start))
    if end:
        statement = statement.where(ThreatEvent.last_observed <= ensure_utc(end))
    statement = statement.order_by(ThreatEvent.last_observed.desc())
    total = await count_statement(session, statement)
    rows = (
        await session.execute(statement.offset((page - 1) * page_size).limit(page_size))
    ).scalars().all()
    return paginated([serialize_threat(row) for row in rows], total, page, page_size)


@router.get("/summary", summary="Threat counts, categories and observed trend")
async def threat_summary(
    days: int = Query(default=14, ge=1, le=90),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("threats:read")),
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=days)
    status_rows = (
        await session.execute(
            select(ThreatEvent.status, func.count(ThreatEvent.id)).group_by(ThreatEvent.status)
        )
    ).all()
    severity_rows = (
        await session.execute(
            select(ThreatEvent.severity, func.count(ThreatEvent.id))
            .where(ThreatEvent.status.in_(["open", "investigating"]))
            .group_by(ThreatEvent.severity)
        )
    ).all()
    category_rows = (
        await session.execute(
            select(ThreatEvent.category, func.count(ThreatEvent.id))
            .group_by(ThreatEvent.category)
            .order_by(func.count(ThreatEvent.id).desc())
        )
    ).all()
    rule_rows = (
        await session.execute(
            select(
                ThreatEvent.rule_id,
                ThreatEvent.rule_name,
                func.sum(ThreatEvent.occurrence_count),
                func.count(ThreatEvent.id),
            )
            .where(ThreatEvent.status.in_(["open", "investigating"]))
            .group_by(ThreatEvent.rule_id, ThreatEvent.rule_name)
            .order_by(func.sum(ThreatEvent.occurrence_count).desc())
            .limit(10)
        )
    ).all()
    server_rows = (
        await session.execute(
            select(ThreatEvent.server_name, func.count(ThreatEvent.id))
            .where(ThreatEvent.status.in_(["open", "investigating"]))
            .group_by(ThreatEvent.server_name)
            .order_by(func.count(ThreatEvent.id).desc())
            .limit(8)
        )
    ).all()

    day_keys: list[str] = []
    counts: dict[str, int] = {}
    cursor = start.replace(hour=0, minute=0, second=0, microsecond=0)
    while cursor <= now:
        key = cursor.date().isoformat()
        day_keys.append(key)
        counts[key] = 0
        cursor += timedelta(days=1)
    observed = (
        await session.execute(
            select(ThreatEvent.created_at).where(ThreatEvent.created_at >= start)
        )
    ).scalars().all()
    for ts in observed:
        key = (ensure_utc(ts) or ts).date().isoformat()
        if key in counts:
            counts[key] += 1

    total = sum(int(count) for _, count in status_rows)
    open_count = sum(
        int(count) for state, count in status_rows if state in {"open", "investigating"}
    )
    return {
        "generated_at": iso_utc(now),
        "window_days": days,
        "totals": {"all": total, "open": open_count},
        "by_status": [{"status": state, "count": int(count)} for state, count in status_rows],
        "open_by_severity": [
            {"severity": level, "count": int(count)} for level, count in severity_rows
        ],
        "by_category": [
            {"category": category, "count": int(count)} for category, count in category_rows
        ],
        "top_rules": [
            {
                "rule_id": rule_id,
                "rule_name": rule_name,
                "occurrences": int(occurrences or 0),
                "threats": int(threats),
            }
            for rule_id, rule_name, occurrences, threats in rule_rows
        ],
        "open_by_server": [
            {"server": server, "count": int(count)} for server, count in server_rows
        ],
        "trend": [
            {"date": key, "count": counts[key]} for key in day_keys
        ],
        "data_notes": {
            "source": "Aggregated from live request detections and inventory-integrity checks.",
            "deduplication": "Threats are grouped by rule, server, tool, client and active status while open.",
        },
    }


@router.get("/{threat_id}", summary="Inspect a threat")
async def get_threat(
    threat_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("threats:read")),
) -> dict[str, Any]:
    threat = await session.get(ThreatEvent, threat_id)
    if threat is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat not found.")
    return serialize_threat(threat)


@router.patch("/{threat_id}", summary="Triage a threat")
async def update_threat(
    threat_id: uuid.UUID,
    payload: ThreatStatusUpdate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("threats:write")),
) -> dict[str, Any]:
    threat = await session.get(ThreatEvent, threat_id)
    if threat is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat not found.")
    previous = threat.status
    threat.status = payload.status
    threat.resolution_note = payload.resolution_note or None
    if payload.status in {"resolved", "false_positive"}:
        threat.resolved_at = datetime.now(timezone.utc)
    else:
        threat.resolved_at = None
    await write_audit(
        session,
        action="threat.status.update",
        actor=user,
        resource_type="threat_event",
        resource_id=str(threat.id),
        details={"from": previous, "to": payload.status, "note": payload.resolution_note},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.commit()
    await session.refresh(threat)
    return serialize_threat(threat)
