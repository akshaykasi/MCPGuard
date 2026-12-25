"""Live request-event explorer, detail and export endpoints."""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from sqlalchemy import Select, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import client_ip, require_permission
from app.api.pagination import (
    count_statement,
    ensure_utc,
    page_meta,
    paginated,
    pagination_query,
)
from app.api.serializers import iso_utc, serialize_event
from app.database import get_db
from app.models import RequestEvent, User
from app.services.audit import write_audit

router = APIRouter(prefix="/events", tags=["Request Events"])

MAX_EXPORT_ROWS = 50_000


def _window_start(start: datetime | None, hours: int | None) -> datetime | None:
    """Resolve a relative window server-side so clients never trust local clocks."""
    if start is not None:
        return start
    if hours is not None:
        return datetime.now(timezone.utc) - timedelta(hours=hours)
    return None


def _event_statement(
    *,
    decision: str | None,
    risk_level: str | None,
    category: str | None,
    server_id: uuid.UUID | None,
    tool: str | None,
    client: str | None,
    status_filter: str | None,
    data_origin: str | None,
    start: datetime | None,
    end: datetime | None,
    q: str | None,
) -> Select:
    statement = select(RequestEvent)
    if decision:
        statement = statement.where(RequestEvent.decision == decision)
    if risk_level:
        statement = statement.where(RequestEvent.risk_level == risk_level)
    if category:
        statement = statement.where(RequestEvent.primary_category == category)
    if server_id:
        statement = statement.where(RequestEvent.server_id == server_id)
    if tool:
        statement = statement.where(RequestEvent.tool_name == tool)
    if client:
        statement = statement.where(RequestEvent.client_identity == client)
    if status_filter:
        statement = statement.where(RequestEvent.status == status_filter)
    if data_origin:
        statement = statement.where(RequestEvent.data_origin == data_origin)
    if start:
        statement = statement.where(RequestEvent.created_at >= ensure_utc(start))
    if end:
        statement = statement.where(RequestEvent.created_at <= ensure_utc(end))
    if q:
        pattern = f"%{q.strip()}%"
        statement = statement.where(
            or_(
                RequestEvent.tool_name.ilike(pattern),
                RequestEvent.client_identity.ilike(pattern),
                RequestEvent.server_name.ilike(pattern),
                RequestEvent.request_id.ilike(pattern),
                RequestEvent.primary_rule_name.ilike(pattern),
            )
        )
    return statement.order_by(RequestEvent.created_at.desc())


@router.get("", summary="List inspected MCP requests")
async def list_events(
    decision: str | None = Query(default=None, pattern="^(allow|block|require_approval)$"),
    risk_level: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
    category: str | None = Query(default=None, max_length=60),
    server_id: uuid.UUID | None = None,
    tool: str | None = Query(default=None, max_length=200),
    client: str | None = Query(default=None, max_length=150),
    status_filter: str | None = Query(default=None, alias="status", max_length=30),
    data_origin: str | None = Query(default=None, pattern="^(live|security_lab|demo)$"),
    start: datetime | None = None,
    end: datetime | None = None,
    hours: int | None = Query(default=None, ge=1, le=8760),
    q: str | None = Query(default=None, max_length=200),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("events:read")),
) -> dict[str, Any]:
    statement = _event_statement(
        decision=decision,
        risk_level=risk_level,
        category=category,
        server_id=server_id,
        tool=tool,
        client=client,
        status_filter=status_filter,
        data_origin=data_origin,
        start=_window_start(start, hours),
        end=end,
        q=q,
    )
    total = await count_statement(session, statement)
    rows = (
        await session.execute(
            statement.offset((page - 1) * page_size).limit(page_size)
        )
    ).scalars().all()
    return paginated([serialize_event(row) for row in rows], total, page, page_size)


@router.get("/categories", summary="Distinct observed threat categories in traffic")
async def event_categories(
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("events:read")),
) -> dict[str, Any]:
    rows = (
        await session.execute(
            select(RequestEvent.primary_category)
            .where(RequestEvent.primary_category.is_not(None))
            .group_by(RequestEvent.primary_category)
            .order_by(RequestEvent.primary_category)
        )
    ).scalars().all()
    decisions = (
        await session.execute(select(RequestEvent.decision).group_by(RequestEvent.decision))
    ).scalars().all()
    return {"categories": list(rows), "decisions": list(decisions), "statuses": []}


@router.get("/export", summary="Export filtered request events as CSV or JSON")
async def export_events(
    request: Request,
    fmt: str = Query(default="csv", alias="format", pattern="^(csv|json)$"),
    decision: str | None = Query(default=None, pattern="^(allow|block|require_approval)$"),
    risk_level: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
    category: str | None = Query(default=None, max_length=60),
    server_id: uuid.UUID | None = None,
    tool: str | None = Query(default=None, max_length=200),
    client: str | None = Query(default=None, max_length=150),
    data_origin: str | None = Query(default=None, pattern="^(live|security_lab|demo)$"),
    start: datetime | None = None,
    end: datetime | None = None,
    hours: int | None = Query(default=None, ge=1, le=8760),
    q: str | None = Query(default=None, max_length=200),
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("events:read")),
) -> Response:
    statement = (
        _event_statement(
            decision=decision,
            risk_level=risk_level,
            category=category,
            server_id=server_id,
            tool=tool,
            client=client,
            status_filter=None,
            data_origin=data_origin,
            start=_window_start(start, hours),
            end=end,
            q=q,
        )
        .limit(MAX_EXPORT_ROWS + 1)
    )
    rows = (await session.execute(statement)).scalars().all()
    truncated = len(rows) > MAX_EXPORT_ROWS
    rows = rows[:MAX_EXPORT_ROWS]
    exported_at = datetime.now(timezone.utc)
    filename = f"mcpguard-events-{exported_at:%Y%m%dT%H%M%SZ}.{fmt}"
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-MCPGuard-Export-Rows": str(len(rows)),
        "X-MCPGuard-Export-Truncated": "true" if truncated else "false",
        "Cache-Control": "no-store",
    }
    await write_audit(
        session,
        action="events.export",
        actor=user,
        resource_type="request_events",
        details={"format": fmt, "rows": len(rows), "truncated": truncated, "filters": {
            "decision": decision,
            "risk_level": risk_level,
            "category": category,
            "server_id": str(server_id) if server_id else None,
            "data_origin": data_origin,
            "hours": hours,
        }},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        commit=True,
    )

    if fmt == "json":
        body = json.dumps(
            {
                "exported_at": iso_utc(exported_at),
                "truncated": truncated,
                "count": len(rows),
                "items": [serialize_event(row, include_detail=True) for row in rows],
            },
            indent=2,
            default=str,
        )
        return Response(body, media_type="application/json; charset=utf-8", headers=headers)

    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        [
            "id",
            "timestamp",
            "request_id",
            "client",
            "client_role",
            "server",
            "tool",
            "method",
            "decision",
            "risk_score",
            "risk_level",
            "threat_category",
            "threat_name",
            "matched_policy",
            "matched_rule_ids",
            "status",
            "data_origin",
            "latency_ms",
            "error",
        ]
    )
    for row in rows:
        writer.writerow(
            [
                str(row.id),
                iso_utc(row.created_at),
                row.request_id or "",
                row.client_identity,
                row.client_role,
                row.server_name,
                row.tool_name,
                row.method,
                row.decision,
                row.risk_score,
                row.risk_level,
                row.primary_category or "",
                row.primary_rule_name or "",
                row.matched_policy or "",
                "|".join(rule.get("rule_id", "") for rule in (row.matched_rules or [])),
                row.status,
                row.data_origin,
                row.latency_ms,
                row.error or "",
            ]
        )
    return Response(
        "\ufeff" + buffer.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers=headers,
    )


@router.get("/{event_id}", summary="Inspect one sanitized request event")
async def get_event(
    event_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("events:read")),
) -> dict[str, Any]:
    event = await session.get(RequestEvent, event_id)
    if event is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found.")
    return serialize_event(event, include_detail=True)
