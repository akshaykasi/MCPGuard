"""Immutable administrative audit trail with CSV/JSON export."""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import client_ip, require_permission
from app.api.pagination import count_statement, ensure_utc, paginated
from app.api.serializers import iso_utc, serialize_audit
from app.database import get_db
from app.models import AuditLog, User
from app.services.audit import write_audit

router = APIRouter(prefix="/audit-logs", tags=["Audit Logs"])
MAX_EXPORT_ROWS = 50_000


def _build_statement(
    *,
    action: str | None,
    actor: str | None,
    resource_type: str | None,
    outcome: str | None,
    q: str | None,
    start: datetime | None,
    end: datetime | None,
):
    statement = select(AuditLog)
    if action:
        statement = statement.where(AuditLog.action == action)
    if actor:
        statement = statement.where(AuditLog.actor_email == actor)
    if resource_type:
        statement = statement.where(AuditLog.resource_type == resource_type)
    if outcome:
        statement = statement.where(AuditLog.outcome == outcome)
    if start:
        statement = statement.where(AuditLog.created_at >= ensure_utc(start))
    if end:
        statement = statement.where(AuditLog.created_at <= ensure_utc(end))
    if q:
        pattern = f"%{q.strip()}%"
        statement = statement.where(
            or_(
                AuditLog.actor_email.ilike(pattern),
                AuditLog.action.ilike(pattern),
                AuditLog.resource_id.ilike(pattern),
                cast(AuditLog.details, String).ilike(pattern),
            )
        )
    return statement.order_by(AuditLog.created_at.desc())


@router.get("", summary="List administrative audit records")
async def list_audit_logs(
    action: str | None = Query(default=None, max_length=100),
    actor: str | None = Query(default=None, max_length=255),
    resource_type: str | None = Query(default=None, max_length=60),
    outcome: str | None = Query(default=None, pattern="^(success|failure)$"),
    q: str | None = Query(default=None, max_length=200),
    start: datetime | None = None,
    end: datetime | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("audit:read")),
) -> dict[str, Any]:
    statement = _build_statement(
        action=action,
        actor=actor,
        resource_type=resource_type,
        outcome=outcome,
        q=q,
        start=start,
        end=end,
    )
    total = await count_statement(session, statement)
    rows = (
        await session.execute(statement.offset((page - 1) * page_size).limit(page_size))
    ).scalars().all()
    actions = (
        await session.execute(select(AuditLog.action).group_by(AuditLog.action).order_by(AuditLog.action))
    ).scalars().all()
    return {
        **paginated([serialize_audit(row) for row in rows], total, page, page_size),
        "available_actions": list(actions),
    }


@router.get("/export", summary="Export audit records as CSV or JSON")
async def export_audit_logs(
    request: Request,
    fmt: str = Query(default="csv", alias="format", pattern="^(csv|json)$"),
    action: str | None = Query(default=None, max_length=100),
    actor: str | None = Query(default=None, max_length=255),
    resource_type: str | None = Query(default=None, max_length=60),
    outcome: str | None = Query(default=None, pattern="^(success|failure)$"),
    start: datetime | None = None,
    end: datetime | None = None,
    q: str | None = Query(default=None, max_length=200),
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("audit:read")),
) -> Response:
    statement = (
        _build_statement(
            action=action,
            actor=actor,
            resource_type=resource_type,
            outcome=outcome,
            q=q,
            start=start,
            end=end,
        )
        .limit(MAX_EXPORT_ROWS + 1)
    )
    rows = (await session.execute(statement)).scalars().all()
    truncated = len(rows) > MAX_EXPORT_ROWS
    rows = rows[:MAX_EXPORT_ROWS]
    exported_at = datetime.now(timezone.utc)
    filename = f"mcpguard-audit-{exported_at:%Y%m%dT%H%M%SZ}.{fmt}"
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-MCPGuard-Export-Rows": str(len(rows)),
        "X-MCPGuard-Export-Truncated": "true" if truncated else "false",
        "Cache-Control": "no-store",
    }
    # Record the export itself after materializing the exported rows so the
    # export action cannot be silently omitted from the trail.
    await write_audit(
        session,
        action="audit.export",
        actor=user,
        resource_type="audit_logs",
        details={"format": fmt, "rows": len(rows), "truncated": truncated},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        commit=True,
    )
    if fmt == "json":
        return Response(
            json.dumps(
                {
                    "exported_at": iso_utc(exported_at),
                    "truncated": truncated,
                    "count": len(rows),
                    "items": [serialize_audit(row) for row in rows],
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
            "id",
            "timestamp",
            "actor",
            "actor_type",
            "action",
            "resource_type",
            "resource_id",
            "outcome",
            "ip_address",
            "user_agent",
            "details",
        ]
    )
    for row in rows:
        writer.writerow(
            [
                str(row.id),
                iso_utc(row.created_at),
                row.actor_email,
                row.actor_type,
                row.action,
                row.resource_type,
                row.resource_id or "",
                row.outcome,
                row.ip_address or "",
                row.user_agent or "",
                json.dumps(row.details, ensure_ascii=False, default=str),
            ]
        )
    return Response(
        "\ufeff" + buffer.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers=headers,
    )


@router.get("/{log_id}", summary="Inspect one audit record")
async def get_audit_log(
    log_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("audit:read")),
) -> dict[str, Any]:
    row = await session.get(AuditLog, log_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit record not found.")
    return serialize_audit(row)
