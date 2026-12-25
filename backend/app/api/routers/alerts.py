"""Security alerts raised by confirmed high-risk blocks and auth abuse."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import client_ip, require_permission
from app.api.pagination import count_statement, paginated
from app.api.schemas import AlertAcknowledge
from app.api.serializers import serialize_alert
from app.database import get_db
from app.models import SecurityAlert, User
from app.services.audit import write_audit

router = APIRouter(prefix="/alerts", tags=["Security Alerts"])


@router.get("", summary="List alerts")
async def list_alerts(
    status_filter: str | None = Query(default=None, alias="status", max_length=25),
    severity: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("threats:read")),
) -> dict[str, Any]:
    statement = select(SecurityAlert)
    if status_filter:
        statement = statement.where(SecurityAlert.status == status_filter)
    if severity:
        statement = statement.where(SecurityAlert.severity == severity)
    statement = statement.order_by(SecurityAlert.created_at.desc())
    total = await count_statement(session, statement)
    rows = (
        await session.execute(statement.offset((page - 1) * page_size).limit(page_size))
    ).scalars().all()
    return paginated([serialize_alert(row) for row in rows], total, page, page_size)


@router.get("/summary", summary="Alert counts by status and severity")
async def alert_summary(
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("threats:read")),
) -> dict[str, Any]:
    statuses = (
        await session.execute(
            select(SecurityAlert.status, func.count(SecurityAlert.id)).group_by(SecurityAlert.status)
        )
    ).all()
    severities = (
        await session.execute(
            select(SecurityAlert.severity, func.count(SecurityAlert.id))
            .where(SecurityAlert.status == "open")
            .group_by(SecurityAlert.severity)
        )
    ).all()
    return {
        "by_status": [{"status": item, "count": int(count)} for item, count in statuses],
        "open_by_severity": [{"severity": item, "count": int(count)} for item, count in severities],
        "total": sum(int(count) for _, count in statuses),
    }


@router.get("/{alert_id}", summary="Alert detail")
async def get_alert(
    alert_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("threats:read")),
) -> dict[str, Any]:
    alert = await session.get(SecurityAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    return serialize_alert(alert)


@router.post("/{alert_id}/acknowledge", summary="Acknowledge an alert")
async def acknowledge_alert(
    alert_id: uuid.UUID,
    payload: AlertAcknowledge,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("threats:write")),
) -> dict[str, Any]:
    alert = await session.get(SecurityAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    if alert.status == "acknowledged":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Alert is already acknowledged."
        )
    alert.status = "acknowledged"
    alert.acknowledged_by = user.id
    alert.acknowledged_at = datetime.now(timezone.utc)
    await write_audit(
        session,
        action="alert.acknowledge",
        actor=user,
        resource_type="security_alert",
        resource_id=str(alert.id),
        details={"title": alert.title, "note": payload.note},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.commit()
    await session.refresh(alert)
    return serialize_alert(alert)
