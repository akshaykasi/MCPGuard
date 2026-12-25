"""Operational report catalog and JSON/Markdown/CSV exports.

Reports are generated on demand from database state. Export responses are
audited as ``report.export`` (format and row counts only, never report bodies).
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import client_ip, require_permission
from app.database import get_db
from app.models import User
from app.services.audit import write_audit
from app.services.reports import (
    EXECUTIVE_HOURS_DEFAULT,
    EXECUTIVE_HOURS_MAX,
    INCIDENT_LIST_LIMIT_DEFAULT,
    INCIDENT_LIST_LIMIT_MAX,
    build_evaluations_report,
    build_executive_report,
    build_incidents_report,
    build_report_export,
    report_catalog,
)

router = APIRouter(prefix="/reports", tags=["Reports"])

ReportType = Literal["executive", "incidents", "evaluations"]
ReportFormat = Literal["json", "markdown", "csv"]


@router.get("", summary="List available operational reports")
async def list_reports(
    _: User = Depends(require_permission("reports:read")),
) -> dict[str, Any]:
    return report_catalog()


@router.get("/{report_type}", summary="Generate an operational report as JSON, Markdown or CSV")
async def generate_report(
    report_type: ReportType,
    request: Request,
    fmt: ReportFormat = Query(default="json", alias="format"),
    hours: int = Query(default=EXECUTIVE_HOURS_DEFAULT, ge=1, le=EXECUTIVE_HOURS_MAX),
    limit: int = Query(default=INCIDENT_LIST_LIMIT_DEFAULT, ge=1, le=INCIDENT_LIST_LIMIT_MAX),
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("reports:read")),
) -> Any:
    if report_type == "executive":
        payload = await build_executive_report(session, hours=hours, generated_by=user.email)
    elif report_type == "incidents":
        payload = await build_incidents_report(session, limit=limit, generated_by=user.email)
    else:
        payload = await build_evaluations_report(session, generated_by=user.email)

    if fmt == "json":
        return payload

    if report_type == "executive" and fmt == "csv":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="CSV export is not available for the executive report; use json or markdown.",
        )

    body, media_type, filename = build_report_export(payload, fmt)
    row_count = payload.get("returned")
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "Cache-Control": "no-store",
        "X-MCPGuard-Report-Type": report_type,
        "X-MCPGuard-Report-Format": fmt,
    }
    if row_count is not None:
        headers["X-MCPGuard-Report-Rows"] = str(row_count)

    details: dict[str, Any] = {
        "format": fmt,
        "row_count": row_count,
        "generated_at": payload.get("generated_at"),
    }
    if report_type == "executive":
        details["hours"] = hours
    if report_type == "incidents":
        details["limit"] = limit
        details["truncated"] = bool(payload.get("truncated"))
    await write_audit(
        session,
        action="report.export",
        actor=user,
        resource_type="report",
        resource_id=report_type,
        details=details,
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        commit=True,
    )
    return Response(content=body, media_type=media_type, headers=headers)
