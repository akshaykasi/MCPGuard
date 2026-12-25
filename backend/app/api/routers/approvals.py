"""Human approval queue with exact-argument, one-time execution semantics."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import case, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import client_ip, require_permission
from app.api.pagination import count_statement, paginated
from app.api.schemas import ApprovalDecision
from app.api.serializers import serialize_approval
from app.database import get_db
from app.models import ApprovalRequest, Client, McpServer, User
from app.security.sanitizer import mask_sensitive_text
from app.services.approvals import ApprovalError, decide_approval
from app.services.audit import write_audit
from app.services.settings_service import get_security_config

router = APIRouter(prefix="/approvals", tags=["Approvals"])


async def _expire_stale(session: AsyncSession) -> None:
    result = await session.execute(
        update(ApprovalRequest)
        .where(
            ApprovalRequest.status == "pending",
            ApprovalRequest.expires_at < datetime.now(timezone.utc),
        )
        .values(status="expired")
    )
    if result.rowcount:
        await session.commit()


def _approval_base():
    return (
        select(ApprovalRequest, Client.name, McpServer.name)
        .select_from(ApprovalRequest)
        .outerjoin(Client, ApprovalRequest.client_pk == Client.id)
        .outerjoin(McpServer, ApprovalRequest.server_id == McpServer.id)
    )


@router.get("", summary="List approval requests")
async def list_approvals(
    status_filter: str | None = Query(default=None, alias="status", max_length=20),
    server_id: uuid.UUID | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("approvals:read")),
) -> dict[str, Any]:
    await _expire_stale(session)
    statement = _approval_base()
    if status_filter:
        statement = statement.where(ApprovalRequest.status == status_filter)
    if server_id:
        statement = statement.where(ApprovalRequest.server_id == server_id)
    statement = statement.order_by(
        case((ApprovalRequest.status == "pending", 0), else_=1),
        ApprovalRequest.created_at.desc(),
    )
    count_statement_obj = select(ApprovalRequest.id)
    if status_filter:
        count_statement_obj = count_statement_obj.where(ApprovalRequest.status == status_filter)
    if server_id:
        count_statement_obj = count_statement_obj.where(ApprovalRequest.server_id == server_id)
    total = await count_statement(session, count_statement_obj)
    rows = (
        await session.execute(statement.offset((page - 1) * page_size).limit(page_size))
    ).all()
    items = [
        serialize_approval(approval, client_name=client_name, server_name=server_name)
        for approval, client_name, server_name in rows
    ]
    return paginated(items, total, page, page_size)


@router.get("/summary", summary="Pending and decided approval counts")
async def approval_summary(
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("approvals:read")),
) -> dict[str, Any]:
    await _expire_stale(session)
    rows = (
        await session.execute(
            select(ApprovalRequest.status, func.count(ApprovalRequest.id)).group_by(
                ApprovalRequest.status
            )
        )
    ).all()
    counts = {status_name: int(count) for status_name, count in rows}
    oldest = (
        await session.execute(
            select(func.min(ApprovalRequest.created_at)).where(ApprovalRequest.status == "pending")
        )
    ).scalar_one_or_none()
    return {
        "counts": counts,
        "pending": counts.get("pending", 0),
        "oldest_pending_at": oldest,
        "semantics": (
            "Approvals bind the exact tool and canonical argument fingerprint, are single-use, "
            "and expire. They cannot be replayed."
        ),
    }


@router.get("/{approval_id}", summary="Approval detail")
async def get_approval(
    approval_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("approvals:read")),
) -> dict[str, Any]:
    row = (
        await session.execute(_approval_base().where(ApprovalRequest.id == approval_id))
    ).one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval not found.")
    approval, client_name, server_name = row
    return serialize_approval(approval, client_name=client_name, server_name=server_name)


@router.post("/{approval_id}/decision", summary="Approve or reject pending work")
async def decide(
    approval_id: uuid.UUID,
    payload: ApprovalDecision,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("approvals:decide")),
) -> dict[str, Any]:
    config = await get_security_config(session)
    ttl = int(config.get("gateway", {}).get("approval_ttl_minutes", 15))
    note = mask_sensitive_text(payload.note)[:2_000]
    try:
        approval = await decide_approval(
            session,
            approval_id=approval_id,
            decision=payload.decision,
            note=note,
            actor=user,
            approval_ttl_minutes=ttl,
        )
    except ApprovalError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    await write_audit(
        session,
        action=f"approval.{payload.decision}",
        actor=user,
        resource_type="approval_request",
        resource_id=str(approval.id),
        details={
            "tool": approval.tool_name,
            "status": approval.status,
            "risk_score": approval.risk_score,
            "args_fingerprint": approval.args_fingerprint,
            "note": note,
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.commit()
    await session.refresh(approval)
    client = await session.get(Client, approval.client_pk)
    server = await session.get(McpServer, approval.server_id)
    return serialize_approval(
        approval,
        client_name=client.name if client else None,
        server_name=server.name if server else None,
    )
