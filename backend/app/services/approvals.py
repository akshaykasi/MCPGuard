"""Human approval lifecycle with exact-argument binding and one-time consumption."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import ApprovalRequest, Client, McpServer, McpTool, User
from app.security.sanitizer import sanitize_value
from app.security.utils import fingerprint_arguments


class ApprovalError(ValueError):
    pass


async def create_or_get_pending_approval(
    session: AsyncSession,
    *,
    client: Client,
    server: McpServer,
    tool: McpTool,
    arguments: dict[str, Any],
    risk_score: int,
    reasons: list[str],
    ttl_minutes: int = 15,
    request_event_id: uuid.UUID | None = None,
) -> ApprovalRequest:
    fingerprint = fingerprint_arguments(arguments)
    existing = (
        await session.execute(
            select(ApprovalRequest)
            .where(
                ApprovalRequest.client_pk == client.id,
                ApprovalRequest.server_id == server.id,
                ApprovalRequest.tool_id == tool.id,
                ApprovalRequest.args_fingerprint == fingerprint,
                ApprovalRequest.status == "pending",
            )
            .order_by(ApprovalRequest.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if existing is not None:
        if request_event_id and existing.request_event_id is None:
            existing.request_event_id = request_event_id
        return existing

    approval = ApprovalRequest(
        client_pk=client.id,
        server_id=server.id,
        tool_id=tool.id,
        tool_name=tool.name,
        arguments_sanitized=sanitize_value(arguments),
        args_fingerprint=fingerprint,
        risk_score=risk_score,
        reasons=reasons,
        status="pending",
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes),
        request_event_id=request_event_id,
    )
    session.add(approval)
    await session.flush()
    return approval


async def decide_approval(
    session: AsyncSession,
    *,
    approval_id: uuid.UUID,
    decision: str,
    note: str,
    actor: User,
    approval_ttl_minutes: int = 15,
) -> ApprovalRequest:
    if decision not in {"approve", "reject"}:
        raise ApprovalError("Decision must be 'approve' or 'reject'.")
    approval = (
        await session.execute(
            select(ApprovalRequest).where(ApprovalRequest.id == approval_id).with_for_update()
        )
    ).scalar_one_or_none()
    if approval is None:
        raise ApprovalError("Approval request not found.")
    if approval.status != "pending":
        raise ApprovalError(f"Approval request is already {approval.status}.")
    if approval.consumed_at is not None:
        raise ApprovalError("Approval request has already been consumed.")
    now = datetime.now(timezone.utc)
    expires_at = approval.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= now:
        approval.status = "expired"
        await session.commit()
        raise ApprovalError("Approval request has expired.")

    approval.decided_at = now
    approval.decided_by = actor.id
    approval.decision_note = (note or "")[:2_000]
    if decision == "approve":
        approval.status = "approved"
        # The execution window starts when an analyst approves, not when the
        # original request was queued.
        approval.expires_at = now + timedelta(minutes=approval_ttl_minutes)
    else:
        approval.status = "rejected"
    await session.flush()
    return approval


async def consume_approval(session: AsyncSession, approval_id: uuid.UUID) -> bool:
    """Atomically consume an approved request exactly once."""
    now = datetime.now(timezone.utc)
    result = await session.execute(
        update(ApprovalRequest)
        .where(
            ApprovalRequest.id == approval_id,
            ApprovalRequest.status == "approved",
            ApprovalRequest.consumed_at.is_(None),
        )
        .values(consumed_at=now)
    )
    return bool(result.rowcount)
