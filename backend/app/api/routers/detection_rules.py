"""Detection rule catalogue and controlled enable/severity changes."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import client_ip, require_permission
from app.api.schemas import DetectionRuleUpdate
from app.api.serializers import serialize_rule
from app.database import get_db
from app.models import DetectionRule, User
from app.services.audit import write_audit

router = APIRouter(prefix="/detection-rules", tags=["Detection Rules"])


@router.get("", summary="List detection rules")
async def list_rules(
    category: str | None = Query(default=None, max_length=60),
    enabled: bool | None = None,
    severity: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("policies:read")),
) -> dict[str, Any]:
    statement = select(DetectionRule)
    if category:
        statement = statement.where(DetectionRule.category == category)
    if enabled is not None:
        statement = statement.where(DetectionRule.enabled.is_(enabled))
    if severity:
        statement = statement.where(DetectionRule.severity == severity)
    rows = (
        await session.execute(statement.order_by(DetectionRule.rule_id))
    ).scalars().all()
    category_rows = (
        await session.execute(
            select(DetectionRule.category, func.count(DetectionRule.id)).group_by(
                DetectionRule.category
            )
        )
    ).all()
    return {
        "items": [serialize_rule(rule) for rule in rows],
        "total": len(rows),
        "categories": [
            {"category": name, "count": int(count)} for name, count in category_rows
        ],
        "limitations": [
            "Pattern rules are lexical heuristics and can miss paraphrased attacks.",
            "Hidden Unicode and encoded content inspection reduces but does not eliminate evasion.",
            "Integrity baselines detect metadata drift; they do not prove tool implementation safety.",
        ],
    }


@router.get("/{rule_pk}", summary="Detection rule detail")
async def get_rule(
    rule_pk: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("policies:read")),
) -> dict[str, Any]:
    rule = await session.get(DetectionRule, rule_pk)
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection rule not found.")
    return serialize_rule(rule)


@router.patch("/{rule_pk}", summary="Enable or change the severity of a detection rule")
async def update_rule(
    rule_pk: uuid.UUID,
    payload: DetectionRuleUpdate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("policies:write")),
) -> dict[str, Any]:
    rule = await session.get(DetectionRule, rule_pk)
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection rule not found.")
    changes: dict[str, Any] = {}
    if payload.enabled is not None:
        rule.enabled = payload.enabled
        changes["enabled"] = payload.enabled
    if payload.severity is not None:
        rule.severity = payload.severity
        changes["severity"] = payload.severity
    if not changes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="No supported changes were supplied."
        )
    await write_audit(
        session,
        action="detection_rule.update",
        actor=user,
        resource_type="detection_rule",
        resource_id=str(rule.id),
        details={"rule_id": rule.rule_id, "changes": changes},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.commit()
    await session.refresh(rule)
    return serialize_rule(rule)
