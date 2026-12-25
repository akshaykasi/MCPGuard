"""Versioned security policies with dry-run evaluation."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.deps import client_ip, require_permission
from app.api.schemas import PolicyCreate, PolicyEvaluateRequest, PolicyUpdate
from app.api.serializers import serialize_policy, serialize_policy_version
from app.database import get_db
from app.detectors.patterns import PatternRuleDetector
from app.models import (
    DetectionRule,
    McpTool,
    PolicyVersion,
    RequestEvent,
    SecurityPolicy,
    User,
)
from app.policies.engine import PolicyEngine, PolicyEvaluationContext
from app.security.authorization import evaluate_tool_access
from app.security.models import ClientIdentity
from app.security.risk import compute_risk
from app.security.utils import flatten_text
from app.services.audit import write_audit
from app.services.rate_limiter import SlidingWindowCounter
from app.services.settings_service import get_security_config

router = APIRouter(prefix="/policies", tags=["Policies"])


def _snapshot(policy: SecurityPolicy) -> dict[str, Any]:
    return {
        "name": policy.name,
        "description": policy.description,
        "policy_type": policy.policy_type,
        "conditions": policy.conditions,
        "action": policy.action,
        "priority": policy.priority,
        "enabled": policy.enabled,
        "version": policy.version,
    }


def _validate_or_422(policy_type: str, conditions: dict[str, Any], action: str) -> None:
    errors = PolicyEngine.validate_policy_document(policy_type, conditions, action)
    if len(str(conditions)) > 20_000:
        errors.append("Policy conditions exceed the 20,000 character limit.")
    if errors:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"message": "Policy validation failed.", "errors": errors},
        )


async def _name_available(session: AsyncSession, name: str, exclude_id: uuid.UUID | None = None) -> bool:
    statement = select(SecurityPolicy.id).where(func.lower(SecurityPolicy.name) == name.lower())
    if exclude_id:
        statement = statement.where(SecurityPolicy.id != exclude_id)
    return (await session.execute(statement)).scalar_one_or_none() is None


@router.get("", summary="List security policies")
async def list_policies(
    enabled: bool | None = None,
    policy_type: str | None = None,
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("policies:read")),
) -> dict[str, Any]:
    statement = select(SecurityPolicy)
    if enabled is not None:
        statement = statement.where(SecurityPolicy.enabled.is_(enabled))
    if policy_type:
        statement = statement.where(SecurityPolicy.policy_type == policy_type)
    rows = (
        await session.execute(
            statement.order_by(SecurityPolicy.priority.desc(), SecurityPolicy.name)
        )
    ).scalars().all()
    return {
        "items": [serialize_policy(policy) for policy in rows],
        "total": len(rows),
        "policy_types": sorted(
            {
                "tool_denylist",
                "tool_allowlist",
                "server_restriction",
                "role_permission",
                "argument_restriction",
                "sensitive_operation",
                "rate_limit",
                "data_access",
            }
        ),
        "semantics": "Deny-overrides: block > require_approval > allow. Higher priority is evaluated first.",
    }


@router.post("/evaluate", summary="Dry-run the production policy engine (no persistence)")
async def evaluate_policy(
    payload: PolicyEvaluateRequest,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("policies:evaluate")),
) -> dict[str, Any]:
    tool = (
        await session.execute(
            select(McpTool)
            .options(selectinload(McpTool.server))
            .where(McpTool.qualified_name == payload.tool_name)
        )
    ).scalar_one_or_none()
    if tool is None:
        matches = (
            await session.execute(
                select(McpTool).options(selectinload(McpTool.server)).where(McpTool.name == payload.tool_name)
            )
        ).scalars().all()
        if len(matches) > 1:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Multiple tools share that short name. Use the qualified server__tool name.",
            )
        tool = matches[0] if matches else None
    if tool is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Tool not found in the approved registry. Register and approve it before evaluating.",
        )
    server = tool.server
    if server is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Tool has no parent MCP server."
        )

    policies = (
        await session.execute(
            select(SecurityPolicy)
            .where(SecurityPolicy.enabled.is_(True))
            .order_by(SecurityPolicy.priority.desc(), SecurityPolicy.name)
        )
    ).scalars().all()
    policy_list = list(policies)
    if payload.draft_policy is not None:
        draft = payload.draft_policy
        _validate_or_422(draft.policy_type, draft.conditions, draft.action)
        policy_list.append(
            SecurityPolicy(
                id=uuid.uuid4(),
                name=f"{draft.name} (draft)",
                description=draft.description,
                policy_type=draft.policy_type,
                conditions=draft.conditions,
                action=draft.action,
                priority=draft.priority,
                enabled=draft.enabled,
                version=0,
            )
        )

    rules = (
        await session.execute(
            select(DetectionRule)
            .where(DetectionRule.enabled.is_(True))
            .order_by(DetectionRule.rule_id)
        )
    ).scalars().all()
    config = await get_security_config(session)
    role = payload.role or user.role.name
    client = ClientIdentity(
        client_pk=None,
        client_id="policy-preview",
        name=f"Policy preview / {role}",
        role=role,
    )
    arguments = payload.arguments or {}
    args_text = flatten_text(arguments)
    findings = PatternRuleDetector(rules).scan_scope("arguments", args_text)
    access = evaluate_tool_access(
        client=client,
        server=server,
        tool=tool,
        rules=rules,
        max_argument_bytes=10_000_000,
        argument_size=len(args_text.encode("utf-8")),
    )
    findings.extend(access.findings)
    counter = SlidingWindowCounter()
    preview_token = uuid.uuid4().hex
    client_key = f"preview:{preview_token}"
    tool_key = f"preview:{preview_token}:{tool.qualified_name}"
    await counter.record_request(client_key, tool_key)
    outcome = await PolicyEngine(counter).evaluate(
        policy_list,
        PolicyEvaluationContext(
            client=client,
            server=server,
            tool=tool,
            arguments=arguments,
            client_key=client_key,
            tool_key=tool_key,
        ),
    )
    approval_reason = None
    if outcome.decision == "require_approval":
        approval_reason = next(
            (match.reason for match in outcome.matches if match.action == "require_approval"),
            "Human approval is required by policy.",
        )
    evaluation = compute_risk(
        findings=findings,
        policy_outcome=outcome,
        access_failure=access.authorization_failure,
        weights=config.get("risk_weights"),
        thresholds=config.get("thresholds"),
        response_mode=False,
        approval_reason=approval_reason,
    )
    return {
        "evaluated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "persisted": False,
        "tool": {
            "id": str(tool.id),
            "name": tool.name,
            "qualified_name": tool.qualified_name,
            "server": server.name,
            "server_slug": server.slug,
            "allowed_roles": tool.allowed_roles,
        },
        "role": role,
        "decision": evaluation.decision,
        "risk_score": evaluation.risk_score,
        "risk_level": evaluation.risk_level,
        "reasons": evaluation.reasons,
        "risk_breakdown": evaluation.risk_breakdown,
        "findings": [finding.to_public_dict() for finding in evaluation.findings],
        "policy_matches": [
            {
                "policy_id": str(match.policy_id) if match.policy_id else None,
                "policy": match.policy_name,
                "action": match.action,
                "priority": match.priority,
                "reason": match.reason,
                "policy_type": match.policy_type,
            }
            for match in outcome.matches
        ],
        "authorization": {
            "allowed": access.allowed,
            "failure": access.authorization_failure,
            "reasons": access.reasons,
        },
        "draft_included": payload.draft_policy is not None,
        "notes": [
            "This is an isolated dry run of the production engine. No request event is recorded.",
            "Rate-limit counts are initialized with this single preview request and are not persisted.",
            "A draft policy is layered on top of enabled policies; it does not change production rules.",
        ],
    }


@router.get("/{policy_id}", summary="Policy detail and version history")
async def get_policy(
    policy_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("policies:read")),
) -> dict[str, Any]:
    policy = await session.get(SecurityPolicy, policy_id)
    if policy is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found.")
    versions = (
        await session.execute(
            select(PolicyVersion)
            .where(PolicyVersion.policy_id == policy.id)
            .order_by(PolicyVersion.version.desc())
        )
    ).scalars().all()
    payload = serialize_policy(policy)
    payload["versions"] = [serialize_policy_version(version) for version in versions]
    return payload


@router.post("", status_code=status.HTTP_201_CREATED, summary="Create a policy")
async def create_policy(
    payload: PolicyCreate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("policies:write")),
) -> dict[str, Any]:
    _validate_or_422(payload.policy_type, payload.conditions, payload.action)
    if not await _name_available(session, payload.name):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A policy with that name already exists.",
        )
    policy = SecurityPolicy(
        name=payload.name,
        description=payload.description,
        policy_type=payload.policy_type,
        conditions=payload.conditions,
        action=payload.action,
        priority=payload.priority,
        enabled=payload.enabled,
        version=1,
        created_by=user.id,
    )
    session.add(policy)
    await session.flush()
    session.add(
        PolicyVersion(
            policy_id=policy.id,
            version=1,
            snapshot=_snapshot(policy),
            changed_by=user.id,
        )
    )
    await write_audit(
        session,
        action="policy.create",
        actor=user,
        resource_type="security_policy",
        resource_id=str(policy.id),
        details={"name": policy.name, "type": policy.policy_type, "action": policy.action, "version": 1},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.commit()
    await session.refresh(policy)
    return serialize_policy(policy)


@router.put("/{policy_id}", summary="Update a policy and record a new version")
async def update_policy(
    policy_id: uuid.UUID,
    payload: PolicyUpdate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("policies:write")),
) -> dict[str, Any]:
    policy = await session.get(SecurityPolicy, policy_id)
    if policy is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found.")

    before = _snapshot(policy)
    if payload.name is not None:
        if not await _name_available(session, payload.name, exclude_id=policy.id):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A policy with that name already exists.",
            )
        policy.name = payload.name
    if payload.description is not None:
        policy.description = payload.description
    if payload.conditions is not None:
        policy.conditions = payload.conditions
    if payload.action is not None:
        policy.action = payload.action
    if payload.priority is not None:
        policy.priority = payload.priority
    if payload.enabled is not None:
        policy.enabled = payload.enabled

    _validate_or_422(policy.policy_type, policy.conditions, policy.action)
    after = _snapshot(policy)
    if before == after:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No policy fields changed.",
        )
    policy.version += 1
    policy.updated_at = datetime.now(timezone.utc)
    session.add(
        PolicyVersion(
            policy_id=policy.id,
            version=policy.version,
            snapshot=_snapshot(policy),
            changed_by=user.id,
        )
    )
    await write_audit(
        session,
        action="policy.update",
        actor=user,
        resource_type="security_policy",
        resource_id=str(policy.id),
        details={
            "name": policy.name,
            "version": policy.version,
            "change_note": payload.change_note,
            "before": before,
            "after": _snapshot(policy),
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.commit()
    await session.refresh(policy)
    return serialize_policy(policy)


@router.delete("/{policy_id}", summary="Delete an unreferenced policy")
async def delete_policy(
    policy_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("policies:write")),
) -> dict[str, Any]:
    policy = await session.get(SecurityPolicy, policy_id)
    if policy is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found.")
    references = int(
        (
            await session.execute(
                select(func.count(RequestEvent.id)).where(RequestEvent.policy_id == policy.id)
            )
        ).scalar_one()
    )
    if references:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "This policy is referenced by historical request evidence and cannot be deleted. "
                "Disable it instead to preserve audit integrity."
            ),
        )
    await write_audit(
        session,
        action="policy.delete",
        actor=user,
        resource_type="security_policy",
        resource_id=str(policy.id),
        details={"name": policy.name, "version": policy.version},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.execute(delete(PolicyVersion).where(PolicyVersion.policy_id == policy.id))
    await session.execute(delete(SecurityPolicy).where(SecurityPolicy.id == policy.id))
    await session.commit()
    return {"detail": "Policy deleted.", "id": str(policy_id)}
