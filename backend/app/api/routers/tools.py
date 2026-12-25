"""Tool inventory, least-privilege permissions and argument constraints."""

from __future__ import annotations

import re
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.deps import client_ip, require_permission
from app.api.pagination import paginated
from app.api.schemas import ToolPermissionUpdate
from app.api.serializers import iso_utc, serialize_tool
from app.database import get_db
from app.models import Client, McpServer, McpTool, ToolBaseline, User
from app.services.audit import write_audit

router = APIRouter(prefix="/tools", tags=["Tool Permissions"])

_ALLOWED_RESTRICTION_KEYS = {
    "forbidden_patterns",
    "deny_argument_names",
    "maximum_string_length",
    "path_argument_names",
    "allowed_path_prefixes",
}


def _validate_restrictions(value: dict[str, Any]) -> dict[str, Any]:
    unknown = set(value) - _ALLOWED_RESTRICTION_KEYS
    if unknown:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Unsupported argument restriction keys: {', '.join(sorted(unknown))}.",
        )
    patterns = value.get("forbidden_patterns", [])
    if not isinstance(patterns, list) or len(patterns) > 50:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="forbidden_patterns must be a list of at most 50 patterns.",
        )
    normalized_patterns: list[dict[str, str]] = []
    for definition in patterns:
        if isinstance(definition, str):
            regex = definition
            label = "forbidden_argument"
        elif isinstance(definition, dict):
            regex = definition.get("regex")
            label = str(definition.get("label", "forbidden_argument"))[:80]
        else:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Each forbidden pattern must be a string or an object with 'regex' and 'label'.",
            )
        if not isinstance(regex, str) or not regex or len(regex) > 500:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Forbidden pattern regular expressions must be 1-500 characters.",
            )
        try:
            re.compile(regex)
        except re.error as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid argument restriction regex: {exc}",
            ) from exc
        normalized_patterns.append({"label": label, "regex": regex})

    def _string_list(name: str, maximum: int) -> list[str]:
        raw = value.get(name, [])
        if not isinstance(raw, list) or len(raw) > maximum:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"{name} must be a list of at most {maximum} strings.",
            )
        result: list[str] = []
        for item in raw:
            if not isinstance(item, str) or not item.strip() or len(item) > 200:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail=f"{name} entries must be non-empty strings of at most 200 characters.",
                )
            result.append(item.strip())
        return result

    normalized: dict[str, Any] = {
        "forbidden_patterns": normalized_patterns,
        "deny_argument_names": _string_list("deny_argument_names", 50),
        "path_argument_names": _string_list("path_argument_names", 20),
        "allowed_path_prefixes": _string_list("allowed_path_prefixes", 40),
    }
    maximum = value.get("maximum_string_length")
    if maximum is not None:
        if not isinstance(maximum, int) or not 1 <= maximum <= 1_000_000:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="maximum_string_length must be an integer between 1 and 1,000,000.",
            )
        normalized["maximum_string_length"] = maximum
    return normalized


async def _validate_clients(session: AsyncSession, values: list[str]) -> list[str]:
    normalized = sorted({item.strip() for item in values if item.strip()})
    if len(normalized) > 200:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="At most 200 client identities may be allowlisted.",
        )
    if not normalized:
        return []
    rows = (
        await session.execute(
            select(Client.client_id, Client.name).where(
                or_(Client.client_id.in_(normalized), Client.name.in_(normalized))
            )
        )
    ).all()
    known = {value for pair in rows for value in pair}
    missing = [value for value in normalized if value not in known]
    if missing:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "Unknown client identities: "
                + ", ".join(missing)
                + ". Use a registered client_id or exact client name."
            ),
        )
    return normalized


async def _baseline_map(session: AsyncSession, tools: list[McpTool]) -> dict[tuple[uuid.UUID, str], ToolBaseline]:
    if not tools:
        return {}
    server_ids = {tool.server_id for tool in tools}
    baselines = (
        await session.execute(
            select(ToolBaseline).where(
                ToolBaseline.server_id.in_(server_ids),
                ToolBaseline.is_active.is_(True),
            )
        )
    ).scalars().all()
    return {(baseline.server_id, baseline.tool_name): baseline for baseline in baselines}


@router.get("", summary="List tools with baselines and access posture")
async def list_tools(
    server_id: uuid.UUID | None = None,
    enabled: bool | None = None,
    approved: bool | None = None,
    requires_approval: bool | None = None,
    q: str | None = Query(default=None, max_length=150),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("tools:read")),
) -> dict[str, Any]:
    conditions = []
    if server_id:
        conditions.append(McpTool.server_id == server_id)
    if enabled is not None:
        conditions.append(McpTool.enabled.is_(enabled))
    if approved is not None:
        conditions.append(McpTool.is_approved.is_(approved))
    if requires_approval is not None:
        conditions.append(McpTool.requires_approval.is_(requires_approval))
    if q:
        pattern = f"%{q.strip()}%"
        conditions.append(
            or_(
                McpTool.name.ilike(pattern),
                McpTool.qualified_name.ilike(pattern),
                McpTool.description.ilike(pattern),
                McpServer.name.ilike(pattern),
            )
        )
    statement = (
        select(McpTool, McpServer)
        .join(McpServer, McpTool.server_id == McpServer.id)
        .where(*conditions)
        .order_by(McpServer.name, McpTool.name)
    )

    total = int(
        (
            await session.execute(
                select(func.count(McpTool.id))
                .select_from(McpTool)
                .join(McpServer, McpTool.server_id == McpServer.id)
                .where(*conditions)
            )
        ).scalar_one()
    )
    rows = (
        await session.execute(statement.offset((page - 1) * page_size).limit(page_size))
    ).all()
    tools = [row[0] for row in rows]
    baselines = await _baseline_map(session, tools)
    items = [
        serialize_tool(tool, server=server, baseline=baselines.get((tool.server_id, tool.name)))
        for tool, server in rows
    ]
    return paginated(items, total, page, page_size)


@router.get("/{tool_id}", summary="Tool detail with baseline and access controls")
async def get_tool(
    tool_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("tools:read")),
) -> dict[str, Any]:
    tool = (
        await session.execute(
            select(McpTool).options(selectinload(McpTool.server)).where(McpTool.id == tool_id)
        )
    ).scalar_one_or_none()
    if tool is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tool not found.")
    baseline = (
        await session.execute(
            select(ToolBaseline).where(
                ToolBaseline.server_id == tool.server_id,
                ToolBaseline.tool_name == tool.name,
                ToolBaseline.is_active.is_(True),
            )
        )
    ).scalar_one_or_none()
    return serialize_tool(tool, server=tool.server, baseline=baseline)


@router.get("/{tool_id}/baseline-history", summary="Immutable baseline approval history")
async def tool_baseline_history(
    tool_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("tools:read")),
) -> dict[str, Any]:
    tool = await session.get(McpTool, tool_id)
    if tool is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tool not found.")
    rows = (
        await session.execute(
            select(ToolBaseline)
            .where(ToolBaseline.server_id == tool.server_id, ToolBaseline.tool_name == tool.name)
            .order_by(ToolBaseline.approved_at.desc())
        )
    ).scalars().all()
    return {
        "tool_id": str(tool.id),
        "tool_name": tool.name,
        "baselines": [
            {
                "id": str(row.id),
                "fingerprint": row.fingerprint,
                "is_active": row.is_active,
                "notes": row.notes,
                "approved_by": str(row.approved_by) if row.approved_by else None,
                "approved_at": iso_utc(row.approved_at),
            }
            for row in rows
        ],
    }


@router.patch("/{tool_id}", summary="Update tool permissions and argument constraints")
async def update_tool_permissions(
    tool_id: uuid.UUID,
    payload: ToolPermissionUpdate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("tools:write")),
) -> dict[str, Any]:
    tool = (
        await session.execute(
            select(McpTool).options(selectinload(McpTool.server)).where(McpTool.id == tool_id)
        )
    ).scalar_one_or_none()
    if tool is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tool not found.")

    changes: dict[str, Any] = {}
    if payload.allowed_roles is not None:
        roles = sorted(set(payload.allowed_roles))
        tool.allowed_roles = roles
        changes["allowed_roles"] = roles
    if payload.allowed_clients is not None:
        clients = await _validate_clients(session, payload.allowed_clients)
        tool.allowed_clients = clients
        changes["allowed_clients"] = clients
    if payload.argument_restrictions is not None:
        restrictions = _validate_restrictions(payload.argument_restrictions)
        tool.argument_restrictions = restrictions
        changes["argument_restrictions"] = restrictions
    # An explicit null clears a per-tool limit; omitting the field leaves it unchanged.
    if "rate_limit_per_minute" in payload.model_fields_set:
        tool.rate_limit_per_minute = payload.rate_limit_per_minute
        changes["rate_limit_per_minute"] = payload.rate_limit_per_minute
    if payload.requires_approval is not None:
        tool.requires_approval = payload.requires_approval
        changes["requires_approval"] = payload.requires_approval
    if payload.sensitive_data_policy is not None:
        tool.sensitive_data_policy = payload.sensitive_data_policy
        changes["sensitive_data_policy"] = payload.sensitive_data_policy
    if payload.enabled is not None:
        if payload.enabled:
            if not tool.is_approved:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="The tool has no approved baseline. Approve the server baseline first.",
                )
            if tool.server.trust_status != "trusted":
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="The parent MCP server is not trusted.",
                )
        tool.enabled = payload.enabled
        changes["enabled"] = payload.enabled
    if not changes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="No supported changes were supplied."
        )

    await write_audit(
        session,
        action="tool.permissions.update",
        actor=user,
        resource_type="mcp_tool",
        resource_id=str(tool.id),
        details={"tool": tool.qualified_name, "changes": changes},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.commit()
    await session.refresh(tool)
    baseline = (
        await session.execute(
            select(ToolBaseline).where(
                ToolBaseline.server_id == tool.server_id,
                ToolBaseline.tool_name == tool.name,
                ToolBaseline.is_active.is_(True),
            )
        )
    ).scalar_one_or_none()
    return serialize_tool(tool, server=tool.server, baseline=baseline)
