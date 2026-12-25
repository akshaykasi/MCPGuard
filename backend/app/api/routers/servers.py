"""Governed MCP server inventory, discovery and baseline approval."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import client_ip, require_permission
from app.api.pagination import paginated
from app.api.schemas import BaselineApproveRequest, ServerCreate, ServerPatch
from app.api.serializers import iso_utc, serialize_server, serialize_tool
from app.config import settings
from app.database import get_db
from app.models import (
    ApprovalRequest,
    McpServer,
    McpTool,
    RequestEvent,
    ThreatEvent,
    ToolBaseline,
    User,
)
from app.security.hashing import slugify
from app.services.audit import write_audit
from app.services.server_registry import approve_baseline, test_server_connection

router = APIRouter(prefix="/servers", tags=["MCP Servers"])


async def _load_server_tools(
    session: AsyncSession,
    server: McpServer,
) -> tuple[list[McpTool], dict[str, ToolBaseline]]:
    tools = (
        await session.execute(
            select(McpTool).where(McpTool.server_id == server.id).order_by(McpTool.name)
        )
    ).scalars().all()
    baselines = (
        await session.execute(
            select(ToolBaseline).where(
                ToolBaseline.server_id == server.id,
                ToolBaseline.is_active.is_(True),
            )
        )
    ).scalars().all()
    return list(tools), {baseline.tool_name: baseline for baseline in baselines}


def _serialized_tools(
    server: McpServer,
    tools: list[McpTool],
    baselines: dict[str, ToolBaseline],
) -> list[dict[str, Any]]:
    return [serialize_tool(tool, server=server, baseline=baselines.get(tool.name)) for tool in tools]


async def _counts(session: AsyncSession, server_id: uuid.UUID) -> tuple[int, int]:
    total = int(
        (
            await session.execute(
                select(func.count(McpTool.id)).where(McpTool.server_id == server_id)
            )
        ).scalar_one()
    )
    approved = int(
        (
            await session.execute(
                select(func.count(McpTool.id)).where(
                    McpTool.server_id == server_id, McpTool.is_approved.is_(True)
                )
            )
        ).scalar_one()
    )
    return total, approved


@router.get("/available-entrypoints", summary="List local MCP Python entrypoints under the allowlisted root")
async def available_entrypoints(
    _: User = Depends(require_permission("servers:write")),
) -> dict[str, Any]:
    root = Path(settings.allowed_server_root).resolve()
    if not root.exists():
        return {"root_exists": False, "entrypoints": []}
    entrypoints: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*.py")):
        if "__pycache__" in path.parts or any(part.startswith(".") for part in path.relative_to(root).parts):
            continue
        if path.name.startswith("_"):
            continue
        try:
            relative = path.relative_to(root).as_posix()
            stat = path.stat()
        except OSError:
            continue
        entrypoints.append(
            {
                "entrypoint": relative,
                "size_bytes": stat.st_size,
                "modified_at": iso_utc(datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)),
            }
        )
    return {
        "root_exists": True,
        "entrypoints": entrypoints,
        "note": "Files are listed only. Registration does not execute them until an administrator tests the connection.",
    }


@router.get("", summary="List registered MCP servers with inventory counts")
async def list_servers(
    enabled: bool | None = None,
    trust_status: str | None = Query(default=None, pattern="^(pending|trusted|untrusted)$"),
    health_status: str | None = Query(default=None, max_length=20),
    q: str | None = Query(default=None, max_length=150),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("servers:read")),
) -> dict[str, Any]:
    tool_count = (
        select(func.count(McpTool.id))
        .where(McpTool.server_id == McpServer.id)
        .correlate(McpServer)
        .scalar_subquery()
    )
    approved_count = (
        select(func.count(McpTool.id))
        .where(McpTool.server_id == McpServer.id, McpTool.is_approved.is_(True))
        .correlate(McpServer)
        .scalar_subquery()
    )
    statement = select(McpServer, tool_count.label("tool_count"), approved_count.label("approved_count"))
    if enabled is not None:
        statement = statement.where(McpServer.enabled.is_(enabled))
    if trust_status:
        statement = statement.where(McpServer.trust_status == trust_status)
    if health_status:
        statement = statement.where(McpServer.health_status == health_status)
    if q:
        pattern = f"%{q.strip()}%"
        statement = statement.where(
            or_(McpServer.name.ilike(pattern), McpServer.slug.ilike(pattern), McpServer.description.ilike(pattern))
        )
    statement = statement.order_by(McpServer.created_at.desc())

    total_subquery = statement.order_by(None).subquery()
    total = int(
        (await session.execute(select(func.count()).select_from(total_subquery))).scalar_one()
    )
    rows = (
        await session.execute(statement.offset((page - 1) * page_size).limit(page_size))
    ).all()
    items = [
        serialize_server(server, tool_count=int(tool_total), approved_tool_count=int(approved_total))
        for server, tool_total, approved_total in rows
    ]
    return paginated(items, total, page, page_size)


@router.post("", status_code=status.HTTP_201_CREATED, summary="Register a new MCP server in pending state")
async def create_server(
    payload: ServerCreate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("servers:write")),
) -> dict[str, Any]:
    name = payload.name.strip()
    description = payload.description.strip()
    command: dict[str, Any] = {}
    url: str | None = None

    if payload.transport == "stdio":
        if not payload.entrypoint:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="A Python entrypoint is required for stdio servers.",
            )
        if payload.url:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Stdio servers cannot also define an HTTP URL.",
            )
        try:
            resolved = settings.resolve_server_path(payload.entrypoint)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
        relative = resolved.relative_to(Path(settings.allowed_server_root).resolve()).as_posix()
        command = {"entrypoint": relative}
    else:
        if not payload.url:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="An allowlisted URL is required for Streamable HTTP servers.",
            )
        if payload.entrypoint:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="HTTP servers cannot also define a stdio entrypoint.",
            )
        try:
            url = settings.validate_upstream_http_url(payload.url.strip())
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    base_slug = slugify(name)
    slug = base_slug
    suffix = 2
    while (
        await session.execute(select(McpServer.id).where(McpServer.slug == slug))
    ).scalar_one_or_none() is not None:
        slug = f"{base_slug[:70]}-{suffix}"
        suffix += 1

    server = McpServer(
        name=name,
        slug=slug,
        description=description,
        transport=payload.transport,
        command=command,
        url=url,
        enabled=False,
        trust_status="pending",
        health_status="unknown",
        capabilities={},
        server_info={},
        created_by=user.id,
    )
    session.add(server)
    await session.flush()
    await write_audit(
        session,
        action="server.create",
        actor=user,
        resource_type="mcp_server",
        resource_id=str(server.id),
        details={
            "name": name,
            "slug": slug,
            "transport": payload.transport,
            "entrypoint": command.get("entrypoint"),
            "url": url,
            "initial_state": "disabled/pending",
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.commit()
    await session.refresh(server)
    return serialize_server(server, tool_count=0, approved_tool_count=0)


@router.get("/{server_id}", summary="Server detail with discovered tools")
async def get_server(
    server_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("servers:read")),
) -> dict[str, Any]:
    server = await session.get(McpServer, server_id)
    if server is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="MCP server not found.")
    tools, baselines = await _load_server_tools(session, server)
    total, approved = await _counts(session, server.id)
    payload = serialize_server(server, tool_count=total, approved_tool_count=approved)
    payload["tools"] = _serialized_tools(server, tools, baselines)
    return payload


@router.patch("/{server_id}", summary="Update server state, trust or description")
async def update_server(
    server_id: uuid.UUID,
    payload: ServerPatch,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("servers:write")),
) -> dict[str, Any]:
    server = await session.get(McpServer, server_id)
    if server is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="MCP server not found.")
    changes: dict[str, Any] = {}

    if payload.description is not None:
        server.description = payload.description
        changes["description"] = "updated"

    if payload.trust_status is not None and payload.trust_status != server.trust_status:
        new_trust = payload.trust_status
        if new_trust == "trusted":
            baseline_count = int(
                (
                    await session.execute(
                        select(func.count(ToolBaseline.id)).where(
                            ToolBaseline.server_id == server.id,
                            ToolBaseline.is_active.is_(True),
                        )
                    )
                ).scalar_one()
            )
            if server.last_checked_at is None or baseline_count == 0:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Test the server and approve a tool baseline before marking it trusted.",
                )
        if new_trust in {"pending", "untrusted"}:
            server.enabled = False
            tools, _ = await _load_server_tools(session, server)
            for tool in tools:
                tool.enabled = False
            changes["enabled"] = False
            changes["tools_disabled"] = len(tools)
        changes["trust_status"] = {"from": server.trust_status, "to": new_trust}
        server.trust_status = new_trust

    if payload.enabled is not None:
        if payload.enabled:
            total, approved = await _counts(session, server.id)
            if server.trust_status != "trusted":
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Only trusted servers can be enabled for the gateway.",
                )
            if approved == 0:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Approve at least one tool baseline before enabling the server.",
                )
            changes["enabled_tools"] = approved
        changes["enabled"] = {"from": server.enabled, "to": payload.enabled}
        server.enabled = payload.enabled

    if not changes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="No supported changes were supplied."
        )
    await write_audit(
        session,
        action="server.update",
        actor=user,
        resource_type="mcp_server",
        resource_id=str(server.id),
        details=changes,
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.commit()
    await session.refresh(server)
    total, approved = await _counts(session, server.id)
    return serialize_server(server, tool_count=total, approved_tool_count=approved)


@router.post("/{server_id}/test", summary="Connect with MCP, discover tools and synchronize inventory")
async def test_server(
    server_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("servers:write")),
) -> dict[str, Any]:
    server = await session.get(McpServer, server_id)
    if server is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="MCP server not found.")
    discovery = await test_server_connection(
        session, server=server, settings=settings, actor=user
    )
    tools, baselines = await _load_server_tools(session, server)
    total, approved = await _counts(session, server.id)
    return {
        "success": discovery.success,
        "latency_ms": discovery.latency_ms,
        "protocol_version": discovery.protocol_version,
        "capabilities": discovery.capabilities,
        "server_info": discovery.server_info,
        "error": discovery.error,
        "tools": _serialized_tools(server, tools, baselines),
        "server": serialize_server(server, tool_count=total, approved_tool_count=approved),
        "data_origin": "live",
        "note": (
            "Discovery used the real MCP protocol. New tools remain disabled until an administrator "
            "approves their SHA-256 metadata baseline."
        ),
    }


@router.post("/{server_id}/baseline/approve", summary="Approve SHA-256 metadata baselines and enable tools")
async def approve_server_baseline(
    server_id: uuid.UUID,
    payload: BaselineApproveRequest,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("servers:write")),
) -> dict[str, Any]:
    server = await session.get(McpServer, server_id)
    if server is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="MCP server not found.")
    try:
        approved = await approve_baseline(
            session,
            server=server,
            tool_names=payload.tool_names,
            notes=payload.notes,
            actor=user,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    tools, baselines = await _load_server_tools(session, server)
    total, approved_count = await _counts(session, server.id)
    return {
        "detail": f"Approved {len(approved)} tool baseline(s). The server remains disabled until explicitly enabled.",
        "approved_tools": [baseline.tool_name for baseline in approved],
        "server": serialize_server(server, tool_count=total, approved_tool_count=approved_count),
        "tools": _serialized_tools(server, tools, baselines),
        "next_step": "An administrator must PATCH enabled=true (and the server must be trusted) to expose approved tools.",
    }


@router.delete("/{server_id}", summary="Delete an unused server registration")
async def delete_server(
    server_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("servers:write")),
) -> dict[str, Any]:
    server = await session.get(McpServer, server_id)
    if server is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="MCP server not found.")
    references = {
        "request_events": int(
            (
                await session.execute(
                    select(func.count(RequestEvent.id)).where(RequestEvent.server_id == server.id)
                )
            ).scalar_one()
        ),
        "threats": int(
            (
                await session.execute(
                    select(func.count(ThreatEvent.id)).where(ThreatEvent.server_id == server.id)
                )
            ).scalar_one()
        ),
        "approvals": int(
            (
                await session.execute(
                    select(func.count(ApprovalRequest.id)).where(ApprovalRequest.server_id == server.id)
                )
            ).scalar_one()
        ),
    }
    if any(references.values()):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "This server has security history and cannot be deleted. Disable it and mark it untrusted instead. "
                f"References: {references}"
            ),
        )
    await write_audit(
        session,
        action="server.delete",
        actor=user,
        resource_type="mcp_server",
        resource_id=str(server.id),
        details={"name": server.name, "slug": server.slug},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.delete(server)
    await session.commit()
    return {"detail": "Server registration deleted.", "id": str(server_id)}
