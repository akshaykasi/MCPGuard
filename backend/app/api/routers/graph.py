"""Graph threat-intelligence API endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import client_ip, require_permission
from app.api.schemas import GraphAnalyzeRequest
from app.config import settings as app_settings
from app.database import get_db
from app.graph.analyzer import GraphAnalyzer, analyze_sequence
from app.graph.builder import build_threat_graph, graph_to_json, node_detail
from app.graph.neo4j_sync import Neo4jSyncError, neo4j_status, sync_graph_to_neo4j
from app.models import Client, McpServer, McpTool, User
from app.security.models import ClientIdentity, PolicyOutcome
from app.security.risk import compute_risk
from app.services.audit import write_audit

router = APIRouter(prefix="/graph", tags=["Threat Graph"])


@router.get("", summary="Threat-intelligence graph projection of recorded MCP events")
async def get_graph(
    limit: int = Query(default=300, ge=10, le=1500),
    data_origin: Literal["live", "security_lab", "evaluation", "benchmark"] | None = None,
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("graph:read")),
) -> dict[str, Any]:
    graph = await build_threat_graph(session, limit=limit, data_origin=data_origin)
    payload = graph_to_json(graph)
    payload["neo4j"] = neo4j_status(app_settings)
    payload["data_origin_filter"] = data_origin or "all"
    payload["safety"] = (
        "The graph is a read-only projection of recorded, sanitized events. "
        "Lab and benchmark data are clearly separated by data_origin."
    )
    return payload


@router.get("/neo4j/status", summary="Optional Neo4j synchronisation status")
async def get_neo4j_status(
    _: User = Depends(require_permission("graph:read")),
) -> dict[str, Any]:
    return neo4j_status(app_settings)


@router.get("/nodes/{node_id:path}", summary="Node attributes and connected edges")
async def get_graph_node(
    node_id: str,
    limit: int = Query(default=500, ge=10, le=1500),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("graph:read")),
) -> dict[str, Any]:
    graph = await build_threat_graph(session, limit=limit)
    detail = node_detail(graph, node_id)
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Graph node not found.")
    return detail


@router.post("/analyze", summary="Dry-run graph analysis for a tool call (no event persisted)")
async def analyze_graph_call(
    payload: GraphAnalyzeRequest,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("graph:read")),
) -> dict[str, Any]:
    server: McpServer | None = None
    tool: McpTool | None = None
    qualified = (
        await session.execute(
            select(McpTool)
            .where(McpTool.qualified_name == payload.tool_name)
            .limit(1)
        )
    ).scalar_one_or_none()
    if qualified is not None:
        tool = qualified
        server = (
            await session.execute(select(McpServer).where(McpServer.id == qualified.server_id))
        ).scalar_one_or_none()
    else:
        tool = (
            await session.execute(
                select(McpTool).where(McpTool.name == payload.tool_name).limit(1)
            )
        ).scalar_one_or_none()
        if tool is not None:
            server = (
                await session.execute(select(McpServer).where(McpServer.id == tool.server_id))
            ).scalar_one_or_none()
    if server is None or tool is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Tool is not present in the MCP registry. Register or simulate it before graph analysis.",
        )

    client_actor: Client | None = None
    if payload.client_id:
        client_actor = (
            await session.execute(
                select(Client).where(Client.client_id == payload.client_id).limit(1)
            )
        ).scalar_one_or_none()
        if client_actor is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Client not found.")

    role = payload.role or (client_actor.role.name if client_actor else user.role.name)
    actor = ClientIdentity(
        client_pk=client_actor.id if client_actor else None,
        client_id=client_actor.client_id if client_actor else payload.client_id or f"graph-dry-run-{user.id}",
        name=client_actor.name if client_actor else f"Graph dry run ({user.email})",
        role=role,
    )
    now = datetime.now(timezone.utc)
    if payload.prior_events is not None:
        current = {
            "client_id": actor.client_id,
            "server_slug": server.slug,
            "server_name": server.name,
            "tool": tool.name,
            "arguments": payload.arguments,
            "decision": "allow",
            "at": now,
            "read_only_hint": (tool.annotations or {}).get("readOnlyHint"),
        }
        findings = analyze_sequence(payload.prior_events, current, now=now)
        mode = "supplied_sequence"
    else:
        findings = await GraphAnalyzer().analyze_request(
            session,
            actor=actor,
            server=server,
            tool=tool,
            arguments=payload.arguments,
            at=now,
        )
        mode = "recorded_history"
    evaluation = compute_risk(
        findings=findings,
        policy_outcome=PolicyOutcome(decision="allow"),
        access_failure=False,
        weights=None,
        thresholds=None,
    )
    result = {
        "tool": tool.qualified_name,
        "server": server.slug,
        "client_id": actor.client_id,
        "role": actor.role,
        "mode": mode,
        "persisted": False,
        "decision_preview": evaluation.decision,
        "risk_score": evaluation.risk_score,
        "risk_level": evaluation.risk_level,
        "findings": [finding.to_public_dict() for finding in findings],
        "risk_breakdown": evaluation.risk_breakdown,
        "note": (
            "Dry-run preview only. The call was not forwarded to an upstream server and no live event was created."
        ),
    }
    return result


@router.post("/sync", summary="Push the current graph projection to Neo4j when configured")
async def sync_graph(
    request: Request,
    limit: int = Query(default=500, ge=10, le=1500),
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("policies:write")),
) -> dict[str, Any]:
    graph = await build_threat_graph(session, limit=limit)
    payload = graph_to_json(graph)
    try:
        result = sync_graph_to_neo4j(payload, settings=app_settings)
    except Neo4jSyncError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    await write_audit(
        session,
        action="graph.sync",
        actor=user,
        resource_type="threat_graph",
        resource_id="neo4j",
        details={
            "nodes_written": result["nodes_written"],
            "edges_written": result["edges_written"],
            "database": result["database"],
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        commit=True,
    )
    return result
