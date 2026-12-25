"""MCP server discovery, tool synchronization and baseline governance."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.config import Settings
from app.gateway.upstream import DiscoveryResult, UpstreamError, UpstreamMCPClient
from app.models import McpServer, McpTool, SecurityAlert, ThreatEvent, ToolBaseline, User
from app.security.sanitizer import sanitize_error
from app.security.types import is_destructive_tool, is_open_world_tool, is_read_only_tool
from app.security.utils import canonical_tool_metadata, fingerprint_tool
from app.services.audit import write_audit


@dataclass(slots=True)
class SyncedTool:
    name: str
    qualified_name: str
    status: str
    fingerprint: str
    is_approved: bool
    metadata_changed: bool
    differences: list[dict[str, Any]] = field(default_factory=list)


@dataclass(slots=True)
class DiscoverySyncResult:
    success: bool
    latency_ms: float
    tools: list[SyncedTool] = field(default_factory=list)
    capabilities: dict[str, Any] = field(default_factory=dict)
    server_info: dict[str, Any] = field(default_factory=dict)
    protocol_version: str | None = None
    error: str | None = None


def _default_permissions(tool_metadata: dict[str, Any]) -> dict[str, Any]:
    annotations = tool_metadata.get("annotations") or {}
    read_only = is_read_only_tool(type("ToolLike", (), {"annotations": annotations})())
    destructive = is_destructive_tool(type("ToolLike", (), {"annotations": annotations})())
    open_world = is_open_world_tool(type("ToolLike", (), {"annotations": annotations})())
    allowed_roles = ["administrator", "security_analyst", "developer", "viewer"] if read_only else ["administrator", "developer"]
    return {
        "allowed_roles": allowed_roles,
        "requires_approval": bool(destructive or open_world),
    }


def _metadata_from_sdk(tool_payload: dict[str, Any]) -> dict[str, Any]:
    return canonical_tool_metadata(tool_payload)


async def _create_integrity_alert(
    session: AsyncSession,
    *,
    server: McpServer,
    tool_name: str,
    rule_id: str,
    title: str,
    description: str,
) -> None:
    alert = SecurityAlert(
        severity="critical" if rule_id == "DET-300" else "high",
        title=title,
        description=description,
        status="open",
        data_origin="live",
    )
    session.add(alert)
    existing = (
        await session.execute(
            select(ThreatEvent).where(
                ThreatEvent.rule_id == rule_id,
                ThreatEvent.server_id == server.id,
                ThreatEvent.tool_name == tool_name,
                ThreatEvent.status.in_(["open", "investigating"]),
            )
        )
    ).scalar_one_or_none()
    if existing:
        existing.occurrence_count += 1
        existing.last_observed = datetime.now(timezone.utc)
    else:
        session.add(
            ThreatEvent(
                rule_id=rule_id,
                rule_name="Tool metadata changed from approved baseline" if rule_id == "DET-300" else "Unexpected unapproved tool added",
                category="tool_metadata_change",
                severity="critical" if rule_id == "DET-300" else "high",
                title=title,
                description=description,
                server_id=server.id,
                server_name=server.name,
                tool_name=tool_name,
                client_identity="inventory-sync",
                status="open",
                recommended_mitigation="Review the metadata diff and approve a new baseline only if the change is expected.",
                data_origin="live",
            )
        )


async def sync_discovered_tools(
    session: AsyncSession,
    *,
    server: McpServer,
    discovery: DiscoveryResult,
    settings: Settings,
) -> list[SyncedTool]:
    provider = UpstreamMCPClient(settings)
    baseline_rows = (
        await session.execute(
            select(ToolBaseline).where(
                ToolBaseline.server_id == server.id,
                ToolBaseline.is_active.is_(True),
            )
        )
    ).scalars().all()
    baselines = {row.tool_name: row for row in baseline_rows}
    existing_tools = (
        await session.execute(select(McpTool).where(McpTool.server_id == server.id))
    ).scalars().all()
    existing_by_name = {tool.name: tool for tool in existing_tools}
    discovered_names: set[str] = set()
    synced: list[SyncedTool] = []

    for payload in discovery.tools:
        name = str(payload.get("name", "")).strip()
        if not name:
            continue
        discovered_names.add(name)
        metadata = _metadata_from_sdk(payload)
        fingerprint = fingerprint_tool(payload)
        qualified = f"{server.slug}__{name}"[:320]
        baseline = baselines.get(name)
        tool = existing_by_name.get(name)
        changed = bool(baseline and baseline.fingerprint != fingerprint)
        differences = []
        if baseline:
            from app.api.serializers import metadata_differences

            differences = metadata_differences(baseline.metadata_snapshot, payload)
        if tool is None:
            defaults = _default_permissions(payload)
            tool = McpTool(
                server_id=server.id,
                name=name,
                qualified_name=qualified,
                description=str(payload.get("description", ""))[:20_000],
                input_schema=payload.get("inputSchema") or {"type": "object", "properties": {}},
                annotations=payload.get("annotations") or {},
                metadata_fingerprint=fingerprint,
                enabled=False,
                is_approved=False,
                allowed_roles=defaults["allowed_roles"],
                allowed_clients=[],
                argument_restrictions={},
                requires_approval=defaults["requires_approval"],
                sensitive_data_policy="redact",
            )
            session.add(tool)
            await session.flush()
            status = "new_pending_review"
            if baselines:
                # The very first inventory sync establishes the review queue
                # without flooding operators with one alert per tool. Later
                # additions against an established baseline are anomalous.
                await _create_integrity_alert(
                    session,
                    server=server,
                    tool_name=name,
                    rule_id="DET-301",
                    title=f"Unapproved tool discovered: {name}",
                    description=(
                        f"Server '{server.name}' exposed tool '{name}' with no approved baseline. "
                        "It is disabled and hidden from the gateway until an administrator approves it."
                    ),
                )
        else:
            if changed:
                tool.description = str(payload.get("description", ""))[:20_000]
                tool.input_schema = payload.get("inputSchema") or {"type": "object", "properties": {}}
                tool.annotations = payload.get("annotations") or {}
                tool.metadata_fingerprint = fingerprint
                tool.qualified_name = qualified
                tool.is_approved = False
                tool.enabled = False
                status = "metadata_changed"
                await _create_integrity_alert(
                    session,
                    server=server,
                    tool_name=name,
                    rule_id="DET-300",
                    title=f"Tool metadata changed: {name}",
                    description=(
                        f"Tool '{name}' on '{server.name}' no longer matches its approved SHA-256 baseline. "
                        "The tool has been disabled pending administrator review."
                    ),
                )
            elif baseline is None:
                status = "pending_baseline"
                existing_snapshot = {
                    "name": tool.name,
                    "description": tool.description,
                    "inputSchema": tool.input_schema,
                    "annotations": tool.annotations,
                }
                if fingerprint != tool.metadata_fingerprint:
                    tool.description = str(payload.get("description", ""))[:20_000]
                    tool.input_schema = payload.get("inputSchema") or {"type": "object", "properties": {}}
                    tool.annotations = payload.get("annotations") or {}
                    tool.metadata_fingerprint = fingerprint
                    tool.enabled = False
                    tool.is_approved = False
            else:
                status = "unchanged"
                # Synchronize non-security display fields only when the approved
                # canonical metadata still matches.
                tool.qualified_name = qualified
            if tool.metadata_fingerprint != fingerprint and status != "unchanged":
                tool.metadata_fingerprint = fingerprint

        synced.append(
            SyncedTool(
                name=name,
                qualified_name=qualified,
                status=status,
                fingerprint=fingerprint,
                is_approved=tool.is_approved,
                metadata_changed=changed,
                differences=differences,
            )
        )

    for tool in existing_tools:
        if tool.name not in discovered_names and tool.enabled:
            tool.enabled = False
            await _create_integrity_alert(
                session,
                server=server,
                tool_name=tool.name,
                rule_id="DET-300",
                title=f"Tool removed from server: {tool.name}",
                description=(
                    f"Tool '{tool.name}' was present in the approved registry but is no longer "
                    "advertised by the server. It has been disabled."
                ),
            )

    server.capabilities = discovery.capabilities
    # Keep the negotiated revision alongside the upstream's self-reported info so
    # the inventory can display the exact protocol state of the last successful test.
    server.server_info = {
        **discovery.server_info,
        "protocolVersion": discovery.protocol_version,
    }
    server.health_status = "healthy"
    server.last_checked_at = datetime.now(timezone.utc)
    server.last_error = None
    await session.flush()
    return synced


async def test_server_connection(
    session: AsyncSession,
    *,
    server: McpServer,
    settings: Settings,
    actor: User,
) -> DiscoverySyncResult:
    client = UpstreamMCPClient(settings)
    try:
        discovery = await client.discover(server)
        synced = await sync_discovered_tools(
            session, server=server, discovery=discovery, settings=settings
        )
        await write_audit(
            session,
            action="server.connection.test",
            actor=actor,
            resource_type="mcp_server",
            resource_id=str(server.id),
            details={
                "outcome": "success",
                "tool_count": len(synced),
                "protocol_version": discovery.protocol_version,
                "latency_ms": discovery.latency_ms,
            },
            outcome="success",
        )
        await session.commit()
        return DiscoverySyncResult(
            success=True,
            latency_ms=discovery.latency_ms,
            tools=synced,
            capabilities=discovery.capabilities,
            server_info=discovery.server_info,
            protocol_version=discovery.protocol_version,
        )
    except UpstreamError as exc:
        server.health_status = "unhealthy"
        server.last_checked_at = datetime.now(timezone.utc)
        server.last_error = sanitize_error(exc, 500)
        await write_audit(
            session,
            action="server.connection.test",
            actor=actor,
            resource_type="mcp_server",
            resource_id=str(server.id),
            details={"error": sanitize_error(exc, 300)},
            outcome="failure",
        )
        await session.commit()
        return DiscoverySyncResult(
            success=False,
            latency_ms=0,
            error=sanitize_error(exc, 500),
        )


async def approve_baseline(
    session: AsyncSession,
    *,
    server: McpServer,
    tool_names: list[str] | None,
    notes: str,
    actor: User,
) -> list[ToolBaseline]:
    query = select(McpTool).where(McpTool.server_id == server.id)
    if tool_names:
        query = query.where(McpTool.name.in_(tool_names))
    tools = (await session.execute(query)).scalars().all()
    if not tools:
        raise ValueError("No tools are available to approve for this server.")
    if not server.last_checked_at:
        raise ValueError("Test the server connection before approving a baseline.")

    baselines: list[ToolBaseline] = []
    for tool in tools:
        snapshot = {
            "name": tool.name,
            "description": tool.description,
            "inputSchema": tool.input_schema,
            "annotations": tool.annotations,
        }
        fingerprint = fingerprint_tool(snapshot)
        baseline = (
            await session.execute(
                select(ToolBaseline)
                .where(
                    ToolBaseline.server_id == server.id,
                    ToolBaseline.tool_name == tool.name,
                    ToolBaseline.is_active.is_(True),
                )
                .order_by(ToolBaseline.approved_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        if baseline is None:
            baseline = ToolBaseline(
                server_id=server.id,
                tool_name=tool.name,
                fingerprint=fingerprint,
                metadata_snapshot=snapshot,
                is_active=True,
                notes=notes,
                approved_by=actor.id,
            )
            session.add(baseline)
        else:
            baseline.fingerprint = fingerprint
            baseline.metadata_snapshot = snapshot
            baseline.notes = notes
            baseline.approved_by = actor.id
            baseline.approved_at = datetime.now(timezone.utc)
            baseline.is_active = True
        tool.is_approved = True
        tool.enabled = True
        tool.metadata_fingerprint = fingerprint
        baselines.append(baseline)

    server.trust_status = "trusted"
    server.health_status = "healthy"
    await write_audit(
        session,
        action="server.baseline.approve",
        actor=actor,
        resource_type="mcp_server",
        resource_id=str(server.id),
        details={"tools": [tool.name for tool in tools], "notes": notes},
        outcome="success",
    )
    await session.commit()
    return baselines
