"""Health and readiness endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.models import McpServer, McpTool, RequestEvent
from app.services.websocket import event_hub

router = APIRouter(tags=["Health"])


@router.get("/health", summary="Liveness and dependency health")
async def health(session: AsyncSession = Depends(get_db)) -> JSONResponse:
    database_ok = True
    database_error: str | None = None
    try:
        await session.execute(text("SELECT 1"))
    except Exception as exc:  # pragma: no cover - only on a broken deployment
        database_ok = False
        database_error = type(exc).__name__

    server_count = 0
    tool_count = 0
    trusted_servers = 0
    event_count = 0
    if database_ok:
        server_count = int((await session.execute(select(func.count(McpServer.id)))).scalar_one())
        trusted_servers = int(
            (
                await session.execute(
                    select(func.count(McpServer.id)).where(McpServer.trust_status == "trusted")
                )
            ).scalar_one()
        )
        tool_count = int((await session.execute(select(func.count(McpTool.id)))).scalar_one())
        event_count = int((await session.execute(select(func.count(RequestEvent.id)))).scalar_one())

    status = "ok" if database_ok else "degraded"
    body = {
        "status": status,
        "service": settings.app_name,
        "version": "0.1.0",
        "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "database": {"ok": database_ok, "error": database_error},
        "gateway": {
            "transport": "MCP Streamable HTTP",
            "endpoint": "/mcp/gateway",
            "registered_servers": server_count,
            "trusted_servers": trusted_servers,
            "registered_tools": tool_count,
        },
        "events": {"stored": event_count, "live_subscribers": event_hub.connection_count},
    }
    return JSONResponse(body, status_code=200 if database_ok else 503)
