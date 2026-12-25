"""Health and readiness endpoints."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.benchmark import load_dataset
from app.config import settings
from app.database import get_db
from app.detectors.semantic import get_semantic_detector
from app.models import BehavioralProfile, McpServer, McpTool, ModelVersion, RequestEvent
from app.services.sandbox import sandbox_status
from app.services.websocket import event_hub

router = APIRouter(tags=["Health"])

BEHAVIOR_MODEL_TYPE = "behavioral_iforest"


async def _component_health(session: AsyncSession, database_ok: bool) -> dict[str, Any]:
    """Best-effort component status; failures are reported, never raised."""
    try:
        semantic_meta = get_semantic_detector(settings.model_dir).metadata()
        semantic = {
            "available": bool(semantic_meta.get("available")),
            "model_version": semantic_meta.get("model_version"),
            "threshold": semantic_meta.get("threshold"),
            "error": semantic_meta.get("load_error"),
        }
    except Exception as exc:  # noqa: BLE001 - health must not fail on optional components
        semantic = {
            "available": False,
            "model_version": None,
            "threshold": None,
            "error": f"Semantic classifier status check failed ({type(exc).__name__}).",
        }

    behavior: dict[str, Any] = {"profiles": None, "active_profiles": None, "model_versions": None}
    if database_ok:
        try:
            behavior = {
                "profiles": int(
                    (await session.execute(select(func.count(BehavioralProfile.id)))).scalar_one()
                ),
                "active_profiles": int(
                    (
                        await session.execute(
                            select(func.count(BehavioralProfile.id)).where(
                                BehavioralProfile.status == "active"
                            )
                        )
                    ).scalar_one()
                ),
                "model_versions": int(
                    (
                        await session.execute(
                            select(func.count(ModelVersion.id)).where(
                                ModelVersion.model_type == BEHAVIOR_MODEL_TYPE
                            )
                        )
                    ).scalar_one()
                ),
            }
        except Exception as exc:  # noqa: BLE001 - health must not fail on optional components
            behavior = {
                "profiles": None,
                "active_profiles": None,
                "model_versions": None,
                "error": f"Behavioral model status check failed ({type(exc).__name__}).",
            }

    try:
        dataset = load_dataset()
        evaluation = {
            "dataset_available": True,
            "version": dataset.get("version"),
            "scenario_count": dataset.get("scenario_count"),
            "dataset_sha256": dataset.get("dataset_sha256"),
            "error": None,
        }
    except Exception as exc:  # noqa: BLE001 - health must not fail on optional components
        evaluation = {
            "dataset_available": False,
            "version": None,
            "scenario_count": None,
            "dataset_sha256": None,
            "error": f"MCPBench-Security dataset is unavailable ({type(exc).__name__}).",
        }

    try:
        sandbox_info = await asyncio.to_thread(sandbox_status)
        sandbox = {
            "enabled": bool(sandbox_info["enabled"]),
            "execution_available": bool(sandbox_info["execution_available"]),
            "reason": sandbox_info["reason"],
            "fail_closed": bool(sandbox_info["fail_closed"]),
        }
    except Exception as exc:  # noqa: BLE001 - health must not fail on optional components
        sandbox = {
            "enabled": bool(settings.sandbox_enabled),
            "execution_available": False,
            "reason": "Sandbox status check failed. No code was executed.",
            "fail_closed": True,
            "error": type(exc).__name__,
        }

    return {
        "semantic_classifier": semantic,
        "behavior_models": behavior,
        "graph": {
            "backend": settings.graph_backend,
            "neo4j_configured": settings.neo4j_configured,
        },
        "sandbox": sandbox,
        "evaluation": evaluation,
    }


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

    components = await _component_health(session, database_ok)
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
        "components": components,
    }
    return JSONResponse(body, status_code=200 if database_ok else 503)
