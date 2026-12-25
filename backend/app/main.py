"""MCPGuard FastAPI application.

The dashboard API and the authenticated MCP Streamable HTTP gateway share one
process and database. The gateway is mounted as a standards-compatible ASGI MCP
transport; management endpoints use JWT sessions with RBAC.
"""

from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import AsyncIterator

from fastapi import FastAPI, Query, Request, WebSocket, WebSocketDisconnect, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse
from sqlalchemy import select

from app.api.deps import ACCESS_COOKIE
from app.api.routers import (
    alerts,
    approvals,
    audit,
    auth,
    behavior,
    dashboard,
    detection_rules,
    evaluations,
    events,
    graph,
    health,
    incidents,
    lab,
    models,
    policies,
    reports,
    research,
    sandbox,
    servers,
    threats,
    tools,
    users,
)
from app.api.routers import (
    settings as settings_router,
)
from app.config import settings
from app.database import SessionLocal, engine, init_models
from app.gateway.service import GatewayService
from app.gateway.transport import create_gateway_mcp_app
from app.models import User
from app.security.auth import TokenError, consume_ws_ticket
from app.services.seed import seed_all
from app.services.websocket import event_hub

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("mcpguard.app")

OPENAPI_TAGS = [
    {"name": "Health", "description": "Liveness and dependency readiness."},
    {"name": "Authentication", "description": "Dashboard sessions and single-use WebSocket tickets."},
    {"name": "Dashboard", "description": "Live, database-backed operational aggregates."},
    {"name": "Request Events", "description": "Sanitized MCP request evidence and exports."},
    {"name": "Threat Intelligence", "description": "Aggregated detections and analyst triage."},
    {"name": "MCP Servers", "description": "Upstream registration, MCP discovery and baseline approval."},
    {"name": "Tool Permissions", "description": "Least-privilege tool ACLs and argument restrictions."},
    {"name": "Policies", "description": "Versioned deny-overrides policy engine and safe dry runs."},
    {"name": "Approvals", "description": "Exact-argument, single-use human approval decisions."},
    {"name": "Audit Logs", "description": "Administrative audit evidence and exports."},
    {"name": "Security Lab", "description": "Isolated synthetic test execution."},
    {"name": "Research Analytics", "description": "Labelled-corpus metrics, coverage and benchmarks."},
    {"name": "Settings", "description": "Validated runtime security configuration."},
    {"name": "Identity & Access", "description": "Users, roles and MCP client credentials."},
    {"name": "Security Alerts", "description": "Operational alert acknowledgement."},
    {"name": "Detection Rules", "description": "Detection rule catalogue and controls."},
    {"name": "Threat Graph", "description": "Graph threat-intelligence projection, dry-run analysis and optional Neo4j sync."},
    {"name": "Behavior Analytics", "description": "Per-client Isolation Forest baselines, dry-run scoring and drift analytics."},
    {"name": "Evaluation Lab", "description": "MCPBench-Security dataset, five cumulative baselines, persisted case-level results and exports."},
    {"name": "Incidents", "description": "Investigation workspace: evidence capture, timelines, notes and sanitized in-memory replay."},
    {"name": "Reports", "description": "On-demand operational reports rendered from database state with JSON, Markdown and CSV exports."},
    {"name": "Models", "description": "Read-only model inventory: semantic classifier, behavioral Isolation Forest baselines and artifact integrity."},
    {"name": "Sandbox", "description": "Fail-closed Docker sandbox availability and administrator-only snippet execution."},
]


def create_app() -> FastAPI:
    gateway_service = GatewayService(settings)
    gateway_middleware, session_manager, _mcp_server = create_gateway_mcp_app(
        gateway_service, settings
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        settings.validate_runtime_secrets()
        if settings.auto_bootstrap:
            await init_models()
            async with SessionLocal() as session:
                await seed_all(session)
        logger.info(
            "MCPGuard starting: env=%s db=%s mcp=http://%s:%s/mcp/gateway",
            settings.environment,
            settings.database_url.split("://", 1)[0],
            settings.api_host,
            settings.api_port,
        )
        try:
            async with session_manager.run():
                yield
        finally:
            await engine.dispose()
            logger.info("MCPGuard stopped")

    app = FastAPI(
        title="MCPGuard — Intelligent Security Gateway for MCP",
        version="0.1.0",
        description=(
            "Research-oriented security gateway for the Model Context Protocol.\n\n"
            "**Live MCP endpoint:** `POST /mcp/gateway` using authenticated Streamable HTTP.\n"
            "MCP clients authenticate with `Authorization: Bearer mcp_...` API keys. "
            "Dashboard APIs use JWT bearer tokens or the HttpOnly session cookie created by "
            "`POST /api/auth/login`.\n\n"
            "Detection metrics are heuristic and are not presented as calibrated probabilities. "
            "Security Lab data is synthetic, labelled and isolated from live traffic."
        ),
        lifespan=lifespan,
        openapi_tags=OPENAPI_TAGS,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        contact={"name": "MCPGuard Research Project"},
        license_info={"name": "MIT"},
    )
    app.state.gateway_service = gateway_service
    app.state.mcp_session_manager = session_manager

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Mcp-Session-Id", "Last-Event-ID", "MCP-Protocol-Version"],
        expose_headers=[
            "Content-Disposition",
            "Mcp-Session-Id",
            "X-MCPGuard-Export-Rows",
            "X-MCPGuard-Report-Type",
            "X-MCPGuard-Report-Format",
            "X-MCPGuard-Report-Rows",
        ],
        max_age=600,
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if request.url.path.startswith("/api/auth") or request.url.path.startswith("/api/clients"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Do not echo submitted input/context: validation errors may otherwise
        # reflect passwords or credentials back to the caller and logs.
        errors = [
            {
                "loc": [str(part) for part in error.get("loc", [])],
                "msg": error.get("msg", "Invalid value"),
                "type": error.get("type", "value_error"),
            }
            for error in exc.errors()
        ]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"detail": "Request validation failed.", "errors": errors},
        )

    @app.exception_handler(Exception)
    async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error. Consult server logs."},
        )

    for router in (
        health.router,
        auth.router,
        dashboard.router,
        events.router,
        threats.router,
        servers.router,
        tools.router,
        policies.router,
        approvals.router,
        audit.router,
        lab.router,
        research.router,
        settings_router.router,
        users.router,
        alerts.router,
        detection_rules.router,
        graph.router,
        behavior.router,
        evaluations.router,
        incidents.router,
        reports.router,
        models.router,
        sandbox.router,
    ):
        # Canonical versioned API. The unversioned /api alias is kept for
        # backwards compatibility with existing clients and is hidden from the
        # OpenAPI schema.
        app.include_router(router, prefix="/api/v1")
        app.include_router(router, prefix="/api", include_in_schema=False)

    app.mount("/mcp", gateway_middleware)

    @app.websocket("/ws/security-events")
    async def security_events_ws(
        websocket: WebSocket,
        ticket: str | None = Query(default=None),
    ) -> None:
        origin = websocket.headers.get("origin")
        if origin and origin not in settings.cors_origin_list:
            await websocket.close(code=4403)
            return
        if not ticket:
            await websocket.close(code=4401)
            return
        try:
            payload = await consume_ws_ticket(settings, ticket)
            user_id = uuid.UUID(str(payload["sub"]))
        except (TokenError, KeyError, ValueError):
            await websocket.close(code=4401)
            return
        async with SessionLocal() as session:
            user = (
                await session.execute(
                    select(User).where(User.id == user_id, User.is_active.is_(True))
                )
            ).scalar_one_or_none()
        if user is None:
            await websocket.close(code=4401)
            return
        await event_hub.connect(websocket)
        try:
            await websocket.send_json(
                {
                    "type": "connected",
                    "user": user.email,
                    "role": user.role.name,
                    "server_time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    "notice": (
                        "Live gateway events only. Security Lab results are not broadcast as traffic."
                    ),
                }
            )
            while True:
                message = await websocket.receive_text()
                if message.strip().lower() == "ping":
                    await websocket.send_json({"type": "pong"})
                else:
                    await websocket.send_json(
                        {"type": "ignored", "detail": "Only ping messages are accepted."}
                    )
        except WebSocketDisconnect:
            pass
        except Exception:
            logger.exception("Security event WebSocket failed")
        finally:
            await event_hub.disconnect(websocket)

    def custom_openapi():
        if app.openapi_schema:
            return app.openapi_schema
        schema = get_openapi(
            title=app.title,
            version=app.version,
            description=app.description,
            routes=app.routes,
            tags=OPENAPI_TAGS,
        )
        components = schema.setdefault("components", {})
        schemes = components.setdefault("securitySchemes", {})
        schemes["bearerAuth"] = {
            "type": "http",
            "scheme": "bearer",
            "bearerFormat": "JWT or MCP API key",
            "description": "Dashboard JWT for /api routes; mcp_ API key for /mcp/gateway.",
        }
        schemes["sessionCookie"] = {
            "type": "apiKey",
            "in": "cookie",
            "name": ACCESS_COOKIE,
            "description": "HttpOnly session cookie set by /api/auth/login.",
        }
        schema["security"] = [{"bearerAuth": []}, {"sessionCookie": []}]
        schema["info"]["x-mcp-endpoint"] = "/mcp/gateway"
        schema["info"]["x-data-policy"] = (
            "No fabricated request, threat or research results are generated by the API."
        )
        app.openapi_schema = schema
        return schema

    app.openapi = custom_openapi
    return app


app = create_app()
