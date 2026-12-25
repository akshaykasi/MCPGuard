"""Fail-closed Docker sandbox status and administrator-only snippet execution.

No code is executed unless the sandbox is explicitly enabled, the Docker daemon
is reachable and the configured image is already present locally. Program code
is sent to the container on stdin and is never logged or placed in argv.
"""

from __future__ import annotations

import hashlib
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import client_ip, require_permission
from app.api.schemas import SandboxExecuteRequest
from app.config import settings
from app.database import get_db
from app.models import User
from app.services.audit import write_audit
from app.services.sandbox import (
    SandboxRuntimeError,
    run_sandbox,
    sandbox_status,
)

router = APIRouter(prefix="/sandbox", tags=["Sandbox"])


@router.get("/status", summary="Docker sandbox availability, isolation limits and fail-closed reason")
async def get_sandbox_status(
    fresh: bool = False,
    _: User = Depends(require_permission("sandbox:read")),
) -> dict[str, Any]:
    return sandbox_status(fresh=fresh)


@router.post(
    "/execute",
    summary="Execute a short Python snippet in a disposable container (administrators only)",
)
async def execute_in_sandbox(
    payload: SandboxExecuteRequest,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("sandbox:execute")),
) -> dict[str, Any]:
    availability = sandbox_status()
    if not availability["execution_available"]:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=availability["reason"]
            or "Sandbox execution is unavailable. No code was executed.",
        )

    code = payload.code
    encoded = code.encode("utf-8")
    code_bytes = len(encoded)
    code_sha256 = hashlib.sha256(encoded).hexdigest()
    configured_timeout = int(settings.sandbox_timeout_seconds)
    requested_timeout = int(payload.timeout_seconds or configured_timeout)
    effective_timeout = max(1, min(requested_timeout, configured_timeout))
    base_details: dict[str, Any] = {
        "code_sha256": code_sha256,
        "code_bytes": code_bytes,
        "timeout_seconds": effective_timeout,
        "image": settings.sandbox_image,
    }
    try:
        result = await run_sandbox(code, timeout_seconds=effective_timeout)
    except SandboxRuntimeError as exc:
        await write_audit(
            session,
            action="sandbox.execute",
            actor=user,
            resource_type="sandbox",
            resource_id=None,
            details={**base_details, "executed": False, "error": type(exc).__name__},
            ip_address=client_ip(request),
            user_agent=request.headers.get("user-agent"),
            outcome="failure",
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc) or "Sandbox runtime failed to start. No code was executed.",
        ) from exc

    await write_audit(
        session,
        action="sandbox.execute",
        actor=user,
        resource_type="sandbox",
        resource_id=result["container"]["name"],
        details={
            **base_details,
            "executed": True,
            "timed_out": bool(result["timed_out"]),
            "exit_code": result["exit_code"],
            "duration_ms": result["duration_ms"],
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        commit=True,
    )
    return result
