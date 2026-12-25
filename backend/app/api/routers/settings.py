"""Runtime configuration with strict per-key validation and audit logging."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import client_ip, require_permission
from app.api.pagination import utcnow
from app.api.schemas import SettingsUpdate
from app.api.serializers import serialize_setting
from app.config import settings as app_settings
from app.database import get_db
from app.models import GatewaySetting, User
from app.security.risk import DEFAULT_THRESHOLDS, DEFAULT_WEIGHTS
from app.services.audit import write_audit
from app.services.settings_service import get_security_config

router = APIRouter(prefix="/settings", tags=["Settings"])

_SIMPLE_KEYS = {
    "detection": {
        "prompt_injection_threshold": (int, float),
        "semantic_classifier_enabled": bool,
        "semantic_threshold": (int, float),
        "graph_analysis_enabled": bool,
        "graph_lookback_minutes": int,
        "behavior_analysis_enabled": bool,
        "behavior_anomaly_threshold": (int, float),
        "store_sanitized_evidence": bool,
    },
    "notifications": {
        "critical_alerts": bool,
        "approval_requests": bool,
        "daily_digest": bool,
    },
    "retention": {
        "audit_log_days": int,
        "request_event_days": int,
        "test_result_days": int,
    },
    "gateway": {
        "rate_limit_per_minute": int,
        "approval_ttl_minutes": int,
        "upstream_timeout_seconds": (int, float),
        "default_tool_sensitive_policy": str,
    },
}


def _validate_value(key: str, value: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Setting value must be an object."
        )
    if key == "risk_weights":
        unknown = set(value) - set(DEFAULT_WEIGHTS)
        missing = set(DEFAULT_WEIGHTS) - set(value)
        if unknown or missing:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    "risk_weights must contain exactly: "
                    + ", ".join(DEFAULT_WEIGHTS)
                    + (f". Unknown: {', '.join(sorted(unknown))}" if unknown else "")
                ),
            )
        normalized = {}
        for name, raw in value.items():
            if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not 0 <= float(raw) <= 1:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail=f"Risk weight '{name}' must be a number between 0 and 1.",
                )
            normalized[name] = round(float(raw), 4)
        if sum(normalized.values()) <= 0:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="At least one risk weight must be greater than zero.",
            )
        return normalized
    if key == "thresholds":
        allowed = set(DEFAULT_THRESHOLDS)
        unknown = set(value) - allowed
        if unknown:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Unknown threshold keys: {', '.join(sorted(unknown))}.",
            )
        merged = {**DEFAULT_THRESHOLDS, **value}
        for name, raw in merged.items():
            if isinstance(raw, bool) or not isinstance(raw, int) or not 0 <= raw <= 100:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail=f"Threshold '{name}' must be an integer between 0 and 100.",
                )
        if not (
            merged["medium_min"]
            <= merged["allow_max"]
            and merged["approval_min"]
            <= merged["block_min"]
            <= merged["critical_min"]
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    "Thresholds must satisfy medium_min <= allow_max and "
                    "approval_min <= block_min <= critical_min."
                ),
            )
        return {name: int(raw) for name, raw in value.items()}
    if key in {"detection", "notifications", "retention", "gateway"}:
        definition = _SIMPLE_KEYS[key]
        unknown = set(value) - set(definition)
        if unknown:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Unknown {key} fields: {', '.join(sorted(unknown))}.",
            )
        normalized = {}
        for name, raw in value.items():
            expected = definition[name]
            if expected is bool:
                if not isinstance(raw, bool):
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail=f"{key}.{name} must be a boolean.",
                    )
            elif expected is int:
                if isinstance(raw, bool) or not isinstance(raw, int):
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail=f"{key}.{name} must be an integer.",
                    )
            elif expected is str:
                if not isinstance(raw, str):
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail=f"{key}.{name} must be a string.",
                    )
            else:
                if isinstance(raw, bool) or not isinstance(raw, (int, float)):
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail=f"{key}.{name} must be numeric.",
                    )
            normalized[name] = raw
        if key == "gateway":
            if "rate_limit_per_minute" in normalized and not 1 <= normalized["rate_limit_per_minute"] <= 10_000:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="gateway.rate_limit_per_minute must be between 1 and 10,000.",
                )
            if "approval_ttl_minutes" in normalized and not 1 <= normalized["approval_ttl_minutes"] <= 1_440:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="gateway.approval_ttl_minutes must be between 1 and 1,440.",
                )
            if "upstream_timeout_seconds" in normalized and not 1 <= normalized["upstream_timeout_seconds"] <= 120:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="gateway.upstream_timeout_seconds must be between 1 and 120.",
                )
            policy = normalized.get("default_tool_sensitive_policy")
            if policy is not None and policy not in {"allow", "redact", "block"}:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="gateway.default_tool_sensitive_policy must be allow, redact or block.",
                )
        if key == "detection":
            lookback = normalized.get("graph_lookback_minutes")
            if lookback is not None and not 1 <= lookback <= 120:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="detection.graph_lookback_minutes must be between 1 and 120.",
                )
            for field_name in (
                "prompt_injection_threshold",
                "semantic_threshold",
                "behavior_anomaly_threshold",
            ):
                threshold = normalized.get(field_name)
                if threshold is not None and not 0 <= float(threshold) <= 1:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail=f"detection.{field_name} must be between 0 and 1.",
                    )
        if key == "retention":
            for name, raw in normalized.items():
                if not 1 <= raw <= 3_650:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail=f"retention.{name} must be between 1 and 3,650 days.",
                    )
        return normalized
    raise HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=f"Unsupported setting '{key}'."
    )


@router.get("", summary="Read runtime settings and the effective security configuration")
async def get_settings_endpoint(
    request: Request,
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("policies:write")),
) -> dict[str, Any]:
    rows = (await session.execute(select(GatewaySetting).order_by(GatewaySetting.key))).scalars().all()
    effective = await get_security_config(session)
    return {
        "items": [serialize_setting(row) for row in rows],
        "effective": effective,
        "runtime": {
            "environment": app_settings.environment,
            "mcp_gateway_path": "/mcp/gateway",
            "mcp_gateway_url": str(request.base_url).rstrip("/") + "/mcp/gateway",
            "transport": "MCP Streamable HTTP with stateful sessions",
            "rate_limiter_backend": "Single-process in-memory sliding window",
            "transactional_approvals": True,
            "audit_destination": "Local database",
            "generated_at": utcnow().isoformat().replace("+00:00", "Z"),
        },
        "notes": [
            "Changing weights or thresholds affects new evaluations only; historical evidence is immutable.",
            "For multi-replica deployments, replace the in-memory rate limiter with a shared backend.",
            "Secrets are environment-managed and are never returned by this endpoint.",
        ],
    }


@router.put("/{key}", summary="Validate and update one runtime setting")
async def update_setting(
    key: str,
    payload: SettingsUpdate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("policies:write")),
) -> dict[str, Any]:
    if payload.key != key:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Path key and payload key must match.",
        )
    normalized = _validate_value(key, payload.value)
    row = (
        await session.execute(select(GatewaySetting).where(GatewaySetting.key == key))
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Setting not found.")
    before = row.value
    row.value = normalized
    row.updated_by = user.id
    await write_audit(
        session,
        action="settings.update",
        actor=user,
        resource_type="gateway_setting",
        resource_id=key,
        details={"before": before, "after": normalized},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.commit()
    await session.refresh(row)
    return {
        "setting": serialize_setting(row),
        "effective": await get_security_config(session),
        "note": "New evaluations use the updated configuration immediately. In-flight calls keep their snapshot.",
    }
