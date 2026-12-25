"""Read-only model inventory: semantic classifier, behavioral baselines and versions."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_permission
from app.database import get_db
from app.models import ModelVersion, User
from app.services.model_registry import (
    behavior_model_info,
    model_inventory,
    semantic_model_info,
    serialize_model_version,
)

router = APIRouter(prefix="/models", tags=["Models"])


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@router.get("", summary="Inventory of security models, artifacts and latest evaluation highlights")
async def list_models(
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("models:read")),
) -> dict[str, Any]:
    return await model_inventory(session)


@router.get("/semantic", summary="Semantic prompt-injection classifier artifact, metrics and policy")
async def semantic_model(
    _: User = Depends(require_permission("models:read")),
) -> dict[str, Any]:
    return semantic_model_info()


@router.get("/behavior", summary="Behavioral Isolation Forest configuration, profiles and versions")
async def behavior_model(
    version_limit: int = Query(default=50, ge=1, le=200),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("models:read")),
) -> dict[str, Any]:
    return await behavior_model_info(session, version_limit=version_limit)


@router.get("/versions", summary="Registered behavioral model versions with artifact integrity")
async def model_versions(
    model_type: str | None = Query(default=None, max_length=40),
    limit: int = Query(default=50, ge=1, le=200),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("models:read")),
) -> dict[str, Any]:
    statement = select(ModelVersion).order_by(
        ModelVersion.created_at.desc(), ModelVersion.id.desc()
    )
    if model_type:
        statement = statement.where(ModelVersion.model_type == model_type)
    rows = (await session.execute(statement.limit(limit))).scalars().all()
    return {
        "generated_at": _now_iso(),
        "model_type": model_type,
        "limit": limit,
        "returned": len(rows),
        "items": [serialize_model_version(row) for row in rows],
    }
