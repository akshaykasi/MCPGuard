"""Typed access to configurable gateway settings stored in the database."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import GatewaySetting
from app.security.risk import DEFAULT_THRESHOLDS, DEFAULT_WEIGHTS


async def get_setting(session: AsyncSession, key: str, default: Any = None) -> Any:
    row = (
        await session.execute(select(GatewaySetting).where(GatewaySetting.key == key))
    ).scalar_one_or_none()
    return row.value if row is not None else default


async def get_security_config(session: AsyncSession) -> dict[str, Any]:
    rows = (await session.execute(select(GatewaySetting))).scalars().all()
    values = {row.key: row.value for row in rows}
    return {
        "risk_weights": values.get("risk_weights", DEFAULT_WEIGHTS),
        "thresholds": values.get("thresholds", DEFAULT_THRESHOLDS),
        "gateway": values.get("gateway", {}),
        "detection": values.get("detection", {}),
        "notifications": values.get("notifications", {}),
        "retention": values.get("retention", {}),
    }
