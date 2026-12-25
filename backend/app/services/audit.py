"""Administrative audit logging with mandatory sanitization."""

from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AuditLog, User
from app.security.sanitizer import sanitize_value


async def write_audit(
    session: AsyncSession,
    *,
    action: str,
    actor: User | None = None,
    actor_email: str | None = None,
    actor_type: str = "user",
    resource_type: str = "",
    resource_id: str | None = None,
    details: dict[str, Any] | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    outcome: str = "success",
    commit: bool = False,
) -> AuditLog:
    entry = AuditLog(
        action=action,
        actor_user_id=actor.id if actor else None,
        actor_email=(actor.email if actor else actor_email or "system"),
        actor_type=actor_type,
        resource_type=resource_type,
        resource_id=resource_id,
        details=sanitize_value(details or {}),
        ip_address=ip_address,
        user_agent=(user_agent or "")[:400] or None,
        outcome=outcome,
    )
    session.add(entry)
    if commit:
        await session.commit()
    return entry
