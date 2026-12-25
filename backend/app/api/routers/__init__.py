"""API routers."""

from app.api.routers import (
    alerts,
    approvals,
    audit,
    auth,
    dashboard,
    detection_rules,
    events,
    health,
    lab,
    policies,
    research,
    servers,
    settings as settings_router,
    threats,
    tools,
    users,
)

__all__ = [
    "alerts",
    "approvals",
    "audit",
    "auth",
    "dashboard",
    "detection_rules",
    "events",
    "health",
    "lab",
    "policies",
    "research",
    "servers",
    "settings_router",
    "threats",
    "tools",
    "users",
]
