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
    threats,
    tools,
    users,
)
from app.api.routers import (
    settings as settings_router,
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
