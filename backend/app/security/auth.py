"""JWT issuing/verification and dashboard role checks."""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

import jwt

from app.config import Settings


class TokenError(ValueError):
    pass


_used_ws_tickets: dict[str, datetime] = {}
_ticket_lock = asyncio.Lock()


def create_access_token(settings: Settings, user_id: uuid.UUID, role: str) -> tuple[str, int]:
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=settings.access_token_minutes)
    payload = {
        "sub": str(user_id),
        "role": role,
        "type": "access",
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int(expires.timestamp()),
        "jti": str(uuid.uuid4()),
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    return token, int((expires - now).total_seconds())


def decode_token(settings: Settings, token: str, expected_type: str = "access") -> dict[str, Any]:
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["exp", "iat", "sub", "jti"]},
        )
    except jwt.PyJWTError as exc:
        raise TokenError("Invalid or expired token") from exc
    if payload.get("type") != expected_type:
        raise TokenError("Incorrect token type")
    return payload


def create_ws_ticket(settings: Settings, user_id: uuid.UUID, role: str) -> tuple[str, int]:
    now = datetime.now(timezone.utc)
    expires = now + timedelta(seconds=settings.ws_ticket_seconds)
    payload = {
        "sub": str(user_id),
        "role": role,
        "type": "ws",
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int(expires.timestamp()),
        "jti": str(uuid.uuid4()),
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    return token, settings.ws_ticket_seconds


async def consume_ws_ticket(settings: Settings, ticket: str) -> dict[str, Any]:
    payload = decode_token(settings, ticket, expected_type="ws")
    jti = str(payload["jti"])
    now = datetime.now(timezone.utc)
    async with _ticket_lock:
        for stale_jti, expires in list(_used_ws_tickets.items()):
            if expires < now:
                _used_ws_tickets.pop(stale_jti, None)
        if jti in _used_ws_tickets:
            raise TokenError("WebSocket ticket was already used")
        _used_ws_tickets[jti] = now + timedelta(seconds=settings.ws_ticket_seconds + 30)
    return payload


def role_has_permission(role_name: str, permissions: list[str], permission: str) -> bool:
    if role_name == "administrator" or "*" in permissions:
        return True
    return permission in permissions
