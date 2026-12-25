"""FastAPI authentication and authorization dependencies."""

from __future__ import annotations

import uuid
from typing import Callable

from fastapi import Cookie, Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.models import User
from app.security.auth import TokenError, decode_token, role_has_permission

ACCESS_COOKIE = "mcpguard_access_token"


async def get_current_user(
    request: Request,
    authorization: str | None = Header(default=None),
    mcpguard_access_token: str | None = Cookie(default=None),
    session: AsyncSession = Depends(get_db),
) -> User:
    token: str | None = None
    if authorization:
        if not authorization.lower().startswith("bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authorization header must use the Bearer scheme",
                headers={"WWW-Authenticate": "Bearer"},
            )
        token = authorization.split(" ", 1)[1].strip()
    elif mcpguard_access_token:
        token = mcpguard_access_token

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = decode_token(settings, token, expected_type="access")
        user_id = uuid.UUID(str(payload["sub"]))
    except (TokenError, ValueError, KeyError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user = (
        await session.execute(select(User).where(User.id == user_id, User.is_active.is_(True)))
    ).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User is inactive or missing")
    return user


def require_permission(permission: str) -> Callable:
    async def dependency(user: User = Depends(get_current_user)) -> User:
        if not role_has_permission(user.role.name, user.role.permissions or [], permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user.role.name}' lacks the '{permission}' permission",
            )
        return user

    return dependency


def require_any_permission(*permissions: str) -> Callable:
    async def dependency(user: User = Depends(get_current_user)) -> User:
        if not any(
            role_has_permission(user.role.name, user.role.permissions or [], permission)
            for permission in permissions
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user.role.name}' lacks the required permission",
            )
        return user

    return dependency


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def page_meta(total: int, page: int, page_size: int) -> dict:
    pages = (total + page_size - 1) // page_size if page_size else 0
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": pages,
        "has_next": page < pages,
        "has_previous": page > 1,
    }
