"""Dashboard authentication, session cookies and WebSocket tickets."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import ACCESS_COOKIE, client_ip, get_current_user
from app.api.schemas import LoginRequest
from app.api.serializers import serialize_user
from app.config import settings
from app.database import get_db
from app.models import User
from app.security.auth import create_access_token, create_ws_ticket
from app.security.hashing import verify_password
from app.services.audit import write_audit
from app.services.rate_limiter import SlidingWindowCounter

router = APIRouter(prefix="/auth", tags=["Authentication"])
_login_failures = SlidingWindowCounter()


@router.post("/login", summary="Authenticate a dashboard user")
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_db),
) -> dict:
    source = client_ip(request) or "unknown"
    throttle_key = f"{source}:{payload.email.lower()}"
    failures = await _login_failures.auth_failure_count(throttle_key)
    if failures >= settings.failed_auth_threshold:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Wait one minute and try again.",
        )

    user = (
        await session.execute(select(User).where(User.email == payload.email.lower()))
    ).scalar_one_or_none()

    if user is None or not user.is_active or not verify_password(payload.password, user.password_hash):
        await _login_failures.record_auth_failure(throttle_key)
        await write_audit(
            session,
            action="auth.login.failed",
            actor_email=payload.email.lower(),
            actor_type="user",
            resource_type="session",
            details={"reason": "invalid_credentials"},
            ip_address=source,
            user_agent=request.headers.get("user-agent"),
            outcome="failure",
            commit=True,
        )
        # A single generic response avoids account enumeration.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token, expires_in = create_access_token(settings, user.id, user.role.name)
    user.last_login_at = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
    await write_audit(
        session,
        action="auth.login",
        actor=user,
        resource_type="session",
        details={"role": user.role.name},
        ip_address=source,
        user_agent=request.headers.get("user-agent"),
        outcome="success",
    )
    await session.commit()

    response.set_cookie(
        key=ACCESS_COOKIE,
        value=token,
        max_age=expires_in,
        httponly=True,
        secure=settings.is_production,
        samesite="lax",
        path="/",
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": expires_in,
        "user": serialize_user(user),
    }


@router.post("/logout", summary="Clear the dashboard session cookie")
async def logout(response: Response) -> dict:
    response.delete_cookie(key=ACCESS_COOKIE, path="/", samesite="lax", secure=settings.is_production)
    return {"detail": "Signed out."}


@router.get("/me", summary="Return the authenticated user and permissions")
async def me(user: User = Depends(get_current_user)) -> dict:
    return serialize_user(user)


@router.post("/ws-ticket", summary="Issue a single-use WebSocket ticket")
async def websocket_ticket(user: User = Depends(get_current_user)) -> dict:
    ticket, expires_in = create_ws_ticket(settings, user.id, user.role.name)
    return {
        "ticket": ticket,
        "expires_in": expires_in,
        "websocket_path": "/ws/security-events",
        "usage": "Connect once. Tickets are single-use and expire quickly.",
    }
