"""Dashboard users, roles and MCP client credentials."""

from __future__ import annotations

import secrets
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import client_ip, get_current_user, require_permission
from app.api.pagination import count_statement, paginated
from app.api.schemas import ClientCreate, ClientUpdate, UserCreate, UserUpdate
from app.api.serializers import serialize_client, serialize_role, serialize_user
from app.database import get_db
from app.models import Client, Role, User
from app.security.hashing import (
    generate_client_key,
    hash_client_key,
    hash_password,
    slugify,
)
from app.services.audit import write_audit

router = APIRouter(tags=["Identity & Access"])


async def _role_or_404(session: AsyncSession, name: str) -> Role:
    role = (await session.execute(select(Role).where(Role.name == name))).scalar_one_or_none()
    if role is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=f"Unknown role '{name}'."
        )
    return role


async def _active_admin_count(session: AsyncSession) -> int:
    return int(
        (
            await session.execute(
                select(func.count(User.id))
                .join(Role, User.role_id == Role.id)
                .where(Role.name == "administrator", User.is_active.is_(True))
            )
        ).scalar_one()
    )


@router.get("/roles", summary="List dashboard roles and permissions")
async def list_roles(
    session: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> dict[str, Any]:
    rows = (await session.execute(select(Role).order_by(Role.name))).scalars().all()
    return {"items": [serialize_role(role) for role in rows], "total": len(rows)}


@router.get("/users", summary="List dashboard users")
async def list_users(
    q: str | None = Query(default=None, max_length=150),
    is_active: bool | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("users:write")),
) -> dict[str, Any]:
    statement = select(User)
    if q:
        pattern = f"%{q.strip()}%"
        statement = statement.where(or_(User.email.ilike(pattern), User.full_name.ilike(pattern)))
    if is_active is not None:
        statement = statement.where(User.is_active.is_(is_active))
    statement = statement.order_by(User.created_at.desc())
    total = await count_statement(session, statement)
    rows = (
        await session.execute(statement.offset((page - 1) * page_size).limit(page_size))
    ).scalars().all()
    return paginated([serialize_user(row) for row in rows], total, page, page_size)


@router.post("/users", status_code=status.HTTP_201_CREATED, summary="Create a dashboard user")
async def create_user(
    payload: UserCreate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: User = Depends(require_permission("users:write")),
) -> dict[str, Any]:
    email = payload.email.lower()
    existing = (await session.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="A user with that email already exists."
        )
    role = await _role_or_404(session, payload.role)
    user = User(
        email=email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role_id=role.id,
        is_active=True,
    )
    session.add(user)
    await session.flush()
    await write_audit(
        session,
        action="user.create",
        actor=actor,
        resource_type="user",
        resource_id=str(user.id),
        details={"email": email, "role": role.name},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.commit()
    await session.refresh(user)
    return serialize_user(user)


@router.patch("/users/{user_id}", summary="Update a dashboard user")
async def update_user(
    user_id: uuid.UUID,
    payload: UserUpdate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: User = Depends(require_permission("users:write")),
) -> dict[str, Any]:
    user = await session.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    changes: dict[str, Any] = {}
    if payload.full_name is not None:
        user.full_name = payload.full_name
        changes["full_name"] = payload.full_name
    if payload.role is not None:
        role = await _role_or_404(session, payload.role)
        if role.name != user.role.name:
            if user.role.name == "administrator" and user.is_active and await _active_admin_count(session) <= 1:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Cannot change the role of the last active administrator.",
                )
            user.role_id = role.id
            changes["role"] = {"from": user.role.name, "to": role.name}
    if payload.is_active is not None:
        if payload.is_active is False:
            if user.id == actor.id:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="You cannot deactivate your own account.",
                )
            if user.role.name == "administrator" and await _active_admin_count(session) <= 1:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Cannot deactivate the last active administrator.",
                )
        user.is_active = payload.is_active
        changes["is_active"] = payload.is_active
    if payload.password is not None:
        user.password_hash = hash_password(payload.password)
        changes["password"] = "rotated"
    if not changes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="No supported changes were supplied."
        )
    await write_audit(
        session,
        action="user.update",
        actor=actor,
        resource_type="user",
        resource_id=str(user.id),
        details={"email": user.email, "changes": changes},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.commit()
    await session.refresh(user)
    return serialize_user(user)


@router.get("/clients", summary="List MCP client credentials")
async def list_clients(
    q: str | None = Query(default=None, max_length=150),
    is_active: bool | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("clients:read")),
) -> dict[str, Any]:
    statement = select(Client)
    if q:
        pattern = f"%{q.strip()}%"
        statement = statement.where(or_(Client.name.ilike(pattern), Client.client_id.ilike(pattern)))
    if is_active is not None:
        statement = statement.where(Client.is_active.is_(is_active))
    statement = statement.order_by(Client.created_at.desc())
    total = await count_statement(session, statement)
    rows = (
        await session.execute(statement.offset((page - 1) * page_size).limit(page_size))
    ).scalars().all()
    return paginated([serialize_client(row) for row in rows], total, page, page_size)


@router.post("/clients", status_code=status.HTTP_201_CREATED, summary="Create an MCP client key (shown once)")
async def create_client(
    payload: ClientCreate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: User = Depends(require_permission("clients:write")),
) -> dict[str, Any]:
    role = await _role_or_404(session, payload.role)
    base = slugify(payload.name)
    client_id = base
    suffix = 1
    while (
        await session.execute(select(Client.id).where(Client.client_id == client_id))
    ).scalar_one_or_none() is not None:
        suffix += 1
        client_id = f"{base[:70]}-{suffix}"
    plaintext = generate_client_key()
    client = Client(
        name=payload.name,
        client_id=client_id,
        api_key_hash=hash_client_key(plaintext),
        api_key_prefix=plaintext[:12],
        role_id=role.id,
        description=payload.description,
        is_active=True,
    )
    session.add(client)
    await session.flush()
    await write_audit(
        session,
        action="client.create",
        actor=actor,
        resource_type="mcp_client",
        resource_id=str(client.id),
        details={
            "name": client.name,
            "client_id": client.client_id,
            "role": role.name,
            "api_key_prefix": client.api_key_prefix,
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.commit()
    await session.refresh(client)
    return {
        "client": serialize_client(client),
        "api_key": plaintext,
        "warning": "Store this API key now. MCPGuard stores only a SHA-256 hash and cannot reveal it again.",
    }


@router.patch("/clients/{client_id}", summary="Update an MCP client")
async def update_client(
    client_id: uuid.UUID,
    payload: ClientUpdate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: User = Depends(require_permission("clients:write")),
) -> dict[str, Any]:
    client = await session.get(Client, client_id)
    if client is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Client not found.")
    changes: dict[str, Any] = {}
    if payload.name is not None:
        client.name = payload.name
        changes["name"] = payload.name
    if payload.description is not None:
        client.description = payload.description
        changes["description"] = "updated"
    if payload.role is not None:
        role = await _role_or_404(session, payload.role)
        if role.id != client.role_id:
            changes["role"] = {"from": client.role.name, "to": role.name}
            client.role_id = role.id
    if payload.is_active is not None:
        client.is_active = payload.is_active
        changes["is_active"] = payload.is_active
    if not changes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="No supported changes were supplied."
        )
    await write_audit(
        session,
        action="client.update",
        actor=actor,
        resource_type="mcp_client",
        resource_id=str(client.id),
        details={"client": client.client_id, "changes": changes},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.commit()
    await session.refresh(client)
    return serialize_client(client)


@router.post("/clients/{client_id}/rotate-key", summary="Rotate an MCP client key (shown once)")
async def rotate_client_key(
    client_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: User = Depends(require_permission("clients:write")),
) -> dict[str, Any]:
    client = await session.get(Client, client_id)
    if client is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Client not found.")
    plaintext = generate_client_key()
    client.api_key_hash = hash_client_key(plaintext)
    client.api_key_prefix = plaintext[:12]
    await write_audit(
        session,
        action="client.key.rotate",
        actor=actor,
        resource_type="mcp_client",
        resource_id=str(client.id),
        details={"client": client.client_id, "api_key_prefix": client.api_key_prefix},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.commit()
    await session.refresh(client)
    return {
        "client": serialize_client(client),
        "api_key": plaintext,
        "warning": "The previous key is invalid immediately. Store this key now; it will not be shown again.",
    }
