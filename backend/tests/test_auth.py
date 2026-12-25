"""Authentication, RBAC and one-time WebSocket ticket tests."""

from __future__ import annotations

import uuid

from app.security.auth import TokenError, consume_ws_ticket, create_ws_ticket
from app.config import settings

from helpers import ADMIN_EMAIL, ADMIN_PASSWORD, login


async def test_login_returns_user_and_httponly_cookie(http_client):
    response = await http_client.post(
        "/api/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["user"]["role"] == "administrator"
    assert body["user"]["permissions"] == ["*"]
    set_cookie = response.headers.get("set-cookie", "")
    assert "mcpguard_access_token=" in set_cookie
    assert "HttpOnly" in set_cookie

    me = await http_client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {body['access_token']}"},
    )
    assert me.status_code == 200
    assert me.json()["email"] == ADMIN_EMAIL

    # Cookie-only authentication is accepted for browser sessions.
    cookie_me = await http_client.get(
        "/api/auth/me", cookies={"mcpguard_access_token": body["access_token"]}
    )
    assert cookie_me.status_code == 200
    assert cookie_me.json()["email"] == ADMIN_EMAIL


async def test_login_rejects_invalid_password(http_client):
    response = await http_client.post(
        "/api/auth/login", json={"email": ADMIN_EMAIL, "password": "wrong-password-value"}
    )
    assert response.status_code == 401
    assert "Invalid" in response.json()["detail"]


async def test_rbac_blocks_viewer_writes(http_client, admin_headers):
    email = f"viewer-{uuid.uuid4().hex[:10]}@mcpguard.dev"
    created = await http_client.post(
        "/api/users",
        headers=admin_headers,
        json={
            "email": email,
            "full_name": "Pytest Viewer",
            "password": "viewer-password-123",
            "role": "viewer",
        },
    )
    assert created.status_code == 201, created.text

    viewer_token = await login(http_client, email, "viewer-password-123")
    viewer_headers = {"Authorization": f"Bearer {viewer_token}"}

    overview = await http_client.get("/api/dashboard/overview", headers=viewer_headers)
    assert overview.status_code == 200

    denied = await http_client.post(
        "/api/policies",
        headers=viewer_headers,
        json={
            "name": "Viewer must not create policies",
            "policy_type": "server_restriction",
            "action": "block",
            "conditions": {"denied_servers": ["x"]},
        },
    )
    assert denied.status_code == 403
    assert "policies:write" in denied.json()["detail"]


async def test_websocket_ticket_is_single_use():
    ticket, expires_in = create_ws_ticket(
        settings, uuid.uuid4(), "security_analyst"
    )
    assert expires_in > 0
    payload = await consume_ws_ticket(settings, ticket)
    assert payload["role"] == "security_analyst"
    try:
        await consume_ws_ticket(settings, ticket)
    except TokenError:
        pass
    else:  # pragma: no cover - explicit failure path
        raise AssertionError("WebSocket ticket was accepted twice")
