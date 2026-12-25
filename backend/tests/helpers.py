"""Shared test helpers (no global state, no production credentials)."""

from __future__ import annotations

import os

import httpx

ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "pytest-admin@mcpguard.dev")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "pytest-admin-password-123")
DEMO_KEY = os.environ.get("DEMO_CLIENT_KEY", "mcp_" + "9" * 48)


async def login(client: httpx.AsyncClient, email: str, password: str) -> str:
    response = await client.post("/api/auth/login", json={"email": email, "password": password})
    response.raise_for_status()
    return response.json()["access_token"]
