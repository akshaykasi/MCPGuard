"""Isolated backend test harness.

The test process uses a dedicated SQLite database and a local synthetic admin/client
identity. No production credentials or developer .env values are used.
"""

from __future__ import annotations

import asyncio
import os
import socket
import sys
import uuid
from pathlib import Path

import httpx
import pytest
import pytest_asyncio
import uvicorn
from sqlalchemy import select

TESTS_DIR = Path(__file__).resolve().parent
BACKEND_DIR = TESTS_DIR.parent
PROJECT_ROOT = BACKEND_DIR.parent
TEST_DB = TESTS_DIR / "mcpguard_test.db"

os.environ["ENVIRONMENT"] = "development"
os.environ["DEBUG"] = "false"
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{TEST_DB.as_posix()}"
os.environ["AUTO_BOOTSTRAP"] = "true"
os.environ["JWT_SECRET"] = "pytest-only-jwt-secret-value-0123456789abcdef"
os.environ["ADMIN_EMAIL"] = "pytest-admin@mcpguard.dev"
os.environ["ADMIN_PASSWORD"] = "pytest-admin-password-123"
os.environ["DEMO_CLIENT_KEY"] = "mcp_" + "9" * 48
os.environ["DEMO_CLIENT_NAME"] = "Pytest Demo Client"
os.environ["ALLOWED_SERVER_ROOT"] = str(PROJECT_ROOT / "mcp_servers")
os.environ["ALLOWED_HTTP_SERVER_HOSTS"] = ""
os.environ["CORS_ORIGINS"] = "http://localhost:3000"
os.environ["FAILED_AUTH_THRESHOLD"] = "3"
os.environ["RATE_LIMIT_PER_MINUTE"] = "1000"
os.environ["LOG_LEVEL"] = "WARNING"

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

if TEST_DB.exists():
    TEST_DB.unlink()

from app.database import SessionLocal, engine  # noqa: E402
from app.main import app as fastapi_app  # noqa: E402
from app.models import Client, McpServer, McpTool  # noqa: E402
from helpers import ADMIN_EMAIL, ADMIN_PASSWORD, login  # noqa: E402


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest_asyncio.fixture(scope="session")
async def live_server():
    """Run the real ASGI app under uvicorn so lifespan and MCP transports are real."""
    port = free_port()
    config = uvicorn.Config(
        fastapi_app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        lifespan="on",
        access_log=False,
    )
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    for _ in range(200):
        if server.started:
            break
        if task.done():
            task.result()
        await asyncio.sleep(0.05)
    if not server.started:
        server.should_exit = True
        await asyncio.wait_for(task, timeout=10)
        raise RuntimeError("Test MCPGuard server did not start")
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    await asyncio.wait_for(task, timeout=20)
    await engine.dispose()
    if TEST_DB.exists():
        try:
            TEST_DB.unlink()
        except OSError:
            pass


@pytest_asyncio.fixture
async def http_client(live_server):
    async with httpx.AsyncClient(base_url=live_server, timeout=60.0) as client:
        yield client


@pytest_asyncio.fixture
async def admin_token(http_client):
    return await login(http_client, ADMIN_EMAIL, ADMIN_PASSWORD)


@pytest_asyncio.fixture
async def admin_headers(admin_token):
    return {"Authorization": f"Bearer {admin_token}"}


@pytest_asyncio.fixture
async def gateway_server(http_client, admin_headers):
    """Register, discover, baseline-approve and enable a real stdio MCP server."""
    name = f"Pytest Research Lab {uuid.uuid4().hex[:8]}"
    created = await http_client.post(
        "/api/servers",
        headers=admin_headers,
        json={
            "name": name,
            "description": "Pytest-only synthetic stdio MCP server.",
            "transport": "stdio",
            "entrypoint": "research_lab_server.py",
        },
    )
    assert created.status_code == 201, created.text
    server = created.json()

    discovery = await http_client.post(
        f"/api/servers/{server['id']}/test", headers=admin_headers
    )
    assert discovery.status_code == 200, discovery.text
    discovery_body = discovery.json()
    assert discovery_body["success"] is True, discovery_body

    approved = await http_client.post(
        f"/api/servers/{server['id']}/baseline/approve",
        headers=admin_headers,
        json={"tool_names": None, "notes": "Pytest baseline approval"},
    )
    assert approved.status_code == 200, approved.text

    enabled = await http_client.patch(
        f"/api/servers/{server['id']}",
        headers=admin_headers,
        json={"enabled": True},
    )
    assert enabled.status_code == 200, enabled.text
    return {
        "server": enabled.json(),
        "discovery": discovery_body,
        "slug": server["slug"],
        "id": server["id"],
    }


@pytest_asyncio.fixture
async def temporary_client(http_client, admin_headers):
    created_ids: list[str] = []

    async def _create(role: str) -> tuple[str, str]:
        response = await http_client.post(
            "/api/clients",
            headers=admin_headers,
            json={
                "name": f"Pytest {role} {uuid.uuid4().hex[:8]}",
                "description": "Pytest-only credential",
                "role": role,
            },
        )
        assert response.status_code == 201, response.text
        body = response.json()
        created_ids.append(body["client"]["id"])
        return body["client"]["id"], body["api_key"]

    yield _create

    for client_id in created_ids:
        await http_client.patch(
            f"/api/clients/{client_id}",
            headers=admin_headers,
            json={"is_active": False},
        )


@pytest_asyncio.fixture
async def demo_identity(gateway_server):
    async with SessionLocal() as session:
        client = (
            await session.execute(select(Client).where(Client.client_id == "local-demo-client"))
        ).scalar_one()
        server = await session.get(McpServer, uuid.UUID(gateway_server["id"]))
        assert server is not None
        tool = (
            await session.execute(
                select(McpTool).where(McpTool.server_id == server.id, McpTool.name == "export_customer_data")
            )
        ).scalar_one()
        return {"client": client, "server": server, "tool": tool}
