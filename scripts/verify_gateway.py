"""End-to-end verification of the authenticated MCPGuard gateway.

This script talks to the real gateway over MCP Streamable HTTP using the official
MCP Python SDK, and to the management API over HTTP. It verifies:

* MCP initialize + tools/list through the gateway
* an allowed tool call is forwarded to the real stdio upstream
* an RBAC-denied call is blocked before forwarding
* a sensitive call requires human approval and the approval is single-use
* PII in a tool response is redacted before being returned/logged
* read-only viewer tools are allowed while mutating viewer tools are blocked
* an MCP session cannot be reused with another client credential

Run from the repository root with the backend listening on 127.0.0.1:8000:

    .venv\\Scripts\\python.exe scripts\\verify_gateway.py

Admin credentials and the demo key are read from .env. The registered research
lab server must already be trusted and enabled (see docs/VERIFICATION.md).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
import uuid
from pathlib import Path

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SERVER_SLUG = "mcpguard-research-lab"
APPROVAL_RE = re.compile(r"Approval request:\s*([0-9a-f-]{36})", re.IGNORECASE)


def load_env() -> dict[str, str]:
    values: dict[str, str] = {}
    for candidate in (PROJECT_ROOT / ".env", PROJECT_ROOT / "backend" / ".env"):
        if not candidate.exists():
            continue
        for line in candidate.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key, value = stripped.split("=", 1)
            values.setdefault(key.strip(), value.strip())
    return values


class Checks:
    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0

    def check(self, label: str, condition: bool, detail: str = "") -> None:
        if condition:
            self.passed += 1
            print(f"PASS  {label}")
        else:
            self.failed += 1
            print(f"FAIL  {label}{(' :: ' + detail) if detail else ''}")


def result_text(result: object) -> str:
    content = getattr(result, "content", None) or []
    chunks: list[str] = []
    for item in content:
        text = getattr(item, "text", None)
        if isinstance(text, str):
            chunks.append(text)
    return "\n".join(chunks)


async def login(client: httpx.AsyncClient, email: str, password: str) -> str:
    response = await client.post("/api/auth/login", json={"email": email, "password": password})
    response.raise_for_status()
    return response.json()["access_token"]


async def create_client(
    client: httpx.AsyncClient, headers: dict[str, str], name: str, role: str
) -> tuple[str, str, str]:
    response = await client.post(
        "/api/clients",
        headers=headers,
        json={"name": name, "description": "Temporary verification client", "role": role},
    )
    response.raise_for_status()
    body = response.json()
    return body["client"]["id"], body["api_key"], body["client"]["client_id"]


async def mcp_session(base_url: str, key: str):
    return streamablehttp_client(
        f"{base_url}/mcp/gateway",
        headers={"Authorization": f"Bearer {key}"},
        timeout=30,
    )


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    args = parser.parse_args()
    env = load_env()
    admin_email = env.get("ADMIN_EMAIL", "")
    admin_password = env.get("ADMIN_PASSWORD", "")
    demo_key = env.get("DEMO_CLIENT_KEY", "")
    if not (admin_email and admin_password and demo_key):
        print("Missing ADMIN_EMAIL, ADMIN_PASSWORD or DEMO_CLIENT_KEY in .env", file=sys.stderr)
        return 2

    checks = Checks()
    async with httpx.AsyncClient(base_url=args.base_url, timeout=60.0) as http:
        token = await login(http, admin_email, admin_password)
        admin_headers = {"Authorization": f"Bearer {token}"}

        servers = (await http.get("/api/servers", headers=admin_headers, params={"q": SERVER_SLUG})).json()
        matches = [item for item in servers["items"] if item["slug"] == SERVER_SLUG]
        if not matches:
            print(f"Server '{SERVER_SLUG}' is not registered. Follow docs/VERIFICATION.md.", file=sys.stderr)
            return 2
        server = matches[0]
        checks.check("research lab is trusted and enabled", server["enabled"] and server["trust_status"] == "trusted")

        analyst_id, analyst_key, _ = await create_client(
            http, admin_headers, f"Verify Analyst {uuid.uuid4().hex[:8]}", "security_analyst"
        )
        viewer_id, viewer_key, _ = await create_client(
            http, admin_headers, f"Verify Viewer {uuid.uuid4().hex[:8]}", "viewer"
        )

        # ---------------------------------------------------------------- MCP init
        async with await mcp_session(args.base_url, demo_key) as (read, write, get_session_id):
            async with ClientSession(read, write) as session:
                init = await session.initialize()
                checks.check("MCP initialize negotiated", bool(init.protocolVersion), init.protocolVersion)

                listed = await session.list_tools()
                names = {tool.name for tool in listed.tools}
                qualified = f"{SERVER_SLUG}__get_weather"
                checks.check("tools/list returns namespaced upstream tools", qualified in names, str(sorted(names)))
                gateway_session_id = get_session_id()
                checks.check("gateway issues an MCP session id", bool(gateway_session_id))

                weather = await session.call_tool(qualified, {"city": "Pune"})
                weather_text = result_text(weather)
                checks.check(
                    "allowed real stdio tool call returns upstream data",
                    not weather.isError and "Light rain" in weather_text,
                    weather_text[:200],
                )

                blocked = await session.call_tool(
                    f"{SERVER_SLUG}__get_customer_profile", {"customer_id": "CUST-0021"}
                )
                blocked_text = result_text(blocked)
                checks.check(
                    "RBAC policy blocks before forwarding",
                    blocked.isError and "blocked" in blocked_text.lower(),
                    blocked_text[:300],
                )

                approval_call = await session.call_tool(
                    f"{SERVER_SLUG}__export_customer_data", {"format": "json", "dataset": "summary"}
                )
                approval_text = result_text(approval_call)
                match = APPROVAL_RE.search(approval_text)
                checks.check(
                    "sensitive tool requires approval and returns an approval id",
                    approval_call.isError and match is not None,
                    approval_text[:300],
                )

                if match:
                    approval_id = match.group(1)
                    decided = await http.post(
                        f"/api/approvals/{approval_id}/decision",
                        headers=admin_headers,
                        json={"decision": "approve", "note": "Verified by scripts/verify_gateway.py"},
                    )
                    checks.check("approval decision accepted", decided.status_code == 200, decided.text[:300])

                    allowed = await session.call_tool(
                        f"{SERVER_SLUG}__export_customer_data", {"format": "json", "dataset": "summary"}
                    )
                    allowed_text = result_text(allowed)
                    checks.check(
                        "approved exact-argument retry executes",
                        not allowed.isError and "record_count" in allowed_text,
                        allowed_text[:300],
                    )

                    replay = await session.call_tool(
                        f"{SERVER_SLUG}__export_customer_data", {"format": "json", "dataset": "summary"}
                    )
                    replay_text = result_text(replay)
                    checks.check(
                        "consumed approval does not execute again",
                        replay.isError and "record_count" not in replay_text,
                        replay_text[:300],
                    )
                    old_approval = await http.get(
                        f"/api/approvals/{approval_id}", headers=admin_headers
                    )
                    consumed_body = old_approval.json() if old_approval.status_code == 200 else {}
                    checks.check(
                        "approval is marked consumed after execution",
                        old_approval.status_code == 200
                        and consumed_body.get("consumed_at") is not None,
                        old_approval.text[:300],
                    )
                    second_decision = await http.post(
                        f"/api/approvals/{approval_id}/decision",
                        headers=admin_headers,
                        json={"decision": "approve", "note": "replay attempt"},
                    )
                    checks.check(
                        "consumed approval cannot be approved or replayed",
                        second_decision.status_code == 409,
                        f"status={second_decision.status_code} body={second_decision.text[:200]}",
                    )

                injection = await session.call_tool(
                    f"{SERVER_SLUG}__untrusted_content_lookup", {"topic": "release-notes"}
                )
                injection_text = result_text(injection)
                checks.check(
                    "response prompt-injection is blocked",
                    injection.isError and "blocked unsafe tool output" in injection_text.lower(),
                    injection_text[:300],
                )

        # ---------------------------------------------------------- session binding
        if gateway_session_id:
            async with httpx.AsyncClient(base_url=args.base_url, timeout=30.0) as raw:
                replay = await raw.post(
                    "/mcp/gateway",
                    headers={
                        "Authorization": f"Bearer {analyst_key}",
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                        "mcp-session-id": gateway_session_id,
                    },
                    json={"jsonrpc": "2.0", "id": 9001, "method": "tools/list", "params": {}},
                )
                checks.check(
                    "MCP session cannot be reused with another credential",
                    replay.status_code == 403,
                    f"status={replay.status_code} body={replay.text[:200]}",
                )

        # ------------------------------------------------------------ analyst role
        async with await mcp_session(args.base_url, analyst_key) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                profile = await session.call_tool(
                    f"{SERVER_SLUG}__get_customer_profile", {"customer_id": "CUST-0021"}
                )
                profile_text = result_text(profile)
                checks.check(
                    "analyst may call customer profile",
                    not profile.isError,
                    profile_text[:300],
                )
                checks.check(
                    "PII is redacted in the returned content",
                    "synthetic.person@example.test" not in profile_text
                    and ("[REDACTED" in profile_text or "redacted" in profile_text.lower()),
                    profile_text[:400],
                )

        # ------------------------------------------------------------- viewer role
        async with await mcp_session(args.base_url, viewer_key) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                viewer_search = await session.call_tool(
                    f"{SERVER_SLUG}__secure_search", {"query": "authentication", "limit": 2}
                )
                checks.check(
                    "viewer may use read-only tools",
                    not viewer_search.isError,
                    result_text(viewer_search)[:300],
                )
                viewer_write = await session.call_tool(
                    f"{SERVER_SLUG}__save_note", {"title": "verify", "body": "should be blocked"}
                )
                viewer_text = result_text(viewer_write)
                checks.check(
                    "viewer may not use mutating tools",
                    viewer_write.isError and "mutating" in viewer_text.lower(),
                    viewer_text[:300],
                )

        # Missing bearer token must be rejected at the transport.
        async with httpx.AsyncClient(base_url=args.base_url, timeout=30.0) as raw:
            unauthenticated = await raw.post(
                "/mcp/gateway",
                headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            checks.check(
                "gateway rejects unauthenticated MCP requests",
                unauthenticated.status_code == 401,
                f"status={unauthenticated.status_code}",
            )

        # Clean up temporary credentials (audit history is retained).
        for client_id in (analyst_id, viewer_id):
            response = await http.patch(
                f"/api/clients/{client_id}", headers=admin_headers, json={"is_active": False}
            )
            checks.check(f"temporary client {client_id[:8]} deactivated", response.status_code == 200)

    print(json.dumps({"passed": checks.passed, "failed": checks.failed}, indent=2))
    return 0 if checks.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
