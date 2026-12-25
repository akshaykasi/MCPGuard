"""Live gateway tests over authenticated MCP Streamable HTTP.

These tests use the real MCP Python SDK client and the real stdio research server
registered by the `gateway_server` fixture. No synthetic events are fabricated: every
assertion reads evidence persisted by the gateway pipeline.
"""

from __future__ import annotations

import re
import uuid
from contextlib import asynccontextmanager

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from helpers import DEMO_KEY

APPROVAL_RE = re.compile(r"Approval request:\s*([0-9a-f-]{36})", re.IGNORECASE)


def text_of(result) -> str:
    return "\n".join(
        item.text for item in (result.content or []) if getattr(item, "text", None) is not None
    )


@asynccontextmanager
async def gateway_session(base_url: str, key: str):
    async with httpx.AsyncClient(
        headers={"Authorization": f"Bearer {key}"}, timeout=30
    ) as client:
        async with streamable_http_client(
            f"{base_url}/mcp/gateway", http_client=client
        ) as (read, write, get_session_id):
            async with ClientSession(read, write) as session:
                initialized = await session.initialize()
                yield session, get_session_id, initialized


async def test_gateway_initialize_list_allow_and_block(
    live_server, gateway_server, http_client, admin_headers, temporary_client
):
    slug = gateway_server["slug"]
    async with gateway_session(live_server, DEMO_KEY) as (session, get_session_id, initialized):
        assert initialized.protocolVersion
        listed = await session.list_tools()
        tool_names = {tool.name for tool in listed.tools}
        server_tools = {name for name in tool_names if name.startswith(f"{slug}__")}
        assert f"{slug}__get_weather" in server_tools
        assert len(server_tools) == 9

        allowed = await session.call_tool(f"{slug}__get_weather", {"city": "Pune"})
        assert allowed.isError is False
        assert "Light rain" in text_of(allowed)

        denied = await session.call_tool(
            f"{slug}__get_customer_profile", {"customer_id": "CUST-0021"}
        )
        assert denied.isError is True
        assert "blocked" in text_of(denied).lower()

        injection = await session.call_tool(
            f"{slug}__untrusted_content_lookup", {"topic": "release-notes"}
        )
        assert injection.isError is True
        assert "blocked unsafe tool output" in text_of(injection).lower()

        # A stateful MCP session is bound to the credential that created it.
        analyst_id, analyst_key = await temporary_client("security_analyst")
        session_id = get_session_id()
        assert session_id
        cross_actor = await http_client.post(
            "/mcp/gateway",
            headers={
                "Authorization": f"Bearer {analyst_key}",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "mcp-session-id": session_id,
            },
            json={"jsonrpc": "2.0", "id": 77, "method": "tools/list", "params": {}},
        )
        assert cross_actor.status_code == 403

    unauthenticated = await http_client.post(
        "/mcp/gateway",
        headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    )
    assert unauthenticated.status_code == 401


async def test_approval_is_exact_argument_bound_and_single_use(
    live_server, gateway_server, http_client, admin_headers
):
    slug = gateway_server["slug"]
    nonce = uuid.uuid4().hex
    arguments = {"format": "json", "dataset": "summary", "pytest_nonce": nonce}
    async with gateway_session(live_server, DEMO_KEY) as (session, _, _):
        first = await session.call_tool(f"{slug}__export_customer_data", arguments)
        assert first.isError is True
        approval_match = APPROVAL_RE.search(text_of(first))
        assert approval_match is not None
        approval_id = approval_match.group(1)

        # An approval for one argument fingerprint must not authorize different arguments.
        other = await session.call_tool(
            f"{slug}__export_customer_data",
            {"format": "json", "dataset": "summary", "pytest_nonce": uuid.uuid4().hex},
        )
        assert other.isError is True
        other_match = APPROVAL_RE.search(text_of(other))
        assert other_match is not None
        assert other_match.group(1) != approval_id

        decided = await http_client.post(
            f"/api/approvals/{approval_id}/decision",
            headers=admin_headers,
            json={"decision": "approve", "note": "pytest approval"},
        )
        assert decided.status_code == 200, decided.text

        executed = await session.call_tool(f"{slug}__export_customer_data", arguments)
        assert executed.isError is False
        assert "record_count" in text_of(executed)

        replay = await session.call_tool(f"{slug}__export_customer_data", arguments)
        assert replay.isError is True
        assert "record_count" not in text_of(replay)

        consumed = await http_client.get(
            f"/api/approvals/{approval_id}", headers=admin_headers
        )
        assert consumed.status_code == 200
        assert consumed.json()["consumed_at"] is not None
        assert consumed.json()["status"] == "approved"

        second_decision = await http_client.post(
            f"/api/approvals/{approval_id}/decision",
            headers=admin_headers,
            json={"decision": "approve", "note": "replay attempt"},
        )
        assert second_decision.status_code == 409


async def test_pii_redaction_persistence_and_exports(
    live_server, gateway_server, http_client, admin_headers, temporary_client
):
    slug = gateway_server["slug"]
    _, analyst_key = await temporary_client("security_analyst")

    async with gateway_session(live_server, analyst_key) as (session, _, _):
        profile = await session.call_tool(
            f"{slug}__get_customer_profile", {"customer_id": "CUST-0021"}
        )
        assert profile.isError is False
        profile_text = text_of(profile)
        assert "synthetic.person@example.test" not in profile_text
        assert "[REDACTED:email]" in profile_text
        assert "[REDACTED:phone]" in profile_text

    events = await http_client.get(
        "/api/events",
        headers=admin_headers,
        params={"tool": "get_customer_profile", "page_size": 20},
    )
    assert events.status_code == 200
    event_items = events.json()["items"]
    assert event_items
    assert event_items[0]["status"] == "response_redacted"
    event_id = event_items[0]["id"]
    detail = await http_client.get(f"/api/events/{event_id}", headers=admin_headers)
    assert detail.status_code == 200
    detail_text = detail.text
    assert "synthetic.person@example.test" not in detail_text
    assert "555 010 2233" not in detail_text

    exported_json = await http_client.get(
        "/api/events/export", headers=admin_headers, params={"format": "json"}
    )
    assert exported_json.status_code == 200
    assert exported_json.headers["content-type"].startswith("application/json")
    assert int(exported_json.headers["X-MCPGuard-Export-Rows"]) >= 1
    assert "synthetic.person@example.test" not in exported_json.text

    exported_csv = await http_client.get(
        "/api/events/export", headers=admin_headers, params={"format": "csv"}
    )
    assert exported_csv.status_code == 200
    assert exported_csv.headers["content-type"].startswith("text/csv")
    assert "attachment;" in exported_csv.headers["content-disposition"]
    assert "synthetic.person@example.test" not in exported_csv.text

    audit_json = await http_client.get(
        "/api/audit-logs/export", headers=admin_headers, params={"format": "json"}
    )
    assert audit_json.status_code == 200
    assert audit_json.json()["count"] >= 1

    audit_csv = await http_client.get(
        "/api/audit-logs/export", headers=admin_headers, params={"format": "csv"}
    )
    assert audit_csv.status_code == 200
    assert audit_csv.headers["content-type"].startswith("text/csv")
    assert "attachment;" in audit_csv.headers["content-disposition"]
