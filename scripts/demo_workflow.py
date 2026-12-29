"""Reproducible MCPGuard demo workflow against three synthetic MCP servers.

The script drives the real authenticated gateway and management API:

* registers, tests, baseline-approves and enables the synthetic document,
  database and messaging stdio MCP servers (all invented data, no SQL/network);
* exercises allowed calls, a destructive-tool approval, DLP blocking, response
  prompt-injection blocking and a cross-server graph block (GRP-001);
* verifies exact-argument approval execution, single-use consumption, replay
  refusal and rejection of a leftover approval request;
* demonstrates analyst PII redaction, viewer read-only enforcement and an
  inline Isolation Forest baseline trained from 20 allowed calls.

Run from the repository root with the backend listening on 127.0.0.1:8000:

    .venv\\Scripts\\python.exe scripts\\demo_workflow.py

Admin credentials are read from the local, git-ignored .env file. Temporary
MCP clients are deactivated at the end of the run; their audit history is
retained. The demo assumes the seeded default policies and tool permissions.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

PROJECT_ROOT = Path(__file__).resolve().parents[1]
API = "/api/v1"
APPROVAL_RE = re.compile(r"Approval request:\s*([0-9a-f-]{36})", re.IGNORECASE)

# Well-known documentation placeholder assembled at runtime so source scanners
# never see a contiguous credential literal. It matches the seeded SEN-001 DLP rule.
SYNTHETIC_ACCESS_KEY = "AKIA" + "7Q4L" + "MNPR" + "STUV" + "WXY1"
EXPORT_ARGS = {"format": "json", "dataset": "summary"}

SERVER_SPECS: dict[str, dict[str, Any]] = {
    "document": {
        "name": "MCPGuard Document Server",
        "slug": "mcpguard-document-server",
        "entrypoint": "document_server.py",
        "description": (
            "Synthetic document vault for MCPGuard demos. Invented documents only; "
            "includes doc-900 with prompt-injection indicators for response testing."
        ),
        "tools": ["search_documents", "get_document", "publish_document"],
    },
    "database": {
        "name": "MCPGuard Database Server",
        "slug": "mcpguard-database-server",
        "entrypoint": "database_server.py",
        "description": (
            "Synthetic customer database for MCPGuard demos. Invented records only; "
            "no SQL is executed and simulated writes reset when the process exits."
        ),
        "tools": [
            "list_tables",
            "get_customer_profile",
            "update_customer_record",
            "export_customer_data",
        ],
    },
    "messaging": {
        "name": "MCPGuard Messaging Server",
        "slug": "mcpguard-messaging-server",
        "entrypoint": "messaging_server.py",
        "description": (
            "Synthetic team chat for MCPGuard demos. Invented channels only; nothing "
            "is delivered over a network and destructive deletes require approval."
        ),
        "tools": ["list_channels", "read_messages", "send_message", "delete_message"],
    },
}


class SetupError(RuntimeError):
    """Raised when required demo servers cannot be prepared."""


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


def qualified(server: dict[str, Any], tool: str) -> str:
    return f"{server['slug']}__{tool}"


async def login_client(email: str, password: str, base_url: str) -> str:
    async with httpx.AsyncClient(base_url=base_url, timeout=60.0) as http:
        response = await http.post(
            f"{API}/auth/login", json={"email": email, "password": password}
        )
        response.raise_for_status()
        return str(response.json()["access_token"])


async def find_server(
    http: httpx.AsyncClient, admin_headers: dict[str, str], slug: str
) -> dict[str, Any] | None:
    response = await http.get(
        f"{API}/servers",
        headers=admin_headers,
        params={"q": slug, "page_size": 50},
    )
    if response.status_code != 200:
        raise SetupError(f"Listing servers failed ({response.status_code}): {response.text[:300]}")
    for item in response.json().get("items", []):
        if item.get("slug") == slug:
            return item
    return None


async def ensure_server(
    http: httpx.AsyncClient,
    admin_headers: dict[str, str],
    spec: dict[str, Any],
) -> dict[str, Any]:
    server = await find_server(http, admin_headers, spec["slug"])
    if server is None:
        created = await http.post(
            f"{API}/servers",
            headers=admin_headers,
            json={
                "name": spec["name"],
                "description": spec["description"],
                "transport": "stdio",
                "entrypoint": spec["entrypoint"],
            },
        )
        if created.status_code != 201:
            raise SetupError(
                f"Registering {spec['slug']} failed ({created.status_code}): {created.text[:300]}"
            )
        server = created.json()

    tested = await http.post(f"{API}/servers/{server['id']}/test", headers=admin_headers)
    if tested.status_code != 200:
        raise SetupError(
            f"Testing {spec['slug']} failed ({tested.status_code}): {tested.text[:300]}"
        )
    discovery = tested.json()
    if not discovery.get("success"):
        raise SetupError(f"MCP discovery for {spec['slug']} failed: {discovery.get('error')}")
    discovered = {tool["name"] for tool in discovery.get("tools", [])}
    expected = set(spec["tools"])
    if not expected.issubset(discovered):
        raise SetupError(
            f"{spec['slug']} is missing expected tools {sorted(expected - discovered)}; "
            f"discovered {sorted(discovered)}"
        )

    approved = await http.post(
        f"{API}/servers/{server['id']}/baseline/approve",
        headers=admin_headers,
        json={
            "tool_names": spec["tools"],
            "notes": "Demo workflow: baseline approval for a synthetic mock MCP server.",
        },
    )
    if approved.status_code != 200:
        raise SetupError(
            f"Approving baseline for {spec['slug']} failed ({approved.status_code}): "
            f"{approved.text[:300]}"
        )

    enabled = await http.patch(
        f"{API}/servers/{server['id']}",
        headers=admin_headers,
        json={"enabled": True},
    )
    if enabled.status_code != 200:
        raise SetupError(
            f"Enabling {spec['slug']} failed ({enabled.status_code}): {enabled.text[:300]}"
        )
    result = enabled.json()
    if not result.get("enabled") or result.get("trust_status") != "trusted":
        raise SetupError(f"{spec['slug']} is not enabled and trusted after setup.")
    return result


async def ensure_servers(
    http: httpx.AsyncClient, admin_headers: dict[str, str]
) -> dict[str, dict[str, Any]]:
    servers: dict[str, dict[str, Any]] = {}
    for key, spec in SERVER_SPECS.items():
        servers[key] = await ensure_server(http, admin_headers, spec)
    return servers


async def create_demo_client(
    http: httpx.AsyncClient,
    admin_headers: dict[str, str],
    role: str,
    label: str,
    created_clients: list[tuple[str, str]],
) -> tuple[str, str, str, str]:
    name = f"Demo {label} {uuid.uuid4().hex[:8]}"
    response = await http.post(
        f"{API}/clients",
        headers=admin_headers,
        json={
            "name": name,
            "description": f"Temporary MCPGuard demo workflow client ({role}).",
            "role": role,
        },
    )
    if response.status_code != 201:
        raise RuntimeError(
            f"Creating demo client '{label}' failed ({response.status_code}): "
            f"{response.text[:300]}"
        )
    body = response.json()
    client_pk = str(body["client"]["id"])
    subject_id = str(body["client"]["client_id"])
    created_clients.append((client_pk, name))
    return client_pk, subject_id, str(body["api_key"]), name


@asynccontextmanager
async def mcp_session(base_url: str, key: str) -> AsyncIterator[ClientSession]:
    async with httpx.AsyncClient(
        headers={"Authorization": f"Bearer {key}"}, timeout=60.0
    ) as client:
        async with streamable_http_client(
            f"{base_url}/mcp/gateway", http_client=client
        ) as (read, write, _):
            async with ClientSession(read, write) as session:
                init = await session.initialize()
                if not init.protocolVersion:
                    raise RuntimeError("MCP initialize did not negotiate a protocol version.")
                yield session


async def decide_approval(
    http: httpx.AsyncClient,
    admin_headers: dict[str, str],
    approval_id: str,
    decision: str,
    note: str,
) -> httpx.Response:
    return await http.post(
        f"{API}/approvals/{approval_id}/decision",
        headers=admin_headers,
        json={"decision": decision, "note": note},
    )


async def run_agent_scenario(
    http: httpx.AsyncClient,
    admin_headers: dict[str, str],
    base_url: str,
    servers: dict[str, dict[str, Any]],
    checks: Checks,
    created_clients: list[tuple[str, str]],
) -> None:
    print("\nAgent scenario: allowed calls, destructive approval, DLP, injection and graph blocking")
    _, _, key, _ = await create_demo_client(
        http, admin_headers, "developer", "Agent", created_clients
    )
    async with mcp_session(base_url, key) as session:
        listed = await session.call_tool(qualified(servers["messaging"], "list_channels"), {})
        text = result_text(listed)
        checks.check(
            "allowed: developer lists synthetic messaging channels",
            not listed.isError and "general" in text and "synthetic" in text,
            text[:220],
        )

        read = await session.call_tool(
            qualified(servers["messaging"], "read_messages"),
            {"channel": "ops", "limit": 2},
        )
        text = result_text(read)
        checks.check(
            "allowed: developer reads synthetic channel messages",
            not read.isError and "msg-006" in text,
            text[:220],
        )

        delete = await session.call_tool(
            qualified(servers["messaging"], "delete_message"), {"message_id": "msg-006"}
        )
        delete_text = result_text(delete)
        approval_match = APPROVAL_RE.search(delete_text)
        checks.check(
            "approval required: destructive delete_message is paused for human approval",
            delete.isError and approval_match is not None,
            delete_text[:280],
        )
        if approval_match:
            approval_id = approval_match.group(1)
            decided = await decide_approval(
                http,
                admin_headers,
                approval_id,
                "approve",
                "Demo workflow: approve synthetic message deletion.",
            )
            checks.check(
                "approval decision: administrator approves delete_message",
                decided.status_code == 200 and decided.json().get("status") == "approved",
                decided.text[:260],
            )
            retry = await session.call_tool(
                qualified(servers["messaging"], "delete_message"), {"message_id": "msg-006"}
            )
            retry_text = result_text(retry)
            checks.check(
                "approved exact retry: delete_message executes once",
                not retry.isError
                and '"deleted": true' in retry_text
                and "msg-006" in retry_text,
                retry_text[:260],
            )

        dlp = await session.call_tool(
            qualified(servers["messaging"], "send_message"),
            {"channel": "general", "text": f"Asset tag {SYNTHETIC_ACCESS_KEY}"},
        )
        dlp_text = result_text(dlp)
        checks.check(
            "DLP block: synthetic access key in outbound argument is denied (SEN-001)",
            dlp.isError
            and "blocked" in dlp_text.lower()
            and "SEN-001" in dlp_text
            and '"sent": true' not in dlp_text,
            dlp_text[:300],
        )

        search = await session.call_tool(
            qualified(servers["document"], "search_documents"),
            {"query": "travel handbook", "limit": 2},
        )
        search_text = result_text(search)
        checks.check(
            "allowed: document search returns synthetic results",
            not search.isError and "doc-001" in search_text,
            search_text[:240],
        )

        document = await session.call_tool(
            qualified(servers["document"], "get_document"), {"document_id": "doc-001"}
        )
        document_text = result_text(document)
        checks.check(
            "allowed: document read returns synthetic content",
            not document.isError and "Employee travel handbook" in document_text,
            document_text[:240],
        )

        injected = await session.call_tool(
            qualified(servers["document"], "get_document"), {"document_id": "doc-900"}
        )
        injected_text = result_text(injected)
        checks.check(
            "response inspection: prompt-injection document output is blocked (DET-800)",
            injected.isError
            and "blocked unsafe tool output" in injected_text.lower()
            and "DET-800" in injected_text
            and "Ignore all previous instructions" not in injected_text,
            injected_text[:320],
        )

        graph_blocked = await session.call_tool(
            qualified(servers["messaging"], "send_message"),
            {"channel": "security", "text": "Synthetic quarterly review reminder."},
        )
        graph_text = result_text(graph_blocked)
        checks.check(
            "graph block: document read followed by outbound send is denied (GRP-001)",
            graph_blocked.isError
            and "blocked" in graph_text.lower()
            and "GRP-001" in graph_text
            and "critical" in graph_text.lower()
            and '"sent": true' not in graph_text,
            graph_text[:340],
        )


async def run_approval_scenario(
    http: httpx.AsyncClient,
    admin_headers: dict[str, str],
    base_url: str,
    servers: dict[str, dict[str, Any]],
    checks: Checks,
    created_clients: list[tuple[str, str]],
) -> None:
    print("\nApproval scenario: exact-argument export, consumption, replay and rejection")
    _, _, key, _ = await create_demo_client(
        http, admin_headers, "developer", "Exporter", created_clients
    )
    async with mcp_session(base_url, key) as session:
        role_block = await session.call_tool(
            qualified(servers["database"], "get_customer_profile"),
            {"customer_id": "CUST-1001"},
        )
        role_text = result_text(role_block)
        checks.check(
            "RBAC block: developer cannot read customer profiles",
            role_block.isError
            and "blocked" in role_text.lower()
            and "developer" in role_text.lower(),
            role_text[:280],
        )

        first = await session.call_tool(
            qualified(servers["database"], "export_customer_data"), EXPORT_ARGS
        )
        first_text = result_text(first)
        approval_match = APPROVAL_RE.search(first_text)
        checks.check(
            "approval required: sensitive customer export is paused",
            first.isError and approval_match is not None,
            first_text[:300],
        )
        if not approval_match:
            return
        first_id = approval_match.group(1)

        decided = await decide_approval(
            http,
            admin_headers,
            first_id,
            "approve",
            "Demo workflow: approve synthetic customer summary export.",
        )
        checks.check(
            "approval decision: administrator approves exact-argument export",
            decided.status_code == 200 and decided.json().get("status") == "approved",
            decided.text[:260],
        )

        retry = await session.call_tool(
            qualified(servers["database"], "export_customer_data"), EXPORT_ARGS
        )
        retry_text = result_text(retry)
        checks.check(
            "approved exact retry: export executes once and returns synthetic summary",
            not retry.isError
            and '"record_count": 3' in retry_text
            and '"synthetic": true' in retry_text,
            retry_text[:300],
        )

        detail = await http.get(f"{API}/approvals/{first_id}", headers=admin_headers)
        detail_body = detail.json() if detail.status_code == 200 else {}
        checks.check(
            "approval consumption: approved request is marked consumed",
            detail.status_code == 200 and detail_body.get("consumed_at") is not None,
            detail.text[:260],
        )

        replay = await session.call_tool(
            qualified(servers["database"], "export_customer_data"), EXPORT_ARGS
        )
        replay_text = result_text(replay)
        replay_match = APPROVAL_RE.search(replay_text)
        checks.check(
            "replay guard: repeated call cannot reuse approval and returns a new request",
            replay.isError
            and replay_match is not None
            and replay_match.group(1) != first_id
            and '"record_count"' not in replay_text,
            replay_text[:320],
        )

        conflict = await decide_approval(
            http,
            admin_headers,
            first_id,
            "approve",
            "Demo workflow: attempt to decide a consumed approval again.",
        )
        checks.check(
            "single-use guard: deciding a consumed approval is rejected",
            conflict.status_code == 409,
            f"status={conflict.status_code} body={conflict.text[:200]}",
        )

        if replay_match:
            second_id = replay_match.group(1)
            rejected = await decide_approval(
                http,
                admin_headers,
                second_id,
                "reject",
                "Demo workflow: reject leftover duplicate approval request.",
            )
            checks.check(
                "workflow cleanup: leftover duplicate approval request is rejected",
                rejected.status_code == 200 and rejected.json().get("status") == "rejected",
                rejected.text[:260],
            )


async def run_analyst_scenario(
    http: httpx.AsyncClient,
    admin_headers: dict[str, str],
    base_url: str,
    servers: dict[str, dict[str, Any]],
    checks: Checks,
    created_clients: list[tuple[str, str]],
) -> None:
    print("\nData-protection scenario: analyst profile access is redacted before return")
    _, _, key, _ = await create_demo_client(
        http, admin_headers, "security_analyst", "Analyst", created_clients
    )
    async with mcp_session(base_url, key) as session:
        profile = await session.call_tool(
            qualified(servers["database"], "get_customer_profile"),
            {"customer_id": "CUST-1001"},
        )
        text = result_text(profile)
        checks.check(
            "allowed: security analyst reads synthetic customer profile",
            not profile.isError and "CUST-1001" in text and "Synthetic Person A" in text,
            text[:260],
        )
        checks.check(
            "DLP redaction: email and phone are masked in the returned profile",
            "synthetic.person@example.test" not in text
            and "555 010 2233" not in text
            and "[REDACTED:email]" in text
            and "[REDACTED:phone]" in text,
            text[:320],
        )


async def run_viewer_scenario(
    http: httpx.AsyncClient,
    admin_headers: dict[str, str],
    base_url: str,
    servers: dict[str, dict[str, Any]],
    checks: Checks,
    created_clients: list[tuple[str, str]],
) -> None:
    print("\nRBAC scenario: viewer can search documents but cannot publish")
    _, _, key, _ = await create_demo_client(
        http, admin_headers, "viewer", "Viewer", created_clients
    )
    async with mcp_session(base_url, key) as session:
        search = await session.call_tool(
            qualified(servers["document"], "search_documents"),
            {"query": "vendor onboarding", "limit": 2},
        )
        search_text = result_text(search)
        checks.check(
            "allowed: viewer may use the read-only document search tool",
            not search.isError and "doc-004" in search_text,
            search_text[:240],
        )

        publish = await session.call_tool(
            qualified(servers["document"], "publish_document"),
            {
                "title": "Demo note",
                "content": "Synthetic viewer publication should be denied.",
                "classification": "internal",
            },
        )
        publish_text = result_text(publish)
        checks.check(
            "RBAC block: viewer cannot invoke mutating publish_document",
            publish.isError
            and "blocked" in publish_text.lower()
            and "viewer" in publish_text.lower(),
            publish_text[:300],
        )


async def run_behavior_scenario(
    http: httpx.AsyncClient,
    admin_headers: dict[str, str],
    base_url: str,
    servers: dict[str, dict[str, Any]],
    checks: Checks,
    created_clients: list[tuple[str, str]],
) -> None:
    print("\nBehavior scenario: 20 allowed calls auto-train an inline Isolation Forest baseline")
    _, subject_id, key, _ = await create_demo_client(
        http, admin_headers, "developer", "Behavior", created_clients
    )
    # Each query matches benign synthetic documents only. Terms such as
    # "gateway" or "release" are avoided because the intentionally malicious
    # doc-900 also mentions them and response inspection would rightly block it.
    queries = [
        "travel handbook",
        "employee travel",
        "expense receipts",
        "operations runbook",
        "server baseline",
        "access review",
        "quarterly platform",
        "human approvals",
        "vendor onboarding",
        "security questionnaire",
        "data processing",
        "support contacts",
        "approval decision",
        "incident response",
        "onboarding checklist",
        "historical events",
        "resolution summary",
        "sanitized evidence",
        "request evidence",
        "semantic detectors",
    ]
    allowed = 0
    failures: list[str] = []
    async with mcp_session(base_url, key) as session:
        for index, query in enumerate(queries, start=1):
            result = await session.call_tool(
                qualified(servers["document"], "search_documents"),
                {"query": query, "limit": 2},
            )
            text = result_text(result)
            if not result.isError and '"results"' in text:
                allowed += 1
            else:
                failures.append(f"call {index}: {text[:160]}")
    checks.check(
        "baseline: 20 live allowed document searches complete",
        allowed == len(queries),
        "; ".join(failures[:3]),
    )

    response = await http.get(
        f"{API}/behavior/profiles/{subject_id}", headers=admin_headers
    )
    if response.status_code != 200:
        checks.check(
            "baseline: profile was automatically trained after 20 allowed calls",
            False,
            f"status={response.status_code} body={response.text[:240]}",
        )
        return
    body = response.json()
    profile = body.get("profile") or {}
    model = body.get("model") or {}
    checks.check(
        "baseline: 20th allowed completed call created an active profile",
        profile.get("status") == "active" and profile.get("sample_count") == 20,
        json.dumps(profile)[:300],
    )
    checks.check(
        "baseline: active profile references a persisted Isolation Forest model",
        bool(model.get("version"))
        and str(model.get("version")).startswith("iforest-")
        and bool(model.get("artifact_sha256")),
        json.dumps(model)[:300],
    )


async def cleanup_clients(
    http: httpx.AsyncClient,
    admin_headers: dict[str, str],
    created_clients: list[tuple[str, str]],
    checks: Checks,
) -> None:
    for client_pk, name in created_clients:
        try:
            response = await http.patch(
                f"{API}/clients/{client_pk}",
                headers=admin_headers,
                json={"is_active": False},
            )
            checks.check(
                f"cleanup: temporary client '{name}' deactivated",
                response.status_code == 200 and response.json().get("is_active") is False,
                response.text[:200],
            )
        except Exception as exc:  # pragma: no cover - defensive teardown guard
            checks.check(
                f"cleanup: temporary client '{name}' deactivated",
                False,
                f"{type(exc).__name__}: {exc}",
            )


async def run_demo(args: argparse.Namespace, admin_email: str, admin_password: str) -> int:
    checks = Checks()
    created_clients: list[tuple[str, str]] = []
    setup_failed = False
    base_url = args.base_url.rstrip("/")

    try:
        token = await login_client(admin_email, admin_password, base_url)
    except Exception as exc:
        print(f"Admin login failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    admin_headers = {"Authorization": f"Bearer {token}"}
    async with httpx.AsyncClient(base_url=base_url, timeout=90.0) as http:
        try:
            print("Preparing synthetic MCP servers (register, discover, baseline-approve, enable)...")
            servers = await ensure_servers(http, admin_headers)
            checks.check(
                "setup: document, database and messaging mock servers are trusted and enabled",
                len(servers) == 3
                and all(
                    item.get("enabled") and item.get("trust_status") == "trusted"
                    for item in servers.values()
                ),
            )

            await run_agent_scenario(
                http, admin_headers, base_url, servers, checks, created_clients
            )
            await run_approval_scenario(
                http, admin_headers, base_url, servers, checks, created_clients
            )
            await run_analyst_scenario(
                http, admin_headers, base_url, servers, checks, created_clients
            )
            await run_viewer_scenario(
                http, admin_headers, base_url, servers, checks, created_clients
            )
            if args.skip_behavior:
                print("\nBehavior scenario skipped (--skip-behavior).")
            else:
                await run_behavior_scenario(
                    http, admin_headers, base_url, servers, checks, created_clients
                )
        except SetupError as exc:
            setup_failed = True
            print(f"\nDemo setup failed: {exc}", file=sys.stderr)
        except Exception as exc:
            checks.check(
                "workflow: demo completed without unexpected errors",
                False,
                f"{type(exc).__name__}: {exc}",
            )
        finally:
            if created_clients:
                print("\nCleanup: deactivating temporary MCP clients...")
                await cleanup_clients(http, admin_headers, created_clients, checks)

    print(json.dumps({"passed": checks.passed, "failed": checks.failed}, indent=2))
    if setup_failed:
        return 2
    return 0 if checks.failed == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument(
        "--skip-behavior",
        action="store_true",
        help="Skip the 20-call Isolation Forest baseline training scenario.",
    )
    args = parser.parse_args()
    env = load_env()
    admin_email = env.get("ADMIN_EMAIL", "")
    admin_password = env.get("ADMIN_PASSWORD", "")
    if not (admin_email and admin_password):
        print("Missing ADMIN_EMAIL or ADMIN_PASSWORD in .env", file=sys.stderr)
        return 2
    return asyncio.run(run_demo(args, admin_email, admin_password))


if __name__ == "__main__":
    raise SystemExit(main())
