"""Management API integration tests.

These tests exercise the administrative workflows that are not covered by the
gateway-specific suites: server registration and baseline governance, tool
permission updates, policy lifecycle and dry runs, validated settings, user and
client identity management, and evidence exports.

Every test uses a unique name and cleans up what it creates (or deactivates
credentials), so the shared test database does not accumulate state.
"""

from __future__ import annotations

import json
import uuid

from helpers import login


def _unique(prefix: str) -> str:
    return f"{prefix} {uuid.uuid4().hex[:10]}"


# --------------------------------------------------------------------------- servers


async def test_server_lifecycle_requires_discovery_baseline_and_explicit_enable(
    http_client, admin_headers
):
    created = await http_client.post(
        "/api/servers",
        headers=admin_headers,
        json={
            "name": _unique("Lifecycle Lab"),
            "description": "Management test server; deleted at the end of the test.",
            "transport": "stdio",
            "entrypoint": "research_lab_server.py",
        },
    )
    assert created.status_code == 201, created.text
    server = created.json()
    server_id = server["id"]
    assert server["enabled"] is False
    assert server["trust_status"] == "pending"
    assert server["tool_count"] == 0

    # Enabling a pending server is denied before discovery and trust.
    enable_before = await http_client.patch(
        f"/api/servers/{server_id}", headers=admin_headers, json={"enabled": True}
    )
    assert enable_before.status_code == 409, enable_before.text

    trust_before = await http_client.patch(
        f"/api/servers/{server_id}", headers=admin_headers, json={"trust_status": "trusted"}
    )
    assert trust_before.status_code == 409, trust_before.text

    discovery = await http_client.post(f"/api/servers/{server_id}/test", headers=admin_headers)
    assert discovery.status_code == 200, discovery.text
    discovered = discovery.json()
    assert discovered["success"] is True
    assert discovered["protocol_version"], discovered
    assert len(discovered["tools"]) >= 5
    assert all(tool["is_approved"] is False for tool in discovered["tools"])
    assert all(tool["enabled"] is False for tool in discovered["tools"])

    # Discovery alone still cannot enable the server.
    enable_without_baseline = await http_client.patch(
        f"/api/servers/{server_id}", headers=admin_headers, json={"enabled": True}
    )
    assert enable_without_baseline.status_code == 409, enable_without_baseline.text

    approved = await http_client.post(
        f"/api/servers/{server_id}/baseline/approve",
        headers=admin_headers,
        json={"tool_names": ["get_weather", "secure_search"], "notes": "Management test baseline"},
    )
    assert approved.status_code == 200, approved.text
    approval_body = approved.json()
    assert set(approval_body["approved_tools"]) == {"get_weather", "secure_search"}
    assert approval_body["server"]["trust_status"] == "trusted"
    assert approval_body["server"]["enabled"] is False

    detail = await http_client.get(f"/api/servers/{server_id}", headers=admin_headers)
    assert detail.status_code == 200
    assert detail.json()["server_info"]["protocolVersion"] == discovered["protocol_version"]
    tools_by_name = {tool["name"]: tool for tool in detail.json()["tools"]}
    for name in ("get_weather", "secure_search"):
        assert tools_by_name[name]["is_approved"] is True
        assert len(tools_by_name[name]["baseline"]["fingerprint"]) == 64
    unapproved = [tool for tool in detail.json()["tools"] if tool["name"] not in {"get_weather", "secure_search"}]
    assert all(tool["is_approved"] is False for tool in unapproved)

    enabled = await http_client.patch(
        f"/api/servers/{server_id}", headers=admin_headers, json={"enabled": True}
    )
    assert enabled.status_code == 200, enabled.text
    assert enabled.json()["enabled"] is True

    # Untrusting a server must disable its tools and the server itself.
    untrusted = await http_client.patch(
        f"/api/servers/{server_id}", headers=admin_headers, json={"trust_status": "untrusted"}
    )
    assert untrusted.status_code == 200, untrusted.text
    assert untrusted.json()["enabled"] is False
    after_untrust = await http_client.get(f"/api/servers/{server_id}", headers=admin_headers)
    assert all(tool["enabled"] is False for tool in after_untrust.json()["tools"])

    deleted = await http_client.delete(f"/api/servers/{server_id}", headers=admin_headers)
    assert deleted.status_code == 200, deleted.text
    missing = await http_client.get(f"/api/servers/{server_id}", headers=admin_headers)
    assert missing.status_code == 404

    audit = await http_client.get(
        "/api/audit-logs",
        headers=admin_headers,
        params={"resource_type": "mcp_server", "page_size": 100},
    )
    assert audit.status_code == 200
    actions = {item["action"] for item in audit.json()["items"] if item["resource_id"] == server_id}
    assert {
        "server.create",
        "server.connection.test",
        "server.baseline.approve",
        "server.update",
        "server.delete",
    }.issubset(actions)


# ----------------------------------------------------------------------------- tools


async def test_tool_permissions_are_validated_and_persisted(http_client, admin_headers, gateway_server):
    listing = await http_client.get(
        "/api/tools",
        headers=admin_headers,
        params={"server_id": gateway_server["id"], "q": "secure_search"},
    )
    assert listing.status_code == 200, listing.text
    tools = [tool for tool in listing.json()["items"] if tool["name"] == "secure_search"]
    assert len(tools) == 1, listing.text
    tool = tools[0]
    tool_id = tool["id"]

    update = await http_client.patch(
        f"/api/tools/{tool_id}",
        headers=admin_headers,
        json={
            "allowed_roles": ["administrator", "security_analyst"],
            "allowed_clients": ["local-demo-client"],
            "argument_restrictions": {
                "forbidden_patterns": [{"label": "management_marker", "regex": "MG_FORBIDDEN_MARKER"}],
                "deny_argument_names": ["password"],
                "maximum_string_length": 4000,
                "path_argument_names": ["path"],
                "allowed_path_prefixes": ["docs/"],
            },
            "rate_limit_per_minute": 25,
            "requires_approval": True,
            "sensitive_data_policy": "redact",
            "enabled": True,
        },
    )
    assert update.status_code == 200, update.text
    updated = update.json()
    assert updated["allowed_roles"] == ["administrator", "security_analyst"]
    assert updated["allowed_clients"] == ["local-demo-client"]
    assert updated["rate_limit_per_minute"] == 25
    assert updated["requires_approval"] is True
    assert updated["argument_restrictions"]["forbidden_patterns"][0]["label"] == "management_marker"

    detail = await http_client.get(f"/api/tools/{tool_id}", headers=admin_headers)
    assert detail.status_code == 200
    assert detail.json()["allowed_clients"] == ["local-demo-client"]

    # An explicit null clears the per-tool override instead of being treated as "unset".
    clear_rate = await http_client.patch(
        f"/api/tools/{tool_id}", headers=admin_headers, json={"rate_limit_per_minute": None}
    )
    assert clear_rate.status_code == 200, clear_rate.text
    assert clear_rate.json()["rate_limit_per_minute"] is None
    restore_rate = await http_client.patch(
        f"/api/tools/{tool_id}", headers=admin_headers, json={"rate_limit_per_minute": 25}
    )
    assert restore_rate.status_code == 200
    assert restore_rate.json()["rate_limit_per_minute"] == 25

    bad_regex = await http_client.patch(
        f"/api/tools/{tool_id}",
        headers=admin_headers,
        json={"argument_restrictions": {"forbidden_patterns": ["("]}},
    )
    assert bad_regex.status_code == 422, bad_regex.text

    unknown_client = await http_client.patch(
        f"/api/tools/{tool_id}",
        headers=admin_headers,
        json={"allowed_clients": ["does-not-exist"]},
    )
    assert unknown_client.status_code == 422, unknown_client.text

    empty = await http_client.patch(f"/api/tools/{tool_id}", headers=admin_headers, json={})
    assert empty.status_code == 400, empty.text

    # A managed tool remains toggleable while its parent server is trusted.
    disabled = await http_client.patch(
        f"/api/tools/{tool_id}", headers=admin_headers, json={"enabled": False}
    )
    assert disabled.status_code == 200
    assert disabled.json()["enabled"] is False
    reenabled = await http_client.patch(
        f"/api/tools/{tool_id}", headers=admin_headers, json={"enabled": True}
    )
    assert reenabled.status_code == 200
    assert reenabled.json()["enabled"] is True

    history = await http_client.get(f"/api/tools/{tool_id}/baseline-history", headers=admin_headers)
    assert history.status_code == 200
    assert history.json()["baselines"], history.text


# --------------------------------------------------------------------------- policies


async def test_policy_crud_versions_dry_run_and_cleanup(http_client, admin_headers, gateway_server):
    name = _unique("Management deny marker")
    created = await http_client.post(
        "/api/policies",
        headers=admin_headers,
        json={
            "name": name,
            "description": "Created by the management integration test.",
            "policy_type": "argument_restriction",
            "conditions": {
                "patterns": [{"label": "management_marker", "regex": "MG_POLICY_MARKER"}],
                "scope": "arguments",
            },
            "action": "block",
            "priority": 88,
            "enabled": True,
        },
    )
    assert created.status_code == 201, created.text
    policy = created.json()
    policy_id = policy["id"]
    assert policy["version"] == 1

    detail = await http_client.get(f"/api/policies/{policy_id}", headers=admin_headers)
    assert detail.status_code == 200
    assert [version["version"] for version in detail.json()["versions"]] == [1]

    qualified_tool = f"{gateway_server['slug']}__secure_search"
    blocked = await http_client.post(
        "/api/policies/evaluate",
        headers=admin_headers,
        json={
            "tool_name": qualified_tool,
            "arguments": {"query": "MG_POLICY_MARKER"},
            "role": "developer",
        },
    )
    assert blocked.status_code == 200, blocked.text
    blocked_body = blocked.json()
    assert blocked_body["persisted"] is False
    assert blocked_body["decision"] == "block"
    assert any(match["policy"] == name for match in blocked_body["policy_matches"])

    unaffected = await http_client.post(
        "/api/policies/evaluate",
        headers=admin_headers,
        json={"tool_name": qualified_tool, "arguments": {"query": "routine search"}, "role": "developer"},
    )
    assert unaffected.status_code == 200, unaffected.text
    assert unaffected.json()["decision"] == "allow", unaffected.text

    draft = await http_client.post(
        "/api/policies/evaluate",
        headers=admin_headers,
        json={
            "tool_name": qualified_tool,
            "arguments": {"query": "MG_DRAFT_MARKER"},
            "role": "developer",
            "draft_policy": {
                "name": "Draft marker",
                "description": "Draft-only policy used by the dry run.",
                "policy_type": "argument_restriction",
                "conditions": {"patterns": [{"label": "draft", "regex": "MG_DRAFT_MARKER"}]},
                "action": "block",
                "priority": 99,
                "enabled": True,
            },
        },
    )
    assert draft.status_code == 200, draft.text
    draft_body = draft.json()
    assert draft_body["draft_included"] is True
    assert draft_body["decision"] == "block"
    assert any(match["policy"] == "Draft marker (draft)" for match in draft_body["policy_matches"])

    updated = await http_client.put(
        f"/api/policies/{policy_id}",
        headers=admin_headers,
        json={"description": "Updated by the management integration test.", "priority": 89},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["version"] == 2
    assert updated.json()["priority"] == 89
    versions = await http_client.get(f"/api/policies/{policy_id}", headers=admin_headers)
    assert [version["version"] for version in versions.json()["versions"]] == [2, 1]

    invalid = await http_client.post(
        "/api/policies",
        headers=admin_headers,
        json={
            "name": _unique("Invalid regex"),
            "policy_type": "argument_restriction",
            "conditions": {"patterns": [{"label": "bad", "regex": "("}]},
            "action": "block",
        },
    )
    assert invalid.status_code == 422, invalid.text

    deleted = await http_client.delete(f"/api/policies/{policy_id}", headers=admin_headers)
    assert deleted.status_code == 200, deleted.text
    missing = await http_client.get(f"/api/policies/{policy_id}", headers=admin_headers)
    assert missing.status_code == 404


# --------------------------------------------------------------------------- settings


async def test_settings_are_strictly_validated_and_audited(http_client, admin_headers):
    current = await http_client.get("/api/settings", headers=admin_headers)
    assert current.status_code == 200, current.text
    settings_body = current.json()
    detection = next(item for item in settings_body["items"] if item["key"] == "detection")
    original = detection["value"]

    invalid = await http_client.put(
        "/api/settings/detection",
        headers=admin_headers,
        json={"key": "detection", "value": {**original, "prompt_injection_threshold": 1.5}},
    )
    assert invalid.status_code == 422, invalid.text

    bad_weights = await http_client.put(
        "/api/settings/risk_weights",
        headers=admin_headers,
        json={"key": "risk_weights", "value": {"prompt_injection": 1.0}},
    )
    assert bad_weights.status_code == 422, bad_weights.text

    changed = await http_client.put(
        "/api/settings/detection",
        headers=admin_headers,
        json={"key": "detection", "value": {**original, "prompt_injection_threshold": 0.6}},
    )
    assert changed.status_code == 200, changed.text
    assert changed.json()["setting"]["value"]["prompt_injection_threshold"] == 0.6
    assert changed.json()["effective"]["detection"]["prompt_injection_threshold"] == 0.6

    restored = await http_client.put(
        "/api/settings/detection",
        headers=admin_headers,
        json={"key": "detection", "value": original},
    )
    assert restored.status_code == 200, restored.text
    assert restored.json()["setting"]["value"] == original

    audit = await http_client.get(
        "/api/audit-logs",
        headers=admin_headers,
        params={"resource_type": "gateway_setting", "page_size": 50},
    )
    assert audit.status_code == 200
    assert any(item["action"] == "settings.update" for item in audit.json()["items"])

    # Secrets are never exposed through the settings surface.
    serialized = json.dumps(settings_body).lower()
    assert "jwt_secret" not in serialized
    assert "admin_password" not in serialized


# ----------------------------------------------------------------------- identities


async def test_user_and_client_credentials_are_managed_safely(http_client, admin_headers):
    email = f"management-{uuid.uuid4().hex[:10]}@mcpguard.dev"
    password = "Management-test-password-123"
    created_user = await http_client.post(
        "/api/users",
        headers=admin_headers,
        json={
            "email": email,
            "full_name": "Management Viewer",
            "password": password,
            "role": "viewer",
        },
    )
    assert created_user.status_code == 201, created_user.text
    user = created_user.json()
    assert user["role"] == "viewer"
    assert "password" not in json.dumps(user).lower()

    duplicate = await http_client.post(
        "/api/users",
        headers=admin_headers,
        json={
            "email": email,
            "full_name": "Duplicate",
            "password": password,
            "role": "viewer",
        },
    )
    assert duplicate.status_code == 409, duplicate.text

    viewer_token = await login(http_client, email, password)
    viewer_headers = {"Authorization": f"Bearer {viewer_token}"}
    write_denied = await http_client.post(
        "/api/servers",
        headers=viewer_headers,
        json={"name": "Should not exist", "entrypoint": "research_lab_server.py"},
    )
    assert write_denied.status_code == 403, write_denied.text

    renamed = await http_client.patch(
        f"/api/users/{user['id']}",
        headers=admin_headers,
        json={"full_name": "Management Viewer Renamed"},
    )
    assert renamed.status_code == 200
    assert renamed.json()["full_name"] == "Management Viewer Renamed"

    deactivated = await http_client.patch(
        f"/api/users/{user['id']}", headers=admin_headers, json={"is_active": False}
    )
    assert deactivated.status_code == 200
    assert deactivated.json()["is_active"] is False
    rejected = await http_client.post(
        "/api/auth/login", json={"email": email, "password": password}
    )
    assert rejected.status_code in {401, 403}, rejected.text

    created_client = await http_client.post(
        "/api/clients",
        headers=admin_headers,
        json={"name": _unique("Management client"), "role": "viewer", "description": "Integration test"},
    )
    assert created_client.status_code == 201, created_client.text
    client_body = created_client.json()
    client = client_body["client"]
    assert client_body["api_key"].startswith("mcp_")
    assert client["api_key_prefix"] == client_body["api_key"][:12]
    assert "api_key" not in client

    listing = await http_client.get(
        "/api/clients", headers=admin_headers, params={"q": client["client_id"]}
    )
    assert listing.status_code == 200
    assert listing.json()["items"], listing.text
    assert all("api_key" not in item for item in listing.json()["items"])

    rotated = await http_client.post(
        f"/api/clients/{client['id']}/rotate-key", headers=admin_headers
    )
    assert rotated.status_code == 200, rotated.text
    new_key = rotated.json()["api_key"]
    assert new_key.startswith("mcp_")
    assert new_key != client_body["api_key"]

    async with http_client.stream(
        "POST",
        "/mcp/gateway",
        headers={
            "Authorization": f"Bearer {client_body['api_key']}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    ) as response:
        await response.aread()
        assert response.status_code == 401, response.status_code

    deactivated_client = await http_client.patch(
        f"/api/clients/{client['id']}", headers=admin_headers, json={"is_active": False}
    )
    assert deactivated_client.status_code == 200
    assert deactivated_client.json()["is_active"] is False

    rejected_key = await http_client.post(
        "/mcp/gateway",
        headers={
            "Authorization": f"Bearer {new_key}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
        json={"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}},
    )
    assert rejected_key.status_code == 401, rejected_key.text


# -------------------------------------------------------------------------- exports


async def test_research_and_audit_exports_are_real_and_downloadable(http_client, admin_headers):
    benchmark = await http_client.post(
        "/api/research/benchmark",
        headers=admin_headers,
        json={"iterations": 3},
    )
    assert benchmark.status_code == 200, benchmark.text
    benchmark_body = benchmark.json()
    assert benchmark_body["data_origin"] == "security_lab"
    assert benchmark_body["iterations"] == 3
    assert benchmark_body["total_scans"] == benchmark_body["cases"] * 3
    assert benchmark_body["latency_ms"]["p95"] >= benchmark_body["latency_ms"]["p50"]

    dataset_json = await http_client.get(
        "/api/research/dataset", headers=admin_headers, params={"format": "json"}
    )
    assert dataset_json.status_code == 200, dataset_json.text
    assert "attachment" in dataset_json.headers["content-disposition"]
    assert dataset_json.headers["x-mcpguard-data-origin"] == "security_lab"
    dataset_body = dataset_json.json()
    assert dataset_body["count"] == 28
    assert dataset_body["data_origin"] == "security_lab"
    assert all(item["data_origin"] == "security_lab" for item in dataset_body["items"])

    dataset_csv = await http_client.get(
        "/api/research/dataset", headers=admin_headers, params={"format": "csv"}
    )
    assert dataset_csv.status_code == 200
    assert dataset_csv.text.lstrip("\ufeff").startswith("name,category,label")

    audit_json = await http_client.get(
        "/api/audit-logs/export", headers=admin_headers, params={"format": "json"}
    )
    assert audit_json.status_code == 200, audit_json.text
    assert "attachment" in audit_json.headers["content-disposition"]
    assert audit_json.json()["count"] >= 1

    audit_csv = await http_client.get(
        "/api/audit-logs/export", headers=admin_headers, params={"format": "csv"}
    )
    assert audit_csv.status_code == 200
    assert audit_csv.text.lstrip("\ufeff").startswith("id,timestamp,actor")
    assert int(audit_csv.headers["x-mcpguard-export-rows"]) >= 1

    # The export itself is recorded in the audit trail.
    export_audit = await http_client.get(
        "/api/audit-logs",
        headers=admin_headers,
        params={"action": "audit.export", "page_size": 10},
    )
    assert export_audit.status_code == 200
    assert export_audit.json()["items"]
