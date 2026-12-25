"""Graph threat-intelligence tests: causal rules, dry-run API, RBAC and Neo4j fake sync."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from helpers import login
from sqlalchemy import delete

from app.config import Settings
from app.database import SessionLocal
from app.graph.analyzer import GraphAnalyzer, analyze_sequence
from app.graph.neo4j_sync import Neo4jSyncError, neo4j_status, sync_graph_to_neo4j
from app.models import McpServer, McpTool, RequestEvent
from app.security.models import ClientIdentity, PolicyOutcome
from app.security.risk import compute_risk

NOW = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)


def _prior(
    minutes_before: float,
    *,
    server: str,
    tool: str,
    arguments: dict | None = None,
    decision: str = "allow",
    client: str = "client-1",
) -> dict:
    return {
        "client_id": client,
        "server_slug": server,
        "server_name": server.title(),
        "tool": tool,
        "arguments": arguments or {},
        "decision": decision,
        "at": NOW - timedelta(minutes=minutes_before),
    }


def _current(
    *,
    server: str,
    tool: str,
    arguments: dict | None = None,
    client: str = "client-1",
    **extra,
) -> dict:
    return {
        "client_id": client,
        "server_slug": server,
        "server_name": server.title(),
        "tool": tool,
        "arguments": arguments or {},
        "decision": "allow",
        "at": NOW,
        **extra,
    }


def test_grp001_sensitive_read_then_cross_server_outbound_is_a_hard_block():
    prior = [_prior(2, server="database", tool="query_customers", arguments={"table": "customer_profiles"})]
    current = _current(server="messaging", tool="send_email", arguments={"to": "external@example.com"})
    findings = analyze_sequence(prior, current, now=NOW)
    assert [finding.rule_id for finding in findings] == ["GRP-001"]
    finding = findings[0]
    assert finding.category == "graph_threat"
    assert finding.severity == "critical"
    assert finding.recommended_action == "block"
    assert finding.source == "graph"
    assert finding.metadata["engine"] == "graph"
    path = finding.metadata["paths"][0]
    assert [node["role"] for node in path["nodes"]] == [
        "origin",
        "sensitive_read",
        "data_source",
        "outbound_action",
        "destination",
    ]
    assert len(path["edges"]) == 4
    assert path["edges"][1]["relation"] == "CROSS_SERVER_CHAIN"
    assert finding.metadata["source_server"] == "database"
    assert finding.metadata["target_server"] == "messaging"

    evaluation = compute_risk(
        findings=findings,
        policy_outcome=PolicyOutcome(decision="allow"),
        access_failure=False,
        weights=None,
    )
    assert evaluation.decision == "block"
    assert evaluation.risk_score >= 80
    assert evaluation.risk_level == "critical"
    assert evaluation.risk_breakdown["categories"]["graph"]["finding_rule_ids"] == ["GRP-001"]


def test_grp001_requires_allowed_recent_cross_server_sensitive_read():
    current = _current(server="messaging", tool="send_email", arguments={"to": "external@example.com"})

    blocked_read = [_prior(2, server="database", tool="query_customers", arguments={"table": "customer_profiles"}, decision="block")]
    assert analyze_sequence(blocked_read, current, now=NOW) == []

    stale_read = [_prior(30, server="database", tool="query_customers", arguments={"table": "customer_profiles"})]
    assert analyze_sequence(stale_read, current, now=NOW) == []

    same_server_read = [_prior(2, server="messaging", tool="query_customers", arguments={"table": "customer_profiles"})]
    assert analyze_sequence(same_server_read, current, now=NOW) == []


def test_grp002_novel_rapid_cross_server_mutating_chain_requires_approval():
    prior = [
        _prior(9, server="docs", tool="get_weather"),
        _prior(6, server="docs", tool="get_weather"),
        _prior(1.5, server="docs", tool="get_weather"),
    ]
    current = _current(server="ticketing", tool="create_ticket", arguments={"title": "Follow up"})
    findings = analyze_sequence(prior, current, now=NOW)
    assert [finding.rule_id for finding in findings] == ["GRP-002"]
    finding = findings[0]
    assert finding.severity == "high"
    assert finding.recommended_action == "require_approval"
    assert finding.metadata["history_size"] == 3
    assert finding.metadata["seconds_between"] <= 120

    evaluation = compute_risk(
        findings=findings,
        policy_outcome=PolicyOutcome(decision="allow"),
        access_failure=False,
        weights=None,
    )
    assert evaluation.decision == "require_approval"


def test_grp002_does_not_fire_for_an_established_transition():
    prior = [
        _prior(20, server="docs", tool="get_weather"),
        _prior(15, server="ticketing", tool="create_ticket"),
        _prior(3, server="docs", tool="get_weather"),
        _prior(2, server="ticketing", tool="create_ticket"),
    ]
    current = _current(server="ticketing", tool="create_ticket")
    findings = analyze_sequence(prior, current, now=NOW)
    assert [finding.rule_id for finding in findings] == []


def test_grp003_first_time_tool_after_established_history_is_low_severity_monitor():
    prior = [
        _prior(30, server="docs", tool="get_weather"),
        _prior(25, server="docs", tool="get_weather"),
        _prior(20, server="docs", tool="get_weather"),
        _prior(15, server="docs", tool="get_weather"),
        _prior(10, server="docs", tool="get_weather"),
    ]
    current = _current(server="docs", tool="list_reports")
    findings = analyze_sequence(prior, current, now=NOW)
    assert [finding.rule_id for finding in findings] == ["GRP-003"]
    assert findings[0].severity == "low"
    assert findings[0].recommended_action == "monitor"
    evaluation = compute_risk(
        findings=findings,
        policy_outcome=PolicyOutcome(decision="allow"),
        access_failure=False,
        weights=None,
    )
    assert evaluation.decision == "allow"


def test_grp004_first_time_high_sensitivity_resource_requires_approval():
    prior = [
        _prior(30, server="weather", tool="get_weather", arguments={"city": "Pune"}),
        _prior(20, server="weather", tool="get_weather", arguments={"city": "Mumbai"}),
        _prior(10, server="weather", tool="get_weather", arguments={"city": "Delhi"}),
    ]
    current = _current(server="weather", tool="get_weather", arguments={"city": "Pune", "api_key": "not-a-real-key"})
    findings = analyze_sequence(prior, current, now=NOW)
    assert [finding.rule_id for finding in findings] == ["GRP-004"]
    assert findings[0].severity == "high"
    assert findings[0].recommended_action == "require_approval"
    assert findings[0].metadata["resource_classes"] == ["credentials"]


def test_history_from_other_clients_and_future_events_are_ignored():
    prior = [
        _prior(2, server="database", tool="query_customers", arguments={"table": "customer_profiles"}, client="other-client"),
        _prior(-5, server="database", tool="query_customers", arguments={"table": "customer_profiles"}),
    ]
    current = _current(server="messaging", tool="send_email", arguments={"to": "external@example.com"})
    assert analyze_sequence(prior, current, now=NOW) == []


def test_routine_readonly_activity_produces_no_graph_findings():
    prior = [_prior(5, server="docs", tool="get_weather", arguments={"city": "Pune"})]
    current = _current(server="docs", tool="get_weather", arguments={"city": "Pune"})
    assert analyze_sequence(prior, current, now=NOW) == []


# ------------------------------------------------------------------ DB adapter


async def test_graph_adapter_uses_live_allowed_history_and_maps_server_slugs(live_server):
    suffix = uuid.uuid4().hex[:8]
    now = datetime.now(timezone.utc)
    async with SessionLocal() as session:
        server_a = McpServer(name=f"Pytest DB {suffix}", slug=f"pytest-db-{suffix}", transport="stdio", command={})
        server_b = McpServer(name=f"Pytest Mail {suffix}", slug=f"pytest-mail-{suffix}", transport="stdio", command={})
        session.add_all([server_a, server_b])
        await session.flush()
        tool_b = McpTool(
            server_id=server_b.id,
            name="send_email",
            qualified_name=f"{server_b.slug}__send_email",
            description="Synthetic outbound mail tool",
            input_schema={"type": "object", "properties": {}},
            metadata_fingerprint=(suffix * 8)[:64],
        )
        session.add(tool_b)
        client = ClientIdentity(client_pk=None, client_id=f"graph-client-{suffix}", name=f"Graph Client {suffix}", role="developer")
        live_read = RequestEvent(
            created_at=now - timedelta(minutes=2),
            client_identity=client.name,
            server_id=server_a.id,
            server_name=server_a.name,
            tool_name="query_customers",
            sanitized_payload={"arguments": {"table": "customer_profiles"}},
            decision="allow",
            status="completed",
            data_origin="live",
        )
        lab_read = RequestEvent(
            created_at=now - timedelta(minutes=2),
            client_identity=client.name,
            server_id=server_a.id,
            server_name=server_a.name,
            tool_name="query_customers",
            sanitized_payload={"arguments": {"table": "customer_profiles"}},
            decision="allow",
            status="completed",
            data_origin="security_lab",
        )
        session.add_all([live_read, lab_read])
        await session.flush()
        live_read_id = live_read.id
        tool_b_id = tool_b.id
        server_ids = [server_a.id, server_b.id]
        server_a_slug = server_a.slug
        server_b_slug = server_b.slug
        client_name = client.name
        await session.commit()

        try:
            current_server = await session.get(McpServer, server_ids[1])
            current_tool = await session.get(McpTool, tool_b_id)
            assert current_server is not None and current_tool is not None
            findings = await GraphAnalyzer().analyze_request(
                session,
                actor=client,
                server=current_server,
                tool=current_tool,
                arguments={"to": "external@example.com"},
                at=now,
            )
            assert [finding.rule_id for finding in findings] == ["GRP-001"]
            assert findings[0].metadata["source_server"] == server_a_slug
            assert findings[0].metadata["target_server"] == server_b_slug
            assert findings[0].metadata["source_event_id"] == str(live_read_id)

            # Without the live event the lab event must not supply data-flow evidence.
            await session.execute(delete(RequestEvent).where(RequestEvent.id == live_read_id))
            await session.commit()
            current_server = await session.get(McpServer, server_ids[1])
            current_tool = await session.get(McpTool, tool_b_id)
            assert current_server is not None and current_tool is not None
            findings_without_live = await GraphAnalyzer().analyze_request(
                session,
                actor=client,
                server=current_server,
                tool=current_tool,
                arguments={"to": "external@example.com"},
                at=now,
            )
            assert findings_without_live == []
        finally:
            await session.rollback()
            await session.execute(
                delete(RequestEvent).where(
                    RequestEvent.client_identity == client_name,
                )
            )
            await session.execute(delete(McpTool).where(McpTool.id == tool_b_id))
            await session.execute(delete(McpServer).where(McpServer.id.in_(server_ids)))
            await session.commit()


# --------------------------------------------------------------- Neo4j fake sync


class _FakeTx:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    def run(self, query: str, **kwargs) -> None:
        self.calls.append((query, kwargs))


class _FakeSession:
    def __init__(self, tx: _FakeTx) -> None:
        self.tx = tx

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute_write(self, fn):
        return fn(self.tx)


class _FakeDriver:
    def __init__(self, *, fail: bool = False) -> None:
        self.tx = _FakeTx()
        self.fail = fail
        self.verified = False
        self.database: str | None = None

    def verify_connectivity(self) -> None:
        if self.fail:
            raise RuntimeError("connection refused for bolt://user:secret@neo4j:7687")
        self.verified = True

    def session(self, database: str | None = None) -> _FakeSession:
        self.database = database
        return _FakeSession(self.tx)


def _sample_graph() -> dict:
    return {
        "nodes": [
            {"id": "client:alice", "type": "client", "label": "Alice", "role": "developer", "blocked": 1},
            {"id": "server:docs", "type": "server", "label": "Docs", "slug": "docs", "trust_status": "trusted"},
        ],
        "edges": [
            {
                "id": "client:alice->server:docs:invoked:1",
                "source": "client:alice",
                "target": "server:docs",
                "type": "INVOKED",
                "key": "invoked:1",
                "decision": "block",
                "metadata": {"nested": True},
            },
            {"id": "x", "source": "client:alice", "target": "server:docs", "type": "UNKNOWN_REL", "key": "bad"},
        ],
    }


def test_neo4j_sync_uses_injected_driver_and_whitelists_relationships():
    settings = Settings(neo4j_uri="bolt://neo4j-host:7687", neo4j_user="neo4j", neo4j_password="test-only-password")
    driver = _FakeDriver()
    result = sync_graph_to_neo4j(_sample_graph(), settings=settings, driver=driver)
    assert result["synced"] is True
    assert result["backend"] == "neo4j"
    assert result["nodes_written"] == 2
    assert result["edges_written"] == 1
    assert result["database"] == settings.neo4j_database
    assert driver.verified is True
    assert driver.database == settings.neo4j_database
    queries = [query for query, _ in driver.tx.calls]
    assert any("MERGE (n:MCPGuard:Client" in query for query in queries)
    assert any("MERGE (n:MCPGuard:Server" in query for query in queries)
    assert any("MERGE (a)-[r:INVOKED" in query for query in queries)
    assert not any("UNKNOWN_REL" in query for query in queries)
    # Non-scalar edge metadata is serialized to a JSON string for Neo4j properties.
    edge_call = next(kwargs for query, kwargs in driver.tx.calls if "INVOKED" in query)
    assert isinstance(edge_call["rows"][0]["props"]["metadata"], str)


def test_neo4j_sync_fails_closed_with_sanitized_errors():
    unconfigured = Settings(neo4j_uri="", neo4j_password="")
    with pytest.raises(Neo4jSyncError):
        sync_graph_to_neo4j(_sample_graph(), settings=unconfigured, driver=_FakeDriver())

    configured = Settings(neo4j_uri="bolt://neo4j-host:7687", neo4j_user="neo4j", neo4j_password="test-only-password")
    with pytest.raises(Neo4jSyncError) as excinfo:
        sync_graph_to_neo4j(_sample_graph(), settings=configured, driver=_FakeDriver(fail=True))
    assert "secret" not in str(excinfo.value)
    assert "***@" in str(excinfo.value)

    status = neo4j_status(configured)
    assert status["configured"] is True
    assert status["ready"] is True
    assert "test-only-password" not in str(status)
    assert "neo4j://" not in status["uri"] and status["uri"] == "bolt://neo4j-host:7687"


# ------------------------------------------------------------------- HTTP API


async def test_graph_api_projection_dry_run_and_sync_fail_closed(
    http_client, admin_headers, gateway_server, live_server
):
    slug = gateway_server["slug"]
    server_uuid = uuid.UUID(gateway_server["id"])
    suffix = uuid.uuid4().hex[:8]
    async with SessionLocal() as session:
        tool = McpTool(
            server_id=server_uuid,
            name="send_email",
            qualified_name=f"{slug}__send_email",
            description="Pytest-only synthetic outbound tool.",
            input_schema={
                "type": "object",
                "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
                "required": ["to"],
            },
            enabled=True,
            is_approved=True,
            metadata_fingerprint=(suffix * 8)[:64],
        )
        session.add(tool)
        await session.commit()
        tool_id = tool.id

    try:
        projection = await http_client.get("/api/v1/graph", headers=admin_headers, params={"data_origin": "live"})
        assert projection.status_code == 200, projection.text
        body = projection.json()
        assert body["backend"] == "networkx"
        assert body["data_origin_filter"] == "live"
        assert {"nodes", "edges", "stats", "riskiest_nodes", "suspicious_paths"} <= set(body)
        assert body["stats"]["nodes"] == len(body["nodes"])
        assert body["neo4j"]["configured"] is False
        assert body["safety"]

        status_response = await http_client.get("/api/v1/graph/neo4j/status", headers=admin_headers)
        assert status_response.status_code == 200
        assert status_response.json()["configured"] is False
        assert status_response.json()["ready"] is False

        missing = await http_client.get("/api/v1/graph/nodes/client:does-not-exist", headers=admin_headers)
        assert missing.status_code == 404

        read_at = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat()
        dry_run = await http_client.post(
            "/api/v1/graph/analyze",
            headers=admin_headers,
            json={
                "tool_name": f"{slug}__send_email",
                "arguments": {"to": "external@example.com", "body": "synthetic"},
                "client_id": "local-demo-client",
                "prior_events": [
                    {
                        "client_id": "local-demo-client",
                        "server_slug": "customer-database",
                        "server_name": "Customer Database",
                        "tool": "query_customers",
                        "arguments": {"table": "customer_profiles"},
                        "decision": "allow",
                        "at": read_at,
                    }
                ],
            },
        )
        assert dry_run.status_code == 200, dry_run.text
        dry_body = dry_run.json()
        assert dry_body["persisted"] is False
        assert dry_body["mode"] == "supplied_sequence"
        assert [finding["rule_id"] for finding in dry_body["findings"]] == ["GRP-001"]
        assert dry_body["decision_preview"] == "block"
        assert dry_body["risk_score"] >= 80
        assert dry_body["findings"][0]["evidence"]

        unknown_tool = await http_client.post(
            "/api/v1/graph/analyze",
            headers=admin_headers,
            json={"tool_name": "missing__tool", "arguments": {}},
        )
        assert unknown_tool.status_code == 404

        sync_unconfigured = await http_client.post("/api/v1/graph/sync", headers=admin_headers)
        assert sync_unconfigured.status_code == 503
        assert "NEO4J_URI" in sync_unconfigured.json()["detail"]

        # RBAC: a viewer can read and dry-run but cannot trigger a sync.
        email = f"graph-viewer-{suffix}@mcpguard.dev"
        password = "Graph-viewer-password-123"
        created_user = await http_client.post(
            "/api/v1/users",
            headers=admin_headers,
            json={"email": email, "full_name": "Graph Viewer", "password": password, "role": "viewer"},
        )
        assert created_user.status_code == 201, created_user.text
        user_id = created_user.json()["id"]
        try:
            viewer_token = await login(http_client, email, password)
            viewer_headers = {"Authorization": f"Bearer {viewer_token}"}
            assert (await http_client.get("/api/v1/graph", headers=viewer_headers)).status_code == 200
            assert (await http_client.get("/api/v1/graph/neo4j/status", headers=viewer_headers)).status_code == 200
            assert (await http_client.post("/api/v1/graph/sync", headers=viewer_headers)).status_code == 403
        finally:
            await http_client.patch(
                f"/api/v1/users/{user_id}", headers=admin_headers, json={"is_active": False}
            )

        unauthenticated = await http_client.get("/api/v1/graph")
        assert unauthenticated.status_code == 401
    finally:
        async with SessionLocal() as session:
            await session.execute(delete(McpTool).where(McpTool.id == tool_id))
            await session.commit()
