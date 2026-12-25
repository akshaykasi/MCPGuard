"""Tests for operational reports, model inventory, sandbox fail-closed behavior and health.

Report tests assert against real database rows: traffic counts are checked via
before/after deltas and window exclusions, while incidents and evaluation
summaries are compared with direct database queries. Sandbox availability is
simulated with monkeypatches only; no Docker daemon is required and no code is
ever executed by the test suite.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
import pytest_asyncio
from helpers import ADMIN_EMAIL, login
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.benchmark import BASELINE_ORDER
from app.config import settings
from app.database import Base, SessionLocal
from app.models import (
    AnomalyAssessment,
    AuditLog,
    BehavioralProfile,
    Client,
    DetectionRule,
    EvaluationRun,
    Incident,
    McpServer,
    McpTool,
    ModelVersion,
    RequestEvent,
    Role,
    SecurityPolicy,
    ThreatEvent,
)
from app.security.utils import fingerprint_tool
from app.services import sandbox as sandbox_service
from app.services.incidents import ACTIVE_STATUSES
from app.services.model_registry import (
    semantic_model_info,
    serialize_model_version,
)
from app.services.reports import (
    EVALUATION_CSV_COLUMNS,
    INCIDENT_CSV_COLUMNS,
    build_evaluations_report,
    build_executive_report,
    build_incidents_report,
    build_report_export,
    render_report_csv,
    render_report_markdown,
)

API = "/api/v1"
DATASET_SHA256 = "da484f22be81e5019c3f680833d0a842793fae2faa9cb4d998bf1d5709f5f3f9"


@pytest.fixture(autouse=True)
def _reset_docker_probe_cache():
    sandbox_service.clear_docker_probe_cache()
    yield
    sandbox_service.clear_docker_probe_cache()


# ---------------------------------------------------------------------------
# Helpers and fixtures
# ---------------------------------------------------------------------------


async def _create_user(
    http_client: httpx.AsyncClient, admin_headers: dict[str, str], role: str
) -> tuple[dict, dict[str, str]]:
    email = f"reports-{role}-{uuid.uuid4().hex[:10]}@mcpguard.dev"
    password = f"{role}-password-123"
    created = await http_client.post(
        f"{API}/users",
        headers=admin_headers,
        json={
            "email": email,
            "full_name": f"Pytest Reports {role}",
            "password": password,
            "role": role,
        },
    )
    assert created.status_code == 201, created.text
    token = await login(http_client, email, password)
    return created.json(), {"Authorization": f"Bearer {token}"}


async def _anonymous_request(
    http_client: httpx.AsyncClient, method: str, path: str, **kwargs
) -> httpx.Response:
    async with httpx.AsyncClient(base_url=str(http_client.base_url), timeout=30.0) as anonymous:
        return await anonymous.request(method, path, **kwargs)


async def _audit_entries(action: str) -> list[AuditLog]:
    async with SessionLocal() as session:
        return list(
            (
                await session.execute(
                    select(AuditLog)
                    .where(AuditLog.action == action)
                    .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
                )
            )
            .scalars()
            .all()
        )


async def _db_count(model, *conditions) -> int:
    async with SessionLocal() as session:
        return int(
            (await session.execute(select(func.count()).select_from(model).where(*conditions))).scalar_one()
        )


async def _create_incident(
    http_client: httpx.AsyncClient,
    headers: dict[str, str],
    *,
    title: str | None = None,
    severity: str = "high",
    category: str = "prompt_injection",
) -> dict:
    response = await http_client.post(
        f"{API}/incidents",
        headers=headers,
        json={
            "title": title or f"Pytest report incident {uuid.uuid4().hex[:8]}",
            "description": "Synthetic investigation created by the pytest suite.",
            "severity": severity,
            "category": category,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


@pytest_asyncio.fixture
async def report_registry():
    """Synthetic client/server/tool so report distinct-counts use real foreign keys."""
    suffix = uuid.uuid4().hex[:10]
    async with SessionLocal() as session:
        developer_role = (
            await session.execute(select(Role).where(Role.name == "developer"))
        ).scalar_one()
        client = Client(
            name=f"Pytest Report Client {suffix}",
            client_id=f"report-client-{suffix}",
            api_key_hash=f"pytest-report-hash-{uuid.uuid4().hex}",
            api_key_prefix="mcp_rep",
            role_id=developer_role.id,
            description="Pytest-only synthetic client",
            is_active=True,
        )
        server = McpServer(
            name=f"Pytest Report Server {suffix}",
            slug=f"pytest-report-{suffix}",
            description="Pytest-only synthetic MCP server",
            transport="stdio",
            command={"entrypoint": "research_lab_server.py"},
            enabled=True,
            trust_status="trusted",
            health_status="healthy",
            capabilities={},
            server_info={},
        )
        session.add_all([client, server])
        await session.flush()
        metadata = {
            "name": "pytest_report_tool",
            "description": "Synthetic report tool",
            "inputSchema": {"type": "object"},
            "annotations": {},
        }
        tool = McpTool(
            server_id=server.id,
            name="pytest_report_tool",
            qualified_name=f"{server.slug}__pytest_report_tool",
            description=metadata["description"],
            input_schema=metadata["inputSchema"],
            annotations={},
            metadata_fingerprint=fingerprint_tool(metadata),
            enabled=True,
            is_approved=True,
            allowed_roles=["administrator", "security_analyst", "developer", "viewer"],
            allowed_clients=[],
            argument_restrictions={},
            requires_approval=False,
            sensitive_data_policy="redact",
        )
        session.add(tool)
        await session.flush()
        data = {
            "client_pk": client.id,
            "client_name": client.name,
            "server_id": server.id,
            "server_name": server.name,
            "tool_id": tool.id,
            "tool_name": tool.name,
        }
        await session.commit()
        return data


async def _insert_event(
    registry: dict,
    *,
    decision: str = "allow",
    risk_score: int = 5,
    risk_level: str = "low",
    primary_category: str | None = None,
    latency_ms: float = 2.5,
    data_origin: str = "live",
    created_at: datetime | None = None,
) -> str:
    async with SessionLocal() as session:
        event = RequestEvent(
            client_pk=registry["client_pk"],
            client_identity=registry["client_name"],
            client_role="developer",
            server_id=registry["server_id"],
            server_name=registry["server_name"],
            tool_id=registry["tool_id"],
            tool_name=registry["tool_name"],
            direction="request",
            method="tools/call",
            sanitized_payload={"arguments": {}},
            decision=decision,
            risk_score=risk_score,
            risk_level=risk_level,
            primary_category=primary_category,
            risk_breakdown={},
            matched_rules=[],
            latency_ms=latency_ms,
            status="completed",
            data_origin=data_origin,
        )
        if created_at is not None:
            event.created_at = created_at
        session.add(event)
        await session.commit()
        return str(event.id)


async def _insert_threat(registry: dict) -> str:
    async with SessionLocal() as session:
        threat = ThreatEvent(
            rule_id="PI-001",
            rule_name="Pytest threat",
            category="prompt_injection",
            severity="high",
            title=f"Pytest report threat {uuid.uuid4().hex[:8]}",
            description="Synthetic threat written directly by the pytest suite.",
            server_id=registry["server_id"],
            server_name=registry["server_name"],
            tool_id=registry["tool_id"],
            tool_name=registry["tool_name"],
            client_pk=registry["client_pk"],
            client_identity=registry["client_name"],
            status="open",
            occurrence_count=1,
            recommended_mitigation="Synthetic mitigation",
            data_origin="live",
        )
        session.add(threat)
        await session.commit()
        return str(threat.id)


async def _latest_eval_pairs() -> dict[tuple[str, str], dict]:
    """Latest completed persisted run per (split, baseline), with report ordering."""
    async with SessionLocal() as session:
        rows = list(
            (
                await session.execute(
                    select(EvaluationRun)
                    .where(EvaluationRun.status == "completed")
                    .order_by(EvaluationRun.completed_at.desc(), EvaluationRun.started_at.desc())
                )
            )
            .scalars()
            .all()
        )
    latest: dict[tuple[str, str], dict] = {}
    for run in rows:
        latest.setdefault(
            (run.split, run.baseline),
            {
                "id": str(run.id),
                "metrics": dict(run.metrics or {}),
                "latency": dict(run.latency or {}),
                "config": dict(run.config or {}),
                "completed_at": run.completed_at,
            },
        )
    split_order = {"test": 0, "validation": 1, "train": 2}
    baseline_order = {name: index for index, name in enumerate(BASELINE_ORDER)}
    ordered = sorted(
        latest.items(),
        key=lambda item: (
            split_order.get(item[0][0], 9),
            item[0][0],
            baseline_order.get(item[0][1], 99),
            item[0][1],
        ),
    )
    return dict(ordered)


# ---------------------------------------------------------------------------
# Catalog, RBAC and validation
# ---------------------------------------------------------------------------


async def test_reports_catalog_rbac_and_validation(http_client, admin_headers):
    for method, path in (
        ("GET", f"{API}/reports"),
        ("GET", f"{API}/reports/executive"),
        ("GET", f"{API}/models"),
        ("GET", f"{API}/sandbox/status"),
    ):
        anonymous = await _anonymous_request(http_client, method, path)
        assert anonymous.status_code == 401, path

    _, viewer_headers = await _create_user(http_client, admin_headers, "viewer")
    exports_before = {entry.id for entry in await _audit_entries("report.export")}

    catalog = await http_client.get(f"{API}/reports", headers=viewer_headers)
    assert catalog.status_code == 200, catalog.text
    body = catalog.json()
    assert [item["id"] for item in body["items"]] == ["executive", "incidents", "evaluations"]
    assert body["formats"] == ["json", "markdown", "csv"]
    assert body["notes"]
    by_id = {item["id"]: item for item in body["items"]}
    assert by_id["executive"]["formats"] == ["json", "markdown"]
    assert by_id["executive"]["default_hours"] == 24
    assert by_id["executive"]["max_hours"] == 720
    assert by_id["incidents"]["formats"] == ["json", "markdown", "csv"]
    assert by_id["incidents"]["default_limit"] == 200
    assert by_id["incidents"]["max_limit"] == 500
    assert by_id["evaluations"]["formats"] == ["json", "markdown", "csv"]
    assert by_id["evaluations"]["parameters"] == []

    executive = await http_client.get(f"{API}/reports/executive", headers=viewer_headers)
    assert executive.status_code == 200, executive.text
    exec_body = executive.json()
    assert exec_body["parameters"]["hours"] == 24
    assert exec_body["generated_by"].startswith("reports-viewer-")
    assert exec_body["traffic"]["total"] == sum(exec_body["traffic"]["by_decision"].values())
    assert exec_body["generated_at"].endswith("Z")

    incidents = await http_client.get(f"{API}/reports/incidents", headers=viewer_headers)
    assert incidents.status_code == 200, incidents.text
    assert incidents.json()["parameters"] == {"limit": 200}

    evaluations = await http_client.get(f"{API}/reports/evaluations", headers=viewer_headers)
    assert evaluations.status_code == 200, evaluations.text
    assert evaluations.json()["parameters"] == {}

    # Legacy unversioned alias keeps working and is hidden from OpenAPI.
    legacy = await http_client.get("/api/reports", headers=viewer_headers)
    assert legacy.status_code == 200
    assert (await http_client.get("/api/models/semantic", headers=viewer_headers)).status_code == 200

    bad_type = await http_client.get(f"{API}/reports/unknown", headers=viewer_headers)
    assert bad_type.status_code == 422
    assert bad_type.json()["detail"] == "Request validation failed."

    csv_executive = await http_client.get(
        f"{API}/reports/executive?format=csv", headers=viewer_headers
    )
    assert csv_executive.status_code == 422
    assert csv_executive.json()["detail"] == (
        "CSV export is not available for the executive report; use json or markdown."
    )

    for query in (
        "executive?format=xml",
        "executive?hours=0",
        "executive?hours=721",
        "executive?format=markdown&hours=0",
        "incidents?limit=0",
        "incidents?limit=501",
        "evaluations?limit=0",
    ):
        response = await http_client.get(f"{API}/reports/{query}", headers=viewer_headers)
        assert response.status_code == 422, query

    # Read-only JSON report generation and CSV rejection must not create export audit rows.
    exports_after = {entry.id for entry in await _audit_entries("report.export")}
    assert exports_after == exports_before


# ---------------------------------------------------------------------------
# Executive report
# ---------------------------------------------------------------------------


async def test_executive_report_reflects_recorded_data_window_and_markdown(
    http_client, admin_headers, report_registry
):
    _, analyst_headers = await _create_user(http_client, admin_headers, "security_analyst")
    base_response = await http_client.get(f"{API}/reports/executive?hours=1", headers=admin_headers)
    assert base_response.status_code == 200, base_response.text
    base = base_response.json()
    base_traffic = base["traffic"]
    base_categories = {item["category"]: item["count"] for item in base_traffic["top_categories"]}
    base_threats = base["threats"]

    now = datetime.now(timezone.utc)
    await _insert_event(
        report_registry,
        decision="allow",
        risk_score=5,
        risk_level="low",
        primary_category="benign_use",
        latency_ms=2.0,
    )
    await _insert_event(
        report_registry,
        decision="allow",
        risk_score=10,
        risk_level="low",
        primary_category="benign_use",
        latency_ms=3.0,
    )
    await _insert_event(
        report_registry,
        decision="block",
        risk_score=85,
        risk_level="high",
        primary_category="prompt_injection",
        latency_ms=4.0,
    )
    await _insert_event(
        report_registry,
        decision="block",
        risk_score=90,
        risk_level="critical",
        primary_category="prompt_injection",
        latency_ms=5.0,
        created_at=now - timedelta(hours=2),
    )
    await _insert_threat(report_registry)

    report = await http_client.get(f"{API}/reports/executive?hours=1", headers=admin_headers)
    assert report.status_code == 200, report.text
    body = report.json()
    assert body["report_type"] == "executive"
    assert body["title"] == "Executive security summary"
    assert body["generated_by"] == ADMIN_EMAIL
    assert body["parameters"]["hours"] == 1
    assert body["parameters"]["window_start"].endswith("Z")
    assert body["parameters"]["window_end"].endswith("Z")
    start = datetime.fromisoformat(body["parameters"]["window_start"].replace("Z", "+00:00"))
    end = datetime.fromisoformat(body["parameters"]["window_end"].replace("Z", "+00:00"))
    assert timedelta(hours=0.99) <= end - start <= timedelta(hours=1.01)

    traffic = body["traffic"]
    assert traffic["total"] == base_traffic["total"] + 3  # two-hour-old event excluded
    assert traffic["by_decision"]["allow"] == base_traffic["by_decision"]["allow"] + 2
    assert traffic["by_decision"]["block"] == base_traffic["by_decision"]["block"] + 1
    assert traffic["by_risk_level"]["low"] == base_traffic["by_risk_level"]["low"] + 2
    assert traffic["by_risk_level"]["high"] == base_traffic["by_risk_level"]["high"] + 1
    assert traffic["by_risk_level"]["critical"] == base_traffic["by_risk_level"]["critical"]
    assert sum(traffic["by_decision"].values()) == traffic["total"]
    assert sum(traffic["by_risk_level"].values()) == traffic["total"]
    assert sum(traffic["by_data_origin"].values()) == traffic["total"]
    assert traffic["by_data_origin"]["live"] == base_traffic["by_data_origin"]["live"] + 3
    assert traffic["block_rate"] == round(traffic["by_decision"]["block"] / traffic["total"], 4)
    assert traffic["distinct_clients"] >= 1
    assert traffic["distinct_tools"] >= 1
    assert traffic["avg_risk_score"] is not None and 0 <= traffic["avg_risk_score"] <= 100
    assert traffic["max_risk_score"] is not None and traffic["max_risk_score"] >= 85
    assert traffic["avg_latency_ms"] is not None and traffic["avg_latency_ms"] >= 0
    categories = {item["category"]: item["count"] for item in traffic["top_categories"]}
    assert categories.get("prompt_injection", 0) == base_categories.get("prompt_injection", 0) + 1
    assert categories.get("benign_use", 0) == base_categories.get("benign_use", 0) + 2
    assert len(traffic["top_categories"]) <= 10

    # A 3-hour window includes the event recorded two hours ago.
    wider = await http_client.get(f"{API}/reports/executive?hours=3", headers=admin_headers)
    assert wider.status_code == 200
    wider_traffic = wider.json()["traffic"]
    assert wider_traffic["total"] == traffic["total"] + 1
    assert wider_traffic["by_decision"]["block"] == traffic["by_decision"]["block"] + 1
    assert wider_traffic["by_risk_level"]["critical"] == traffic["by_risk_level"]["critical"] + 1

    # Threat counts reflect the inserted open threat.
    threats = body["threats"]
    assert threats["total"] == base_threats["total"] + 1
    assert threats["open_count"] == base_threats["open_count"] + 1
    assert threats["by_severity"]["high"] == base_threats["by_severity"]["high"] + 1
    assert sum(threats["by_status"].values()) == threats["total"]
    assert sum(body["alerts"]["by_status"].values()) == body["alerts"]["total"]
    assert sum(body["approvals"]["by_status"].values()) == body["approvals"]["total"]

    # Controls and behavioral totals are compared with direct database counts.
    assert body["controls"] == {
        "policies_total": await _db_count(SecurityPolicy),
        "policies_enabled": await _db_count(SecurityPolicy, SecurityPolicy.enabled.is_(True)),
        "detection_rules_total": await _db_count(DetectionRule),
        "detection_rules_enabled": await _db_count(DetectionRule, DetectionRule.enabled.is_(True)),
        "servers_total": await _db_count(McpServer),
        "servers_trusted": await _db_count(McpServer, McpServer.trust_status == "trusted"),
        "servers_enabled": await _db_count(McpServer, McpServer.enabled.is_(True)),
        "tools_total": await _db_count(McpTool),
        "tools_enabled": await _db_count(McpTool, McpTool.enabled.is_(True)),
        "tools_approved": await _db_count(McpTool, McpTool.is_approved.is_(True)),
    }
    behavior = body["behavior"]
    assert behavior["profiles_total"] == await _db_count(BehavioralProfile)
    assert behavior["profiles_active"] == await _db_count(
        BehavioralProfile, BehavioralProfile.status == "active"
    )
    assert behavior["profiles_cold_start"] == await _db_count(
        BehavioralProfile, BehavioralProfile.status == "cold_start"
    )
    assert behavior["model_versions"] == await _db_count(ModelVersion)
    assert behavior["assessments_total"] == await _db_count(
        AnomalyAssessment, AnomalyAssessment.status == "active"
    )
    flagged = await _db_count(
        AnomalyAssessment,
        AnomalyAssessment.status == "active",
        AnomalyAssessment.is_anomaly.is_(True),
    )
    assert behavior["assessments_flagged"] == flagged
    assert 0 <= behavior["assessments_flagged_24h"] <= flagged

    evaluations = body["evaluations"]
    dataset = evaluations["dataset"]
    assert evaluations["dataset_error"] is None
    assert dataset["name"] == "MCPBench-Security"
    assert dataset["version"] == "1.0.0"
    assert dataset["scenario_count"] == 80
    assert dataset["dataset_sha256"] == DATASET_SHA256
    assert dataset["source_path"] == "evaluation/datasets/mcpbench_security_v1.json"
    expected_pairs = await _latest_eval_pairs()
    expected_latest = expected_pairs.get(("test", "full_mcpguard"))
    latest = evaluations["latest_test_full_mcpguard"]
    models_summary = (await http_client.get(f"{API}/models", headers=admin_headers)).json()
    assert models_summary["evaluation_highlight"] == latest
    if expected_latest is None:
        assert latest is None
    else:
        assert latest["run_id"] == expected_latest["id"]
        assert latest["metrics"]["recall"] == expected_latest["metrics"]["recall"]
        assert latest["metrics"]["false_positive_rate"] == expected_latest["metrics"][
            "false_positive_rate"
        ]
        assert latest["latency"] == {
            "median_ms": expected_latest["latency"]["median_ms"],
            "p95_ms": expected_latest["latency"]["p95_ms"],
            "overhead_ms": expected_latest["latency"]["overhead_ms"],
        }
        assert latest["targets_passed"] == bool(
            (expected_latest["config"].get("target_results") or {}).get("all_passed")
        )

    observations = body["observations"]
    assert any("request event(s) recorded in the window" in item for item in observations)
    assert any(item.startswith("Threats:") for item in observations)
    assert any(item.startswith("Incidents:") for item in observations)
    assert any(item.startswith("Approvals:") for item in observations)
    assert any(
        "Latest persisted MCPBench-Security test run" in item
        or "No persisted MCPBench-Security test run" in item
        for item in observations
    )
    assert body["notes"] and any("compliance certifications" in note for note in body["notes"])

    # Incident state transitions are reflected immediately (all-time current state).
    base_incidents = body["incidents"]
    await _create_incident(
        http_client,
        analyst_headers,
        title=f"Pytest executive high {uuid.uuid4().hex[:8]}",
        severity="high",
    )
    second = await _create_incident(
        http_client,
        analyst_headers,
        title=f"Pytest executive low {uuid.uuid4().hex[:8]}",
        severity="low",
        category="shadow_tool",
    )
    after_create = (
        await http_client.get(f"{API}/reports/executive?hours=1", headers=admin_headers)
    ).json()["incidents"]
    assert after_create["total"] == base_incidents["total"] + 2
    assert after_create["active_total"] == base_incidents["active_total"] + 2
    assert after_create["by_severity"]["high"] == base_incidents["by_severity"]["high"] + 1
    assert after_create["by_severity"]["low"] == base_incidents["by_severity"]["low"] + 1
    assert after_create["by_status"]["open"] == base_incidents["by_status"]["open"] + 2
    resolved = await http_client.patch(
        f"{API}/incidents/{second['id']}",
        headers=analyst_headers,
        json={"status": "resolved", "resolution_summary": "Pytest synthetic resolution."},
    )
    assert resolved.status_code == 200, resolved.text
    after_resolve = (
        await http_client.get(f"{API}/reports/executive?hours=1", headers=admin_headers)
    ).json()["incidents"]
    assert after_resolve["active_total"] == after_create["active_total"] - 1
    assert after_resolve["by_status"]["resolved"] == after_create["by_status"]["resolved"] + 1
    assert after_resolve["by_status"]["open"] == after_create["by_status"]["open"] - 1
    assert after_resolve["total"] == after_create["total"]

    # Markdown export is rendered, downloadable, not cached and audited.
    exports_before = {entry.id for entry in await _audit_entries("report.export")}
    markdown_export = await http_client.get(
        f"{API}/reports/executive?format=markdown&hours=1", headers=admin_headers
    )
    assert markdown_export.status_code == 200, markdown_export.text
    assert markdown_export.headers["content-type"].startswith("text/markdown")
    disposition = markdown_export.headers["content-disposition"]
    assert disposition.startswith('attachment; filename="mcpguard-executive-report-')
    assert disposition.endswith('.md"')
    assert markdown_export.headers["cache-control"] == "no-store"
    assert markdown_export.headers["x-mcpguard-report-type"] == "executive"
    assert markdown_export.headers["x-mcpguard-report-format"] == "markdown"
    assert "x-mcpguard-report-rows" not in markdown_export.headers
    text = markdown_export.text
    assert text.startswith("# Executive security summary")
    for heading in (
        "## Traffic",
        "### Decisions in window",
        "### Risk levels in window",
        "### Data origin in window",
        "### Top primary categories in window",
        "## Incidents (current state)",
        "### Incidents by status",
        "### Incidents by severity",
        "## Threat intelligence triage",
        "### Threats by status",
        "### Threats by severity",
        "## Security alerts",
        "### Alerts by severity",
        "## Approval requests",
        "### Approvals by status",
        "## Configured controls",
        "## Behavioral analytics",
        "## MCPBench-Security evaluation",
        "## Observations",
        "## Notes",
    ):
        assert heading in text, heading
    assert "Total request events" in text
    assert "prompt_injection" in text
    assert "benign_use" in text
    assert "MCPBench-Security" in text
    assert "- **Report type:** executive" in text

    exports_after = await _audit_entries("report.export")
    new_entries = [entry for entry in exports_after if entry.id not in exports_before]
    assert len(new_entries) == 1
    entry = new_entries[0]
    assert entry.actor_email == ADMIN_EMAIL
    assert entry.resource_type == "report"
    assert entry.resource_id == "executive"
    assert entry.outcome == "success"
    assert entry.details["format"] == "markdown"
    assert entry.details["hours"] == 1
    assert entry.details["row_count"] is None
    assert entry.details["generated_at"].endswith("Z")
    assert "## Traffic" not in json.dumps(entry.details)


# ---------------------------------------------------------------------------
# Incidents report
# ---------------------------------------------------------------------------


async def test_incidents_report_csv_markdown_truncation_and_escaping(http_client, admin_headers):
    analyst, analyst_headers = await _create_user(http_client, admin_headers, "security_analyst")
    _, viewer_headers = await _create_user(http_client, admin_headers, "viewer")
    suffix = uuid.uuid4().hex[:8]
    quoted_title = f'Pytest "quoted", pipe | title {suffix}'
    first = await _create_incident(
        http_client, analyst_headers, title=f"Pytest oldest {suffix}", severity="medium"
    )
    second = await _create_incident(
        http_client, analyst_headers, title=f"Pytest middle {suffix}", severity="high"
    )
    third = await _create_incident(
        http_client, analyst_headers, title=quoted_title, severity="critical", category="data_exfiltration"
    )

    report = await http_client.get(f"{API}/reports/incidents?limit=2", headers=viewer_headers)
    assert report.status_code == 200, report.text
    body = report.json()
    assert body["report_type"] == "incidents"
    assert body["title"] == "Incident register"
    assert body["generated_by"].startswith("reports-viewer-")
    assert body["parameters"] == {"limit": 2}
    total_incidents = await _db_count(Incident)
    summary = body["summary"]
    assert summary["total"] == total_incidents
    assert sum(summary["by_status"].values()) == total_incidents
    assert sum(summary["by_severity"].values()) == total_incidents
    assert summary["active_total"] == sum(
        summary["by_status"].get(name, 0) for name in ACTIVE_STATUSES
    )
    assert sum(summary["active_by_severity"].values()) == summary["active_total"]
    assert set(summary["by_severity"]) == {"low", "medium", "high", "critical"}
    assert set(summary["by_status"]) == {"open", "investigating", "contained", "resolved", "closed"}
    assert isinstance(summary["replay_count_total"], int)
    assert "last_replayed_at" in summary

    assert body["returned"] == 2
    assert body["truncated"] is True
    items = body["items"]
    assert [item["id"] for item in items] == [third["id"], second["id"]]
    assert items[0]["title"] == quoted_title
    assert items[0]["severity"] == "critical"
    assert items[0]["category"] == "data_exfiltration"
    assert items[0]["created_by_email"] == analyst["email"]
    assert items[0]["evidence_count"] == 0
    assert items[0]["replay_count"] == 0
    for item in items:
        assert set(item) == set(INCIDENT_CSV_COLUMNS)

    full = await http_client.get(f"{API}/reports/incidents?limit=500", headers=viewer_headers)
    assert full.status_code == 200
    full_body = full.json()
    assert full_body["returned"] == total_incidents
    assert full_body["truncated"] is False
    full_ids = [item["id"] for item in full_body["items"]]
    assert full_ids[0] == third["id"]
    assert {first["id"], second["id"], third["id"]}.issubset(set(full_ids))

    # CSV export keeps Excel-friendly UTF-8 BOM, exact columns, quoting and audit details.
    exports_before = {entry.id for entry in await _audit_entries("report.export")}
    csv_export = await http_client.get(
        f"{API}/reports/incidents?format=csv&limit=5", headers=analyst_headers
    )
    assert csv_export.status_code == 200, csv_export.text
    assert csv_export.headers["content-type"].startswith("text/csv")
    assert csv_export.headers["cache-control"] == "no-store"
    assert csv_export.headers["x-mcpguard-report-type"] == "incidents"
    assert csv_export.headers["x-mcpguard-report-format"] == "csv"
    expected_rows = min(5, total_incidents)
    assert csv_export.headers["x-mcpguard-report-rows"] == str(expected_rows)
    disposition = csv_export.headers["content-disposition"]
    assert disposition.startswith('attachment; filename="mcpguard-incidents-')
    assert disposition.endswith('.csv"')
    assert csv_export.content.startswith(b"\xef\xbb\xbf")
    rows = list(csv.reader(io.StringIO(csv_export.content.decode("utf-8-sig"))))
    assert rows[0] == list(INCIDENT_CSV_COLUMNS)
    assert len(rows) == expected_rows + 1
    column = {name: index for index, name in enumerate(INCIDENT_CSV_COLUMNS)}
    first_row = rows[1]
    assert first_row[column["id"]] == third["id"]
    assert first_row[column["title"]] == quoted_title
    assert first_row[column["severity"]] == "critical"
    assert first_row[column["category"]] == "data_exfiltration"
    assert first_row[column["created_by_email"]] == analyst["email"]
    assert first_row[column["evidence_count"]] == "0"
    assert first_row[column["replay_count"]] == "0"
    assert first_row[column["assigned_to_email"]] == ""

    exports_after = await _audit_entries("report.export")
    new_entries = [entry for entry in exports_after if entry.id not in exports_before]
    assert len(new_entries) == 1
    entry = new_entries[0]
    assert entry.actor_email == analyst["email"]
    assert entry.resource_type == "report"
    assert entry.resource_id == "incidents"
    assert entry.details["format"] == "csv"
    assert entry.details["limit"] == 5
    assert entry.details["row_count"] == expected_rows
    assert entry.details["truncated"] is (total_incidents > expected_rows)
    assert "Pytest" not in json.dumps(entry.details)

    markdown_export = await http_client.get(
        f"{API}/reports/incidents?format=markdown&limit=5", headers=viewer_headers
    )
    assert markdown_export.status_code == 200, markdown_export.text
    assert markdown_export.headers["content-type"].startswith("text/markdown")
    assert markdown_export.headers["content-disposition"].endswith('.md"')
    text = markdown_export.text
    assert text.startswith("# Incident register")
    for heading in (
        "## Summary",
        "### By status",
        "### By severity (all incidents)",
        "### By severity (active incidents)",
        "## Incident register",
        "## Notes",
    ):
        assert heading in text, heading
    assert text.count("Pytest") <= 5
    # Table cells escape literal pipes, and the register notes truncation when total exceeds limit.
    assert "pipe \\| title" in text
    if total_incidents > 5:
        assert "Register truncated to the newest 5 incident(s)" in text


# ---------------------------------------------------------------------------
# Evaluations report
# ---------------------------------------------------------------------------


async def test_evaluations_report_latest_runs_exports_and_audit(http_client, admin_headers):
    _, viewer_headers = await _create_user(http_client, admin_headers, "viewer")
    created_run = await http_client.post(
        f"{API}/evaluations/runs",
        headers=admin_headers,
        json={"split": "validation", "baselines": ["rules_only"]},
    )
    assert created_run.status_code == 201, created_run.text
    run = created_run.json()["runs"][0]
    run_id = run["id"]
    target_results = run["config"]["target_results"]
    assert target_results["all_passed"] is False

    report = await http_client.get(f"{API}/reports/evaluations", headers=viewer_headers)
    assert report.status_code == 200, report.text
    body = report.json()
    assert body["report_type"] == "evaluations"
    assert body["title"] == "MCPBench-Security evaluation summary"
    assert body["generated_by"].startswith("reports-viewer-")
    assert body["parameters"] == {}
    dataset = body["dataset"]
    assert body["dataset_error"] is None
    assert dataset["name"] == "MCPBench-Security"
    assert dataset["version"] == "1.0.0"
    assert dataset["scenario_count"] == 80
    assert dataset["dataset_sha256"] == DATASET_SHA256
    assert dataset["license"] == "MIT"
    assert body["completed_runs_total"] == await _db_count(
        EvaluationRun, EvaluationRun.status == "completed"
    )
    assert body["has_runs"] is True
    assert body["message"] is None
    runs = body["runs"]
    assert body["returned"] == len(runs)

    expected_pairs = await _latest_eval_pairs()
    assert [(item["split"], item["baseline"]) for item in runs] == list(expected_pairs.keys())
    assert [item["run_id"] for item in runs] == [item["id"] for item in expected_pairs.values()]

    by_key = {(item["split"], item["baseline"]): item for item in runs}
    assert by_key[("validation", "rules_only")]["run_id"] == run_id
    row = by_key[("validation", "rules_only")]
    assert row["display_name"] == run["config"]["baseline"]["display_name"]
    assert row["dataset_version"] == "1.0.0"
    assert row["dataset_sha256"] == DATASET_SHA256
    assert row["scenario_count"] == 16
    assert row["seed"] == 42
    assert row["status"] == "completed"
    assert row["data_origin"] == "evaluation"
    assert row["completed_at"].endswith("Z")
    for key in (
        "accuracy",
        "precision",
        "recall",
        "f1",
        "false_positive_rate",
        "false_negative_rate",
        "attack_success_rate",
        "benign_completion_rate",
        "exact_decision_accuracy",
        "tp",
        "fp",
        "fn",
        "tn",
    ):
        assert row[key] == run["metrics"][key], key
    for report_key, latency_key in (
        ("median_latency_ms", "median_ms"),
        ("p95_latency_ms", "p95_ms"),
        ("median_overhead_ms", "overhead_ms"),
    ):
        assert row[report_key] == run["latency"][latency_key], report_key
    assert row["targets_passed"] is False
    assert row["target_checks"] == target_results["checks"]
    assert set(row["target_checks"]) == {
        "recall",
        "false_positive_rate",
        "benign_completion_rate",
        "median_overhead_ms",
    }

    exports_before = {entry.id for entry in await _audit_entries("report.export")}
    csv_export = await http_client.get(
        f"{API}/reports/evaluations?format=csv", headers=viewer_headers
    )
    assert csv_export.status_code == 200, csv_export.text
    assert csv_export.headers["content-type"].startswith("text/csv")
    assert csv_export.headers["cache-control"] == "no-store"
    assert csv_export.headers["x-mcpguard-report-type"] == "evaluations"
    assert csv_export.headers["x-mcpguard-report-rows"] == str(len(runs))
    disposition = csv_export.headers["content-disposition"]
    assert disposition.startswith('attachment; filename="mcpguard-evaluations-')
    assert disposition.endswith('.csv"')
    assert csv_export.content.startswith(b"\xef\xbb\xbf")
    csv_rows = list(csv.reader(io.StringIO(csv_export.content.decode("utf-8-sig"))))
    assert csv_rows[0] == list(EVALUATION_CSV_COLUMNS)
    assert len(csv_rows) == len(runs) + 1
    column = {name: index for index, name in enumerate(EVALUATION_CSV_COLUMNS)}
    csv_by_run = {csv_row[column["run_id"]]: csv_row for csv_row in csv_rows[1:]}
    created_row = csv_by_run[run_id]
    assert created_row[column["split"]] == "validation"
    assert created_row[column["baseline"]] == "rules_only"
    assert created_row[column["display_name"]] == run["config"]["baseline"]["display_name"]
    assert created_row[column["scenario_count"]] == "16"
    assert created_row[column["status"]] == "completed"
    assert created_row[column["targets_passed"]] == "False"
    assert float(created_row[column["accuracy"]]) == run["metrics"]["accuracy"]
    assert float(created_row[column["median_latency_ms"]]) == run["latency"]["median_ms"]
    assert created_row[column["tp"]] == str(run["metrics"]["tp"])
    assert created_row[column["dataset_version"]] == "1.0.0"

    markdown_export = await http_client.get(
        f"{API}/reports/evaluations?format=markdown", headers=viewer_headers
    )
    assert markdown_export.status_code == 200, markdown_export.text
    assert markdown_export.headers["content-type"].startswith("text/markdown")
    assert markdown_export.headers["content-disposition"].endswith('.md"')
    text = markdown_export.text
    assert text.startswith("# MCPBench-Security evaluation summary")
    for heading in (
        "## Dataset",
        "## Latest completed runs",
        "### Proposed target checks",
        "## Notes",
    ):
        assert heading in text, heading
    assert "MCPBench-Security" in text
    assert "1.0.0" in text
    assert DATASET_SHA256 in text
    assert "validation/rules_only" in text
    assert "median_overhead_ms" in text
    assert "## Dataset" in text and "| License | MIT |" in text

    # The default JSON format returns the payload directly without attachment headers.
    json_export = await http_client.get(
        f"{API}/reports/evaluations?format=json", headers=viewer_headers
    )
    assert json_export.status_code == 200
    assert json_export.headers["content-type"].startswith("application/json")
    assert "content-disposition" not in json_export.headers
    assert json_export.json()["runs"] == runs

    new_entries = [entry for entry in await _audit_entries("report.export") if entry.id not in exports_before]
    assert len(new_entries) == 2
    by_format = {entry.details["format"]: entry for entry in new_entries}
    assert set(by_format) == {"csv", "markdown"}
    for fmt, entry in by_format.items():
        assert entry.actor_email.startswith("reports-viewer-")
        assert entry.resource_type == "report"
        assert entry.resource_id == "evaluations"
        assert entry.outcome == "success"
        assert entry.details["row_count"] == len(runs)
        assert entry.details["generated_at"].endswith("Z")
        assert fmt == entry.details["format"]


async def test_report_empty_states_and_renderers_in_isolated_database():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with session_factory() as session:
            evaluations = await build_evaluations_report(session, generated_by="pytest@mcpguard.dev")
            assert evaluations["has_runs"] is False
            assert evaluations["runs"] == []
            assert evaluations["returned"] == 0
            assert evaluations["completed_runs_total"] == 0
            assert "No persisted evaluation runs yet" in evaluations["message"]
            assert evaluations["generated_by"] == "pytest@mcpguard.dev"
            markdown = render_report_markdown(evaluations)
            assert markdown.startswith("# MCPBench-Security evaluation summary")
            assert "No persisted evaluation runs yet" in markdown
            assert "## Dataset" in markdown
            assert "## Latest completed runs" in markdown
            assert "## Notes" in markdown
            csv_text = render_report_csv(evaluations)
            assert csv_text == ",".join(EVALUATION_CSV_COLUMNS) + "\n"

            incidents = await build_incidents_report(session, generated_by="pytest@mcpguard.dev")
            assert incidents["summary"]["total"] == 0
            assert incidents["summary"]["active_total"] == 0
            assert incidents["returned"] == 0
            assert incidents["truncated"] is False
            assert incidents["items"] == []
            incidents_md = render_report_markdown(incidents)
            assert "No incidents recorded." in incidents_md
            assert "## Incident register" in incidents_md
            assert render_report_csv(incidents) == ",".join(INCIDENT_CSV_COLUMNS) + "\n"

            executive = await build_executive_report(session, hours=24, generated_by="pytest@mcpguard.dev")
            assert executive["traffic"]["total"] == 0
            assert executive["traffic"]["avg_risk_score"] is None
            assert executive["traffic"]["max_risk_score"] is None
            assert executive["traffic"]["avg_latency_ms"] is None
            assert executive["traffic"]["top_categories"] == []
            assert executive["incidents"]["total"] == 0
            assert executive["evaluations"]["latest_test_full_mcpguard"] is None
            assert "No request events were recorded in the selected window." in executive["observations"]
            assert "No persisted MCPBench-Security test run for full_mcpguard exists yet." in executive["observations"]
            executive_md = render_report_markdown(executive)
            assert "No request events were recorded in the selected window." in executive_md
            assert "No persisted MCPBench-Security test run for full_mcpguard exists yet." in executive_md

            body, media_type, filename = build_report_export(executive, "markdown")
            assert body == executive_md
            assert media_type == "text/markdown; charset=utf-8"
            assert filename.startswith("mcpguard-executive-report-")
            assert filename.endswith(".md")
            body, media_type, filename = build_report_export(executive, "json")
            assert json.loads(body)["report_type"] == "executive"
            assert media_type == "application/json; charset=utf-8"
            assert filename.endswith(".json")
            with pytest.raises(ValueError, match="CSV export is not available"):
                build_report_export(executive, "csv")
            with pytest.raises(ValueError):
                render_report_csv(executive)
            with pytest.raises(ValueError):
                build_report_export(evaluations, "xml")
            with pytest.raises(ValueError):
                build_report_export({"report_type": "unknown"}, "markdown")
            with pytest.raises(ValueError):
                render_report_markdown({"report_type": "unknown"})

            eval_body, eval_media, eval_name = build_report_export(evaluations, "csv")
            assert eval_body == "\ufeff" + csv_text
            assert eval_media == "text/csv; charset=utf-8"
            assert eval_name.startswith("mcpguard-evaluations-") and eval_name.endswith(".csv")
            incidents_csv, _, incidents_name = build_report_export(incidents, "csv")
            assert incidents_csv.startswith("\ufeff")
            assert incidents_name.startswith("mcpguard-incidents-") and incidents_name.endswith(".csv")
            incidents_md_body, _, incidents_md_name = build_report_export(incidents, "markdown")
            assert incidents_md_body == incidents_md
            assert incidents_md_name.endswith(".md")
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# Model inventory
# ---------------------------------------------------------------------------


async def test_models_inventory_semantic_behavior_and_versions(http_client, admin_headers):
    _, viewer_headers = await _create_user(http_client, admin_headers, "viewer")

    inventory_response = await http_client.get(f"{API}/models", headers=viewer_headers)
    assert inventory_response.status_code == 200, inventory_response.text
    inventory = inventory_response.json()
    assert inventory["generated_at"].endswith("Z")
    items = {item["id"]: item for item in inventory["items"]}
    assert list(items) == ["semantic_classifier", "behavioral_baselines"]

    semantic_item = items["semantic_classifier"]
    assert semantic_item["model_type"] == "semantic_classifier"
    assert semantic_item["version"] == "semantic-v1.1.0"
    assert semantic_item["status"] == "active"
    assert semantic_item["available"] is True
    assert semantic_item["threshold"] == 0.55
    assert semantic_item["artifact"]["path"] == "models/semantic_classifier_v1.joblib"
    assert semantic_item["artifact"]["sha256_matches"] is True
    assert semantic_item["test_metrics"] == {
        "n": 29,
        "accuracy": 0.9655,
        "precision": 0.9412,
        "recall": 1.0,
        "f1": 0.9697,
        "false_positive_rate": 0.0769,
    }
    assert "never blocks" in semantic_item["action_policy"]
    assert semantic_item["details_endpoint"] == "/api/v1/models/semantic"

    behavior_item = items["behavioral_baselines"]
    assert behavior_item["model_type"] == "behavioral_iforest"
    assert behavior_item["version"] == "iforest-v1.1.0"
    assert behavior_item["scoring_schema"] == "hybrid_iforest_deviation_v1"
    assert behavior_item["status"] in {"active", "cold_start", "not_trained"}
    assert behavior_item["available"] is True
    assert behavior_item["profiles"]["total"] == await _db_count(BehavioralProfile)
    assert behavior_item["model_versions_total"] == await _db_count(
        ModelVersion, ModelVersion.model_type == "behavioral_iforest"
    )
    assert "never blocks" in behavior_item["action_policy"]
    assert behavior_item["details_endpoint"] == "/api/v1/models/behavior"
    assert inventory["notes"] and any("docs/" in note for note in inventory["notes"])
    assert str(settings.model_dir) not in inventory_response.text

    expected_pairs = await _latest_eval_pairs()
    expected_latest = expected_pairs.get(("test", "full_mcpguard"))
    highlight = inventory["evaluation_highlight"]
    if expected_latest is None:
        assert highlight is None
    else:
        assert highlight["run_id"] == expected_latest["id"]
        assert highlight["split"] == "test"
        assert highlight["baseline"] == "full_mcpguard"
        assert highlight["scenario_count"] == 33
        assert highlight["dataset_sha256"] == DATASET_SHA256
        assert highlight["data_origin"] == "evaluation"
        assert highlight["targets_passed"] == bool(
            (expected_latest["config"].get("target_results") or {}).get("all_passed")
        )
        assert highlight["target_results"] == expected_latest["config"]["target_results"]
        assert highlight["metrics"]["recall"] == expected_latest["metrics"]["recall"]
        assert highlight["latency"]["median_ms"] == expected_latest["latency"]["median_ms"]

    semantic_response = await http_client.get(f"{API}/models/semantic", headers=viewer_headers)
    assert semantic_response.status_code == 200, semantic_response.text
    semantic = semantic_response.json()
    assert semantic["id"] == "semantic_classifier"
    assert semantic["model_type"] == "semantic_classifier"
    assert semantic["model_version"] == "semantic-v1.1.0"
    assert semantic["version"] == "1.1.0"
    assert semantic["available"] is True
    assert semantic["load_error"] is None
    assert semantic["threshold"] == 0.55
    assert semantic["high_confidence_threshold"] == 0.85
    assert semantic["detector_rule_id"] == "SEM-001"
    assert "require_approval" in semantic["action_policy"] and "never blocks" in semantic["action_policy"]
    artifact = semantic["artifact"]
    assert artifact["path"] == "models/semantic_classifier_v1.joblib"
    assert artifact["sha256"] == artifact["expected_sha256"]
    assert artifact["sha256_matches"] is True
    assert len(artifact["sha256"]) == 64
    assert semantic["seed"] == 42
    assert semantic["trained_at"].endswith("Z")
    assert semantic["dataset"]["name"] == "mcpguard-semantic-injection-corpus"
    assert semantic["dataset"]["version"] == "1.1.0"
    assert semantic["dataset"]["split_counts"]["test"] == {"benign": 13, "malicious": 16}
    assert semantic["metrics"]["test"]["f1"] == 0.9697
    assert semantic["metrics"]["test"]["recall"] == 1.0
    assert semantic["metrics"]["validation"]["f1"] == 1.0
    assert semantic["feature_config"]["word_ngram_range"] == [1, 2]
    assert semantic["informative_positive_features"]
    assert semantic["informative_negative_features"]
    assert semantic["notes"]
    assert str(settings.model_dir) not in semantic_response.text

    behavior_response = await http_client.get(
        f"{API}/models/behavior?version_limit=2", headers=viewer_headers
    )
    assert behavior_response.status_code == 200, behavior_response.text
    behavior = behavior_response.json()
    assert behavior["id"] == "behavioral_baselines"
    assert behavior["model_type"] == "behavioral_iforest"
    assert behavior["model_version_prefix"] == "iforest-v1.1.0"
    assert behavior["scoring_schema"] == "hybrid_iforest_deviation_v1"
    assert behavior["available"] is True
    assert behavior["default_threshold"] == 0.65
    assert behavior["high_anomaly_threshold"] == 0.85
    assert behavior["min_baseline_samples"] == 20
    assert behavior["baseline_window_days"] == 30
    assert behavior["drift_window"] == 50
    assert behavior["n_estimators"] == 200
    assert behavior["seed"] == 42
    assert behavior["features"] == [
        "requests_last_10m",
        "requests_per_minute_5m",
        "failed_request_ratio",
        "distinct_tools_20",
        "distinct_servers_20",
        "cross_server_transition_rate",
        "session_duration_seconds",
        "payload_bytes",
        "historical_risk_mean",
        "tool_sequence_novel",
        "seconds_since_previous",
        "distinct_resources_20",
    ]
    assert set(behavior["method"]) >= {"model", "scoring_rule", "training_data", "action_policy"}
    assert "never blocks" in behavior["method"]["action_policy"]
    assert behavior["details_endpoint"] == "/api/v1/models/behavior"

    profiles = behavior["profiles"]
    assert profiles["total"] == await _db_count(BehavioralProfile)
    assert profiles["active"] == await _db_count(
        BehavioralProfile, BehavioralProfile.status == "active"
    )
    assert profiles["cold_start"] == await _db_count(
        BehavioralProfile, BehavioralProfile.status == "cold_start"
    )
    assert profiles["drift_detected"] == await _db_count(
        BehavioralProfile, BehavioralProfile.drift_detected.is_(True)
    )
    assert sum(profiles["by_status"].values()) == profiles["total"]
    if profiles["active"] > 0:
        assert behavior["status"] == "active"
    elif profiles["total"] > 0:
        assert behavior["status"] == "cold_start"
    else:
        assert behavior["status"] == "not_trained"

    versions = behavior["model_versions"]
    total_versions = await _db_count(
        ModelVersion, ModelVersion.model_type == "behavioral_iforest"
    )
    assert versions["total"] == total_versions
    assert versions["returned"] == len(versions["items"]) <= 2
    if total_versions == 0:
        assert versions["latest"] is None
        assert versions["items"] == []
    else:
        assert versions["latest"] == versions["items"][0]
        for item in versions["items"]:
            assert item["model_type"] == "behavioral_iforest"
            assert item["artifact"]["path"].startswith("models/behavior/")
            assert item["artifact"]["exists"] is True
            assert item["artifact"]["sha256_matches"] is True
            assert item["training_meta"]

    assert (
        await http_client.get(f"{API}/models/behavior?version_limit=0", headers=viewer_headers)
    ).status_code == 422
    assert (
        await http_client.get(f"{API}/models/behavior?version_limit=201", headers=viewer_headers)
    ).status_code == 422

    versions_response = await http_client.get(
        f"{API}/models/versions?model_type=behavioral_iforest&limit=200", headers=viewer_headers
    )
    assert versions_response.status_code == 200, versions_response.text
    version_body = versions_response.json()
    assert version_body["generated_at"].endswith("Z")
    assert version_body["model_type"] == "behavioral_iforest"
    assert version_body["limit"] == 200
    assert version_body["returned"] == len(version_body["items"]) == total_versions
    if total_versions <= 2:
        assert [item["id"] for item in version_body["items"]] == [
            item["id"] for item in versions["items"]
        ]
    for item in version_body["items"]:
        assert item["artifact"]["exists"] is True
        assert item["artifact"]["sha256_matches"] is True
        assert not item["artifact"]["path"].startswith("/")
    other = await http_client.get(
        f"{API}/models/versions?model_type=semantic_classifier", headers=viewer_headers
    )
    assert other.status_code == 200
    assert other.json()["items"] == [] and other.json()["returned"] == 0
    assert (
        await http_client.get(f"{API}/models/versions?limit=0", headers=viewer_headers)
    ).status_code == 422


def test_model_artifact_integrity_and_unavailable_semantic(monkeypatch, tmp_path):
    behavior_dir = tmp_path / "behavior"
    behavior_dir.mkdir()
    artifact = behavior_dir / "iforest-test.joblib"
    artifact.write_bytes(b"pytest-artifact-bytes")
    digest = hashlib.sha256(b"pytest-artifact-bytes").hexdigest()
    monkeypatch.setattr(settings, "model_dir", str(tmp_path))

    row = ModelVersion(
        model_type="behavioral_iforest",
        name="Pytest baseline",
        version="iforest-test",
        status="active",
        artifact_path="behavior/iforest-test.joblib",
        artifact_sha256=digest,
        training_meta={"n_samples": 20},
        metrics={"baseline_flag_rate": 0.0},
        notes="pytest",
    )
    serialized = serialize_model_version(row)
    assert serialized["artifact"] == {
        "path": "models/behavior/iforest-test.joblib",
        "exists": True,
        "sha256": digest,
        "expected_sha256": digest,
        "sha256_matches": True,
    }
    assert serialized["training_meta"] == {"n_samples": 20}
    assert serialized["created_at"] is None
    assert serialized["created_by"] is None

    artifact.write_bytes(b"tampered")
    tampered = serialize_model_version(row)
    assert tampered["artifact"]["exists"] is True
    assert tampered["artifact"]["sha256"] == hashlib.sha256(b"tampered").hexdigest()
    assert tampered["artifact"]["sha256_matches"] is False

    artifact.unlink()
    missing = serialize_model_version(row)
    assert missing["artifact"]["exists"] is False
    assert missing["artifact"]["sha256"] is None
    assert missing["artifact"]["sha256_matches"] is None

    traversal = ModelVersion(
        model_type="behavioral_iforest",
        name="Pytest escape",
        version="escape",
        artifact_path="../outside.joblib",
        artifact_sha256=digest,
    )
    escape = serialize_model_version(traversal)
    assert escape["artifact"]["path"] == "outside.joblib"
    assert escape["artifact"]["exists"] is False
    assert escape["artifact"]["sha256_matches"] is None

    class _FakeDetector:
        artifact_path = Path(tmp_path) / "semantic_classifier_v1.joblib"

        def metadata(self):
            return {
                "available": False,
                "load_error": "Semantic classifier artifact is not present in MODEL_DIR.",
                "model_version": None,
                "threshold": None,
                "artifact_sha256": None,
                "meta": {},
            }

    monkeypatch.setattr(
        "app.services.model_registry.get_semantic_detector", lambda _model_dir: _FakeDetector()
    )
    info = semantic_model_info()
    assert info["available"] is False
    assert info["status"] == "unavailable"
    assert info["model_version"] is None
    assert info["load_error"] == "Semantic classifier artifact is not present in MODEL_DIR."
    assert info["artifact"]["path"].endswith("semantic_classifier_v1.joblib")
    assert info["artifact"]["sha256"] is None
    assert info["artifact"]["expected_sha256"] is None
    assert info["artifact"]["sha256_matches"] is None
    assert info["metrics"] == {}
    assert info["action_policy"].startswith("SEM-001")


# ---------------------------------------------------------------------------
# Sandbox and health
# ---------------------------------------------------------------------------


def _fake_available_probes(monkeypatch):
    monkeypatch.setattr(settings, "sandbox_enabled", True)
    monkeypatch.setattr(settings, "sandbox_image", "mcpguard-sandbox:pytest")
    monkeypatch.setattr(settings, "sandbox_timeout_seconds", 5)
    monkeypatch.setattr(
        sandbox_service,
        "probe_docker",
        lambda: {
            "cli_found": True,
            "daemon_reachable": True,
            "server_version": "27.0.0-pytest",
            "reason": None,
        },
    )
    monkeypatch.setattr(
        sandbox_service,
        "probe_image",
        lambda image: image == "mcpguard-sandbox:pytest",
    )
    sandbox_service.clear_docker_probe_cache()


def test_sandbox_probe_without_docker_cli_and_hardened_command(monkeypatch):
    monkeypatch.setattr(sandbox_service.shutil, "which", lambda name: None)
    sandbox_service.clear_docker_probe_cache()
    assert sandbox_service.probe_docker() == {
        "cli_found": False,
        "daemon_reachable": False,
        "server_version": None,
        "reason": "Docker CLI was not found on PATH.",
    }
    assert sandbox_service.probe_image("mcpguard-sandbox:local") is None
    status = sandbox_service.sandbox_status(fresh=True)
    assert status["execution_available"] is False
    assert status["docker"]["cli_found"] is False
    assert status["docker"]["daemon_reachable"] is False
    assert "No code was executed." in status["reason"]
    assert sandbox_service.cached_docker_probe()["cli_found"] is False
    probe_only = sandbox_service.probe_image("mcpguard-sandbox:local")
    assert probe_only is None

    monkeypatch.setattr(settings, "sandbox_image", "mcpguard-sandbox:pytest")
    command = sandbox_service.build_docker_command("mcpguard-sandbox-test")

    def value_of(flag: str) -> str:
        return command[command.index(flag) + 1]

    assert command[:4] == ["docker", "run", "--rm", "--name"]
    assert command[4] == "mcpguard-sandbox-test"
    assert command[-4:] == ["mcpguard-sandbox:pytest", "python", "-I", "-"]
    assert "--read-only" in command
    assert "-i" in command and command.index("-i") < command.index("mcpguard-sandbox:pytest")
    assert value_of("--network") == "none"
    assert value_of("--memory") == settings.sandbox_memory_limit
    assert value_of("--cpus") == settings.sandbox_cpu_limit
    assert value_of("--pids-limit") == str(settings.sandbox_pids_limit)
    assert value_of("--tmpfs") == "/tmp:rw,noexec,nosuid,size=16m"
    assert value_of("--cap-drop") == "ALL"
    assert value_of("--security-opt") == "no-new-privileges"
    assert value_of("--user") == "65534:65534"
    assert command.count("mcpguard-sandbox:pytest") == 1
    assert all("print(" not in part for part in command)
    assert sandbox_service._decode_output(b"x" * (sandbox_service.MAX_OUTPUT_CHARS + 5))[1] is True
    decoded, truncated = sandbox_service._decode_output(b"ok")
    assert decoded == "ok" and truncated is False


async def test_sandbox_status_endpoint_fail_closed_by_default(http_client, admin_headers, monkeypatch):
    _, viewer_headers = await _create_user(http_client, admin_headers, "viewer")
    # Deterministic "disabled and no Docker CLI" probe: does not depend on host Docker.
    monkeypatch.setattr(settings, "sandbox_enabled", False)
    monkeypatch.setattr(sandbox_service.shutil, "which", lambda name: None)
    sandbox_service.clear_docker_probe_cache()

    response = await http_client.get(f"{API}/sandbox/status?fresh=true", headers=viewer_headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["enabled"] is False
    assert body["execution_available"] is False
    assert body["fail_closed"] is True
    assert body["docker"] == {"cli_found": False, "daemon_reachable": False, "server_version": None}
    assert body["image"] == {"name": settings.sandbox_image, "present": None}
    assert body["reason"] == (
        "Sandbox execution is disabled (SANDBOX_ENABLED=false). No code was executed."
    )
    assert body["limits"] == {
        "timeout_seconds": settings.sandbox_timeout_seconds,
        "memory_limit": settings.sandbox_memory_limit,
        "cpu_limit": settings.sandbox_cpu_limit,
        "pids_limit": settings.sandbox_pids_limit,
        "network": "none",
        "read_only_root": True,
        "cap_drop": ["ALL"],
        "no_new_privileges": True,
        "user": "65534:65534",
    }
    assert body["invocation"] == "python -I - (program code is sent on stdin)"
    assert any("stdin" in note for note in body["notes"])
    assert any("not a hardened multi-tenant" in note for note in body["notes"])


async def test_sandbox_execute_requires_admin_and_fails_closed_when_unavailable(
    http_client, admin_headers, monkeypatch
):
    _, viewer_headers = await _create_user(http_client, admin_headers, "viewer")
    _, analyst_headers = await _create_user(http_client, admin_headers, "security_analyst")
    _, developer_headers = await _create_user(http_client, admin_headers, "developer")

    calls: list[tuple] = []

    async def _fail_if_called(*args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("run_sandbox must not be called when denied or unavailable")

    monkeypatch.setattr("app.api.routers.sandbox.run_sandbox", _fail_if_called)
    monkeypatch.setattr(settings, "sandbox_enabled", False)
    monkeypatch.setattr(sandbox_service.shutil, "which", lambda name: None)
    sandbox_service.clear_docker_probe_cache()
    audit_before = await _db_count(AuditLog, AuditLog.action == "sandbox.execute")

    for headers in (viewer_headers, analyst_headers, developer_headers):
        denied = await http_client.post(
            f"{API}/sandbox/execute", headers=headers, json={"code": "print('never runs')"}
        )
        assert denied.status_code == 403
        assert "sandbox:execute" in denied.json()["detail"]
        assert calls == []

    unavailable = await http_client.post(
        f"{API}/sandbox/execute", headers=admin_headers, json={"code": "print('never runs')"}
    )
    assert unavailable.status_code == 503
    assert unavailable.json()["detail"] == (
        "Sandbox execution is disabled (SANDBOX_ENABLED=false). No code was executed."
    )
    assert calls == []
    assert await _db_count(AuditLog, AuditLog.action == "sandbox.execute") == audit_before

    for payload in (
        {},
        {"code": ""},
        {"code": "x" * 20_001},
        {"code": "print(1)", "timeout_seconds": 0},
        {"code": "print(1)", "timeout_seconds": 121},
    ):
        bad = await http_client.post(f"{API}/sandbox/execute", headers=admin_headers, json=payload)
        assert bad.status_code == 422, payload
    assert calls == []


async def test_sandbox_execute_mocked_available_path_audits_without_code(
    http_client, admin_headers, monkeypatch
):
    _fake_available_probes(monkeypatch)
    code = "print('sandbox ok')"
    received: list[tuple[str, int | None]] = []
    fake_sha = hashlib.sha256(code.encode("utf-8")).hexdigest()

    async def _fake_run_sandbox(source: str, *, timeout_seconds: int | None = None):
        received.append((source, timeout_seconds))
        return {
            "executed": True,
            "timed_out": False,
            "exit_code": 0,
            "duration_ms": 12.5,
            "timeout_seconds": timeout_seconds,
            "stdout": "sandbox ok\n",
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
            "code_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
            "code_bytes": len(source.encode("utf-8")),
            "container": {"name": "mcpguard-sandbox-pytest0001", "image": settings.sandbox_image},
            "isolation": {"network": "none", "read_only_root": True},
            "notes": list(sandbox_service.SANDBOX_NOTES),
        }

    monkeypatch.setattr("app.api.routers.sandbox.run_sandbox", _fake_run_sandbox)

    status = await http_client.get(f"{API}/sandbox/status?fresh=true", headers=admin_headers)
    assert status.status_code == 200, status.text
    status_body = status.json()
    assert status_body["enabled"] is True
    assert status_body["execution_available"] is True
    assert status_body["reason"] is None
    assert status_body["docker"] == {
        "cli_found": True,
        "daemon_reachable": True,
        "server_version": "27.0.0-pytest",
    }
    assert status_body["image"] == {"name": "mcpguard-sandbox:pytest", "present": True}
    assert status_body["limits"]["timeout_seconds"] == 5

    audit_before = {entry.id for entry in await _audit_entries("sandbox.execute")}
    response = await http_client.post(
        f"{API}/sandbox/execute", headers=admin_headers, json={"code": code, "timeout_seconds": 2}
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["executed"] is True
    assert body["exit_code"] == 0
    assert body["timed_out"] is False
    assert body["stdout"] == "sandbox ok\n"
    assert body["code_sha256"] == fake_sha
    assert body["container"]["name"] == "mcpguard-sandbox-pytest0001"
    assert received == [(code, 2)]

    # Requested timeouts above the configured maximum are clamped to the configured limit;
    # omitted timeouts use the configured default.
    clamped = await http_client.post(
        f"{API}/sandbox/execute",
        headers=admin_headers,
        json={"code": code, "timeout_seconds": 120},
    )
    assert clamped.status_code == 200, clamped.text
    assert received[-1] == (code, 5)
    defaulted = await http_client.post(
        f"{API}/sandbox/execute", headers=admin_headers, json={"code": code}
    )
    assert defaulted.status_code == 200, defaulted.text
    assert received[-1] == (code, 5)

    new_entries = [
        entry
        for entry in await _audit_entries("sandbox.execute")
        if entry.id not in audit_before
    ]
    assert len(new_entries) == 3
    for entry in new_entries:
        assert entry.actor_email == ADMIN_EMAIL
        assert entry.resource_type == "sandbox"
        assert entry.resource_id == "mcpguard-sandbox-pytest0001"
        assert entry.outcome == "success"
        assert entry.details["executed"] is True
        assert entry.details["timed_out"] is False
        assert entry.details["exit_code"] == 0
        assert entry.details["duration_ms"] == 12.5
        assert entry.details["code_sha256"] == fake_sha
        assert entry.details["code_bytes"] == len(code.encode("utf-8"))
        assert entry.details["image"] == "mcpguard-sandbox:pytest"
        assert "code" not in entry.details
        assert code not in json.dumps(entry.details)
        assert "sandbox ok" not in json.dumps(entry.details)
    assert {entry.details["timeout_seconds"] for entry in new_entries} == {2, 5}

    # A runtime spawn failure returns 503 and is audited as a failed attempt.
    async def _explode(source: str, *, timeout_seconds: int | None = None):
        raise sandbox_service.SandboxRuntimeError(
            "Sandbox runtime failed to start (FileNotFoundError). No code was executed."
        )

    monkeypatch.setattr("app.api.routers.sandbox.run_sandbox", _explode)
    audit_before_failure = {entry.id for entry in await _audit_entries("sandbox.execute")}
    failed = await http_client.post(
        f"{API}/sandbox/execute", headers=admin_headers, json={"code": code, "timeout_seconds": 1}
    )
    assert failed.status_code == 503
    assert "No code was executed." in failed.json()["detail"]
    failure_entries = [
        entry
        for entry in await _audit_entries("sandbox.execute")
        if entry.id not in audit_before_failure
    ]
    assert len(failure_entries) == 1
    failure_entry = failure_entries[0]
    assert failure_entry.outcome == "failure"
    assert failure_entry.resource_id is None
    assert failure_entry.details["executed"] is False
    assert failure_entry.details["error"] == "SandboxRuntimeError"
    assert failure_entry.details["timeout_seconds"] == 1
    assert failure_entry.details["code_sha256"] == fake_sha
    assert failure_entry.actor_email == ADMIN_EMAIL
    assert code not in json.dumps(failure_entry.details)


async def test_health_reports_component_status_and_degrades_gracefully(
    http_client, monkeypatch
):
    monkeypatch.setattr(settings, "sandbox_enabled", False)
    monkeypatch.setattr(sandbox_service.shutil, "which", lambda name: None)
    monkeypatch.setattr(settings, "graph_backend", "networkx")
    sandbox_service.clear_docker_probe_cache()

    response = await http_client.get("/api/health")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "ok"
    assert body["database"] == {"ok": True, "error": None}
    assert body["gateway"]["transport"] == "MCP Streamable HTTP"
    assert body["gateway"]["endpoint"] == "/mcp/gateway"
    assert body["gateway"]["registered_servers"] == await _db_count(McpServer)
    assert body["gateway"]["trusted_servers"] == await _db_count(
        McpServer, McpServer.trust_status == "trusted"
    )
    assert body["gateway"]["registered_tools"] == await _db_count(McpTool)
    assert body["events"]["stored"] == await _db_count(RequestEvent)
    assert "live_subscribers" in body["events"]

    components = body["components"]
    assert components["semantic_classifier"] == {
        "available": True,
        "model_version": "semantic-v1.1.0",
        "threshold": 0.55,
        "error": None,
    }
    assert components["behavior_models"] == {
        "profiles": await _db_count(BehavioralProfile),
        "active_profiles": await _db_count(
            BehavioralProfile, BehavioralProfile.status == "active"
        ),
        "model_versions": await _db_count(
            ModelVersion, ModelVersion.model_type == "behavioral_iforest"
        ),
    }
    assert components["graph"] == {"backend": "networkx", "neo4j_configured": False}
    sandbox = components["sandbox"]
    assert sandbox["enabled"] is False
    assert sandbox["execution_available"] is False
    assert sandbox["fail_closed"] is True
    assert "No code was executed." in sandbox["reason"]
    assert components["evaluation"] == {
        "dataset_available": True,
        "version": "1.0.0",
        "scenario_count": 80,
        "dataset_sha256": DATASET_SHA256,
        "error": None,
    }
    assert str(settings.model_dir) not in response.text

    # Optional-component failures must never break liveness or expose stack traces.
    def _boom(*args, **kwargs):
        raise RuntimeError("pytest component failure")

    monkeypatch.setattr("app.api.routers.health.sandbox_status", _boom)
    monkeypatch.setattr("app.api.routers.health.get_semantic_detector", _boom)
    monkeypatch.setattr("app.api.routers.health.load_dataset", _boom)
    degraded = await http_client.get("/api/health")
    assert degraded.status_code == 200, degraded.text
    degraded_body = degraded.json()
    assert degraded_body["status"] == "ok"
    degraded_components = degraded_body["components"]
    assert degraded_components["semantic_classifier"]["available"] is False
    assert "RuntimeError" in degraded_components["semantic_classifier"]["error"]
    assert degraded_components["sandbox"] == {
        "enabled": bool(settings.sandbox_enabled),
        "execution_available": False,
        "reason": "Sandbox status check failed. No code was executed.",
        "fail_closed": True,
        "error": "RuntimeError",
    }
    assert degraded_components["evaluation"]["dataset_available"] is False
    assert degraded_components["evaluation"]["scenario_count"] is None
    assert degraded_components["evaluation"]["dataset_sha256"] is None
    assert "RuntimeError" in degraded_components["evaluation"]["error"]
    assert "pytest component failure" not in degraded.text
    assert degraded_components["behavior_models"]["profiles"] == await _db_count(BehavioralProfile)
