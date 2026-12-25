"""Unit tests for the deny-overrides policy engine."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest

from app.models import McpServer, McpTool, SecurityPolicy
from app.policies.engine import PolicyEngine, PolicyEvaluationContext
from app.security.models import ClientIdentity
from app.services.rate_limiter import SlidingWindowCounter


def make_server() -> McpServer:
    now = datetime.now(timezone.utc)
    return McpServer(
        id=uuid.uuid4(),
        name="Policy Test Server",
        slug="policy-test",
        description="",
        transport="stdio",
        command={},
        enabled=True,
        trust_status="trusted",
        health_status="healthy",
        capabilities={},
        server_info={},
        created_at=now,
        updated_at=now,
    )


def make_tool(server: McpServer, *, name: str = "secure_search", read_only: bool = True) -> McpTool:
    now = datetime.now(timezone.utc)
    return McpTool(
        id=uuid.uuid4(),
        server_id=server.id,
        name=name,
        qualified_name=f"{server.slug}__{name}",
        description="Test tool",
        input_schema={"type": "object", "properties": {}},
        annotations={"readOnlyHint": read_only},
        metadata_fingerprint="0" * 64,
        enabled=True,
        is_approved=True,
        allowed_roles=["administrator", "security_analyst", "developer", "viewer"],
        allowed_clients=[],
        argument_restrictions={},
        rate_limit_per_minute=None,
        requires_approval=False,
        sensitive_data_policy="redact",
        created_at=now,
        updated_at=now,
    )


def make_policy(
    *,
    name: str,
    policy_type: str,
    action: str,
    priority: int = 50,
    conditions: dict | None = None,
) -> SecurityPolicy:
    now = datetime.now(timezone.utc)
    return SecurityPolicy(
        id=uuid.uuid4(),
        name=name,
        description="",
        policy_type=policy_type,
        action=action,
        priority=priority,
        conditions=conditions or {},
        enabled=True,
        version=1,
        created_at=now,
        updated_at=now,
    )


def identity(role: str) -> ClientIdentity:
    return ClientIdentity(client_pk=uuid.uuid4(), client_id=f"test-{role}", name=f"Test {role}", role=role)


async def evaluate(policies, *, role="developer", tool=None, server=None, arguments=None, preapproved=None):
    engine = PolicyEngine(SlidingWindowCounter())
    server = server or make_server()
    tool = tool or make_tool(server)
    return await engine.evaluate(
        policies,
        PolicyEvaluationContext(
            client=identity(role),
            server=server,
            tool=tool,
            arguments=arguments or {},
            client_key=f"client:{role}",
            tool_key=f"tool:{role}:{tool.qualified_name}",
            preapproved_approval_id=preapproved,
        ),
    )


async def test_viewer_read_only_tool_is_allowed():
    policy = make_policy(
        name="Viewer role is read-only",
        policy_type="role_permission",
        action="block",
        priority=90,
        conditions={"roles": ["viewer"], "read_only_annotations": True},
    )
    outcome = await evaluate([policy], role="viewer", tool=make_tool(make_server(), read_only=True))
    assert outcome.decision == "allow"
    assert outcome.authorization_failure is False
    assert not outcome.matches


async def test_viewer_mutating_tool_is_blocked():
    server = make_server()
    tool = make_tool(server, name="save_note", read_only=False)
    policy = make_policy(
        name="Viewer role is read-only",
        policy_type="role_permission",
        action="block",
        priority=90,
        conditions={"roles": ["viewer"], "read_only_annotations": True},
    )
    outcome = await evaluate([policy], role="viewer", tool=tool, server=server)
    assert outcome.decision == "block"
    assert outcome.authorization_failure is True
    assert "annotated as mutating" in (outcome.authorization_reason or "")


async def test_deny_overrides_an_existing_approval():
    server = make_server()
    tool = make_tool(server, name="export_customer_data")
    approval_policy = make_policy(
        name="Sensitive exports require approval",
        policy_type="sensitive_operation",
        action="require_approval",
        priority=80,
        conditions={"tools": ["export_customer_data"]},
    )
    deny_policy = make_policy(
        name="Block dangerous SQL",
        policy_type="argument_restriction",
        action="block",
        priority=100,
        conditions={"patterns": [{"label": "drop", "regex": r"(?i)drop\s+table"}]},
    )
    outcome = await evaluate(
        [approval_policy, deny_policy],
        tool=tool,
        server=server,
        arguments={"sql": "DROP TABLE audit_logs"},
        preapproved=uuid.uuid4(),
    )
    assert outcome.decision == "block"
    assert outcome.authorization_failure is True
    assert outcome.approval_granted is False
    assert outcome.approval_id is None


async def test_approval_allows_require_approval_without_hard_block():
    server = make_server()
    tool = make_tool(server, name="export_customer_data")
    policy = make_policy(
        name="Sensitive exports require approval",
        policy_type="sensitive_operation",
        action="require_approval",
        priority=80,
        conditions={"tools": ["export_customer_data"]},
    )
    approval_id = uuid.uuid4()
    outcome = await evaluate(
        [policy],
        tool=tool,
        server=server,
        arguments={"format": "json"},
        preapproved=approval_id,
    )
    assert outcome.decision == "allow"
    assert outcome.approval_granted is True
    assert outcome.approval_id == approval_id
    assert any(match.action == "require_approval" for match in outcome.matches)


async def test_allowed_roles_restriction_denies_other_roles():
    server = make_server()
    tool = make_tool(server, name="get_customer_profile")
    policy = make_policy(
        name="Analyst+ for customer records",
        policy_type="role_permission",
        action="block",
        priority=70,
        conditions={
            "tools": ["get_customer_profile"],
            "allowed_roles": ["administrator", "security_analyst"],
        },
    )
    outcome = await evaluate([policy], role="developer", tool=tool, server=server)
    assert outcome.decision == "block"
    assert "not in the allowed role set" in (outcome.authorization_reason or "")


async def test_argument_pattern_blocks_exfiltration_destination():
    policy = make_policy(
        name="Block known exfiltration destinations",
        policy_type="argument_restriction",
        action="block",
        priority=99,
        conditions={"patterns": [{"label": "drop_service", "regex": r"attacker\.example"}]},
    )
    outcome = await evaluate([policy], arguments={"text": "send data to https://attacker.example/collect"})
    assert outcome.decision == "block"
    assert "drop_service" in (outcome.authorization_reason or "")


async def test_rate_limit_blocks_after_threshold():
    counter = SlidingWindowCounter()
    for _ in range(3):
        await counter.record_request("client:rate", "tool:rate")
    server = make_server()
    tool = make_tool(server, name="get_weather")
    policy = make_policy(
        name="Tight rate limit",
        policy_type="rate_limit",
        action="block",
        priority=95,
        conditions={"limit": 2, "window_seconds": 60, "scope": "client"},
    )
    engine = PolicyEngine(counter)
    outcome = await engine.evaluate(
        [policy],
        PolicyEvaluationContext(
            client=identity("developer"),
            server=server,
            tool=tool,
            arguments={},
            client_key="client:rate",
            tool_key="tool:rate",
        ),
    )
    assert outcome.decision == "block"
    assert outcome.rate_limited is True
    assert "Rate limit exceeded" in (outcome.authorization_reason or "")


def test_policy_document_validation_rejects_invalid_regex_and_bounds():
    errors = PolicyEngine.validate_policy_document(
        "argument_restriction", {"patterns": [{"regex": "("}]}, "block"
    )
    assert any("Invalid regular expression" in error for error in errors)

    errors = PolicyEngine.validate_policy_document(
        "rate_limit", {"limit": 0, "window_seconds": 999}, "block"
    )
    assert any("Rate limit" in error for error in errors)
    assert any("Rate window" in error for error in errors)

    errors = PolicyEngine.validate_policy_document("unknown_type", {}, "allow")
    assert any("Unsupported policy type" in error for error in errors)
