"""Consistent, sanitized API serialization helpers."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.models import (
    ApprovalRequest,
    AuditLog,
    Client,
    DetectionRule,
    GatewaySetting,
    McpServer,
    McpTool,
    PolicyVersion,
    RequestEvent,
    Role,
    SecurityAlert,
    SecurityPolicy,
    TestCase,
    TestResult,
    ThreatEvent,
    ToolBaseline,
    User,
)
from app.security.utils import canonical_tool_metadata


def iso_utc(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def serialize_role(role: Role) -> dict[str, Any]:
    return {
        "id": str(role.id),
        "name": role.name,
        "description": role.description,
        "permissions": role.permissions,
    }


def serialize_user(user: User) -> dict[str, Any]:
    return {
        "id": str(user.id),
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role.name,
        "role_description": user.role.description,
        "permissions": user.role.permissions,
        "is_active": user.is_active,
        "created_at": iso_utc(user.created_at),
        "last_login_at": iso_utc(user.last_login_at),
    }


def serialize_client(client: Client) -> dict[str, Any]:
    return {
        "id": str(client.id),
        "name": client.name,
        "client_id": client.client_id,
        "api_key_prefix": client.api_key_prefix,
        "description": client.description,
        "role": client.role.name,
        "is_active": client.is_active,
        "created_at": iso_utc(client.created_at),
        "last_seen_at": iso_utc(client.last_seen_at),
    }


def metadata_differences(baseline_metadata: dict[str, Any] | None, current_metadata: dict[str, Any]) -> list[dict[str, Any]]:
    if not baseline_metadata:
        return []
    baseline = canonical_tool_metadata(baseline_metadata)
    current = canonical_tool_metadata(current_metadata)
    diffs: list[dict[str, Any]] = []
    for field in ("name", "description", "inputSchema", "annotations"):
        if baseline.get(field) != current.get(field):
            diffs.append(
                {
                    "field": field,
                    "baseline": baseline.get(field),
                    "current": current.get(field),
                }
            )
    return diffs


def serialize_tool(
    tool: McpTool,
    *,
    server: McpServer | None = None,
    baseline: ToolBaseline | None = None,
) -> dict[str, Any]:
    current_metadata = {
        "name": tool.name,
        "description": tool.description,
        "inputSchema": tool.input_schema,
        "annotations": tool.annotations,
    }
    changed = bool(baseline and baseline.fingerprint != tool.metadata_fingerprint)
    return {
        "id": str(tool.id),
        "server_id": str(tool.server_id),
        "server_name": server.name if server else None,
        "server_slug": server.slug if server else None,
        "name": tool.name,
        "qualified_name": tool.qualified_name,
        "description": tool.description,
        "input_schema": tool.input_schema,
        "annotations": tool.annotations,
        "metadata_fingerprint": tool.metadata_fingerprint,
        "enabled": tool.enabled,
        "is_approved": tool.is_approved,
        "allowed_roles": tool.allowed_roles,
        "allowed_clients": tool.allowed_clients,
        "argument_restrictions": tool.argument_restrictions,
        "rate_limit_per_minute": tool.rate_limit_per_minute,
        "requires_approval": tool.requires_approval,
        "sensitive_data_policy": tool.sensitive_data_policy,
        "created_at": iso_utc(tool.created_at),
        "updated_at": iso_utc(tool.updated_at),
        "baseline": (
            {
                "fingerprint": baseline.fingerprint,
                "approved_at": iso_utc(baseline.approved_at),
                "is_active": baseline.is_active,
            }
            if baseline
            else None
        ),
        "metadata_changed": changed,
        "metadata_differences": metadata_differences(
            baseline.metadata_snapshot if baseline else None, current_metadata
        ),
    }


def serialize_server(server: McpServer, *, tool_count: int | None = None, approved_tool_count: int | None = None) -> dict[str, Any]:
    command = dict(server.command or {})
    return {
        "id": str(server.id),
        "name": server.name,
        "slug": server.slug,
        "description": server.description,
        "transport": server.transport,
        "entrypoint": command.get("entrypoint") if server.transport == "stdio" else None,
        "url": server.url,
        "enabled": server.enabled,
        "trust_status": server.trust_status,
        "health_status": server.health_status,
        "capabilities": server.capabilities,
        "server_info": server.server_info,
        "last_checked_at": iso_utc(server.last_checked_at),
        "last_error": server.last_error,
        "created_at": iso_utc(server.created_at),
        "updated_at": iso_utc(server.updated_at),
        "tool_count": tool_count,
        "approved_tool_count": approved_tool_count,
    }


def serialize_policy(policy: SecurityPolicy) -> dict[str, Any]:
    return {
        "id": str(policy.id),
        "name": policy.name,
        "description": policy.description,
        "policy_type": policy.policy_type,
        "conditions": policy.conditions,
        "action": policy.action,
        "priority": policy.priority,
        "enabled": policy.enabled,
        "version": policy.version,
        "created_at": iso_utc(policy.created_at),
        "updated_at": iso_utc(policy.updated_at),
    }


def serialize_policy_version(version: PolicyVersion) -> dict[str, Any]:
    return {
        "id": str(version.id),
        "policy_id": str(version.policy_id),
        "version": version.version,
        "snapshot": version.snapshot,
        "changed_by": str(version.changed_by) if version.changed_by else None,
        "created_at": iso_utc(version.created_at),
    }


def serialize_rule(rule: DetectionRule) -> dict[str, Any]:
    return {
        "id": str(rule.id),
        "rule_id": rule.rule_id,
        "name": rule.name,
        "category": rule.category,
        "description": rule.description,
        "severity": rule.severity,
        "conditions": rule.conditions,
        "confidence": rule.confidence,
        "recommended_action": rule.recommended_action,
        "remediation": rule.remediation,
        "enabled": rule.enabled,
        "updated_at": iso_utc(rule.updated_at),
    }


def serialize_event(event: RequestEvent, *, include_detail: bool = False) -> dict[str, Any]:
    payload = {
        "id": str(event.id),
        "timestamp": iso_utc(event.created_at),
        "request_id": event.request_id,
        "correlation_id": str(event.correlation_id),
        "client": event.client_identity,
        "client_role": event.client_role,
        "server": event.server_name,
        "server_id": str(event.server_id) if event.server_id else None,
        "tool": event.tool_name,
        "tool_id": str(event.tool_id) if event.tool_id else None,
        "method": event.method,
        "decision": event.decision,
        "risk_score": event.risk_score,
        "risk_level": event.risk_level,
        "threat_category": event.primary_category,
        "threat_name": event.primary_rule_name,
        "matched_policy": event.matched_policy,
        "risk_breakdown": event.risk_breakdown,
        "matched_rules": event.matched_rules,
        "latency_ms": event.latency_ms,
        "status": event.status,
        "data_origin": event.data_origin,
        "approval_id": str(event.approval_id) if event.approval_id else None,
        "error": event.error,
    }
    if include_detail:
        payload["sanitized_payload"] = event.sanitized_payload
        payload["direction"] = event.direction
        payload["policy_id"] = str(event.policy_id) if event.policy_id else None
    return payload


def serialize_threat(threat: ThreatEvent) -> dict[str, Any]:
    return {
        "id": str(threat.id),
        "created_at": iso_utc(threat.created_at),
        "updated_at": iso_utc(threat.updated_at),
        "rule_id": threat.rule_id,
        "rule_name": threat.rule_name,
        "category": threat.category,
        "severity": threat.severity,
        "title": threat.title,
        "description": threat.description,
        "server": threat.server_name,
        "server_id": str(threat.server_id) if threat.server_id else None,
        "tool": threat.tool_name,
        "tool_id": str(threat.tool_id) if threat.tool_id else None,
        "client": threat.client_identity,
        "status": threat.status,
        "occurrence_count": threat.occurrence_count,
        "first_observed": iso_utc(threat.first_observed),
        "last_observed": iso_utc(threat.last_observed),
        "recommended_mitigation": threat.recommended_mitigation,
        "sample_event_id": str(threat.sample_event_id) if threat.sample_event_id else None,
        "data_origin": threat.data_origin,
        "resolved_at": iso_utc(threat.resolved_at),
        "resolution_note": threat.resolution_note,
    }


def serialize_approval(
    approval: ApprovalRequest,
    *,
    client_name: str | None = None,
    server_name: str | None = None,
) -> dict[str, Any]:
    return {
        "id": str(approval.id),
        "created_at": iso_utc(approval.created_at),
        "expires_at": iso_utc(approval.expires_at),
        "client_id": str(approval.client_pk),
        "client_name": client_name,
        "server_id": str(approval.server_id),
        "server_name": server_name,
        "tool_id": str(approval.tool_id),
        "tool_name": approval.tool_name,
        "arguments": approval.arguments_sanitized,
        "args_fingerprint": approval.args_fingerprint,
        "risk_score": approval.risk_score,
        "reasons": approval.reasons,
        "status": approval.status,
        "decided_at": iso_utc(approval.decided_at),
        "decision_note": approval.decision_note,
        "consumed_at": iso_utc(approval.consumed_at),
        "request_event_id": str(approval.request_event_id) if approval.request_event_id else None,
    }


def serialize_alert(alert: SecurityAlert) -> dict[str, Any]:
    return {
        "id": str(alert.id),
        "created_at": iso_utc(alert.created_at),
        "severity": alert.severity,
        "title": alert.title,
        "description": alert.description,
        "status": alert.status,
        "related_event_id": str(alert.related_event_id) if alert.related_event_id else None,
        "acknowledged_by": str(alert.acknowledged_by) if alert.acknowledged_by else None,
        "acknowledged_at": iso_utc(alert.acknowledged_at),
        "data_origin": alert.data_origin,
    }


def serialize_audit(log: AuditLog) -> dict[str, Any]:
    return {
        "id": str(log.id),
        "timestamp": iso_utc(log.created_at),
        "actor": log.actor_email,
        "actor_type": log.actor_type,
        "action": log.action,
        "resource_type": log.resource_type,
        "resource_id": log.resource_id,
        "details": log.details,
        "ip_address": log.ip_address,
        "user_agent": log.user_agent,
        "outcome": log.outcome,
    }


def serialize_setting(setting: GatewaySetting) -> dict[str, Any]:
    return {
        "key": setting.key,
        "value": setting.value,
        "description": setting.description,
        "updated_at": iso_utc(setting.updated_at),
    }


def serialize_test_case(case: TestCase) -> dict[str, Any]:
    return {
        "id": str(case.id),
        "name": case.name,
        "category": case.category,
        "description": case.description,
        "label": case.label,
        "expected_decision": case.expected_decision,
        "expected_rule_ids": case.expected_rule_ids,
        "payload": case.payload,
        "tool_name": case.tool_name,
        "active": case.active,
        "data_origin": case.data_origin,
    }


def serialize_test_result(result: TestResult, case: TestCase | None = None) -> dict[str, Any]:
    return {
        "id": str(result.id),
        "run_id": str(result.run_id),
        "test_case_id": str(result.test_case_id),
        "name": case.name if case else None,
        "category": case.category if case else None,
        "description": case.description if case else None,
        "label": case.label if case else None,
        "input_summary": result.input_summary,
        "expected_decision": result.expected_decision,
        "actual_decision": result.actual_decision,
        "expected_rule_ids": result.expected_rule_ids,
        "matched_rule_ids": result.matched_rule_ids,
        "risk_score": result.risk_score,
        "latency_ms": result.latency_ms,
        "baseline_latency_ms": result.baseline_latency_ms,
        "passed": result.passed,
        "outcome": result.outcome,
        "data_origin": result.data_origin,
        "details": result.details,
        "created_at": iso_utc(result.created_at),
    }
