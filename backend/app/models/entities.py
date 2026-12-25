"""Database entities for MCPGuard.

All identifiers are UUIDs and all timestamps are stored as timezone-aware UTC
values. JSON columns keep flexible policy/rule/configuration documents while the
security-critical columns remain strongly typed for indexing and constraints.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def new_uuid() -> uuid.UUID:
    return uuid.uuid4()


def default_utc() -> datetime:
    return datetime.now(timezone.utc)


class Role(Base):
    __tablename__ = "roles"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    permissions: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)

    users: Mapped[list[User]] = relationship(back_populates="role")
    clients: Mapped[list[Client]] = relationship(back_populates="role")


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(150), default="", nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("roles.id"), nullable=False, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    role: Mapped[Role] = relationship(back_populates="users", lazy="joined")


class Client(Base):
    __tablename__ = "clients"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    client_id: Mapped[str] = mapped_column(String(80), unique=True, index=True, nullable=False)
    api_key_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    api_key_prefix: Mapped[str] = mapped_column(String(24), default="", nullable=False)
    role_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("roles.id"), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    role: Mapped[Role] = relationship(back_populates="clients", lazy="joined")


class McpServer(Base):
    __tablename__ = "mcp_servers"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), unique=True, index=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    transport: Mapped[str] = mapped_column(String(20), default="stdio", nullable=False)
    command: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    trust_status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False, index=True)
    health_status: Mapped[str] = mapped_column(String(20), default="unknown", nullable=False, index=True)
    capabilities: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    server_info: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=default_utc, onupdate=default_utc, nullable=False
    )

    tools: Mapped[list[McpTool]] = relationship(back_populates="server", cascade="all, delete-orphan")
    baselines: Mapped[list[ToolBaseline]] = relationship(back_populates="server", cascade="all, delete-orphan")

    __table_args__ = (Index("ix_mcp_servers_enabled_trust", "enabled", "trust_status"),)


class McpTool(Base):
    __tablename__ = "mcp_tools"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    server_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("mcp_servers.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    qualified_name: Mapped[str] = mapped_column(String(320), unique=True, index=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    input_schema: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    annotations: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    metadata_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_approved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    allowed_roles: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    allowed_clients: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    argument_restrictions: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    rate_limit_per_minute: Mapped[int | None] = mapped_column(Integer, nullable=True)
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    sensitive_data_policy: Mapped[str] = mapped_column(String(20), default="redact", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=default_utc, onupdate=default_utc, nullable=False
    )

    server: Mapped[McpServer] = relationship(back_populates="tools")

    __table_args__ = (
        UniqueConstraint("server_id", "name", name="uq_mcp_tools_server_name"),
        Index("ix_mcp_tools_server_approved", "server_id", "is_approved"),
    )


class ToolBaseline(Base):
    __tablename__ = "tool_baselines"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    server_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("mcp_servers.id"), nullable=False, index=True)
    tool_name: Mapped[str] = mapped_column(String(200), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    metadata_snapshot: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)

    server: Mapped[McpServer] = relationship(back_populates="baselines")
    approver: Mapped[User | None] = relationship()

    __table_args__ = (
        UniqueConstraint("server_id", "tool_name", "is_active", name="uq_tool_baseline_server_tool_active"),
    )


class SecurityPolicy(Base):
    __tablename__ = "security_policies"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    policy_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    conditions: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    action: Mapped[str] = mapped_column(String(30), default="block", nullable=False)
    priority: Mapped[int] = mapped_column(Integer, default=50, nullable=False, index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=default_utc, onupdate=default_utc, nullable=False
    )

    versions: Mapped[list[PolicyVersion]] = relationship(back_populates="policy", cascade="all, delete-orphan")


class PolicyVersion(Base):
    __tablename__ = "policy_versions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    policy_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("security_policies.id"), nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    snapshot: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    changed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)

    policy: Mapped[SecurityPolicy] = relationship(back_populates="versions")

    __table_args__ = (UniqueConstraint("policy_id", "version", name="uq_policy_versions_policy_version"),)


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    rule_id: Mapped[str] = mapped_column(String(40), unique=True, index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="medium", nullable=False, index=True)
    conditions: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.7, nullable=False)
    recommended_action: Mapped[str] = mapped_column(String(30), default="monitor", nullable=False)
    remediation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=default_utc, onupdate=default_utc, nullable=False
    )


class RequestEvent(Base):
    __tablename__ = "request_events"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=default_utc, nullable=False, index=True
    )
    request_id: Mapped[str | None] = mapped_column(String(200), nullable=True, index=True)
    correlation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), default=new_uuid, nullable=False, index=True
    )
    client_pk: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("clients.id"), nullable=True, index=True)
    client_identity: Mapped[str] = mapped_column(String(150), default="unknown", nullable=False, index=True)
    client_role: Mapped[str] = mapped_column(String(50), default="unknown", nullable=False)
    server_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("mcp_servers.id"), nullable=True, index=True)
    server_name: Mapped[str] = mapped_column(String(150), default="unknown", nullable=False, index=True)
    tool_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("mcp_tools.id"), nullable=True, index=True)
    tool_name: Mapped[str] = mapped_column(String(200), default="unknown", nullable=False, index=True)
    direction: Mapped[str] = mapped_column(String(20), default="request", nullable=False)
    method: Mapped[str] = mapped_column(String(50), default="tools/call", nullable=False)
    sanitized_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    decision: Mapped[str] = mapped_column(String(30), default="allow", nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False, index=True)
    risk_level: Mapped[str] = mapped_column(String(20), default="low", nullable=False, index=True)
    primary_category: Mapped[str | None] = mapped_column(String(60), nullable=True, index=True)
    primary_rule_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    risk_breakdown: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    matched_rules: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    matched_policy: Mapped[str | None] = mapped_column(String(200), nullable=True)
    policy_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("security_policies.id"), nullable=True)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="completed", nullable=False, index=True)
    data_origin: Mapped[str] = mapped_column(String(30), default="live", nullable=False, index=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    approval_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("approval_requests.id"), nullable=True)

    __table_args__ = (
        Index("ix_request_events_created_decision", "created_at", "decision"),
        Index("ix_request_events_client_created", "client_pk", "created_at"),
        Index("ix_request_events_server_created", "server_id", "created_at"),
    )


class ThreatEvent(Base):
    __tablename__ = "threat_events"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=default_utc, onupdate=default_utc, nullable=False
    )
    rule_id: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    rule_name: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(20), default="medium", nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(250), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    server_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("mcp_servers.id"), nullable=True, index=True)
    server_name: Mapped[str] = mapped_column(String(150), default="unknown", nullable=False)
    tool_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("mcp_tools.id"), nullable=True, index=True)
    tool_name: Mapped[str] = mapped_column(String(200), default="unknown", nullable=False)
    client_pk: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("clients.id"), nullable=True)
    client_identity: Mapped[str] = mapped_column(String(150), default="unknown", nullable=False)
    status: Mapped[str] = mapped_column(String(25), default="open", nullable=False, index=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    first_observed: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)
    last_observed: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)
    recommended_mitigation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    sample_event_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("request_events.id"), nullable=True)
    data_origin: Mapped[str] = mapped_column(String(30), default="live", nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution_note: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        Index("ix_threat_events_status_last", "status", "last_observed"),
        Index("ix_threat_events_category_last", "category", "last_observed"),
    )


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=default_utc, nullable=False, index=True
    )
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    actor_email: Mapped[str] = mapped_column(String(255), default="system", nullable=False, index=True)
    actor_type: Mapped[str] = mapped_column(String(30), default="system", nullable=False)
    action: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(60), default="", nullable=False, index=True)
    resource_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(400), nullable=True)
    outcome: Mapped[str] = mapped_column(String(20), default="success", nullable=False, index=True)

    __table_args__ = (Index("ix_audit_logs_created_action", "created_at", "action"),)


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=default_utc, nullable=False, index=True
    )
    severity: Mapped[str] = mapped_column(String(20), default="high", nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(250), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    status: Mapped[str] = mapped_column(String(25), default="open", nullable=False, index=True)
    related_event_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("request_events.id"), nullable=True)
    acknowledged_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    data_origin: Mapped[str] = mapped_column(String(30), default="live", nullable=False)


class ApprovalRequest(Base):
    __tablename__ = "approval_requests"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=default_utc, nullable=False, index=True
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc) + timedelta(minutes=15), nullable=False
    )
    client_pk: Mapped[uuid.UUID] = mapped_column(ForeignKey("clients.id"), nullable=False, index=True)
    server_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("mcp_servers.id"), nullable=False, index=True)
    tool_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("mcp_tools.id"), nullable=False)
    tool_name: Mapped[str] = mapped_column(String(200), nullable=False)
    arguments_sanitized: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    args_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    reasons: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False, index=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    decision_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    request_event_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)

    __table_args__ = (Index("ix_approvals_status_created", "status", "created_at"),)


class TestCase(Base):
    __tablename__ = "test_cases"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(200), unique=True, nullable=False)
    category: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    label: Mapped[str] = mapped_column(String(20), default="benign", nullable=False, index=True)
    expected_decision: Mapped[str] = mapped_column(String(30), default="allow", nullable=False)
    expected_rule_ids: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    tool_name: Mapped[str] = mapped_column(String(200), default="secure_search", nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    data_origin: Mapped[str] = mapped_column(String(30), default="security_lab", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)


class TestResult(Base):
    __tablename__ = "test_results"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    test_case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("test_cases.id"), nullable=False, index=True)
    run_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=default_utc, nullable=False, index=True
    )
    input_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    expected_decision: Mapped[str] = mapped_column(String(30), nullable=False)
    actual_decision: Mapped[str] = mapped_column(String(30), nullable=False)
    expected_rule_ids: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    matched_rule_ids: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    baseline_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    passed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    outcome: Mapped[str] = mapped_column(String(4), default="TN", nullable=False, index=True)
    data_origin: Mapped[str] = mapped_column(String(30), default="security_lab", nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    test_case: Mapped[TestCase] = relationship()


class GatewaySetting(Base):
    __tablename__ = "gateway_settings"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    key: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    value: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=default_utc, onupdate=default_utc, nullable=False
    )
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)


# ---------------------------------------------------------------------------
# Behavioral intelligence (Isolation Forest baselines)
# ---------------------------------------------------------------------------


class ModelVersion(Base):
    __tablename__ = "model_versions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    model_type: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    version: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="candidate", nullable=False, index=True)
    artifact_path: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    artifact_sha256: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    training_meta: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    metrics: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint("model_type", "version", name="uq_model_versions_type_version"),
        Index("ix_model_versions_type_status", "model_type", "status"),
    )


class BehavioralProfile(Base):
    __tablename__ = "behavioral_profiles"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    subject_type: Mapped[str] = mapped_column(String(20), default="mcp_client", nullable=False)
    subject_id: Mapped[str] = mapped_column(String(150), nullable=False, index=True)
    subject_name: Mapped[str] = mapped_column(String(150), default="", nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="cold_start", nullable=False, index=True)
    model_version_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("model_versions.id"), nullable=True)
    sample_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    feature_names: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    feature_stats: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    drift_detected: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    drift_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    drift_reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    recent_anomaly_mean: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    recent_flag_rate: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    baseline_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    baseline_ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_trained_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_scored_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=default_utc, onupdate=default_utc, nullable=False
    )

    __table_args__ = (
        UniqueConstraint("subject_type", "subject_id", name="uq_behavioral_profiles_subject"),
    )


class AnomalyAssessment(Base):
    __tablename__ = "anomaly_assessments"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=default_utc, nullable=False, index=True
    )
    request_event_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("request_events.id"), nullable=True, index=True
    )
    client_pk: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("clients.id"), nullable=True, index=True)
    subject_id: Mapped[str] = mapped_column(String(150), nullable=False, index=True)
    subject_name: Mapped[str] = mapped_column(String(150), default="", nullable=False)
    model_version_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("model_versions.id"), nullable=True)
    model_version: Mapped[str] = mapped_column(String(40), default="", nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="cold_start", nullable=False, index=True)
    features: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    raw_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_anomaly: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    threshold: Mapped[float] = mapped_column(Float, default=0.65, nullable=False)
    top_drivers: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)


# ---------------------------------------------------------------------------
# MCPBench-Security (evaluation datasets, runs and results)
# ---------------------------------------------------------------------------


class EvaluationDataset(Base):
    __tablename__ = "evaluation_datasets"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    version: Mapped[str] = mapped_column(String(40), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    license: Mapped[str] = mapped_column(String(160), default="", nullable=False)
    split_seed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    dataset_sha256: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    scenario_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    split_counts: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    categories: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)

    __table_args__ = (
        UniqueConstraint("name", "version", name="uq_evaluation_datasets_name_version"),
    )


class EvaluationCase(Base):
    __tablename__ = "evaluation_cases"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    dataset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("evaluation_datasets.id"), nullable=False, index=True)
    scenario_id: Mapped[str] = mapped_column(String(40), nullable=False)
    split: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    subcategory: Mapped[str] = mapped_column(String(80), default="", nullable=False)
    label: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    expected_decision: Mapped[str] = mapped_column(String(30), nullable=False)
    title: Mapped[str] = mapped_column(String(250), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    input: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    tags: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)

    __table_args__ = (
        UniqueConstraint("dataset_id", "scenario_id", name="uq_evaluation_cases_dataset_scenario"),
        UniqueConstraint("dataset_id", "content_hash", name="uq_evaluation_cases_dataset_hash"),
        Index("ix_evaluation_cases_dataset_split", "dataset_id", "split"),
    )


class EvaluationRun(Base):
    __tablename__ = "evaluation_runs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    dataset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("evaluation_datasets.id"), nullable=False, index=True)
    dataset_version: Mapped[str] = mapped_column(String(40), default="", nullable=False)
    baseline: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    split: Mapped[str] = mapped_column(String(16), default="test", nullable=False)
    seed: Mapped[int] = mapped_column(Integer, default=42, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="running", nullable=False, index=True)
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    metrics: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    confusion: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    latency: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    per_category: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    data_origin: Mapped[str] = mapped_column(String(30), default="evaluation", nullable=False)


class EvaluationResult(Base):
    __tablename__ = "evaluation_results"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("evaluation_runs.id"), nullable=False, index=True)
    case_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("evaluation_cases.id"), nullable=True)
    scenario_id: Mapped[str] = mapped_column(String(40), nullable=False)
    category: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    subcategory: Mapped[str] = mapped_column(String(80), default="", nullable=False)
    split: Mapped[str] = mapped_column(String(16), nullable=False)
    label: Mapped[str] = mapped_column(String(20), nullable=False)
    expected_decision: Mapped[str] = mapped_column(String(30), nullable=False)
    actual_decision: Mapped[str] = mapped_column(String(30), nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    flagged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    passed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    outcome: Mapped[str] = mapped_column(String(4), default="TN", nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=default_utc, nullable=False)


# ---------------------------------------------------------------------------
# Incident investigation and sanitized replay
# ---------------------------------------------------------------------------


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=default_utc, nullable=False, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=default_utc, onupdate=default_utc, nullable=False
    )
    title: Mapped[str] = mapped_column(String(250), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="medium", nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(20), default="open", nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(60), default="", nullable=False)
    source: Mapped[str] = mapped_column(String(20), default="manual", nullable=False)
    data_origin: Mapped[str] = mapped_column(String(30), default="live", nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    assigned_to: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    replay_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_replayed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("ix_incidents_status_severity", "status", "severity"),
        Index("ix_incidents_created_status", "created_at", "status"),
    )


class IncidentEvidence(Base):
    __tablename__ = "incident_evidence"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=default_utc, nullable=False, index=True
    )
    evidence_type: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    ref_id: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    title: Mapped[str] = mapped_column(String(250), nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    data: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)

    __table_args__ = (Index("ix_incident_evidence_incident_created", "incident_id", "created_at"),)
