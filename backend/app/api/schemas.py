"""Validated request schemas for management APIs."""

from __future__ import annotations

import uuid
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginRequest(StrictModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class UserCreate(StrictModel):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=150)
    password: str = Field(min_length=10, max_length=128)
    role: Literal["administrator", "security_analyst", "developer", "viewer"]


class UserUpdate(StrictModel):
    full_name: str | None = Field(default=None, min_length=1, max_length=150)
    password: str | None = Field(default=None, min_length=10, max_length=128)
    role: Literal["administrator", "security_analyst", "developer", "viewer"] | None = None
    is_active: bool | None = None


class ClientCreate(StrictModel):
    name: str = Field(min_length=2, max_length=150)
    description: str = Field(default="", max_length=1000)
    role: Literal["administrator", "security_analyst", "developer", "viewer"]


class ClientUpdate(StrictModel):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=1000)
    role: Literal["administrator", "security_analyst", "developer", "viewer"] | None = None
    is_active: bool | None = None


class ServerCreate(StrictModel):
    name: str = Field(min_length=2, max_length=150)
    description: str = Field(default="", max_length=2000)
    transport: Literal["stdio", "streamable_http"] = "stdio"
    entrypoint: str | None = Field(default=None, max_length=500, description="Project-relative .py entrypoint for stdio")
    url: str | None = Field(default=None, max_length=500, description="Allowlisted upstream MCP URL")

    @field_validator("entrypoint")
    @classmethod
    def no_absolute_entrypoint(cls, value: str | None) -> str | None:
        if value and (value.startswith("/") or value.startswith("\\") or ":" in value or ".." in value):
            raise ValueError("Entrypoint must be a project-relative path inside the allowed server root")
        return value


class ServerPatch(StrictModel):
    enabled: bool | None = None
    trust_status: Literal["pending", "trusted", "untrusted"] | None = None
    description: str | None = Field(default=None, max_length=2000)


class BaselineApproveRequest(StrictModel):
    tool_names: list[str] | None = Field(default=None, max_length=500)
    notes: str = Field(default="", max_length=1000)


class ToolPermissionUpdate(StrictModel):
    allowed_roles: list[Literal["administrator", "security_analyst", "developer", "viewer"]] | None = None
    allowed_clients: list[str] | None = None
    argument_restrictions: dict[str, Any] | None = None
    rate_limit_per_minute: int | None = Field(default=None, ge=1, le=10_000)
    requires_approval: bool | None = None
    sensitive_data_policy: Literal["allow", "redact", "block"] | None = None
    enabled: bool | None = None


class PolicyCreate(StrictModel):
    name: str = Field(min_length=2, max_length=200)
    description: str = Field(default="", max_length=4000)
    policy_type: Literal[
        "tool_denylist",
        "tool_allowlist",
        "server_restriction",
        "role_permission",
        "argument_restriction",
        "sensitive_operation",
        "rate_limit",
        "data_access",
    ]
    conditions: dict[str, Any]
    action: Literal["allow", "block", "require_approval", "monitor"]
    priority: int = Field(default=50, ge=0, le=1000)
    enabled: bool = True


class PolicyUpdate(StrictModel):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    conditions: dict[str, Any] | None = None
    action: Literal["allow", "block", "require_approval", "monitor"] | None = None
    priority: int | None = Field(default=None, ge=0, le=1000)
    enabled: bool | None = None
    change_note: str = Field(default="", max_length=1000)


class PolicyEvaluateRequest(StrictModel):
    tool_name: str = Field(min_length=1, max_length=320)
    arguments: dict[str, Any] = Field(default_factory=dict)
    role: Literal["administrator", "security_analyst", "developer", "viewer"] | None = None
    draft_policy: PolicyCreate | None = None


class ApprovalDecision(StrictModel):
    decision: Literal["approve", "reject"]
    note: str = Field(default="", max_length=2000)


class ThreatStatusUpdate(StrictModel):
    status: Literal["investigating", "resolved", "false_positive", "open"]
    resolution_note: str = Field(default="", max_length=2000)


class DetectionRuleUpdate(StrictModel):
    enabled: bool | None = None
    severity: Literal["low", "medium", "high", "critical"] | None = None


class SettingsUpdate(StrictModel):
    key: Literal["risk_weights", "thresholds", "gateway", "detection", "notifications", "retention"]
    value: dict[str, Any]

    @field_validator("value")
    @classmethod
    def bounded(cls, value: dict[str, Any]) -> dict[str, Any]:
        if len(str(value)) > 20_000:
            raise ValueError("Settings payload is too large")
        return value


class LabRunRequest(StrictModel):
    categories: list[str] | None = Field(default=None, max_length=30)


class BenchmarkRequest(StrictModel):
    tool_name: str | None = Field(default=None, max_length=320)
    categories: list[str] | None = Field(default=None, max_length=30)
    arguments: dict[str, Any] = Field(default_factory=dict)
    iterations: int = Field(default=8, ge=3, le=20)


class AlertAcknowledge(StrictModel):
    note: str = Field(default="", max_length=1000)


class ApprovalCreateInternal(BaseModel):
    """Internal-only shape documented for completeness; not exposed as a route."""

    request_id: uuid.UUID
    note: str = ""
