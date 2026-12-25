"""Shared security-engine value objects.

These objects make decisions explainable and keep detector, policy, and risk
logic independently testable.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

Decision = Literal["allow", "block", "require_approval"]
RiskLevel = Literal["low", "medium", "high", "critical"]
Severity = Literal["low", "medium", "high", "critical"]

SEVERITY_WEIGHTS: dict[str, float] = {
    "low": 0.25,
    "medium": 0.5,
    "high": 0.75,
    "critical": 1.0,
}


@dataclass(slots=True)
class ClientIdentity:
    client_pk: uuid.UUID | None
    client_id: str
    name: str
    role: str


@dataclass(slots=True)
class Finding:
    rule_id: str
    rule_name: str
    category: str
    severity: Severity
    confidence: float
    description: str
    evidence: str
    explanation: str
    recommended_action: str = "monitor"
    remediation: str = ""
    source: str = "request"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "category": self.category,
            "severity": self.severity,
            "confidence": round(self.confidence, 3),
            "description": self.description,
            "evidence": self.evidence,
            "explanation": self.explanation,
            "recommended_action": self.recommended_action,
            "remediation": self.remediation,
            "source": self.source,
        }


@dataclass(slots=True)
class PolicyMatch:
    policy_id: uuid.UUID | None
    policy_name: str
    action: str
    priority: int
    reason: str
    policy_type: str = "system"


@dataclass(slots=True)
class PolicyOutcome:
    decision: Decision
    matches: list[PolicyMatch] = field(default_factory=list)
    authorization_failure: bool = False
    authorization_reason: str | None = None
    rate_limited: bool = False
    approval_granted: bool = False
    approval_id: uuid.UUID | None = None

    @property
    def matched_policy(self) -> str | None:
        return self.matches[0].policy_name if self.matches else None

    @property
    def matched_policy_id(self) -> uuid.UUID | None:
        return self.matches[0].policy_id if self.matches else None


@dataclass(slots=True)
class RequestEvaluation:
    decision: Decision
    risk_score: int
    risk_level: RiskLevel
    risk_breakdown: dict[str, Any]
    findings: list[Finding]
    policy_outcome: PolicyOutcome
    reasons: list[str]
    authorization_failure: bool = False
    approval_reason: str | None = None
    response_flagged: bool = False
    evaluated_at: datetime | None = None
