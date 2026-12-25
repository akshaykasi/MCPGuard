"""Helpers that turn deterministic security checks into explainable findings."""

from __future__ import annotations

from app.models import DetectionRule
from app.security.models import Finding
from app.security.utils import truncate


def from_rule(
    rule: DetectionRule | None,
    *,
    rule_id: str,
    evidence: str,
    explanation: str,
    source: str,
    confidence: float | None = None,
    metadata: dict | None = None,
) -> Finding:
    if rule is None:
        return Finding(
            rule_id=rule_id,
            rule_name=rule_id,
            category="unclassified",
            severity="high",
            confidence=confidence or 0.8,
            description="Deterministic security check triggered.",
            evidence=truncate(evidence, 280),
            explanation=explanation,
            recommended_action="block",
            source=source,
            metadata=metadata or {},
        )
    return Finding(
        rule_id=rule.rule_id,
        rule_name=rule.name,
        category=rule.category,
        severity=rule.severity,  # type: ignore[arg-type]
        confidence=confidence if confidence is not None else rule.confidence,
        description=rule.description,
        evidence=truncate(evidence, 280),
        explanation=explanation,
        recommended_action=rule.recommended_action,
        remediation=rule.remediation,
        source=source,
        metadata=metadata or {},
    )
