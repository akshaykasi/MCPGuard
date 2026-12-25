"""Explainable risk scoring and action aggregation.

Scores are heuristic prioritization aids, not scientifically calibrated
probabilities. Explicit denial or a confirmed policy violation always overrides a
low numerical score, and the breakdown records why.
"""

from __future__ import annotations

from typing import Any

from app.security.models import (
    Finding,
    PolicyOutcome,
    RequestEvaluation,
    RiskLevel,
    SEVERITY_WEIGHTS,
)

DEFAULT_WEIGHTS = {
    "prompt_injection": 0.30,
    "authorization": 0.25,
    "sensitive_data": 0.20,
    "tool_integrity": 0.15,
    "behavioral": 0.10,
}

CATEGORY_MAP = {
    "prompt_injection": "prompt_injection",
    "suspicious_tool_response": "prompt_injection",
    "unauthorized_tool_access": "authorization",
    "suspicious_arguments": "authorization",
    "excessive_tool_permissions": "authorization",
    "sensitive_data_exposure": "sensitive_data",
    "tool_metadata_change": "tool_integrity",
    "untrusted_server_activity": "tool_integrity",
    "suspicious_request_frequency": "behavioral",
    "abnormal_tool_usage": "behavioral",
}

DEFAULT_THRESHOLDS = {
    "medium_min": 30,
    "allow_max": 59,
    "approval_min": 60,
    "block_min": 60,
    "critical_min": 80,
}


def normalize_weights(raw: dict[str, Any] | None) -> dict[str, float]:
    weights = {**DEFAULT_WEIGHTS}
    if raw:
        for key in DEFAULT_WEIGHTS:
            if key in raw:
                try:
                    value = max(0.0, float(raw[key]))
                except (TypeError, ValueError):
                    continue
                weights[key] = value

    total = sum(weights.values())
    if total <= 0:
        return {**DEFAULT_WEIGHTS}
    return {key: value / total for key, value in weights.items()}


def classify(score: int) -> RiskLevel:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def _category_raw_score(findings: list[Finding], category: str) -> float:
    scores = [
        SEVERITY_WEIGHTS.get(finding.severity, 0.5) * max(0.0, min(1.0, finding.confidence))
        for finding in findings
        if CATEGORY_MAP.get(finding.category) == category
    ]
    if not scores:
        return 0.0
    scores.sort(reverse=True)
    # Multiple independent indicators increase confidence, with diminishing returns.
    return min(1.0, scores[0] + sum(score * 0.15 for score in scores[1:]))


def compute_risk(
    *,
    findings: list[Finding],
    policy_outcome: PolicyOutcome,
    access_failure: bool,
    weights: dict[str, Any] | None,
    thresholds: dict[str, Any] | None = None,
    response_mode: bool = False,
    approval_reason: str | None = None,
) -> RequestEvaluation:
    normalized_weights = normalize_weights(weights)
    threshold_config = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    category_scores: dict[str, float] = {
        category: _category_raw_score(findings, category) for category in DEFAULT_WEIGHTS
    }
    overrides: list[str] = []

    if access_failure:
        category_scores["authorization"] = 1.0
        overrides.append(
            "An explicit registry or authorization failure was confirmed; the numerical score is overridden."
        )
    if policy_outcome.rate_limited:
        category_scores["behavioral"] = max(category_scores["behavioral"], 0.9)
        overrides.append("A configured rate-limit policy was exceeded.")
    if policy_outcome.decision == "block":
        category_scores["authorization"] = max(category_scores["authorization"], 0.95)
        overrides.append("A configured policy or hard security control requires a block.")
    if approval_reason:
        category_scores["authorization"] = max(category_scores["authorization"], 0.55)

    breakdown_categories: dict[str, Any] = {}
    total_float = 0.0
    for category, weight in normalized_weights.items():
        raw = round(category_scores.get(category, 0.0), 4)
        contribution = round(raw * weight * 100, 2)
        total_float += contribution
        breakdown_categories[category] = {
            "raw_score": raw,
            "normalized_score": raw,
            "weight": round(weight, 4),
            "weighted_contribution": contribution,
            "finding_rule_ids": sorted(
                {
                    finding.rule_id
                    for finding in findings
                    if CATEGORY_MAP.get(finding.category) == category
                }
            ),
        }

    score = int(round(min(100.0, max(0.0, total_float))))
    if access_failure:
        score = 100
    elif policy_outcome.decision == "block":
        score = max(score, 60)
    # A critical explicit finding is a stronger signal than its weighted share alone.
    if any(
        finding.severity == "critical" and finding.recommended_action == "block"
        for finding in findings
    ):
        score = max(score, 80)
    if any(
        finding.severity == "high"
        and finding.recommended_action == "block"
        and finding.category
        in {
            "prompt_injection",
            "suspicious_tool_response",
            "suspicious_arguments",
            "sensitive_data_exposure",
        }
        for finding in findings
    ):
        score = max(score, 60)
    if policy_outcome.rate_limited:
        score = max(score, 60)
    score = min(100, score)
    level = classify(score)

    # ---- Decision aggregation: deny overrides; explicit controls outrank scores.
    hard_finding_block = any(
        finding.recommended_action == "block"
        and finding.severity in {"high", "critical"}
        and not (finding.category == "sensitive_data_exposure" and finding.metadata.get("subtype") == "personal_data")
        for finding in findings
    )
    has_secret_block = any(
        finding.category == "sensitive_data_exposure"
        and finding.metadata.get("subtype") in {"api_key", "private_key", "auth_token", "connection_string"}
        and finding.recommended_action == "block"
        for finding in findings
    )
    approval_finding = any(finding.recommended_action == "require_approval" for finding in findings)
    redaction_finding = any(
        finding.category == "sensitive_data_exposure"
        and finding.metadata.get("subtype") == "personal_data"
        for finding in findings
    )

    if access_failure or policy_outcome.decision == "block" or hard_finding_block or has_secret_block:
        decision = "block"
    elif policy_outcome.decision == "require_approval" or approval_finding:
        decision = "require_approval"
    elif score >= int(threshold_config.get("critical_min", 80)):
        decision = "block"
    elif response_mode and score >= int(threshold_config.get("approval_min", 60)):
        decision = "block"
    elif score >= int(threshold_config.get("approval_min", 60)):
        decision = "require_approval"
    else:
        decision = "allow"

    # If an access check failed but somehow no finding was available, never allow.
    if access_failure and decision != "block":
        decision = "block"

    # Redaction is a response-only mitigation; request-body PII should be governed
    # by the tool's explicit policy instead of silently mutating arguments.
    redaction_required = redaction_finding and (
        response_mode or (policy_outcome.matches and any(m.policy_type == "data_access" for m in policy_outcome.matches))
    )

    reasons: list[str] = []
    if policy_outcome.matches:
        reasons.extend(match.reason for match in policy_outcome.matches if match.action != "allow")
    reasons.extend(overrides)
    if approval_finding and decision == "require_approval":
        reasons.append("A human approval is required for these exact arguments.")
    if not reasons:
        reasons.append("No blocking policy or high-severity indicator was confirmed.")

    breakdown = {
        "weights": normalized_weights,
        "categories": breakdown_categories,
        "total": score,
        "level": level,
        "thresholds": threshold_config,
        "overrides": overrides,
        "methodology": (
            "Weighted, normalized category heuristics. Scores prioritize analyst attention "
            "and are not validated probabilities of maliciousness."
        ),
        "redaction_required": redaction_required,
    }

    return RequestEvaluation(
        decision=decision,  # type: ignore[arg-type]
        risk_score=score,
        risk_level=level,
        risk_breakdown=breakdown,
        findings=findings,
        policy_outcome=policy_outcome,
        reasons=reasons,
        authorization_failure=access_failure,
        approval_reason=approval_reason,
        response_flagged=response_mode,
    )
