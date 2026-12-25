"""Explainable six-factor risk scoring and deny-overrides action aggregation.

Scores are heuristic prioritization aids, not scientifically calibrated
probabilities. Explicit denial, a confirmed policy violation, or a failed
authorization check always overrides a low numerical score.

Factor weights (experimental defaults from the MCPGuard specification):

==================  ======
Factor              Weight
==================  ======
prompt_injection    25%
behavioral          20%
graph               25%
tool_sensitivity    10%
data_sensitivity    10%
tool_integrity      10%
==================  ======

Risk bands: 0–29 low, 30–59 medium, 60–79 high, 80–100 critical.
"""

from __future__ import annotations

from typing import Any

from app.security.models import (
    SEVERITY_WEIGHTS,
    Finding,
    PolicyOutcome,
    RequestEvaluation,
    RiskLevel,
)

DEFAULT_WEIGHTS = {
    "prompt_injection": 0.25,
    "behavioral": 0.20,
    "graph": 0.25,
    "tool_sensitivity": 0.10,
    "data_sensitivity": 0.10,
    "tool_integrity": 0.10,
}

# Finding categories (produced by detectors, authorization, graph and behavior
# engines) mapped to the six explainable risk factors.
CATEGORY_MAP = {
    "prompt_injection": "prompt_injection",
    "suspicious_tool_response": "prompt_injection",
    "semantic_prompt_injection": "prompt_injection",
    "behavioral_anomaly": "behavioral",
    "abnormal_tool_usage": "behavioral",
    "suspicious_request_frequency": "behavioral",
    "graph_threat": "graph",
    "cross_server_chain": "graph",
    "unauthorized_tool_access": "tool_sensitivity",
    "suspicious_arguments": "tool_sensitivity",
    "excessive_tool_permissions": "tool_sensitivity",
    "invalid_protocol": "tool_sensitivity",
    "sensitive_data_exposure": "data_sensitivity",
    "tool_metadata_change": "tool_integrity",
    "untrusted_server_activity": "tool_integrity",
}

DEFAULT_THRESHOLDS = {
    "medium_min": 30,
    "allow_max": 59,
    "approval_min": 60,
    "block_min": 60,
    "critical_min": 80,
}

# Categories whose explicit hard block findings can independently force a block.
_HARD_BLOCK_CATEGORIES = {
    "prompt_injection",
    "suspicious_tool_response",
    "suspicious_arguments",
    "invalid_protocol",
    "tool_metadata_change",
    "untrusted_server_activity",
}


def normalize_weights(raw: dict[str, Any] | None) -> dict[str, float]:
    """Validate/normalize a weight dictionary against the six-factor model.

    Unknown keys (for example legacy ``authorization`` / ``sensitive_data``
    keys persisted by older installations) are ignored. Missing factors fall
    back to their defaults, and the result always sums to 1.0.
    """
    weights = {**DEFAULT_WEIGHTS}
    if raw:
        for key in DEFAULT_WEIGHTS:
            if key in raw:
                try:
                    value = max(0.0, float(raw[key]))
                except (TypeError, ValueError):
                    continue
                if value == value and value not in (float("inf"), float("-inf")):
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
    extra_category_scores: dict[str, float] | None = None,
    extra_context: dict[str, Any] | None = None,
) -> RequestEvaluation:
    """Combine findings and engine signals into a score and final decision.

    ``extra_category_scores`` lets numeric engines (behavior analytics, graph
    analytics) contribute a bounded 0.0–1.0 signal to a named factor. Explicit
    failures, policy blocks and hard findings still override the score.
    """
    normalized_weights = normalize_weights(weights)
    threshold_config = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    category_scores: dict[str, float] = {
        category: _category_raw_score(findings, category) for category in DEFAULT_WEIGHTS
    }
    overrides: list[str] = []

    extra_signals: dict[str, Any] = {}
    if extra_category_scores:
        for key, raw in extra_category_scores.items():
            if key not in DEFAULT_WEIGHTS:
                continue
            try:
                value = max(0.0, min(1.0, float(raw)))
            except (TypeError, ValueError):
                continue
            if value == value:
                category_scores[key] = max(category_scores.get(key, 0.0), value)
                extra_signals[key] = round(value, 4)

    if access_failure:
        category_scores["tool_sensitivity"] = 1.0
        overrides.append(
            "An explicit registry or authorization failure was confirmed; the numerical score is overridden."
        )
    if policy_outcome.rate_limited:
        category_scores["behavioral"] = max(category_scores["behavioral"], 0.9)
        overrides.append("A configured rate-limit policy was exceeded.")
    if policy_outcome.decision == "block":
        category_scores["tool_sensitivity"] = max(category_scores["tool_sensitivity"], 0.95)
        overrides.append("A configured policy or hard security control requires a block.")
    if approval_reason and policy_outcome.decision == "require_approval":
        category_scores["tool_sensitivity"] = max(category_scores["tool_sensitivity"], 0.55)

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
            "extra_signal": category in extra_signals,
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
        and finding.category in _HARD_BLOCK_CATEGORIES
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
        and not (
            finding.category == "sensitive_data_exposure"
            and finding.metadata.get("subtype") == "personal_data"
        )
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

    critical_min = int(threshold_config.get("critical_min", 80))
    approval_min = int(threshold_config.get("approval_min", 60))

    if access_failure or policy_outcome.decision == "block" or hard_finding_block or has_secret_block:
        decision = "block"
    elif policy_outcome.decision == "require_approval":
        # An explicit approval policy always routes to a human, unless denied above.
        decision = "require_approval"
    elif score >= critical_min:
        decision = "block"
    elif approval_finding:
        decision = "require_approval"
    elif response_mode and score >= approval_min:
        decision = "block"
    elif score >= approval_min:
        decision = "require_approval"
    else:
        decision = "allow"

    if access_failure and decision != "block":
        decision = "block"

    # Redaction is a response-only mitigation; request-body PII should be governed
    # by the tool's explicit policy instead of silently mutating arguments.
    redaction_required = redaction_finding and (
        response_mode
        or (
            policy_outcome.matches
            and any(m.policy_type == "data_access" for m in policy_outcome.matches)
        )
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
        "extra_context": extra_context or {},
        "methodology": (
            "Weighted six-factor heuristics (prompt_injection, behavioral, graph, "
            "tool_sensitivity, data_sensitivity, tool_integrity). Scores prioritize "
            "analyst attention and are not validated probabilities of maliciousness."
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
