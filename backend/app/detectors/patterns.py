"""Configurable pattern-rule detector.

Detection rules are data, not hardcoded conditionals: operators can enable or
disable them and administrators can add patterns. Prompt-injection matching is
probabilistic and is deliberately presented as such.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from app.models import DetectionRule
from app.security.models import Finding, Severity
from app.security.sanitizer import mask_sensitive_text
from app.security.utils import (
    contains_hidden_markers,
    decode_embedded_base64,
    flatten_text,
    normalize_text,
    truncate,
)


class PatternRuleDetector:
    def __init__(self, rules: Iterable[DetectionRule]):
        self.rules = list(rules)

    @staticmethod
    def _sanitize_evidence(text: str, start: int, end: int, padding: int = 50) -> str:
        left = max(0, start - padding)
        right = min(len(text), end + padding)
        snippet = text[left:right].replace("\n", " ")
        return mask_sensitive_text(truncate(snippet, 280))

    @staticmethod
    def _explanation(rule: DetectionRule, labels: list[str], scope: str, extra: list[str]) -> str:
        where = "tool arguments (untrusted input)" if scope == "arguments" else "tool response (untrusted content)"
        descriptors = ", ".join(sorted(set(labels))) or "content heuristic"
        details = "; ".join(extra) if extra else "No additional transformations were required."
        return (
            f"Rule {rule.rule_id} matched {descriptors} in {where}. "
            f"This is a probabilistic content indicator, not proof of intent. {details}"
        )

    def scan_scope(
        self,
        scope: str,
        raw_text: str,
        *,
        allowed_categories: set[str] | None = None,
        source: str | None = None,
    ) -> list[Finding]:
        if not raw_text:
            return []
        findings: list[Finding] = []
        normalized = normalize_text(raw_text)
        encoded = decode_embedded_base64(raw_text)
        hidden = contains_hidden_markers(raw_text)

        for rule in self.rules:
            if not rule.enabled:
                continue
            if allowed_categories is not None and rule.category not in allowed_categories:
                continue
            conditions: dict[str, Any] = rule.conditions or {}
            if conditions.get("system_check"):
                continue
            inspected_scopes = {str(item) for item in conditions.get("inspect", ["arguments"])}
            if scope not in inspected_scopes:
                continue

            threshold = float(conditions.get("threshold", 0.55))
            matched_labels: list[str] = []
            best_weight = 0.0
            evidence = ""
            transformations: list[str] = []
            detection_texts = [("normalized", normalized)]
            if conditions.get("decode_encoded", True) and encoded:
                detection_texts.append(("base64-decoded", encoded))
                transformations.append("Base64 fragments were decoded for inspection only.")
            if conditions.get("check_hidden", False) and hidden:
                transformations.append("Hidden Unicode formatting controls were removed before matching.")
                if not matched_labels:
                    matched_labels.append("hidden_unicode_controls")

            for label, text in detection_texts:
                for definition in conditions.get("patterns", []):
                    regex = definition.get("regex")
                    if not regex:
                        continue
                    try:
                        match = re.search(regex, text, re.MULTILINE)
                    except re.error:
                        # A bad rule is surfaced through logs/validation elsewhere; fail
                        # the rule closed for this scan rather than disabling the engine.
                        continue
                    if match:
                        label_name = str(definition.get("label", "configured_pattern"))
                        matched_labels.append(label_name if label == "normalized" else f"encoded:{label_name}")
                        best_weight = max(best_weight, float(definition.get("weight", 0.6)))
                        if not evidence:
                            evidence = self._sanitize_evidence(text, match.start(), match.end())

            if not matched_labels:
                continue

            if best_weight < threshold and not (hidden and conditions.get("check_hidden")):
                continue

            confidence = min(0.99, max(float(rule.confidence) * max(best_weight, 0.55), 0.35))
            if len(set(matched_labels)) > 1:
                confidence = min(0.99, confidence + 0.04 * (len(set(matched_labels)) - 1))
            if hidden and conditions.get("check_hidden"):
                confidence = min(0.99, confidence + 0.02)
            if not evidence:
                evidence = "[hidden Unicode control characters]" if hidden else mask_sensitive_text(truncate(raw_text, 220))
            finding_source = source or ("response" if scope == "response" else "request")
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    category=rule.category,
                    severity=rule.severity,  # type: ignore[arg-type]
                    confidence=round(confidence, 3),
                    description=rule.description,
                    evidence=evidence,
                    explanation=self._explanation(rule, matched_labels, scope, transformations),
                    recommended_action=rule.recommended_action,
                    remediation=rule.remediation,
                    source=finding_source,
                    metadata={
                        "scope": scope,
                        "matched_patterns": sorted(set(matched_labels)),
                        "subtype": conditions.get("subtype", ""),
                    },
                )
            )
        return findings

    def scan_text(self, text: str, *, scope: str = "arguments") -> list[Finding]:
        """Convenience entrypoint used by tests and the security lab."""
        return self.scan_scope(scope, flatten_text(text))


def rule_severity_is_at_least(severity: str, minimum: Severity) -> bool:
    order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    return order.get(severity, 0) >= order[minimum]
