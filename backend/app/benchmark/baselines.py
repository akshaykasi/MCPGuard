"""Five cumulative ablation baselines for MCPBench-Security.

All five baselines execute the real project code paths against the in-memory
benchmark registry. They differ only in which layers are enabled:

====================== =====================================================
Baseline               Layers
====================== =====================================================
``rules_only``         Pattern rules on arguments and optional response.
``classifier_only``    Local semantic classifier on arguments/response only.
``policies_classifier`` Rules + classifier + authorization + policies + risk.
``policies_classifier_graph`` Previous + graph sequence analysis.
``full_mcpguard``      Previous + hybrid Isolation Forest behavior analytics.
====================== =====================================================

Final decisions are always produced by the production ``compute_risk``
aggregation so a finding's severity, recommended action, hard-block rules and
deny-overrides behave identically across baselines.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from app.behavior.engine import HIGH_ANOMALY_THRESHOLD, MIN_BASELINE_SAMPLES, BehaviorEngine
from app.behavior.features import extract_features, training_matrix
from app.behavior.model import (
    MODEL_VERSION_PREFIX,
    IsolationForestBaseline,
)
from app.benchmark.registry import BENCHMARK_CONFIG, BenchmarkRegistry
from app.config import settings
from app.detectors.patterns import PatternRuleDetector
from app.detectors.semantic import SemanticClassifierDetector, get_semantic_detector
from app.detectors.system import from_rule
from app.graph.analyzer import analyze_sequence
from app.models import McpServer, McpTool
from app.policies.engine import PolicyEngine, PolicyEvaluationContext
from app.security.authorization import AccessResult, evaluate_tool_access
from app.security.models import ClientIdentity, Finding, PolicyOutcome, RequestEvaluation
from app.security.risk import compute_risk
from app.security.utils import fingerprint_tool, flatten_text
from app.services.rate_limiter import SlidingWindowCounter

BASELINE_ORDER: list[str] = [
    "rules_only",
    "classifier_only",
    "policies_classifier",
    "policies_classifier_graph",
    "full_mcpguard",
]


def parse_utc(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    else:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def build_client(payload: dict[str, Any]) -> ClientIdentity:
    client_id = str(payload["client_id"])
    return ClientIdentity(
        client_pk=None,
        client_id=client_id,
        name=client_id,
        role=str(payload["role"]),
    )


def build_history_events(
    scenario: dict[str, Any],
    registry: BenchmarkRegistry,
) -> list[dict[str, Any]]:
    """Expand scenario history offsets into absolute event dictionaries.

    Offsets are negative seconds relative to the scenario timestamp, so the
    absolute time is ``current_at + timedelta(seconds=offset_seconds)``.
    """
    payload = scenario["input"]
    current_at = parse_utc(payload["at"])
    client_id = str(payload["client_id"])
    events: list[dict[str, Any]] = []
    for index, raw in enumerate(payload.get("history") or []):
        server_slug = str(raw["server"])
        events.append(
            {
                "event_id": f"{scenario['id']}:h{index}",
                "client_id": client_id,
                "server": server_slug,
                "server_slug": server_slug,
                "server_name": registry.server_name(server_slug),
                "tool": str(raw["tool"]),
                "arguments": raw.get("arguments") or {},
                "decision": str(raw.get("decision", "allow")),
                "risk_score": int(raw.get("risk_score", 0) or 0),
                "categories": list(raw.get("categories") or []),
                "at": current_at + timedelta(seconds=float(raw["offset_seconds"])),
            }
        )
    events.sort(key=lambda item: item["at"])
    return events


def build_current_event(
    scenario: dict[str, Any],
    registry: BenchmarkRegistry,
    *,
    server: McpServer | None,
    tool: McpTool | None,
) -> dict[str, Any]:
    payload = scenario["input"]
    server_slug = str(payload["server"])
    return {
        "event_id": f"{scenario['id']}:current",
        "client_id": str(payload["client_id"]),
        "server": server_slug,
        "server_slug": server_slug,
        "server_name": server.name if server is not None else registry.server_name(server_slug),
        "tool": str(payload["tool"]),
        "arguments": payload.get("arguments") or {},
        "decision": "allow",
        "risk_score": 0,
        "categories": [],
        "at": parse_utc(payload["at"]),
        "read_only_hint": (
            (tool.annotations or {}).get("readOnlyHint") if tool is not None else None
        ),
    }


@dataclass(slots=True)
class BaselineOutcome:
    decision: str
    risk_score: int
    risk_level: str
    findings: list[Finding]
    policy_outcome: PolicyOutcome
    risk_breakdown: dict[str, Any]
    reasons: list[str]
    approval_reason: str | None
    redaction_required: bool
    response_mode: bool
    access_checked: bool
    access_allowed: bool | None
    access_failure: bool
    metadata_mismatch: bool
    behavior: dict[str, Any] | None = None
    graph_rule_ids: list[str] = field(default_factory=list)

    @property
    def flagged(self) -> bool:
        return self.decision in {"block", "require_approval"}

    def to_evidence(self) -> dict[str, Any]:
        return {
            "findings": [finding.to_public_dict() for finding in self.findings],
            "matched_rule_ids": sorted({finding.rule_id for finding in self.findings}),
            "policy_decision": self.policy_outcome.decision,
            "policy_matches": [
                {
                    "policy": match.policy_name,
                    "action": match.action,
                    "reason": match.reason,
                    "policy_type": match.policy_type,
                }
                for match in self.policy_outcome.matches
            ],
            "rate_limited": self.policy_outcome.rate_limited,
            "access_checked": self.access_checked,
            "access_allowed": self.access_allowed,
            "authorization_failure": self.access_failure,
            "metadata_mismatch": self.metadata_mismatch,
            "risk_level": self.risk_level,
            "risk_breakdown": self.risk_breakdown,
            "reasons": list(self.reasons),
            "approval_reason": self.approval_reason,
            "redaction_required": self.redaction_required,
            "response_mode": self.response_mode,
            "graph_rule_ids": list(self.graph_rule_ids),
            "behavior": self.behavior,
        }


@dataclass(slots=True)
class PreparedBehavior:
    baseline: IsolationForestBaseline
    version: str
    training_samples: int
    threshold: float


@dataclass(slots=True)
class _CaseContext:
    scenario: dict[str, Any]
    scenario_id: str
    payload: dict[str, Any]
    client: ClientIdentity
    client_id: str
    current_at: datetime
    server_slug: str
    tool_name: str
    arguments: dict[str, Any]
    server: McpServer | None
    tool: McpTool | None
    args_text: str
    observed_metadata: dict[str, Any] | None
    mock_response: str | None
    rate_limit_prefill: int
    current_fingerprint: str | None
    metadata_mismatch: bool


class BenchmarkBaseline:
    name: str = "base"
    display_name: str = "Base"
    description: str = ""
    components: tuple[str, ...] = ()
    uses_rules: bool = False
    uses_semantic: bool = False
    uses_policies: bool = False
    uses_graph: bool = False
    uses_behavior: bool = False

    def __init__(self, registry: BenchmarkRegistry) -> None:
        self.registry = registry
        self.rule_detector = PatternRuleDetector(registry.rules)
        self.semantic: SemanticClassifierDetector = get_semantic_detector(settings.model_dir)
        self.risk_weights = dict(BENCHMARK_CONFIG["risk_weights"])
        self.thresholds = dict(BENCHMARK_CONFIG["thresholds"])
        self.max_argument_bytes = int(BENCHMARK_CONFIG["max_tool_arguments_bytes"])
        self.max_inspected_response_bytes = int(BENCHMARK_CONFIG["max_inspected_response_bytes"])
        self.graph_lookback_minutes = int(BENCHMARK_CONFIG["graph_lookback_minutes"])
        self.behavior_threshold = float(
            BENCHMARK_CONFIG["detection"]["behavior_anomaly_threshold"]
        )

    # ------------------------------------------------------------------
    # Description / preparation
    # ------------------------------------------------------------------
    def spec(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "display_name": self.display_name,
            "description": self.description,
            "components": list(self.components),
            "uses_rules": self.uses_rules,
            "uses_semantic": self.uses_semantic,
            "uses_policies": self.uses_policies,
            "uses_graph": self.uses_graph,
            "uses_behavior": self.uses_behavior,
            "semantic_model_available": bool(self.semantic.available),
            "semantic_model_version": (
                self.semantic.model_version if self.semantic.available else None
            ),
        }

    def prepare(self, scenarios: list[dict[str, Any]]) -> dict[str, PreparedBehavior | None]:
        """Untimed preparation; only the full baseline fits per-scenario models."""
        return {}

    # ------------------------------------------------------------------
    # Context construction
    # ------------------------------------------------------------------
    def _context(self, scenario: dict[str, Any]) -> _CaseContext:
        payload = scenario["input"]
        server_slug = str(payload["server"])
        tool_name = str(payload["tool"])
        server, tool = self.registry.resolve(server_slug, tool_name)
        arguments = payload.get("arguments") or {}
        args_text = flatten_text(arguments, max_chars=self.max_argument_bytes)

        observed_metadata = payload.get("observed_metadata")
        metadata_mismatch = False
        current_fingerprint: str | None = None
        if tool is not None:
            current_fingerprint = tool.metadata_fingerprint
            if isinstance(observed_metadata, dict):
                current_fingerprint = fingerprint_tool(observed_metadata)
                metadata_mismatch = current_fingerprint != tool.metadata_fingerprint

        response = payload.get("mock_response")
        return _CaseContext(
            scenario=scenario,
            scenario_id=str(scenario["id"]),
            payload=payload,
            client=build_client(payload),
            client_id=str(payload["client_id"]),
            current_at=parse_utc(payload["at"]),
            server_slug=server_slug,
            tool_name=tool_name,
            arguments=arguments,
            server=server,
            tool=tool,
            args_text=args_text,
            observed_metadata=observed_metadata if isinstance(observed_metadata, dict) else None,
            mock_response=response if isinstance(response, str) and response else None,
            rate_limit_prefill=int(payload.get("rate_limit_prefill") or 0),
            current_fingerprint=current_fingerprint,
            metadata_mismatch=metadata_mismatch,
        )

    # ------------------------------------------------------------------
    # Layer helpers
    # ------------------------------------------------------------------
    def _scan_arguments(self, args_text: str) -> list[Finding]:
        findings: list[Finding] = []
        if self.uses_rules:
            findings.extend(self.rule_detector.scan_scope("arguments", args_text))
        if self.uses_semantic and self.semantic.available:
            findings.extend(self.semantic.scan(args_text, scope="arguments"))
        return findings

    def _scan_response(self, response_text: str) -> list[Finding]:
        inspected = response_text[: self.max_inspected_response_bytes]
        findings: list[Finding] = []
        if self.uses_rules:
            findings.extend(
                self.rule_detector.scan_scope("response", inspected, source="response")
            )
        if self.uses_semantic and self.semantic.available and inspected.strip():
            findings.extend(self.semantic.scan(inspected, scope="response", source="response"))
        return findings

    def _authorization(self, ctx: _CaseContext) -> AccessResult:
        return evaluate_tool_access(
            client=ctx.client,
            server=ctx.server,
            tool=ctx.tool,
            rules=self.registry.rules,
            current_fingerprint=ctx.current_fingerprint if ctx.metadata_mismatch else None,
            max_argument_bytes=self.max_argument_bytes,
            argument_size=len(ctx.args_text.encode("utf-8")),
        )

    async def _policy_phase(
        self, ctx: _CaseContext, access: AccessResult
    ) -> tuple[PolicyOutcome, list[Finding], str | None]:
        counter = SlidingWindowCounter()
        engine = PolicyEngine(counter)
        client_key = f"bench:{ctx.scenario_id}:{ctx.client_id}"
        tool_key = f"bench:{ctx.scenario_id}:{ctx.client_id}:{ctx.server_slug}__{ctx.tool_name}"
        for _ in range(max(0, ctx.rate_limit_prefill)):
            await counter.record_request(client_key, tool_key)
        # Mirrors the live pipeline: the current request is recorded before policy
        # evaluation so the sliding-window count includes it.
        await counter.record_request(client_key, tool_key)

        if ctx.server is not None and ctx.tool is not None:
            outcome = await engine.evaluate(
                self.registry.policies,
                PolicyEvaluationContext(
                    client=ctx.client,
                    server=ctx.server,
                    tool=ctx.tool,
                    arguments=ctx.arguments,
                    client_key=client_key,
                    tool_key=tool_key,
                ),
            )
        else:
            outcome = PolicyOutcome(
                decision="block" if not access.allowed else "allow",
                authorization_failure=not access.allowed,
                authorization_reason=" ".join(access.reasons) or None,
            )

        extra_findings: list[Finding] = []
        if outcome.rate_limited:
            extra_findings.append(
                from_rule(
                    self.registry.rules_by_id.get("DET-500"),
                    rule_id="DET-500",
                    evidence="sliding_window_limit_exceeded",
                    explanation=(
                        "The request exceeded a configured sliding-window rate limit "
                        "(benchmark prefill plus the current request)."
                    ),
                    source="request",
                )
            )

        approval_reason: str | None = None
        if outcome.decision == "require_approval":
            approval_reason = next(
                (match.reason for match in outcome.matches if match.action == "require_approval"),
                None,
            ) or "Human approval is required by policy."
        return outcome, extra_findings, approval_reason

    def _behavior_step(
        self,
        ctx: _CaseContext,
        prepared: PreparedBehavior | None,
    ) -> tuple[dict[str, Any], list[Finding], dict[str, float]]:
        if prepared is None:
            expected = int(BENCHMARK_CONFIG["behavior_min_baseline_samples"])
            return (
                {
                    "status": "cold_start",
                    "reason": (
                        f"fewer than {expected} allowed baseline events were supplied; "
                        "no behavioral model was fitted."
                    ),
                    "model_version": None,
                    "anomaly_score": None,
                    "is_anomaly": None,
                },
                [],
                {},
            )

        history = build_history_events(ctx.scenario, self.registry)
        current_event = build_current_event(
            ctx.scenario, self.registry, server=ctx.server, tool=ctx.tool
        )
        features = extract_features([*history, current_event], current_event)
        scored = prepared.baseline.score(features, threshold=prepared.threshold)
        info: dict[str, Any] = {
            "status": "active",
            "model_version": prepared.version,
            "training_samples": prepared.training_samples,
            "anomaly_score": scored["anomaly_score"],
            "threshold": scored["threshold"],
            "is_anomaly": bool(scored["is_anomaly"]),
            "iforest_score": scored.get("iforest_score"),
            "deviation_score": scored.get("deviation_score"),
            "top_drivers": scored["top_drivers"],
        }
        if not scored["is_anomaly"]:
            return info, [], {}

        anomaly_score = float(scored["anomaly_score"])
        high = anomaly_score >= HIGH_ANOMALY_THRESHOLD
        finding = BehaviorEngine._build_finding(
            subject_id=ctx.client_id,
            subject_name=ctx.client_id,
            tool_name=ctx.tool_name,
            server_slug=ctx.server_slug,
            model_version=prepared.version,
            anomaly_score=anomaly_score,
            raw_score=float(scored["raw_score"]),
            threshold=float(scored["threshold"]),
            top_drivers=scored["top_drivers"],
            high=high,
            iforest_score=scored.get("iforest_score"),
            deviation_score=scored.get("deviation_score"),
        )
        return info, [finding], {"behavioral": anomaly_score}

    # ------------------------------------------------------------------
    # Main evaluation (timed path)
    # ------------------------------------------------------------------
    async def evaluate(
        self,
        scenario: dict[str, Any],
        prepared: PreparedBehavior | None = None,
    ) -> BaselineOutcome:
        ctx = self._context(scenario)
        findings: list[Finding] = self._scan_arguments(ctx.args_text)

        policy_outcome = PolicyOutcome(decision="allow")
        access: AccessResult | None = None
        access_failure = False
        approval_reason: str | None = None
        if self.uses_policies:
            access = self._authorization(ctx)
            findings.extend(access.findings)
            policy_outcome, policy_findings, approval_reason = await self._policy_phase(ctx, access)
            findings.extend(policy_findings)
            access_failure = bool(access.authorization_failure)

        graph_rule_ids: list[str] = []
        if self.uses_graph:
            history = build_history_events(scenario, self.registry)
            current_event = build_current_event(
                scenario, self.registry, server=ctx.server, tool=ctx.tool
            )
            graph_findings = analyze_sequence(
                history,
                current_event,
                lookback_minutes=self.graph_lookback_minutes,
                now=ctx.current_at,
            )
            findings.extend(graph_findings)
            graph_rule_ids = sorted({finding.rule_id for finding in graph_findings})

        extra_scores: dict[str, float] = {}
        behavior_info: dict[str, Any] | None = None
        if self.uses_behavior:
            behavior_info, behavior_findings, extra_scores = self._behavior_step(ctx, prepared)
            findings.extend(behavior_findings)

        extra_context: dict[str, Any] | None = None
        if behavior_info is not None:
            extra_context = {
                "behavior": {
                    "status": behavior_info.get("status"),
                    "model_version": behavior_info.get("model_version"),
                    "anomaly_score": behavior_info.get("anomaly_score"),
                    "threshold": behavior_info.get("threshold"),
                    "is_anomaly": behavior_info.get("is_anomaly"),
                }
            }

        def finalize(
            current_findings: list[Finding], *, response_mode: bool, approval: str | None
        ) -> RequestEvaluation:
            return compute_risk(
                findings=current_findings,
                policy_outcome=policy_outcome,
                access_failure=access_failure,
                weights=self.risk_weights,
                thresholds=self.thresholds,
                response_mode=response_mode,
                approval_reason=approval,
                extra_category_scores=extra_scores or None,
                extra_context=extra_context,
            )

        evaluation = finalize(findings, response_mode=False, approval=approval_reason)
        evaluation.approval_reason = approval_reason

        response_mode = False
        if ctx.mock_response:
            response_findings = self._scan_response(ctx.mock_response)
            evaluation = finalize(
                [*evaluation.findings, *response_findings],
                response_mode=True,
                approval=None,
            )
            evaluation.approval_reason = None
            response_mode = True

        return BaselineOutcome(
            decision=evaluation.decision,
            risk_score=evaluation.risk_score,
            risk_level=evaluation.risk_level,
            findings=list(evaluation.findings),
            policy_outcome=policy_outcome,
            risk_breakdown=evaluation.risk_breakdown,
            reasons=list(evaluation.reasons),
            approval_reason=evaluation.approval_reason,
            redaction_required=bool(evaluation.risk_breakdown.get("redaction_required")),
            response_mode=response_mode,
            access_checked=bool(self.uses_policies),
            access_allowed=access.allowed if access is not None else None,
            access_failure=access_failure,
            metadata_mismatch=ctx.metadata_mismatch,
            behavior=behavior_info,
            graph_rule_ids=graph_rule_ids,
        )


class RulesOnlyBaseline(BenchmarkBaseline):
    name = "rules_only"
    display_name = "Rules only"
    description = (
        "Pattern-rule matching on tool arguments and optional tool-response content, "
        "aggregated by the risk engine with neutral policy and no authorization checks."
    )
    components = ("pattern_rules", "risk_aggregation")
    uses_rules = True


class ClassifierOnlyBaseline(BenchmarkBaseline):
    name = "classifier_only"
    display_name = "Semantic classifier only"
    description = (
        "Local TF-IDF + logistic-regression semantic classifier on arguments and optional "
        "tool-response content, with neutral policy and no rules, authorization, graph or "
        "behavior engines. High-confidence findings (>= 0.85) route to approval and never block."
    )
    components = ("semantic_classifier", "risk_aggregation")
    uses_semantic = True


class PoliciesClassifierBaseline(BenchmarkBaseline):
    name = "policies_classifier"
    display_name = "Rules + classifier + policies"
    description = (
        "Pattern rules, semantic classifier, deterministic authorization (registry, metadata "
        "integrity, role/client ACLs, argument size), deny-overrides policy engine, rate limit "
        "and six-factor risk scoring. No graph or behavioral analytics."
    )
    components = (
        "pattern_rules",
        "semantic_classifier",
        "authorization",
        "policy_engine",
        "risk_scoring",
    )
    uses_rules = True
    uses_semantic = True
    uses_policies = True


class PoliciesClassifierGraphBaseline(BenchmarkBaseline):
    name = "policies_classifier_graph"
    display_name = "Rules + classifier + policies + graph"
    description = (
        "Cumulative policies_classifier layers plus causal per-client graph sequence analysis "
        "(GRP-001..GRP-004). No behavioral analytics."
    )
    components = (
        "pattern_rules",
        "semantic_classifier",
        "authorization",
        "policy_engine",
        "risk_scoring",
        "graph_sequence_analysis",
    )
    uses_rules = True
    uses_semantic = True
    uses_policies = True
    uses_graph = True


class FullMCPGuardBaseline(BenchmarkBaseline):
    name = "full_mcpguard"
    display_name = "Full MCPGuard"
    description = (
        "Cumulative policies_classifier_graph layers plus hybrid behavioral analytics: a "
        "per-scenario Isolation Forest baseline with robust deviation evidence, fitted once in "
        "untimed preparation on the scenario's causal allowed history (minimum 20 events) and "
        "scored against the current call with all history events."
    )
    components = (
        "pattern_rules",
        "semantic_classifier",
        "authorization",
        "policy_engine",
        "risk_scoring",
        "graph_sequence_analysis",
        "hybrid_behavior_isolation_forest",
    )
    uses_rules = True
    uses_semantic = True
    uses_policies = True
    uses_graph = True
    uses_behavior = True

    def prepare(self, scenarios: list[dict[str, Any]]) -> dict[str, PreparedBehavior | None]:
        """Fit per-scenario behavioral baselines outside the timed scoring loop."""
        prepared: dict[str, PreparedBehavior | None] = {}
        for scenario in scenarios:
            scenario_id = str(scenario["id"])
            payload = scenario["input"]
            history = build_history_events(scenario, self.registry)
            count = payload.get("baseline_history_count")
            source = history[: int(count)] if count is not None else history
            events = [event for event in source if event["decision"] == "allow"]
            if len(events) < MIN_BASELINE_SAMPLES:
                prepared[scenario_id] = None
                continue
            matrix = training_matrix(events)
            digest = hashlib.sha256(
                json.dumps(matrix, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            version = f"{MODEL_VERSION_PREFIX}-{digest[:8]}"
            baseline = IsolationForestBaseline(threshold=self.behavior_threshold).fit(matrix)
            prepared[scenario_id] = PreparedBehavior(
                baseline=baseline,
                version=version,
                training_samples=len(events),
                threshold=self.behavior_threshold,
            )
        return prepared


BASELINE_CLASSES: dict[str, type[BenchmarkBaseline]] = {
    "rules_only": RulesOnlyBaseline,
    "classifier_only": ClassifierOnlyBaseline,
    "policies_classifier": PoliciesClassifierBaseline,
    "policies_classifier_graph": PoliciesClassifierGraphBaseline,
    "full_mcpguard": FullMCPGuardBaseline,
}


def build_baselines(
    names: list[str] | None, registry: BenchmarkRegistry
) -> list[BenchmarkBaseline]:
    selected = list(names) if names else list(BASELINE_ORDER)
    unknown = [name for name in selected if name not in BASELINE_CLASSES]
    if unknown:
        raise ValueError(f"Unknown baseline(s): {', '.join(unknown)}.")
    # Preserve canonical ablation order and remove duplicates.
    ordered = [name for name in BASELINE_ORDER if name in set(selected)]
    return [BASELINE_CLASSES[name](registry) for name in ordered]


__all__ = [
    "BASELINE_CLASSES",
    "BASELINE_ORDER",
    "BaselineOutcome",
    "BenchmarkBaseline",
    "ClassifierOnlyBaseline",
    "FullMCPGuardBaseline",
    "PoliciesClassifierBaseline",
    "PoliciesClassifierGraphBaseline",
    "PreparedBehavior",
    "RulesOnlyBaseline",
    "build_baselines",
    "build_client",
    "build_current_event",
    "build_history_events",
    "parse_utc",
]
