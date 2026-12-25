"""End-to-end security evaluation for one MCP tool call."""

from __future__ import annotations

import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.behavior.engine import BehaviorEngine
from app.config import Settings
from app.detectors.patterns import PatternRuleDetector
from app.detectors.semantic import get_semantic_detector
from app.detectors.system import from_rule
from app.graph.analyzer import GraphAnalyzer
from app.models import (
    ApprovalRequest,
    DetectionRule,
    McpServer,
    McpTool,
    SecurityPolicy,
    ToolBaseline,
)
from app.policies.engine import PolicyEngine, PolicyEvaluationContext
from app.security.authorization import evaluate_tool_access
from app.security.models import (
    ClientIdentity,
    Finding,
    PolicyOutcome,
    RequestEvaluation,
)
from app.security.risk import compute_risk
from app.security.sanitizer import sanitize_value
from app.security.utils import fingerprint_arguments, flatten_text
from app.services.rate_limiter import SlidingWindowCounter
from app.services.settings_service import get_security_config

logger = logging.getLogger("mcpguard.pipeline")


@dataclass(slots=True)
class EvaluationBundle:
    actor: ClientIdentity
    requested_tool_name: str
    server: McpServer | None
    tool: McpTool | None
    arguments: dict[str, Any]
    evaluation: RequestEvaluation
    rules: list[DetectionRule]
    security_config: dict[str, Any]
    args_fingerprint: str
    approval_candidate_id: uuid.UUID | None = None
    evaluation_latency_ms: float = 0.0
    data_origin: str = "live"
    request_id: str | None = None
    behavior_draft: dict[str, Any] | None = None
    extra_category_scores: dict[str, float] = field(default_factory=dict)
    extra_context: dict[str, Any] = field(default_factory=dict)

    @property
    def access_failed(self) -> bool:
        return self.evaluation.authorization_failure


@dataclass(slots=True)
class ResponseEvaluation:
    evaluation: RequestEvaluation
    response_text: str
    redaction_required: bool


class SecurityPipeline:
    def __init__(self, settings: Settings, counter: SlidingWindowCounter):
        self.settings = settings
        self.counter = counter
        self.policy_engine = PolicyEngine(counter)
        self.graph_analyzer = GraphAnalyzer()
        self.behavior_engine = BehaviorEngine(settings.model_dir)

    async def _load_context(
        self,
        session: AsyncSession,
        qualified_tool_name: str,
        actor: ClientIdentity,
    ) -> tuple[McpServer | None, McpTool | None, str]:
        tool = (
            await session.execute(
                select(McpTool)
                .options(selectinload(McpTool.server))
                .where(McpTool.qualified_name == qualified_tool_name)
            )
        ).scalar_one_or_none()
        if tool is not None:
            server = tool.server
            return server, tool, tool.name

        server_slug = qualified_tool_name.split("__", 1)[0] if "__" in qualified_tool_name else ""
        tool_name = qualified_tool_name.split("__", 1)[1] if "__" in qualified_tool_name else qualified_tool_name
        server = (
            await session.execute(select(McpServer).where(McpServer.slug == server_slug))
        ).scalar_one_or_none() if server_slug else None
        # Avoid an accidental match if the supplied prefix is not a registered server.
        if server is not None:
            tool = (
                await session.execute(
                    select(McpTool).where(
                        McpTool.server_id == server.id,
                        McpTool.name == tool_name,
                    )
                )
            ).scalar_one_or_none()
        return server, tool, tool.name if tool else tool_name

    async def _find_valid_approval(
        self,
        session: AsyncSession,
        *,
        client_pk: uuid.UUID | None,
        server_id: uuid.UUID | None,
        tool_id: uuid.UUID | None,
        args_fingerprint: str,
    ) -> ApprovalRequest | None:
        if not client_pk or not server_id or not tool_id:
            return None
        approvals = (
            await session.execute(
                select(ApprovalRequest)
                .where(
                    ApprovalRequest.client_pk == client_pk,
                    ApprovalRequest.server_id == server_id,
                    ApprovalRequest.tool_id == tool_id,
                    ApprovalRequest.args_fingerprint == args_fingerprint,
                    ApprovalRequest.status == "approved",
                    ApprovalRequest.consumed_at.is_(None),
                )
                .order_by(ApprovalRequest.decided_at.desc())
                .limit(5)
            )
        ).scalars().all()
        now = datetime.now(timezone.utc)
        for approval in approvals:
            expires = approval.expires_at
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            if expires > now:
                return approval
        return None

    async def evaluate_call(
        self,
        session: AsyncSession,
        *,
        actor: ClientIdentity,
        qualified_tool_name: str,
        arguments: dict[str, Any],
        data_origin: str = "live",
    ) -> EvaluationBundle:
        started = time.perf_counter()
        server, tool, requested_tool_name = await self._load_context(
            session, qualified_tool_name, actor
        )
        rules = (
            await session.execute(
                select(DetectionRule).where(DetectionRule.enabled.is_(True)).order_by(DetectionRule.rule_id)
            )
        ).scalars().all()
        policies = (
            await session.execute(
                select(SecurityPolicy)
                .where(SecurityPolicy.enabled.is_(True))
                .order_by(SecurityPolicy.priority.desc(), SecurityPolicy.name)
            )
        ).scalars().all()
        config = await get_security_config(session)

        args_fingerprint = fingerprint_arguments(arguments)
        findings: list[Finding] = []
        args_text = flatten_text(arguments, max_chars=self.settings.max_tool_arguments_bytes)
        findings.extend(PatternRuleDetector(rules).scan_scope("arguments", args_text))

        # Hybrid semantic layer: a local classifier adds probabilistic evidence.
        # It never blocks by itself, and missing artifacts fall back to rules.
        detection_config = config.get("detection") or {}
        if bool(detection_config.get("semantic_classifier_enabled", True)):
            semantic = get_semantic_detector(self.settings.model_dir)
            if semantic.available:
                findings.extend(
                    semantic.scan(
                        args_text,
                        scope="arguments",
                        threshold_override=detection_config.get("semantic_threshold"),
                    )
                )

        baseline = None
        if tool is not None:
            baseline = (
                await session.execute(
                    select(ToolBaseline).where(
                        ToolBaseline.server_id == tool.server_id,
                        ToolBaseline.tool_name == tool.name,
                        ToolBaseline.is_active.is_(True),
                    )
                )
            ).scalar_one_or_none()

        current_fingerprint = tool.metadata_fingerprint if tool else None
        baseline_mismatch = (
            baseline is not None
            and tool is not None
            and baseline.fingerprint != tool.metadata_fingerprint
        )
        access = evaluate_tool_access(
            client=actor,
            server=server,
            tool=tool,
            rules=rules,
            current_fingerprint=current_fingerprint if baseline_mismatch else None,
            max_argument_bytes=self.settings.max_tool_arguments_bytes,
            argument_size=len(args_text.encode("utf-8")),
        )
        findings.extend(access.findings)

        client_key = f"client:{actor.client_pk or actor.client_id}"
        tool_key = f"tool:{actor.client_pk or actor.client_id}:{qualified_tool_name}"
        await self.counter.record_request(client_key, tool_key)

        approval = await self._find_valid_approval(
            session,
            client_pk=actor.client_pk,
            server_id=server.id if server else None,
            tool_id=tool.id if tool else None,
            args_fingerprint=args_fingerprint,
        )

        if server is not None and tool is not None:
            policy_outcome = await self.policy_engine.evaluate(
                policies,
                PolicyEvaluationContext(
                    client=actor,
                    server=server,
                    tool=tool,
                    arguments=arguments,
                    client_key=client_key,
                    tool_key=tool_key,
                    preapproved_approval_id=approval.id if approval else None,
                ),
            )
        else:
            policy_outcome = PolicyOutcome(
                decision="block" if not access.allowed else "allow",
                authorization_failure=not access.allowed,
                authorization_reason=" ".join(access.reasons) or None,
            )

        rule_lookup = {rule.rule_id: rule for rule in rules}

        if policy_outcome.rate_limited:
            findings.append(
                from_rule(
                    rule_lookup.get("DET-500"),
                    rule_id="DET-500",
                    evidence="sliding_window_limit_exceeded",
                    explanation="The request exceeded a configured sliding-window rate limit.",
                    source="request",
                )
            )

        prior_blocks = await self.counter.count_blocked(client_key)
        if prior_blocks >= self.settings.blocked_burst_threshold:
            findings.append(
                from_rule(
                    rule_lookup.get("DET-501"),
                    rule_id="DET-501",
                    evidence=f"{prior_blocks} blocked events in the trailing 60-second window",
                    explanation="The client has repeatedly triggered blocked decisions, indicating possible probing or an abusive integration.",
                    source="request",
                )
            )

        approval_reason = None
        if policy_outcome.decision == "require_approval":
            requiring = next(
                (match.reason for match in policy_outcome.matches if match.action == "require_approval"),
                None,
            )
            approval_reason = requiring or "Human approval is required by policy."

        # Graph threat intelligence: inspect the client's prior allowed calls
        # for suspicious cross-server chains before forwarding this request.
        if bool(detection_config.get("graph_analysis_enabled", True)):
            try:
                graph_findings = await self.graph_analyzer.analyze_request(
                    session,
                    actor=actor,
                    server=server,
                    tool=tool,
                    arguments=arguments,
                    lookback_minutes=int(detection_config.get("graph_lookback_minutes", 15)),
                )
                findings.extend(graph_findings)
            except Exception:
                # Graph analytics are an additional signal; a graph store failure
                # must not silently authorize or deadlock the gateway. Fail closed
                # only for explicit policy/authorization failures.
                logger.exception("Graph analysis failed for request")

        # Behavioral analytics: per-client Isolation Forest baseline. Cold-start
        # clients and missing artifacts produce no score and no finding.
        behavior_draft: dict[str, Any] | None = None
        behavior_scores: dict[str, float] = {}
        extra_context: dict[str, Any] = {}
        if bool(detection_config.get("behavior_analysis_enabled", True)) and actor.client_pk is not None:
            try:
                behavior = await self.behavior_engine.score_request(
                    session,
                    subject_id=actor.client_id,
                    subject_name=actor.name,
                    client_pk=actor.client_pk,
                    server_slug=server.slug if server else None,
                    server_name=server.name if server else None,
                    tool_name=tool.name if tool else requested_tool_name,
                    arguments=arguments,
                    threshold=detection_config.get("behavior_anomaly_threshold"),
                )
                if behavior.findings:
                    findings.extend(behavior.findings)
                behavior_scores = dict(behavior.extra_category_scores)
                behavior_draft = behavior.draft_assessment()
                if behavior_draft is not None:
                    extra_context["behavior"] = {
                        "status": behavior.status,
                        "model_version": behavior.model_version,
                        "anomaly_score": behavior.anomaly_score,
                        "threshold": behavior.threshold,
                        "is_anomaly": behavior.is_anomaly,
                    }
            except Exception:
                logger.exception("Behavior analysis failed for request")

        evaluation = compute_risk(
            findings=findings,
            policy_outcome=policy_outcome,
            access_failure=access.authorization_failure,
            weights=config.get("risk_weights"),
            thresholds=config.get("thresholds"),
            response_mode=False,
            approval_reason=approval_reason,
            extra_category_scores=behavior_scores or None,
            extra_context=extra_context or None,
        )
        evaluation.approval_reason = approval_reason
        evaluation.evaluated_at = datetime.now(timezone.utc)

        # Store the decision for subsequent blocked-burst detection.
        await self.counter.record_decision(client_key, evaluation.decision)

        elapsed = round((time.perf_counter() - started) * 1000, 2)
        return EvaluationBundle(
            actor=actor,
            requested_tool_name=requested_tool_name,
            server=server,
            tool=tool,
            arguments=arguments,
            evaluation=evaluation,
            rules=rules,
            security_config=config,
            args_fingerprint=args_fingerprint,
            approval_candidate_id=approval.id if approval else None,
            evaluation_latency_ms=elapsed,
            data_origin=data_origin,
            behavior_draft=behavior_draft,
            extra_category_scores=behavior_scores,
            extra_context=extra_context,
        )

    async def evaluate_response(
        self,
        bundle: EvaluationBundle,
        *,
        response_payload: dict[str, Any] | str,
        response_text: str,
    ) -> ResponseEvaluation:
        inspected_response = response_text[: self.settings.max_inspected_response_bytes]
        response_findings = PatternRuleDetector(bundle.rules).scan_scope(
            "response",
            inspected_response,
            source="response",
        )
        detection_config = bundle.security_config.get("detection") or {}
        if (
            bool(detection_config.get("semantic_classifier_enabled", True))
            and inspected_response.strip()
        ):
            semantic = get_semantic_detector(self.settings.model_dir)
            if semantic.available:
                response_findings.extend(
                    semantic.scan(
                        inspected_response,
                        scope="response",
                        source="response",
                        threshold_override=detection_config.get("semantic_threshold"),
                    )
                )
        findings = [*bundle.evaluation.findings, *response_findings]
        evaluation = compute_risk(
            findings=findings,
            policy_outcome=bundle.evaluation.policy_outcome,
            access_failure=bundle.evaluation.authorization_failure,
            weights=bundle.security_config.get("risk_weights"),
            thresholds=bundle.security_config.get("thresholds"),
            response_mode=True,
            approval_reason=None,
            extra_category_scores=bundle.extra_category_scores or None,
            extra_context=bundle.extra_context or None,
        )
        evaluation.evaluated_at = datetime.now(timezone.utc)
        redaction_required = bool(evaluation.risk_breakdown.get("redaction_required"))
        # PII redaction is applied to the returned content and logs even when the
        # overall response is allowed.
        if redaction_required:
            from app.security.sanitizer import mask_sensitive_text

            # Actual content reconstruction happens in the gateway service; this
            # value is only for logging and audit.
            response_text = mask_sensitive_text(response_text)
        return ResponseEvaluation(
            evaluation=evaluation,
            response_text=response_text,
            redaction_required=redaction_required,
        )

    @staticmethod
    def sanitized_payload(
        *,
        arguments: dict[str, Any],
        response_text: str | None = None,
        reasons: list[str] | None = None,
        upstream_latency_ms: float | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "arguments": sanitize_value(arguments),
            "decision_reasons": reasons or [],
        }
        if response_text is not None:
            payload["response_excerpt"] = sanitize_value(response_text[:4_000])
        if upstream_latency_ms is not None:
            payload["upstream_latency_ms"] = upstream_latency_ms
        return payload
