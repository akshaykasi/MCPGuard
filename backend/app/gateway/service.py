"""Tool-call orchestration for the MCP security gateway.

The gateway evaluates authorization and threat signals before forwarding a tool
call, inspects the upstream response before returning it, and persists a sanitized
event for both allowed and denied operations.
"""

from __future__ import annotations

import copy
import logging
import time
import uuid
from dataclasses import dataclass
from typing import Any

import jsonschema
from mcp import types
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.behavior.engine import COMPLETED_STATUSES
from app.config import Settings
from app.database import SessionLocal
from app.gateway.pipeline import EvaluationBundle, ResponseEvaluation, SecurityPipeline
from app.gateway.upstream import (
    UpstreamError,
    UpstreamMCPClient,
    UpstreamTimeout,
    extract_response_text,
)
from app.models import Client, McpServer, McpTool
from app.security.models import ClientIdentity, RequestEvaluation
from app.security.sanitizer import mask_sensitive_text, sanitize_error, sanitize_value
from app.services.approvals import consume_approval, create_or_get_pending_approval
from app.services.events import SecurityEventRecorder
from app.services.rate_limiter import SlidingWindowCounter

logger = logging.getLogger("mcpguard.gateway")


@dataclass(slots=True)
class GatewayCallOutcome:
    result: types.CallToolResult
    event_id: uuid.UUID | None = None
    decision: str = "allow"
    risk_score: int = 0
    approval_id: uuid.UUID | None = None


def _error_result(message: str) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=message)],
        isError=True,
    )


def _blocked_message(evaluation: RequestEvaluation, approval_id: uuid.UUID | None = None) -> str:
    rule_ids = ", ".join(sorted({finding.rule_id for finding in evaluation.findings})) or "policy"
    reasons = " ".join(evaluation.reasons[:2])
    if evaluation.decision == "require_approval":
        return (
            "MCPGuard requires human approval before this tool can run. "
            f"Approval request: {approval_id}. Matched rules: {rule_ids}. {reasons}"
        )
    return (
        f"MCPGuard blocked this tool call (risk {evaluation.risk_score}, {evaluation.risk_level}). "
        f"Matched rules: {rule_ids}. {reasons}"
    )


def _redact_result(raw: dict[str, Any]) -> dict[str, Any]:
    redacted = copy.deepcopy(raw)
    content = redacted.get("content")
    if isinstance(content, list):
        for item in content:
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("text"), str):
                item["text"] = mask_sensitive_text(item["text"])
            if isinstance(item.get("resource"), dict) and isinstance(item["resource"].get("text"), str):
                item["resource"]["text"] = mask_sensitive_text(item["resource"]["text"])
    if isinstance(redacted.get("structuredContent"), dict):
        redacted["structuredContent"] = sanitize_value(redacted["structuredContent"])
    return redacted


class GatewayService:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.counter = SlidingWindowCounter()
        self.pipeline = SecurityPipeline(settings, self.counter)
        self.upstream = UpstreamMCPClient(settings)
        self.recorder = SecurityEventRecorder()

    async def list_gateway_tools(self, session: AsyncSession) -> list[types.Tool]:
        tools = (
            await session.execute(
                select(McpTool)
                .join(McpServer, McpTool.server_id == McpServer.id)
                .where(
                    McpTool.enabled.is_(True),
                    McpTool.is_approved.is_(True),
                    McpServer.enabled.is_(True),
                    McpServer.trust_status == "trusted",
                )
                .order_by(McpTool.qualified_name)
            )
        ).scalars().all()
        result: list[types.Tool] = []
        for tool in tools:
            annotations = None
            if tool.annotations:
                try:
                    annotations = types.ToolAnnotations.model_validate(tool.annotations)
                except Exception:
                    annotations = None
            result.append(
                types.Tool(
                    name=tool.qualified_name,
                    description=tool.description or f"Approved tool from server {tool.server.name}",
                    inputSchema=tool.input_schema or {"type": "object", "properties": {}},
                    annotations=annotations,
                )
            )
        return result

    async def _persist_terminal_event(
        self,
        session: AsyncSession,
        *,
        bundle: EvaluationBundle,
        evaluation: RequestEvaluation,
        started: float,
        status: str,
        response_text: str | None = None,
        upstream_latency_ms: float | None = None,
        error: str | None = None,
        approval_id: uuid.UUID | None = None,
    ) -> uuid.UUID:
        total_latency = round((time.perf_counter() - started) * 1000, 2)
        payload = self.pipeline.sanitized_payload(
            arguments=bundle.arguments,
            response_text=response_text,
            reasons=evaluation.reasons,
            upstream_latency_ms=upstream_latency_ms,
        )
        event = await self.recorder.record(
            session,
            evaluation=evaluation,
            client_pk=bundle.actor.client_pk,
            client_identity=bundle.actor.name,
            client_role=bundle.actor.role,
            server_id=bundle.server.id if bundle.server else None,
            server_name=bundle.server.name if bundle.server else "unknown",
            tool_id=bundle.tool.id if bundle.tool else None,
            tool_name=bundle.tool.name if bundle.tool else bundle.requested_tool_name,
            request_id=bundle.request_id,
            sanitized_payload=payload,
            latency_ms=total_latency,
            data_origin=bundle.data_origin,
            status=status,
            error=error,
            approval_id=approval_id,
        )
        await self._record_behavior_post_event(session, bundle=bundle, event=event)
        return event.id

    async def _record_behavior_post_event(
        self,
        session: AsyncSession,
        *,
        bundle: EvaluationBundle,
        event: Any,
    ) -> None:
        """Persist the behavioral assessment and auto-train cold-start profiles.

        Behavioral bookkeeping is supplementary evidence: failures are logged
        and never change the gateway decision or response.
        """
        engine = self.pipeline.behavior_engine
        detection = bundle.security_config.get("detection") or {}
        changed = False
        if bundle.behavior_draft is not None:
            try:
                recorded = await engine.record_assessment(
                    session,
                    draft=bundle.behavior_draft,
                    request_event_id=event.id,
                    commit=False,
                )
                changed = changed or recorded is not None
            except Exception:
                logger.exception("Failed to persist behavioral assessment for event %s", event.id)
        if (
            bool(detection.get("behavior_analysis_enabled", True))
            and getattr(event, "data_origin", None) == "live"
            and getattr(event, "decision", None) == "allow"
            and getattr(event, "status", None) in COMPLETED_STATUSES
        ):
            try:
                trained = await engine.maybe_autotrain_after_event(
                    session,
                    event=event,
                    threshold=detection.get("behavior_anomaly_threshold"),
                    commit=False,
                )
                changed = changed or trained is not None
            except Exception:
                logger.exception("Behavioral auto-training failed for event %s", event.id)
        if changed:
            try:
                await session.commit()
            except Exception:
                await session.rollback()
                logger.exception("Failed to commit behavioral evidence for event %s", event.id)

    async def handle_tool_call(
        self,
        *,
        actor: ClientIdentity,
        qualified_tool_name: str,
        arguments: dict[str, Any],
        request_id: str | int | None = None,
        data_origin: str = "live",
    ) -> GatewayCallOutcome:
        started = time.perf_counter()
        async with SessionLocal() as session:
            try:
                bundle = await self.pipeline.evaluate_call(
                    session,
                    actor=actor,
                    qualified_tool_name=qualified_tool_name,
                    arguments=arguments,
                    data_origin=data_origin,
                )
            except Exception:
                logger.exception("Security evaluation failed closed for tool call")
                return GatewayCallOutcome(
                    result=_error_result("MCPGuard could not evaluate this request. The call was not forwarded."),
                    decision="block",
                )

            bundle.request_id = str(request_id) if request_id is not None else None
            evaluation = bundle.evaluation

            if evaluation.decision != "allow" or bundle.access_failed:
                approval_id = None
                if (
                    evaluation.decision == "require_approval"
                    and bundle.server is not None
                    and bundle.tool is not None
                    and actor.client_pk is not None
                ):
                    client = await session.get(Client, actor.client_pk)
                    if client is not None:
                        config = bundle.security_config.get("gateway", {})
                        ttl = int(config.get("approval_ttl_minutes", 15))
                        approval = await create_or_get_pending_approval(
                            session,
                            client=client,
                            server=bundle.server,
                            tool=bundle.tool,
                            arguments=arguments,
                            risk_score=evaluation.risk_score,
                            reasons=evaluation.reasons,
                            ttl_minutes=ttl,
                        )
                        approval_id = approval.id
                event_id = await self._persist_terminal_event(
                    session,
                    bundle=bundle,
                    evaluation=evaluation,
                    started=started,
                    status="approval_required" if approval_id else "blocked",
                    approval_id=approval_id,
                )
                if approval_id:
                    # Link the persisted approval back to its event.
                    from app.models import ApprovalRequest

                    approval_row = await session.get(ApprovalRequest, approval_id)
                    if approval_row is not None and approval_row.request_event_id is None:
                        approval_row.request_event_id = event_id
                        await session.commit()
                return GatewayCallOutcome(
                    result=_error_result(_blocked_message(evaluation, approval_id)),
                    event_id=event_id,
                    decision=evaluation.decision,
                    risk_score=evaluation.risk_score,
                    approval_id=approval_id,
                )

            # Input schema validation happens before the request is forwarded.
            if bundle.tool is not None:
                schema = bundle.tool.input_schema or {}
                try:
                    jsonschema.validate(instance=arguments, schema=schema)
                except jsonschema.ValidationError as exc:
                    evaluation.decision = "block"
                    evaluation.reasons = [
                        f"Input schema validation failed: {exc.message}",
                        *evaluation.reasons,
                    ]
                    event_id = await self._persist_terminal_event(
                        session,
                        bundle=bundle,
                        evaluation=evaluation,
                        started=started,
                        status="validation_error",
                        error="Tool arguments did not match the registered input schema.",
                    )
                    return GatewayCallOutcome(
                        result=_error_result(
                            "MCPGuard blocked the call because arguments did not match the approved input schema."
                        ),
                        event_id=event_id,
                        decision="block",
                        risk_score=evaluation.risk_score,
                    )

            # A previous approval is single-use. Consume it before forwarding so
            # concurrent or replayed requests cannot execute twice.
            if evaluation.policy_outcome.approval_granted and evaluation.policy_outcome.approval_id:
                consumed = await consume_approval(session, evaluation.policy_outcome.approval_id)
                if not consumed:
                    evaluation.decision = "block"
                    evaluation.reasons = [
                        "The approval was already consumed, expired, or replayed.",
                        *evaluation.reasons,
                    ]
                    event_id = await self._persist_terminal_event(
                        session,
                        bundle=bundle,
                        evaluation=evaluation,
                        started=started,
                        status="approval_invalid",
                        error="Approval could not be consumed atomically.",
                    )
                    return GatewayCallOutcome(
                        result=_error_result("MCPGuard blocked a consumed or invalid approval attempt."),
                        event_id=event_id,
                        decision="block",
                        risk_score=evaluation.risk_score,
                    )
                await session.commit()

            assert bundle.server is not None
            assert bundle.tool is not None
            original_tool_name = bundle.tool.name

            try:
                upstream = await self.upstream.call_tool(
                    bundle.server,
                    original_tool_name,
                    arguments,
                )
            except UpstreamTimeout as exc:
                evaluation.decision = "block"
                evaluation.reasons = ["The upstream MCP server timed out. The result was not returned.", str(exc)]
                event_id = await self._persist_terminal_event(
                    session,
                    bundle=bundle,
                    evaluation=evaluation,
                    started=started,
                    status="upstream_timeout",
                    error=sanitize_error(exc, 450),
                )
                return GatewayCallOutcome(
                    result=_error_result("MCPGuard blocked the response: upstream MCP server timed out."),
                    event_id=event_id,
                    decision="block",
                    risk_score=evaluation.risk_score,
                )
            except UpstreamError as exc:
                evaluation.decision = "block"
                evaluation.reasons = ["The upstream MCP server was unavailable. The result was not returned.", str(exc)]
                event_id = await self._persist_terminal_event(
                    session,
                    bundle=bundle,
                    evaluation=evaluation,
                    started=started,
                    status="upstream_error",
                    error=sanitize_error(exc, 450),
                )
                return GatewayCallOutcome(
                    result=_error_result("MCPGuard blocked the response: upstream MCP server is unavailable."),
                    event_id=event_id,
                    decision="block",
                    risk_score=evaluation.risk_score,
                )
            except Exception as exc:
                logger.exception("Unexpected upstream failure")
                evaluation.decision = "block"
                evaluation.reasons = ["An unexpected upstream failure occurred; fail-closed policy applied."]
                event_id = await self._persist_terminal_event(
                    session,
                    bundle=bundle,
                    evaluation=evaluation,
                    started=started,
                    status="upstream_error",
                    error=sanitize_error(exc, 450),
                )
                return GatewayCallOutcome(
                    result=_error_result("MCPGuard blocked the response after an unexpected upstream failure."),
                    event_id=event_id,
                    decision="block",
                    risk_score=evaluation.risk_score,
                )

            response_text = extract_response_text(upstream)
            response_eval: ResponseEvaluation = await self.pipeline.evaluate_response(
                bundle,
                response_payload=upstream.raw,
                response_text=response_text,
            )
            final_evaluation = response_eval.evaluation
            final_evaluation.reasons = [
                *final_evaluation.reasons,
                f"Upstream tool reported isError={upstream.is_error}.",
            ]

            if final_evaluation.decision in {"block", "require_approval"}:
                # A response cannot be interactively approved; high-risk responses
                # are withheld rather than staged for later use.
                event_id = await self._persist_terminal_event(
                    session,
                    bundle=bundle,
                    evaluation=final_evaluation,
                    started=started,
                    status="response_blocked",
                    response_text=response_eval.response_text,
                    upstream_latency_ms=upstream.latency_ms,
                )
                return GatewayCallOutcome(
                    result=_error_result(
                        f"MCPGuard blocked unsafe tool output (risk {final_evaluation.risk_score}, "
                        f"{final_evaluation.risk_level}). Matching indicators: "
                        + ", ".join(sorted({finding.rule_id for finding in final_evaluation.findings}))
                    ),
                    event_id=event_id,
                    decision="block",
                    risk_score=final_evaluation.risk_score,
                )

            raw_to_return = upstream.raw
            if response_eval.redaction_required:
                raw_to_return = _redact_result(upstream.raw)
            try:
                result = types.CallToolResult.model_validate(raw_to_return)
            except Exception:
                result = types.CallToolResult(
                    content=[types.TextContent(type="text", text=sanitize_value(response_text)[:100_000])],
                    isError=upstream.is_error,
                )

            event_id = await self._persist_terminal_event(
                session,
                bundle=bundle,
                evaluation=final_evaluation,
                started=started,
                status="response_redacted" if response_eval.redaction_required else "completed",
                response_text=response_eval.response_text if response_eval.redaction_required else response_text,
                upstream_latency_ms=upstream.latency_ms,
                approval_id=final_evaluation.policy_outcome.approval_id,
            )
            return GatewayCallOutcome(
                result=result,
                event_id=event_id,
                decision="allow",
                risk_score=final_evaluation.risk_score,
                approval_id=final_evaluation.policy_outcome.approval_id,
            )
