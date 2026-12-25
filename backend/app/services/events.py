"""Persistence and real-time publication of security events."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import (
    RequestEvent,
    SecurityAlert,
    ThreatEvent,
)
from app.security.models import Finding, RequestEvaluation
from app.security.sanitizer import sanitize_value
from app.services.websocket import event_hub


async def persist_request_event(
    session: AsyncSession,
    *,
    evaluation: RequestEvaluation,
    client_pk: uuid.UUID | None,
    client_identity: str,
    client_role: str,
    server_id: uuid.UUID | None,
    server_name: str,
    tool_id: uuid.UUID | None,
    tool_name: str,
    request_id: str | None,
    sanitized_payload: dict[str, Any],
    latency_ms: float,
    data_origin: str = "live",
    status: str = "completed",
    error: str | None = None,
    approval_id: uuid.UUID | None = None,
    method: str = "tools/call",
) -> RequestEvent:
    severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    primary = max(
        evaluation.findings,
        key=lambda finding: severity_order.get(finding.severity, 0),
        default=None,
    )
    event = RequestEvent(
        request_id=str(request_id)[:200] if request_id is not None else None,
        client_pk=client_pk,
        client_identity=client_identity,
        client_role=client_role,
        server_id=server_id,
        server_name=server_name,
        tool_id=tool_id,
        tool_name=tool_name,
        direction="request",
        method=method,
        sanitized_payload=sanitize_value(sanitized_payload),
        decision=evaluation.decision,
        risk_score=evaluation.risk_score,
        risk_level=evaluation.risk_level,
        primary_category=primary.category if primary else None,
        primary_rule_name=primary.rule_name if primary else None,
        risk_breakdown=evaluation.risk_breakdown,
        matched_rules=[finding.to_public_dict() for finding in evaluation.findings],
        matched_policy=evaluation.policy_outcome.matched_policy,
        policy_id=evaluation.policy_outcome.matched_policy_id,
        latency_ms=round(latency_ms, 2),
        status=status,
        data_origin=data_origin,
        error=error,
        approval_id=approval_id,
    )
    session.add(event)
    await session.flush()
    return event


async def upsert_threats(
    session: AsyncSession,
    *,
    event: RequestEvent,
    findings: list[Finding],
    data_origin: str = "live",
) -> list[ThreatEvent]:
    created_or_updated: list[ThreatEvent] = []
    now = datetime.now(timezone.utc)
    for finding in findings:
        query = select(ThreatEvent).where(
            ThreatEvent.rule_id == finding.rule_id,
            ThreatEvent.server_id == event.server_id if event.server_id else ThreatEvent.server_id.is_(None),
            ThreatEvent.tool_id == event.tool_id if event.tool_id else ThreatEvent.tool_id.is_(None),
            ThreatEvent.client_pk == event.client_pk if event.client_pk else ThreatEvent.client_pk.is_(None),
            ThreatEvent.status.in_(["open", "investigating"]),
        ).order_by(ThreatEvent.last_observed.desc())
        threat = (await session.execute(query.limit(1))).scalar_one_or_none()
        severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        if threat is not None:
            threat.occurrence_count += 1
            threat.last_observed = now
            if severity_order.get(finding.severity, 0) > severity_order.get(threat.severity, 0):
                threat.severity = finding.severity
            threat.sample_event_id = event.id
            threat.description = finding.explanation
            created_or_updated.append(threat)
        else:
            threat = ThreatEvent(
                rule_id=finding.rule_id,
                rule_name=finding.rule_name,
                category=finding.category,
                severity=finding.severity,
                title=f"{finding.rule_name} — {event.tool_name}",
                description=finding.explanation,
                server_id=event.server_id,
                server_name=event.server_name,
                tool_id=event.tool_id,
                tool_name=event.tool_name,
                client_pk=event.client_pk,
                client_identity=event.client_identity,
                status="open",
                occurrence_count=1,
                first_observed=now,
                last_observed=now,
                recommended_mitigation=finding.remediation or "Review the event and validate the client/server configuration.",
                sample_event_id=event.id,
                data_origin=data_origin,
            )
            session.add(threat)
            created_or_updated.append(threat)
    await session.flush()
    return created_or_updated


async def create_alert_if_needed(
    session: AsyncSession,
    *,
    event: RequestEvent,
    evaluation: RequestEvaluation,
    data_origin: str = "live",
) -> SecurityAlert | None:
    if not (evaluation.decision == "block" and evaluation.risk_score >= 80):
        return None
    title = f"Critical block: {event.tool_name}"
    description = (
        f"MCPGuard blocked a {evaluation.risk_level}-risk tool call from "
        f"'{event.client_identity}' on '{event.server_name}'. "
        f"Matched rules: {', '.join(sorted({finding.rule_id for finding in evaluation.findings})) or 'policy control'}."
    )
    alert = SecurityAlert(
        severity=evaluation.risk_level,
        title=title,
        description=description,
        status="open",
        related_event_id=event.id,
        data_origin=data_origin,
    )
    session.add(alert)
    await session.flush()
    return alert


def build_ws_payload(event: RequestEvent) -> dict[str, Any]:
    highest = None
    if event.matched_rules:
        order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        highest = sorted(
            event.matched_rules,
            key=lambda item: order.get(item.get("severity", "low"), 0),
            reverse=True,
        )[0]
    return {
        "type": "security_event",
        "event_id": str(event.id),
        "timestamp": _iso(event.created_at),
        "client": event.client_identity,
        "client_role": event.client_role,
        "server": event.server_name,
        "tool": event.tool_name,
        "threat_category": event.primary_category,
        "threat_name": event.primary_rule_name,
        "severity": highest.get("severity") if highest else "low",
        "risk_score": event.risk_score,
        "risk_level": event.risk_level,
        "decision": event.decision,
        "matched_policy": event.matched_policy,
        "matched_rules": [
            {
                "rule_id": rule.get("rule_id"),
                "rule_name": rule.get("rule_name"),
                "category": rule.get("category"),
                "severity": rule.get("severity"),
            }
            for rule in (event.matched_rules or [])
        ],
        "latency_ms": event.latency_ms,
        "status": event.status,
        "data_origin": event.data_origin,
    }


async def publish_event(event: RequestEvent) -> None:
    await event_hub.broadcast(build_ws_payload(event))


class SecurityEventRecorder:
    """Persist an evaluated request, aggregate threats, alert and broadcast."""

    async def record(
        self,
        session: AsyncSession,
        *,
        evaluation: RequestEvaluation,
        client_pk: uuid.UUID | None,
        client_identity: str,
        client_role: str,
        server_id: uuid.UUID | None,
        server_name: str,
        tool_id: uuid.UUID | None,
        tool_name: str,
        request_id: str | None,
        sanitized_payload: dict[str, Any],
        latency_ms: float,
        data_origin: str = "live",
        status: str = "completed",
        error: str | None = None,
        approval_id: uuid.UUID | None = None,
    ) -> RequestEvent:
        event = await persist_request_event(
            session,
            evaluation=evaluation,
            client_pk=client_pk,
            client_identity=client_identity,
            client_role=client_role,
            server_id=server_id,
            server_name=server_name,
            tool_id=tool_id,
            tool_name=tool_name,
            request_id=request_id,
            sanitized_payload=sanitized_payload,
            latency_ms=latency_ms,
            data_origin=data_origin,
            status=status,
            error=error,
            approval_id=approval_id,
        )
        await upsert_threats(session, event=event, findings=evaluation.findings, data_origin=data_origin)
        await create_alert_if_needed(session, event=event, evaluation=evaluation, data_origin=data_origin)
        await session.commit()
        await session.refresh(event)
        await publish_event(event)
        return event


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
