"""Incident investigation, evidence capture and sanitized in-memory replay.

Replay never contacts an upstream MCP server, never consumes approvals and never
writes request events, threats, alerts or policy versions. It re-evaluates the
stored, already-sanitized request arguments using the production pattern rules,
optional local semantic classifier, registry authorization checks, policy engine
and six-factor risk scorer. Only the incident's own evidence ledger, its replay
counters and the caller's audit entry are persisted.

Policy and weighting snapshots are captured when a request event is linked to an
incident so that a later replay can reproduce the controls in force at capture
time. Tool registry state, detection rules, stored baseline fingerprints and the
semantic classifier are read from the current environment and reported as such.
"""

from __future__ import annotations

import json
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.detectors.patterns import PatternRuleDetector
from app.detectors.semantic import get_semantic_detector
from app.models import (
    DetectionRule,
    Incident,
    IncidentEvidence,
    McpServer,
    McpTool,
    RequestEvent,
    SecurityPolicy,
    ToolBaseline,
    User,
)
from app.policies.engine import PolicyEngine, PolicyEvaluationContext
from app.security.authorization import evaluate_tool_access
from app.security.models import ClientIdentity, PolicyOutcome
from app.security.risk import compute_risk
from app.security.sanitizer import mask_sensitive_text, sanitize_value
from app.security.utils import fingerprint_arguments, flatten_text
from app.services.rate_limiter import SlidingWindowCounter
from app.services.settings_service import get_security_config

MAX_EVIDENCE_DATA_BYTES = 64 * 1024
INCIDENT_SEVERITIES = ("low", "medium", "high", "critical")
INCIDENT_STATUSES = ("open", "investigating", "contained", "resolved", "closed")
ACTIVE_STATUSES = ("open", "investigating", "contained")
CLOSED_STATUSES = ("resolved", "closed")
MANUAL_EVIDENCE_TYPES = ("note", "request_event", "evidence", "timeline", "control")

REPLAY_MODE = "sanitized_in_memory_replay"
REPLAY_NOTES = [
    "Replay is an in-memory re-evaluation of stored, sanitized request arguments. It never forwards data to an MCP server.",
    "Replay does not create request events, threats, alerts, approvals, policy versions or rate-limit entries, and it never consumes an approval.",
    "The replay report, incident replay counters and the audit entry are persisted as investigation evidence.",
    "Tool registry state, detection rules, stored tool baselines and the semantic classifier are read from the current environment; policy and weighting snapshots are used only when requested and available.",
    "Sanitized arguments can differ from the original request (redacted secrets or personal data) and may therefore produce different detection results.",
    "Replay is an analyst aid, not a compliance attestation or a guarantee of how production would decide under concurrency.",
]


class IncidentError(Exception):
    """Base error with an HTTP status code for the API layer."""

    status_code = 422

    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        if status_code is not None:
            self.status_code = status_code


class IncidentNotFoundError(IncidentError):
    status_code = 404


class IncidentValidationError(IncidentError):
    status_code = 422


# ---------------------------------------------------------------------------
# Small serialization helpers
# ---------------------------------------------------------------------------


def iso_utc(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _sanitize_text(value: str | None, limit: int) -> str:
    return mask_sensitive_text(str(value or ""))[:limit]


def _json_size(value: Any) -> int:
    return len(json.dumps(value, default=str, separators=(",", ":")).encode("utf-8"))


def _uuid_or_none(value: Any) -> uuid.UUID | None:
    if not value:
        return None
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError, AttributeError):
        return None


def serialize_policy_doc(policy: SecurityPolicy) -> dict[str, Any]:
    """Detached, replayable policy document (no ORM state)."""
    return {
        "id": str(policy.id),
        "name": policy.name,
        "description": policy.description,
        "policy_type": policy.policy_type,
        "conditions": policy.conditions or {},
        "action": policy.action,
        "priority": policy.priority,
        "enabled": policy.enabled,
        "version": policy.version,
    }


def serialize_evidence(
    evidence: IncidentEvidence,
    *,
    created_by_email: str | None = None,
) -> dict[str, Any]:
    return {
        "id": str(evidence.id),
        "incident_id": str(evidence.incident_id),
        "created_at": iso_utc(evidence.created_at),
        "evidence_type": evidence.evidence_type,
        "ref_id": evidence.ref_id,
        "title": evidence.title,
        "summary": evidence.summary,
        "data": evidence.data or {},
        "created_by": str(evidence.created_by) if evidence.created_by else None,
        "created_by_email": created_by_email,
    }


def serialize_incident(
    incident: Incident,
    *,
    created_by_email: str | None = None,
    assigned_to_email: str | None = None,
    evidence_count: int | None = None,
) -> dict[str, Any]:
    return {
        "id": str(incident.id),
        "created_at": iso_utc(incident.created_at),
        "updated_at": iso_utc(incident.updated_at),
        "title": incident.title,
        "description": incident.description,
        "severity": incident.severity,
        "status": incident.status,
        "category": incident.category,
        "source": incident.source,
        "data_origin": incident.data_origin,
        "risk_score": incident.risk_score,
        "created_by": str(incident.created_by) if incident.created_by else None,
        "created_by_email": created_by_email,
        "assigned_to": str(incident.assigned_to) if incident.assigned_to else None,
        "assigned_to_email": assigned_to_email,
        "closed_at": iso_utc(incident.closed_at),
        "resolution_summary": incident.resolution_summary,
        "replay_count": incident.replay_count,
        "last_replayed_at": iso_utc(incident.last_replayed_at),
        "evidence_count": evidence_count,
    }


def serialize_timeline(
    incident: Incident,
    evidence_items: list[IncidentEvidence],
    *,
    created_by_email: str | None = None,
    email_by_user: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Chronological investigation timeline synthesized from stored evidence.

    There is no separate timeline table: the incident creation entry plus each
    evidence record (notes, linked events, status changes, replays) is ordered by
    timestamp. Replay entries expose only their summary so the timeline stays light.
    """
    emails = email_by_user or {}
    entries: list[tuple[datetime, int, str, dict[str, Any]]] = [
        (
            _aware(incident.created_at),
            0,
            "",
            {
                "timestamp": iso_utc(incident.created_at),
                "type": "incident_created",
                "evidence_id": None,
                "ref_id": None,
                "title": "Incident created",
                "description": incident.description,
                "actor": created_by_email,
                "data": {
                    "severity": incident.severity,
                    "category": incident.category,
                    "source": incident.source,
                },
            },
        )
    ]
    for evidence in evidence_items:
        actor_email = emails.get(str(evidence.created_by)) if evidence.created_by else None
        data = evidence.data if isinstance(evidence.data, dict) else {}
        if evidence.evidence_type == "replay":
            summary = data.get("summary") if isinstance(data.get("summary"), dict) else {}
            timeline_data: dict[str, Any] = {
                "summary": summary,
                "options": data.get("options"),
                "upstream_called": data.get("upstream_called", False),
            }
        elif evidence.evidence_type == "request_event":
            snapshot = data.get("event_snapshot") if isinstance(data.get("event_snapshot"), dict) else {}
            policy_snapshot = data.get("policy_snapshot")
            timeline_data = {
                "request_event_id": evidence.ref_id,
                "snapshot_captured": bool(snapshot),
                "policy_snapshot_count": len(policy_snapshot) if isinstance(policy_snapshot, list) else 0,
                "decision": snapshot.get("decision"),
                "risk_score": snapshot.get("risk_score"),
                "risk_level": snapshot.get("risk_level"),
            }
        else:
            timeline_data = data
        entries.append(
            (
                _aware(evidence.created_at),
                1,
                str(evidence.id),
                {
                    "timestamp": iso_utc(evidence.created_at),
                    "type": evidence.evidence_type,
                    "evidence_id": str(evidence.id),
                    "ref_id": evidence.ref_id,
                    "title": evidence.title,
                    "description": evidence.summary,
                    "actor": actor_email,
                    "data": timeline_data,
                },
            )
        )
    entries.sort(key=lambda item: (item[0], item[1], item[2]))
    return [item[3] for item in entries]


# ---------------------------------------------------------------------------
# Incident CRUD and evidence capture
# ---------------------------------------------------------------------------


async def _validate_assignee(session: AsyncSession, assigned_to: uuid.UUID | None) -> User | None:
    if assigned_to is None:
        return None
    user = await session.get(User, assigned_to)
    if user is None or not user.is_active:
        raise IncidentValidationError("Assigned user does not exist or is inactive.")
    return user


async def capture_control_snapshot(session: AsyncSession) -> dict[str, Any]:
    """Snapshot enabled policies and risk configuration for a linked event."""
    policies = (
        await session.execute(
            select(SecurityPolicy)
            .where(SecurityPolicy.enabled.is_(True))
            .order_by(SecurityPolicy.priority.desc(), SecurityPolicy.name)
        )
    ).scalars().all()
    config = await get_security_config(session)
    detection = config.get("detection") or {}
    return {
        "captured_at": iso_utc(datetime.now(timezone.utc)),
        "policy_snapshot": [serialize_policy_doc(policy) for policy in policies],
        "config_snapshot": {
            "risk_weights": sanitize_value(config.get("risk_weights")),
            "thresholds": sanitize_value(config.get("thresholds")),
            "semantic_threshold": detection.get("semantic_threshold"),
        },
    }


def _event_snapshot(event: RequestEvent) -> dict[str, Any]:
    """Sanitized snapshot of the stored request event plus its client key."""
    from app.api.serializers import serialize_event

    document = serialize_event(event, include_detail=True)
    document["client_pk"] = str(event.client_pk) if event.client_pk else None
    return sanitize_value(document)


def _build_event_evidence_data(
    event: RequestEvent,
    snapshot: dict[str, Any],
    extra_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    # Caller-supplied data is sanitized; server-generated snapshot fields always
    # win over caller-supplied keys. Policy documents are configuration, not
    # request content, and are kept verbatim so regex policies stay replayable.
    data: dict[str, Any] = dict(extra_data or {})
    data.update(
        {
            "event_snapshot": _event_snapshot(event),
            "policy_snapshot": snapshot["policy_snapshot"],
            "config_snapshot": snapshot["config_snapshot"],
            "captured_at": snapshot["captured_at"],
            "snapshot_meta": {
                "snapshot_policy_count": len(snapshot["policy_snapshot"]),
                "event_sha256": fingerprint_arguments(event.sanitized_payload or {}),
            },
        }
    )
    return data


def _new_event_evidence(
    *,
    incident_id: uuid.UUID,
    event: RequestEvent,
    snapshot: dict[str, Any],
    actor_id: uuid.UUID | None,
    title: str | None = None,
    summary: str | None = None,
    extra_data: dict[str, Any] | None = None,
) -> IncidentEvidence:
    clean_title = _sanitize_text(title, 250).strip() or _sanitize_text(
        f"Request event: {event.tool_name}", 250
    )
    default_summary = (
        f"{event.decision} ({event.risk_level}, score {event.risk_score}) by "
        f"{event.client_identity} on {event.server_name} — linked to request event {event.id}."
    )
    clean_summary = _sanitize_text(summary, 4000).strip() or _sanitize_text(default_summary, 4000)
    return IncidentEvidence(
        incident_id=incident_id,
        evidence_type="request_event",
        ref_id=str(event.id),
        title=clean_title,
        summary=clean_summary,
        data=_build_event_evidence_data(event, snapshot, extra_data),
        created_by=actor_id,
    )


async def get_incident_or_404(session: AsyncSession, incident_id: uuid.UUID) -> Incident:
    incident = await session.get(Incident, incident_id)
    if incident is None:
        raise IncidentNotFoundError("Incident not found.")
    return incident


async def create_incident(
    session: AsyncSession,
    *,
    title: str,
    description: str = "",
    severity: str = "medium",
    category: str = "",
    assigned_to: uuid.UUID | None = None,
    related_event_ids: list[uuid.UUID] | None = None,
    actor: User,
) -> Incident:
    await _validate_assignee(session, assigned_to)
    if severity not in INCIDENT_SEVERITIES:
        raise IncidentValidationError(f"Unsupported severity '{severity}'.")

    unique_event_ids = list(dict.fromkeys(related_event_ids or []))
    events: list[RequestEvent] = []
    for event_id in unique_event_ids:
        event = await session.get(RequestEvent, event_id)
        if event is None:
            raise IncidentValidationError(f"Related request event '{event_id}' was not found.")
        events.append(event)

    incident = Incident(
        title=_sanitize_text(title, 250).strip() or "Untitled incident",
        description=_sanitize_text(description, 4000),
        severity=severity,
        status="open",
        category=_sanitize_text(category, 60),
        source="manual",
        data_origin="live",
        risk_score=max((event.risk_score for event in events), default=0),
        created_by=actor.id,
        assigned_to=assigned_to,
    )
    session.add(incident)
    await session.flush()

    if events:
        snapshot = await capture_control_snapshot(session)
        for event in events:
            session.add(
                _new_event_evidence(
                    incident_id=incident.id,
                    event=event,
                    snapshot=snapshot,
                    actor_id=actor.id,
                )
            )
        await session.flush()
    return incident


async def update_incident(
    session: AsyncSession,
    incident_id: uuid.UUID,
    *,
    changes: dict[str, Any],
    actor: User,
) -> tuple[Incident, list[str]]:
    incident = await get_incident_or_404(session, incident_id)
    allowed_fields = (
        "title",
        "description",
        "severity",
        "status",
        "assigned_to",
        "resolution_summary",
    )
    unknown = sorted(set(changes) - set(allowed_fields))
    if unknown:
        raise IncidentValidationError(f"Unsupported incident field(s): {', '.join(unknown)}.")

    for field in ("title", "description", "severity", "status", "resolution_summary"):
        if field in changes and changes[field] is None:
            raise IncidentValidationError(f"'{field}' cannot be null.")

    changed_fields: list[str] = []
    old_status = incident.status
    new_status = changes.get("status", old_status)
    if new_status not in INCIDENT_STATUSES:
        raise IncidentValidationError(f"Unsupported status '{new_status}'.")
    if "severity" in changes and changes["severity"] not in INCIDENT_SEVERITIES:
        raise IncidentValidationError(f"Unsupported severity '{changes['severity']}'.")

    if "assigned_to" in changes:
        await _validate_assignee(session, changes["assigned_to"])

    # Resolving or closing an incident requires a resolution summary, either
    # already stored or supplied in this update.
    effective_resolution = (
        changes["resolution_summary"]
        if "resolution_summary" in changes
        else incident.resolution_summary
    )
    closing_now = new_status in CLOSED_STATUSES and (
        old_status not in CLOSED_STATUSES or new_status != old_status
    )
    if closing_now and not str(effective_resolution or "").strip():
        raise IncidentValidationError(
            "A resolution summary is required before resolving or closing an incident."
        )

    for field in ("title", "description", "severity", "status", "assigned_to", "resolution_summary"):
        if field not in changes:
            continue
        old_value = getattr(incident, field)
        raw_value = changes[field]
        if field == "title":
            new_value: Any = _sanitize_text(raw_value, 250).strip() or old_value
        elif field in {"description", "resolution_summary"}:
            new_value = _sanitize_text(raw_value, 4000)
        else:
            new_value = raw_value
        if new_value == old_value:
            continue
        setattr(incident, field, new_value)
        changed_fields.append(field)

    if "status" in changed_fields:
        if new_status in CLOSED_STATUSES:
            if incident.closed_at is None or old_status not in CLOSED_STATUSES:
                incident.closed_at = datetime.now(timezone.utc)
        else:
            incident.closed_at = None
        timeline_summary = incident.resolution_summary if new_status in CLOSED_STATUSES else ""
        session.add(
            IncidentEvidence(
                incident_id=incident.id,
                evidence_type="timeline",
                ref_id=None,
                title=f"Status changed: {old_status} → {new_status}"[:250],
                summary=_sanitize_text(timeline_summary, 4000),
                data={
                    "from": old_status,
                    "to": new_status,
                    "changed_by": str(actor.id),
                    "changed_by_email": actor.email,
                },
                created_by=actor.id,
            )
        )

    if changed_fields:
        incident.updated_at = datetime.now(timezone.utc)
    await session.flush()
    return incident, changed_fields


async def add_evidence(
    session: AsyncSession,
    incident_id: uuid.UUID,
    *,
    evidence_type: str,
    title: str,
    summary: str = "",
    ref_id: str | None = None,
    data: dict[str, Any] | None = None,
    actor: User,
) -> IncidentEvidence:
    await get_incident_or_404(session, incident_id)
    if evidence_type not in MANUAL_EVIDENCE_TYPES:
        raise IncidentValidationError(f"Unsupported evidence type '{evidence_type}'.")

    cleaned_data = sanitize_value(data or {})
    if not isinstance(cleaned_data, dict):
        cleaned_data = {}
    if _json_size(cleaned_data) > MAX_EVIDENCE_DATA_BYTES:
        raise IncidentValidationError(
            f"Evidence data exceeds the {MAX_EVIDENCE_DATA_BYTES // 1024} KiB limit."
        )

    clean_title = _sanitize_text(title, 250).strip()
    clean_ref = _sanitize_text(ref_id, 120).strip() or None

    if evidence_type == "request_event":
        if not clean_ref:
            raise IncidentValidationError("A request event reference is required for request_event evidence.")
        event_uuid = _uuid_or_none(clean_ref)
        if event_uuid is None:
            raise IncidentNotFoundError("Request event not found.")
        event = await session.get(RequestEvent, event_uuid)
        if event is None:
            raise IncidentNotFoundError("Request event not found.")
        snapshot = await capture_control_snapshot(session)
        evidence = _new_event_evidence(
            incident_id=incident_id,
            event=event,
            snapshot=snapshot,
            actor_id=actor.id,
            title=clean_title or None,
            summary=summary,
            extra_data=cleaned_data,
        )
    else:
        if not clean_title:
            raise IncidentValidationError("Evidence title is required.")
        evidence = IncidentEvidence(
            incident_id=incident_id,
            evidence_type=evidence_type,
            ref_id=clean_ref,
            title=clean_title,
            summary=_sanitize_text(summary, 4000),
            data=cleaned_data,
            created_by=actor.id,
        )
    session.add(evidence)
    await session.flush()
    return evidence


# ---------------------------------------------------------------------------
# Sanitized in-memory replay
# ---------------------------------------------------------------------------


def _normalize_options(options: dict[str, Any] | None) -> dict[str, bool]:
    raw = options or {}
    return {
        "use_snapshot_policies": bool(raw.get("use_snapshot_policies", True)),
        "include_current_policies": bool(raw.get("include_current_policies", False)),
        "semantic_classifier_enabled": bool(raw.get("semantic_classifier_enabled", True)),
    }


def _reconstruct_policy(item: Any) -> SecurityPolicy | None:
    if not isinstance(item, dict):
        return None
    try:
        policy_id = _uuid_or_none(item.get("id")) or uuid.uuid4()
        conditions = item.get("conditions")
        return SecurityPolicy(
            id=policy_id,
            name=str(item.get("name") or "Snapshot policy")[:200],
            description=str(item.get("description") or ""),
            policy_type=str(item.get("policy_type") or ""),
            conditions=conditions if isinstance(conditions, dict) else {},
            action=str(item.get("action") or "block"),
            priority=int(item.get("priority", 50)),
            enabled=bool(item.get("enabled", True)),
            version=max(1, int(item.get("version", 1) or 1)),
        )
    except (TypeError, ValueError):
        return None


async def _resolve_registry(
    session: AsyncSession,
    event_doc: dict[str, Any],
) -> tuple[McpServer | None, McpTool | None]:
    server: McpServer | None = None
    tool: McpTool | None = None
    server_uuid = _uuid_or_none(event_doc.get("server_id"))
    if server_uuid is not None:
        server = await session.get(McpServer, server_uuid)
    if server is None and event_doc.get("server"):
        server = (
            await session.execute(
                select(McpServer).where(McpServer.name == str(event_doc["server"])).limit(1)
            )
        ).scalar_one_or_none()

    tool_uuid = _uuid_or_none(event_doc.get("tool_id"))
    if tool_uuid is not None:
        candidate = await session.get(McpTool, tool_uuid)
        if candidate is not None and (server is None or candidate.server_id == server.id):
            tool = candidate
            if server is None:
                server = await session.get(McpServer, candidate.server_id)
    if tool is None and server is not None and event_doc.get("tool"):
        tool = (
            await session.execute(
                select(McpTool)
                .where(McpTool.server_id == server.id, McpTool.name == str(event_doc["tool"]))
                .limit(1)
            )
        ).scalar_one_or_none()
    return server, tool


async def _replay_one(
    session: AsyncSession,
    *,
    incident_id: uuid.UUID,
    evidence: IncidentEvidence,
    rules: list[DetectionRule],
    current_policies: list[SecurityPolicy],
    current_config: dict[str, Any],
    detector: Any,
    options: dict[str, bool],
) -> dict[str, Any]:
    data = evidence.data if isinstance(evidence.data, dict) else {}
    event_doc = data.get("event_snapshot") if isinstance(data.get("event_snapshot"), dict) else None
    if event_doc is None:
        event_uuid = _uuid_or_none(evidence.ref_id)
        event = await session.get(RequestEvent, event_uuid) if event_uuid else None
        if event is not None:
            event_doc = _event_snapshot(event)
    if event_doc is None:
        return {
            "evidence_id": str(evidence.id),
            "request_event_id": evidence.ref_id,
            "status": "skipped",
            "error": "Stored request-event snapshot is missing; re-link the event to replay it.",
        }

    payload = event_doc.get("sanitized_payload")
    raw_arguments = payload.get("arguments") if isinstance(payload, dict) else None
    arguments = sanitize_value(raw_arguments) if isinstance(raw_arguments, dict) else {}

    identity_text = str(event_doc.get("client") or "unknown")[:150]
    role = str(event_doc.get("client_role") or "unknown")[:50]
    actor = ClientIdentity(
        client_pk=_uuid_or_none(event_doc.get("client_pk")),
        client_id=identity_text,
        name=identity_text,
        role=role,
    )

    server, tool = await _resolve_registry(session, event_doc)

    findings = []
    args_text = flatten_text(arguments, max_chars=settings.max_tool_arguments_bytes)
    findings.extend(PatternRuleDetector(rules).scan_scope("arguments", args_text))

    use_snapshot = options["use_snapshot_policies"]
    include_current = options["include_current_policies"]
    has_snapshot = isinstance(data.get("policy_snapshot"), list)
    snapshot_policies: list[SecurityPolicy] = []
    if use_snapshot and has_snapshot:
        snapshot_policies = [
            policy
            for policy in (_reconstruct_policy(item) for item in data.get("policy_snapshot") or [])
            if policy is not None
        ]

    policy_objects: list[SecurityPolicy] = list(snapshot_policies)
    seen_ids = {str(policy.id) for policy in policy_objects}
    current_policy_count = 0
    fallback_to_current = bool(use_snapshot and not has_snapshot)
    current_source_policies = current_policies if (include_current or fallback_to_current) else []
    for policy in current_source_policies:
        if str(policy.id) in seen_ids:
            continue
        policy_objects.append(policy)
        seen_ids.add(str(policy.id))
        current_policy_count += 1

    config_snapshot = data.get("config_snapshot") if isinstance(data.get("config_snapshot"), dict) else None
    using_snapshot_config = bool(use_snapshot and has_snapshot and config_snapshot)
    if using_snapshot_config and config_snapshot is not None:
        weights = config_snapshot.get("risk_weights")
        thresholds = config_snapshot.get("thresholds")
        config_source = "snapshot"
    else:
        weights = current_config.get("risk_weights")
        thresholds = current_config.get("thresholds")
        config_source = "current"

    detection_config = current_config.get("detection") or {}
    semantic_info: dict[str, Any] = {
        "requested": options["semantic_classifier_enabled"],
        "available": bool(detector.available),
        "used": False,
        "model_version": None,
        "threshold": None,
    }
    if options["semantic_classifier_enabled"] and detector.available and args_text.strip():
        threshold_override = (
            config_snapshot.get("semantic_threshold")
            if using_snapshot_config and config_snapshot is not None
            else None
        )
        if threshold_override is None:
            threshold_override = detection_config.get("semantic_threshold")
        findings.extend(
            detector.scan(args_text, scope="arguments", threshold_override=threshold_override)
        )
        semantic_info.update(
            {
                "used": True,
                "model_version": detector.model_version,
                "threshold": (
                    round(float(threshold_override), 4)
                    if threshold_override is not None
                    else round(float(detector.threshold), 4)
                ),
            }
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
    baseline_mismatch = bool(
        baseline is not None and tool is not None and baseline.fingerprint != tool.metadata_fingerprint
    )
    access = evaluate_tool_access(
        client=actor,
        server=server,
        tool=tool,
        rules=rules,
        current_fingerprint=(
            tool.metadata_fingerprint if baseline_mismatch and tool is not None else None
        ),
        max_argument_bytes=settings.max_tool_arguments_bytes,
        argument_size=len(args_text.encode("utf-8")),
    )
    findings.extend(access.findings)

    counter = SlidingWindowCounter()
    isolated = uuid.uuid4().hex
    client_key = f"replay:{incident_id}:{isolated}"
    tool_key = f"replay:{incident_id}:{isolated}:{tool.qualified_name if tool else event_doc.get('tool') or 'unknown'}"
    await counter.record_request(client_key, tool_key)
    if server is not None and tool is not None:
        outcome = await PolicyEngine(counter).evaluate(
            policy_objects,
            PolicyEvaluationContext(
                client=actor,
                server=server,
                tool=tool,
                arguments=arguments,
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

    approval_reason = None
    if outcome.decision == "require_approval":
        approval_reason = next(
            (match.reason for match in outcome.matches if match.action == "require_approval"),
            "Human approval is required by policy.",
        )
    evaluation = compute_risk(
        findings=findings,
        policy_outcome=outcome,
        access_failure=access.authorization_failure,
        weights=weights,
        thresholds=thresholds,
        response_mode=False,
        approval_reason=approval_reason,
    )

    original = {
        "decision": event_doc.get("decision"),
        "risk_score": int(event_doc.get("risk_score") or 0),
        "risk_level": event_doc.get("risk_level"),
        "matched_policy": event_doc.get("matched_policy"),
        "threat_category": event_doc.get("threat_category"),
        "threat_name": event_doc.get("threat_name"),
        "recorded_at": event_doc.get("timestamp"),
    }
    replayed = {
        "decision": evaluation.decision,
        "risk_score": evaluation.risk_score,
        "risk_level": evaluation.risk_level,
        "reasons": evaluation.reasons,
        "findings": [finding.to_public_dict() for finding in evaluation.findings],
        "policy_matches": [
            {
                "policy_id": str(match.policy_id) if match.policy_id else None,
                "policy": match.policy_name,
                "action": match.action,
                "priority": match.priority,
                "reason": match.reason,
                "policy_type": match.policy_type,
            }
            for match in outcome.matches
        ],
        "risk_breakdown": evaluation.risk_breakdown,
        "authorization": {
            "allowed": access.allowed,
            "failure": access.authorization_failure,
            "reasons": access.reasons,
        },
        "approval_reason": evaluation.approval_reason,
    }

    policy_sources: list[str] = []
    if snapshot_policies:
        policy_sources.append("snapshot")
    if fallback_to_current:
        policy_sources.append("current_fallback")
    if current_policy_count and not fallback_to_current:
        policy_sources.append("current")

    return {
        "evidence_id": str(evidence.id),
        "request_event_id": evidence.ref_id,
        "status": "replayed",
        "tool": {
            "server": server.name if server else event_doc.get("server"),
            "server_found": server is not None,
            "tool": tool.name if tool else event_doc.get("tool"),
            "qualified_name": tool.qualified_name if tool else None,
            "tool_found": tool is not None,
        },
        "client": {"identity": identity_text, "role": role},
        "sanitized_arguments": arguments,
        "arguments_fingerprint": fingerprint_arguments(arguments),
        "original": original,
        "replayed": replayed,
        "decision_changed": original["decision"] != evaluation.decision,
        "risk_score_delta": evaluation.risk_score - original["risk_score"],
        "policy_context": {
            "snapshot_used": bool(snapshot_policies),
            "snapshot_available": has_snapshot,
            "snapshot_policy_count": len(snapshot_policies),
            "current_policy_count": current_policy_count,
            "include_current_policies": include_current,
            "fallback_to_current": fallback_to_current,
            "policy_sources": policy_sources,
            "config_source": config_source,
            "rate_limit_isolation": (
                "Rate-limit policies were evaluated against a fresh in-memory counter seeded with this one request."
            ),
        },
        "semantic_classifier": semantic_info,
    }


def _summarize_replay(results: list[dict[str, Any]]) -> dict[str, Any]:
    replayed = [item for item in results if item.get("status") == "replayed"]
    transitions = Counter(
        (str(item["original"].get("decision")), str(item["replayed"].get("decision")))
        for item in replayed
    )
    changed = sum(1 for item in replayed if item.get("decision_changed"))
    return {
        "events_total": len(results),
        "events_replayed": len(replayed),
        "events_skipped": len(results) - len(replayed),
        "decision_changed": changed,
        "decision_unchanged": len(replayed) - changed,
        "original_decisions": dict(sorted(Counter(str(item["original"].get("decision")) for item in replayed).items())),
        "replayed_decisions": dict(sorted(Counter(str(item["replayed"].get("decision")) for item in replayed).items())),
        "transitions": [
            {"from": source, "to": target, "count": count}
            for (source, target), count in sorted(transitions.items())
        ],
        "risk_score_delta_total": sum(int(item.get("risk_score_delta", 0)) for item in replayed),
    }


async def replay_incident(
    session: AsyncSession,
    incident: Incident,
    *,
    options: dict[str, Any] | None = None,
    actor: User,
) -> dict[str, Any]:
    """Re-evaluate linked request events in memory; persist only the report."""
    normalized_options = _normalize_options(options)
    evidence_items = (
        await session.execute(
            select(IncidentEvidence)
            .where(
                IncidentEvidence.incident_id == incident.id,
                IncidentEvidence.evidence_type == "request_event",
            )
            .order_by(IncidentEvidence.created_at.asc(), IncidentEvidence.id.asc())
        )
    ).scalars().all()
    if not evidence_items:
        raise IncidentValidationError(
            "Incident has no request-event evidence to replay. Add request_event evidence first."
        )

    rules = (
        await session.execute(
            select(DetectionRule)
            .where(DetectionRule.enabled.is_(True))
            .order_by(DetectionRule.rule_id)
        )
    ).scalars().all()
    current_policies = (
        await session.execute(
            select(SecurityPolicy)
            .where(SecurityPolicy.enabled.is_(True))
            .order_by(SecurityPolicy.priority.desc(), SecurityPolicy.name)
        )
    ).scalars().all()
    current_config = await get_security_config(session)
    detector = get_semantic_detector(settings.model_dir)

    results: list[dict[str, Any]] = []
    for evidence in evidence_items:
        results.append(
            await _replay_one(
                session,
                incident_id=incident.id,
                evidence=evidence,
                rules=list(rules),
                current_policies=list(current_policies),
                current_config=current_config,
                detector=detector,
                options=normalized_options,
            )
        )

    summary = _summarize_replay(results)
    now = datetime.now(timezone.utc)
    report: dict[str, Any] = {
        "mode": REPLAY_MODE,
        "replayed_at": iso_utc(now),
        "replayed_by": str(actor.id),
        "options": normalized_options,
        "upstream_called": False,
        "gateway_state_changed": False,
        "arguments_source": "stored sanitized request-event snapshot",
        "summary": summary,
        "results": results,
        "notes": REPLAY_NOTES,
    }
    evidence = IncidentEvidence(
        incident_id=incident.id,
        evidence_type="replay",
        ref_id=None,
        title=f"Sanitized replay: {summary['events_replayed']} event(s)"[:250],
        summary=_sanitize_text(
            f"In-memory replay of {summary['events_replayed']} stored request(s); "
            f"{summary['decision_changed']} decision change(s), "
            f"{summary['events_skipped']} skipped. No upstream call was made.",
            4000,
        ),
        data=sanitize_value(report),
        created_by=actor.id,
    )
    session.add(evidence)
    incident.replay_count = int(incident.replay_count or 0) + 1
    incident.last_replayed_at = now
    incident.updated_at = now
    await session.flush()

    return {
        "incident_id": str(incident.id),
        "replay_id": str(evidence.id),
        "replayed_at": iso_utc(now),
        "replay_count": incident.replay_count,
        "last_replayed_at": iso_utc(now),
        **report,
    }
