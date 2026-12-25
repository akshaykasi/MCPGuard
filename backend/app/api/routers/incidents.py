"""Incident investigation workspace: evidence, timeline, notes and sanitized replay."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import client_ip, require_permission
from app.api.pagination import count_statement, paginated
from app.api.schemas import (
    IncidentCreate,
    IncidentEvidenceCreate,
    IncidentReplayRequest,
    IncidentUpdate,
)
from app.database import get_db
from app.models import Incident, IncidentEvidence, User
from app.services.audit import write_audit
from app.services.incidents import (
    ACTIVE_STATUSES,
    INCIDENT_STATUSES,
    IncidentError,
    add_evidence,
    create_incident,
    get_incident_or_404,
    iso_utc,
    replay_incident,
    serialize_evidence,
    serialize_incident,
    serialize_timeline,
    update_incident,
)

router = APIRouter(prefix="/incidents", tags=["Incidents"])


def _http_error(exc: IncidentError) -> HTTPException:
    return HTTPException(status_code=exc.status_code, detail=str(exc))


async def _email_map(
    session: AsyncSession, user_ids: set[uuid.UUID | None]
) -> dict[str, str]:
    clean_ids = {user_id for user_id in user_ids if user_id is not None}
    if not clean_ids:
        return {}
    rows = (
        await session.execute(select(User.id, User.email).where(User.id.in_(clean_ids)))
    ).all()
    return {str(user_id): email for user_id, email in rows}


async def _evidence_counts(
    session: AsyncSession, incident_ids: list[uuid.UUID]
) -> dict[str, int]:
    if not incident_ids:
        return {}
    rows = (
        await session.execute(
            select(IncidentEvidence.incident_id, func.count(IncidentEvidence.id))
            .where(IncidentEvidence.incident_id.in_(incident_ids))
            .group_by(IncidentEvidence.incident_id)
        )
    ).all()
    return {str(incident_id): int(count) for incident_id, count in rows}


def _created_by_email(emails: dict[str, str], user_id: uuid.UUID | None) -> str | None:
    return emails.get(str(user_id)) if user_id else None


async def _incident_detail(session: AsyncSession, incident: Incident) -> dict[str, Any]:
    evidence_items = (
        await session.execute(
            select(IncidentEvidence)
            .where(IncidentEvidence.incident_id == incident.id)
            .order_by(IncidentEvidence.created_at.asc(), IncidentEvidence.id.asc())
        )
    ).scalars().all()
    emails = await _email_map(
        session,
        {incident.created_by, incident.assigned_to, *(item.created_by for item in evidence_items)},
    )
    payload = serialize_incident(
        incident,
        created_by_email=_created_by_email(emails, incident.created_by),
        assigned_to_email=_created_by_email(emails, incident.assigned_to),
        evidence_count=len(evidence_items),
    )
    payload["evidence"] = [
        serialize_evidence(item, created_by_email=_created_by_email(emails, item.created_by))
        for item in evidence_items
    ]
    payload["timeline"] = serialize_timeline(
        incident,
        list(evidence_items),
        created_by_email=_created_by_email(emails, incident.created_by),
        email_by_user=emails,
    )
    return payload


@router.get("", summary="List incidents with filters and pagination")
async def list_incidents(
    status_filter: str | None = Query(default=None, alias="status", max_length=20),
    severity: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
    category: str | None = Query(default=None, max_length=60),
    assigned_to: uuid.UUID | None = None,
    q: str | None = Query(default=None, max_length=200),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("incidents:read")),
) -> dict[str, Any]:
    statement = select(Incident)
    if status_filter:
        statement = statement.where(Incident.status == status_filter)
    if severity:
        statement = statement.where(Incident.severity == severity)
    if category:
        statement = statement.where(Incident.category == category)
    if assigned_to:
        statement = statement.where(Incident.assigned_to == assigned_to)
    if q and q.strip():
        pattern = f"%{q.strip()}%"
        statement = statement.where(
            or_(
                Incident.title.ilike(pattern),
                Incident.description.ilike(pattern),
                Incident.category.ilike(pattern),
            )
        )
    statement = statement.order_by(Incident.created_at.desc(), Incident.id.desc())
    total = await count_statement(session, statement)
    rows = (
        await session.execute(statement.offset((page - 1) * page_size).limit(page_size))
    ).scalars().all()
    emails = await _email_map(
        session, {row.created_by for row in rows} | {row.assigned_to for row in rows}
    )
    counts = await _evidence_counts(session, [row.id for row in rows])
    items = [
        serialize_incident(
            row,
            created_by_email=_created_by_email(emails, row.created_by),
            assigned_to_email=_created_by_email(emails, row.assigned_to),
            evidence_count=counts.get(str(row.id), 0),
        )
        for row in rows
    ]
    return paginated(items, total, page, page_size)


@router.get("/summary", summary="Incident counts by status, severity and replay activity")
async def incident_summary(
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("incidents:read")),
) -> dict[str, Any]:
    status_rows = (
        await session.execute(
            select(Incident.status, func.count(Incident.id)).group_by(Incident.status)
        )
    ).all()
    severity_rows = (
        await session.execute(
            select(Incident.severity, func.count(Incident.id)).group_by(Incident.severity)
        )
    ).all()
    active_rows = (
        await session.execute(
            select(Incident.severity, func.count(Incident.id))
            .where(Incident.status.in_(ACTIVE_STATUSES))
            .group_by(Incident.severity)
        )
    ).all()
    replay_total, last_replayed = (
        await session.execute(
            select(
                func.coalesce(func.sum(Incident.replay_count), 0),
                func.max(Incident.last_replayed_at),
            )
        )
    ).one()
    by_status = [{"status": name, "count": int(count)} for name, count in status_rows]
    by_severity = [{"severity": name, "count": int(count)} for name, count in severity_rows]
    active_by_severity = [
        {"severity": name, "count": int(count)} for name, count in active_rows
    ]
    return {
        "total": sum(item["count"] for item in by_status),
        "active_total": sum(item["count"] for item in active_by_severity),
        "by_status": by_status,
        "by_severity": by_severity,
        "active_by_severity": active_by_severity,
        "replay_count_total": int(replay_total or 0),
        "last_replayed_at": iso_utc(last_replayed),
        "statuses": list(INCIDENT_STATUSES),
        "active_statuses": list(ACTIVE_STATUSES),
        "definition": "Active incidents are those in open, investigating or contained status.",
    }


@router.post("", status_code=status.HTTP_201_CREATED, summary="Create an incident")
async def create_incident_endpoint(
    payload: IncidentCreate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("incidents:write")),
) -> dict[str, Any]:
    try:
        incident = await create_incident(
            session,
            title=payload.title,
            description=payload.description,
            severity=payload.severity,
            category=payload.category,
            assigned_to=payload.assigned_to,
            related_event_ids=list(payload.related_event_ids),
            actor=user,
        )
    except IncidentError as exc:
        raise _http_error(exc) from exc
    await write_audit(
        session,
        action="incident.create",
        actor=user,
        resource_type="incident",
        resource_id=str(incident.id),
        details={
            "title": incident.title,
            "severity": incident.severity,
            "category": incident.category,
            "related_event_ids": [str(event_id) for event_id in payload.related_event_ids],
            "assigned_to": str(incident.assigned_to) if incident.assigned_to else None,
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.commit()
    await session.refresh(incident)
    return await _incident_detail(session, incident)


@router.get("/{incident_id}", summary="Incident detail with evidence and timeline")
async def get_incident(
    incident_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("incidents:read")),
) -> dict[str, Any]:
    try:
        incident = await get_incident_or_404(session, incident_id)
    except IncidentError as exc:
        raise _http_error(exc) from exc
    return await _incident_detail(session, incident)


@router.patch("/{incident_id}", summary="Update incident status, severity or ownership")
async def update_incident_endpoint(
    incident_id: uuid.UUID,
    payload: IncidentUpdate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("incidents:write")),
) -> dict[str, Any]:
    changes = payload.model_dump(exclude_unset=True)
    try:
        existing = await get_incident_or_404(session, incident_id)
        old_status = existing.status
        incident, changed_fields = await update_incident(
            session, incident_id, changes=changes, actor=user
        )
    except IncidentError as exc:
        raise _http_error(exc) from exc
    if changed_fields:
        audit_details: dict[str, Any] = {
            "changed_fields": changed_fields,
            "status_from": old_status if "status" in changed_fields else None,
            "status_to": incident.status if "status" in changed_fields else None,
            "severity": incident.severity,
            "assigned_to": str(incident.assigned_to) if incident.assigned_to else None,
        }
        await write_audit(
            session,
            action="incident.update",
            actor=user,
            resource_type="incident",
            resource_id=str(incident.id),
            details=audit_details,
            ip_address=client_ip(request),
            user_agent=request.headers.get("user-agent"),
        )
        await session.commit()
        await session.refresh(incident)
    return await _incident_detail(session, incident)


@router.post(
    "/{incident_id}/evidence",
    status_code=status.HTTP_201_CREATED,
    summary="Add a note, control record or linked request event",
)
async def add_evidence_endpoint(
    incident_id: uuid.UUID,
    payload: IncidentEvidenceCreate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("incidents:write")),
) -> dict[str, Any]:
    try:
        evidence = await add_evidence(
            session,
            incident_id,
            evidence_type=payload.evidence_type,
            title=payload.title,
            summary=payload.summary,
            ref_id=payload.ref_id,
            data=payload.data,
            actor=user,
        )
    except IncidentError as exc:
        raise _http_error(exc) from exc
    await write_audit(
        session,
        action="incident.evidence.add",
        actor=user,
        resource_type="incident",
        resource_id=str(incident_id),
        details={
            "evidence_id": str(evidence.id),
            "evidence_type": evidence.evidence_type,
            "ref_id": evidence.ref_id,
            "title": evidence.title,
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.commit()
    await session.refresh(evidence)
    return serialize_evidence(evidence, created_by_email=user.email)


@router.get("/{incident_id}/evidence", summary="List incident evidence")
async def list_evidence(
    incident_id: uuid.UUID,
    evidence_type: str | None = Query(default=None, max_length=30),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("incidents:read")),
) -> dict[str, Any]:
    try:
        await get_incident_or_404(session, incident_id)
    except IncidentError as exc:
        raise _http_error(exc) from exc
    statement = select(IncidentEvidence).where(IncidentEvidence.incident_id == incident_id)
    if evidence_type:
        statement = statement.where(IncidentEvidence.evidence_type == evidence_type)
    statement = statement.order_by(
        IncidentEvidence.created_at.asc(), IncidentEvidence.id.asc()
    )
    items = (await session.execute(statement)).scalars().all()
    emails = await _email_map(session, {item.created_by for item in items})
    return {
        "incident_id": str(incident_id),
        "items": [
            serialize_evidence(item, created_by_email=_created_by_email(emails, item.created_by))
            for item in items
        ],
        "total": len(items),
    }


@router.get("/{incident_id}/timeline", summary="Investigation timeline")
async def get_timeline(
    incident_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("incidents:read")),
) -> dict[str, Any]:
    try:
        incident = await get_incident_or_404(session, incident_id)
    except IncidentError as exc:
        raise _http_error(exc) from exc
    evidence_items = (
        await session.execute(
            select(IncidentEvidence)
            .where(IncidentEvidence.incident_id == incident_id)
            .order_by(IncidentEvidence.created_at.asc(), IncidentEvidence.id.asc())
        )
    ).scalars().all()
    emails = await _email_map(
        session,
        {incident.created_by, *(item.created_by for item in evidence_items)},
    )
    timeline = serialize_timeline(
        incident,
        list(evidence_items),
        created_by_email=_created_by_email(emails, incident.created_by),
        email_by_user=emails,
    )
    return {"incident_id": str(incident.id), "items": timeline, "total": len(timeline)}


@router.post("/{incident_id}/replay", summary="Sanitized in-memory policy replay (no upstream calls)")
async def replay_incident_endpoint(
    incident_id: uuid.UUID,
    request: Request,
    payload: IncidentReplayRequest | None = None,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("incidents:replay")),
) -> dict[str, Any]:
    options = (payload or IncidentReplayRequest()).model_dump()
    try:
        incident = await get_incident_or_404(session, incident_id)
        result = await replay_incident(
            session, incident, options=options, actor=user
        )
    except IncidentError as exc:
        raise _http_error(exc) from exc
    await write_audit(
        session,
        action="incident.replay",
        actor=user,
        resource_type="incident",
        resource_id=str(incident.id),
        details={
            "replay_id": result["replay_id"],
            "options": result["options"],
            "summary": result["summary"],
            "request_event_ids": [item.get("request_event_id") for item in result["results"]],
            "upstream_called": False,
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    await session.commit()
    await session.refresh(incident)
    result["replay_count"] = incident.replay_count
    result["last_replayed_at"] = iso_utc(incident.last_replayed_at)
    return result
