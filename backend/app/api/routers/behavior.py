"""Behavioral analytics API endpoints (Isolation Forest baselines)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import client_ip, require_permission
from app.api.schemas import BehaviorScoreRequest, BehaviorTrainRequest
from app.behavior.engine import (
    BASELINE_WINDOW_DAYS,
    COMPLETED_STATUSES,
    DRIFT_WINDOW,
    HIGH_ANOMALY_THRESHOLD,
    MIN_BASELINE_SAMPLES,
    MODEL_TYPE,
    BehaviorEngine,
    serialize_assessment,
    serialize_profile,
)
from app.behavior.features import FEATURE_DEFINITIONS
from app.behavior.model import DEFAULT_THRESHOLD, N_ESTIMATORS, SEED
from app.config import settings as app_settings
from app.database import get_db
from app.models import (
    AnomalyAssessment,
    BehavioralProfile,
    Client,
    McpServer,
    McpTool,
    ModelVersion,
    RequestEvent,
    User,
)
from app.security.models import PolicyOutcome
from app.security.risk import compute_risk
from app.services.audit import write_audit
from app.services.settings_service import get_security_config

router = APIRouter(prefix="/behavior", tags=["Behavior Analytics"])


def _engine() -> BehaviorEngine:
    return BehaviorEngine(app_settings.model_dir)


async def _resolve_tool(
    session: AsyncSession, tool_name: str
) -> tuple[McpServer | None, McpTool | None]:
    qualified = (
        await session.execute(select(McpTool).where(McpTool.qualified_name == tool_name).limit(1))
    ).scalar_one_or_none()
    if qualified is not None:
        server = (
            await session.execute(select(McpServer).where(McpServer.id == qualified.server_id))
        ).scalar_one_or_none()
        return server, qualified
    bare = (
        await session.execute(
            select(McpTool).where(McpTool.name == tool_name).order_by(McpTool.qualified_name).limit(1)
        )
    ).scalar_one_or_none()
    if bare is None:
        return None, None
    server = (
        await session.execute(select(McpServer).where(McpServer.id == bare.server_id))
    ).scalar_one_or_none()
    return server, bare


@router.get("/overview", summary="Behavioral analytics configuration and aggregate status")
async def behavior_overview(
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("behavior:read")),
) -> dict[str, Any]:
    config = await get_security_config(session)
    detection = config.get("detection") or {}
    profiles = (await session.execute(select(BehavioralProfile))).scalars().all()
    clients_total = int(
        (await session.execute(select(func.count(Client.id)))).scalar_one() or 0
    )
    status_counts = {"active": 0, "cold_start": 0, "other": 0}
    for profile in profiles:
        if profile.status in ("active", "cold_start"):
            status_counts[profile.status] += 1
        else:
            status_counts["other"] += 1
    profiled_ids = {profile.subject_id for profile in profiles}
    client_ids = (
        await session.execute(select(Client.client_id))
    ).scalars().all()
    unprofiled = sum(1 for client_id in client_ids if client_id not in profiled_ids)

    scored_count, flagged_count, mean_score, flagged_24h = (
        await session.execute(
            select(
                func.count(AnomalyAssessment.id),
                func.coalesce(
                    func.sum(case((AnomalyAssessment.is_anomaly.is_(True), 1), else_=0)), 0
                ),
                func.avg(AnomalyAssessment.anomaly_score),
                func.coalesce(
                    func.sum(
                        case(
                            (
                                AnomalyAssessment.is_anomaly.is_(True)
                                & (
                                    AnomalyAssessment.created_at
                                    >= datetime.now(timezone.utc) - timedelta(hours=24)
                                ),
                                1,
                            ),
                            else_=0,
                        )
                    ),
                    0,
                ),
            ).where(AnomalyAssessment.status == "active")
        )
    ).one()
    recent_flagged = (
        await session.execute(
            select(AnomalyAssessment)
            .where(AnomalyAssessment.status == "active", AnomalyAssessment.is_anomaly.is_(True))
            .order_by(AnomalyAssessment.created_at.desc())
            .limit(5)
        )
    ).scalars().all()
    model_rows = (
        await session.execute(select(ModelVersion).where(ModelVersion.model_type == MODEL_TYPE))
    ).scalars().all()
    latest_model = max(model_rows, key=lambda row: row.created_at) if model_rows else None

    return {
        "enabled": bool(detection.get("behavior_analysis_enabled", True)),
        "threshold": float(detection.get("behavior_anomaly_threshold", DEFAULT_THRESHOLD)),
        "high_anomaly_threshold": HIGH_ANOMALY_THRESHOLD,
        "min_baseline_samples": MIN_BASELINE_SAMPLES,
        "baseline_window_days": BASELINE_WINDOW_DAYS,
        "drift_window": DRIFT_WINDOW,
        "action_policy": (
            "Behavior alerts never block or override ACLs/policies. Flagged anomalies contribute "
            "to the behavioral risk factor and scores at or above 0.85 recommend human approval."
        ),
        "method": {
            "model": "IsolationForest + robust deviation evidence",
            "n_estimators": N_ESTIMATORS,
            "random_state": SEED,
            "scoring_rule": "max(calibrated_isolation_forest, deviation_evidence)",
            "calibration": "0.35 + 0.3 * (median - decision) / max(median - p05, 0.02), clipped to [0, 1]",
            "isolation_forest_envelope": "inputs winsorized to the 5th-95th percentile of standardized baseline features",
            "deviation_evidence": (
                "per-feature directional excursion beyond 2.5 baseline standard deviations, or 2.0 for the "
                "first departure from a constant baseline feature; L2 norm D mapped to 1 - exp(-(D/4)^2); "
                "higher values are riskier except seconds_since_previous where lower values are riskier"
            ),
            "training_data": "live allowed completed requests only",
            "features": FEATURE_DEFINITIONS,
        },
        "counts": {
            "clients_total": clients_total,
            "profiles_total": len(profiles),
            "profiles_active": status_counts["active"],
            "profiles_cold_start": status_counts["cold_start"],
            "clients_without_profile": unprofiled,
            "assessments_total": int(scored_count or 0),
            "assessments_flagged": int(flagged_count or 0),
            "assessments_flagged_24h": int(flagged_24h or 0),
            "drift_detected_profiles": sum(1 for profile in profiles if profile.drift_detected),
            "model_versions": len(model_rows),
        },
        "assessments_mean_score": round(float(mean_score), 4) if mean_score is not None else None,
        "latest_model": (
            {
                "version": latest_model.version,
                "created_at": latest_model.created_at.isoformat() if latest_model.created_at else None,
                "status": latest_model.status,
            }
            if latest_model
            else None
        ),
        "recent_flagged": [serialize_assessment(row) for row in recent_flagged],
    }


@router.get("/subjects", summary="MCP clients with baseline eligibility")
async def list_behavior_subjects(
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("behavior:read")),
) -> dict[str, Any]:
    since = datetime.now(timezone.utc) - timedelta(days=BASELINE_WINDOW_DAYS)
    rows = (
        await session.execute(
            select(RequestEvent.client_pk, func.count(RequestEvent.id))
            .where(
                RequestEvent.data_origin == "live",
                RequestEvent.decision == "allow",
                RequestEvent.status.in_(COMPLETED_STATUSES),
                RequestEvent.created_at >= since,
                RequestEvent.client_pk.is_not(None),
            )
            .group_by(RequestEvent.client_pk)
        )
    ).all()
    eligible_counts = {client_pk: int(count) for client_pk, count in rows}
    clients = (await session.execute(select(Client).order_by(Client.name))).scalars().all()
    profiles = (await session.execute(select(BehavioralProfile))).scalars().all()
    profile_by_subject = {profile.subject_id: profile for profile in profiles}
    items: list[dict[str, Any]] = []
    for client in clients:
        profile = profile_by_subject.get(client.client_id)
        count = eligible_counts.get(client.id, 0)
        items.append(
            {
                "client_pk": str(client.id),
                "subject_id": client.client_id,
                "subject_name": client.name,
                "role": client.role.name if client.role else None,
                "is_active": bool(client.is_active),
                "eligible_events": count,
                "required_samples": MIN_BASELINE_SAMPLES,
                "eligible_for_training": count >= MIN_BASELINE_SAMPLES,
                "status": profile.status if profile else "unprofiled",
                "profile": serialize_profile(profile) if profile else None,
            }
        )
    return {
        "items": items,
        "window_days": BASELINE_WINDOW_DAYS,
        "required_samples": MIN_BASELINE_SAMPLES,
    }


@router.get("/profiles", summary="List behavioral baseline profiles")
async def list_behavior_profiles(
    status_filter: str | None = Query(default=None, alias="status", max_length=20),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("behavior:read")),
) -> dict[str, Any]:
    statement = select(BehavioralProfile).order_by(
        BehavioralProfile.drift_detected.desc(),
        BehavioralProfile.last_scored_at.desc(),
        BehavioralProfile.subject_id,
    )
    if status_filter:
        statement = statement.where(BehavioralProfile.status == status_filter)
    profiles = (await session.execute(statement)).scalars().all()
    return {"items": [serialize_profile(profile) for profile in profiles], "total": len(profiles)}


@router.get("/profiles/{subject_id}", summary="Behavioral profile detail with recent assessments")
async def get_behavior_profile(
    subject_id: str,
    limit: int = Query(default=20, ge=1, le=100),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("behavior:read")),
) -> dict[str, Any]:
    profile = (
        await session.execute(
            select(BehavioralProfile).where(BehavioralProfile.subject_id == subject_id).limit(1)
        )
    ).scalar_one_or_none()
    if profile is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Behavioral profile not found.")
    assessments = (
        await session.execute(
            select(AnomalyAssessment)
            .where(AnomalyAssessment.subject_id == subject_id)
            .order_by(AnomalyAssessment.created_at.desc())
            .limit(limit)
        )
    ).scalars().all()
    model = (
        await session.get(ModelVersion, profile.model_version_id)
        if profile.model_version_id
        else None
    )
    return {
        "profile": serialize_profile(profile),
        "feature_definitions": FEATURE_DEFINITIONS,
        "model": {
            "version": model.version,
            "artifact_sha256": model.artifact_sha256,
            "training_meta": model.training_meta,
            "metrics": model.metrics,
        }
        if model
        else None,
        "assessments": [serialize_assessment(row) for row in assessments],
    }


@router.get("/assessments", summary="List behavioral anomaly assessments")
async def list_behavior_assessments(
    subject_id: str | None = Query(default=None, max_length=80),
    flagged_only: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("behavior:read")),
) -> dict[str, Any]:
    conditions = [AnomalyAssessment.status == "active"]
    if subject_id:
        conditions.append(AnomalyAssessment.subject_id == subject_id)
    if flagged_only:
        conditions.append(AnomalyAssessment.is_anomaly.is_(True))
    total = int(
        (
            await session.execute(
                select(func.count(AnomalyAssessment.id)).where(*conditions)
            )
        ).scalar_one()
        or 0
    )
    rows = (
        await session.execute(
            select(AnomalyAssessment)
            .where(*conditions)
            .order_by(AnomalyAssessment.created_at.desc(), AnomalyAssessment.id.desc())
            .offset(offset)
            .limit(limit)
        )
    ).scalars().all()
    return {
        "items": [serialize_assessment(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.post("/train", summary="Train or refresh behavioral baselines from live allowed history")
async def train_behavior(
    payload: BehaviorTrainRequest,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("behavior:write")),
) -> dict[str, Any]:
    engine = _engine()
    config = await get_security_config(session)
    detection = config.get("detection") or {}
    threshold = float(detection.get("behavior_anomaly_threshold", DEFAULT_THRESHOLD))
    results: list[dict[str, Any]] = []
    if payload.subject_id:
        if (
            await session.execute(
                select(Client.id).where(Client.client_id == payload.subject_id).limit(1)
            )
        ).scalar_one_or_none() is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Client not found.")
        try:
            results.append(
                await engine.train_subject(
                    session,
                    subject_id=payload.subject_id,
                    force=payload.force,
                    threshold=threshold,
                    actor_id=user.id,
                    commit=True,
                )
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    else:
        clients = (await session.execute(select(Client).order_by(Client.client_id))).scalars().all()
        for client in clients:
            try:
                results.append(
                    await engine.train_subject(
                        session,
                        subject_id=client.client_id,
                        client_pk=client.id,
                        subject_name=client.name,
                        force=payload.force,
                        threshold=threshold,
                        actor_id=user.id,
                        commit=True,
                    )
                )
            except Exception as exc:
                results.append(
                    {
                        "status": "error",
                        "subject_id": client.client_id,
                        "subject_name": client.name,
                        "error": str(exc)[:300],
                    }
                )

    summary: dict[str, int] = {}
    for item in results:
        key = str(item.get("status") or "unknown")
        summary[key] = summary.get(key, 0) + 1
    await write_audit(
        session,
        action="behavior.train",
        actor=user,
        resource_type="behavioral_profile",
        resource_id=payload.subject_id or "all",
        details={
            "force": payload.force,
            "summary": summary,
            "subjects": [item.get("subject_id") for item in results],
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        commit=True,
    )
    return {
        "results": results,
        "summary": summary,
        "threshold": threshold,
        "required_samples": MIN_BASELINE_SAMPLES,
    }


@router.post("/score", summary="Dry-run behavioral scoring for a tool call (nothing persisted)")
async def score_behavior_dry_run(
    payload: BehaviorScoreRequest,
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("behavior:read")),
) -> dict[str, Any]:
    client = (
        await session.execute(select(Client).where(Client.client_id == payload.subject_id).limit(1))
    ).scalar_one_or_none()
    if client is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Client not found.")
    server, tool = await _resolve_tool(session, payload.tool_name)
    if server is None or tool is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Tool is not present in the MCP registry. Register the server before behavioral dry runs.",
        )
    config = await get_security_config(session)
    detection = config.get("detection") or {}
    threshold = float(detection.get("behavior_anomaly_threshold", DEFAULT_THRESHOLD))
    engine = _engine()
    result = await engine.score_request(
        session,
        subject_id=client.client_id,
        subject_name=client.name,
        client_pk=client.id,
        server_slug=server.slug,
        server_name=server.name,
        tool_name=tool.name,
        arguments=payload.arguments,
        threshold=threshold,
    )
    evaluation = compute_risk(
        findings=result.findings,
        policy_outcome=PolicyOutcome(decision="allow"),
        access_failure=False,
        weights=config.get("risk_weights"),
        thresholds=config.get("thresholds"),
        extra_category_scores=result.extra_category_scores or None,
    )
    return {
        "persisted": False,
        "scored": result.scored,
        "status": result.status,
        "subject_id": result.subject_id,
        "subject_name": result.subject_name,
        "tool": tool.qualified_name,
        "server": server.slug,
        "model_version": result.model_version or None,
        "anomaly_score": result.anomaly_score,
        "raw_score": result.raw_score,
        "iforest_score": result.iforest_score,
        "deviation_score": result.deviation_score,
        "threshold": result.threshold,
        "is_anomaly": result.is_anomaly,
        "features": result.features,
        "top_drivers": result.top_drivers,
        "findings": [finding.to_public_dict() for finding in result.findings],
        "decision_preview": evaluation.decision,
        "risk_score": evaluation.risk_score,
        "risk_level": evaluation.risk_level,
        "risk_breakdown": evaluation.risk_breakdown,
        "latency_ms": result.latency_ms,
        "note": (
            "Dry-run preview only. No request was forwarded and no assessment or event was persisted."
        ),
    }
