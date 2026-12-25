"""Behavioral baseline training, scoring and drift analytics.

Design constraints (see ``docs/ARCHITECTURE.md`` and the model card):

* Baselines are per MCP client and are trained **only** on that client's
  allowed, completed, live requests. Lab, benchmark and evaluation events are
  never used as training data.
* At least ``MIN_BASELINE_SAMPLES`` events are required before a profile moves
  from ``cold_start`` to ``active``. Cold-start requests are never scored.
* Scoring is causal: the current call's features are computed from prior live
  events plus the call itself. Behavior findings never block a request on their
  own; a strong anomaly (>= 0.85) only recommends human approval.
* Artifacts are persisted under ``<MODEL_DIR>/behavior`` with a SHA-256 digest
  recorded in ``model_versions``. A missing or tampered artifact degrades safely
  to cold-start behavior (no score, no finding).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import joblib
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.behavior.features import (
    FEATURE_NAMES,
    extract_features,
    feature_event_from_request,
    training_matrix,
)
from app.behavior.model import (
    DEFAULT_THRESHOLD,
    MODEL_KIND,
    MODEL_VERSION_PREFIX,
    N_ESTIMATORS,
    SEED,
    IsolationForestBaseline,
)
from app.config import settings as app_settings
from app.models import AnomalyAssessment, BehavioralProfile, Client, ModelVersion, RequestEvent
from app.security.models import Finding

logger = logging.getLogger("mcpguard.behavior")

MIN_BASELINE_SAMPLES = 20
BASELINE_WINDOW_DAYS = 30
MAX_HISTORY_EVENTS = 500
HIGH_ANOMALY_THRESHOLD = 0.85

DRIFT_WINDOW = 50
DRIFT_MIN_ASSESSMENTS = 10
DRIFT_MEAN_DELTA = 0.15
DRIFT_MIN_FLAG_RATE = 0.20
DRIFT_FLAG_DELTA = 0.20

SUBJECT_TYPE = "mcp_client"
MODEL_TYPE = "behavioral_iforest"
COMPLETED_STATUSES = ("completed", "response_redacted")


def _as_utc(value: datetime | str | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            value = datetime.now(timezone.utc)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _clamp01(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


def serialize_assessment(row: AnomalyAssessment) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "created_at": _iso(row.created_at),
        "request_event_id": str(row.request_event_id) if row.request_event_id else None,
        "client_pk": str(row.client_pk) if row.client_pk else None,
        "subject_id": row.subject_id,
        "subject_name": row.subject_name,
        "model_version_id": str(row.model_version_id) if row.model_version_id else None,
        "model_version": row.model_version,
        "status": row.status,
        "features": row.features or {},
        "anomaly_score": row.anomaly_score,
        "raw_score": row.raw_score,
        "is_anomaly": bool(row.is_anomaly),
        "threshold": row.threshold,
        "top_drivers": row.top_drivers or [],
        "latency_ms": row.latency_ms,
    }


def serialize_profile(profile: BehavioralProfile) -> dict[str, Any]:
    return {
        "id": str(profile.id),
        "subject_type": profile.subject_type,
        "subject_id": profile.subject_id,
        "subject_name": profile.subject_name,
        "status": profile.status,
        "model_version_id": str(profile.model_version_id) if profile.model_version_id else None,
        "sample_count": profile.sample_count,
        "feature_names": profile.feature_names or list(FEATURE_NAMES),
        "feature_stats": profile.feature_stats or {},
        "drift_detected": bool(profile.drift_detected),
        "drift_score": profile.drift_score,
        "drift_reason": profile.drift_reason,
        "recent_anomaly_mean": profile.recent_anomaly_mean,
        "recent_flag_rate": profile.recent_flag_rate,
        "baseline_started_at": _iso(profile.baseline_started_at),
        "baseline_ended_at": _iso(profile.baseline_ended_at),
        "last_trained_at": _iso(profile.last_trained_at),
        "last_scored_at": _iso(profile.last_scored_at),
        "created_at": _iso(profile.created_at),
        "updated_at": _iso(profile.updated_at),
    }


def assess_drift(
    profile: BehavioralProfile | None,
    stats: dict[str, Any] | None,
    assessments: list[Any],
) -> dict[str, Any]:
    """Compare recent anomaly assessments with the baseline distribution.

    Drift is flagged only when at least ``DRIFT_MIN_ASSESSMENTS`` scored
    assessments exist and either (a) the recent mean anomaly score exceeds the
    baseline anomaly mean by ``DRIFT_MEAN_DELTA`` or more, or (b) the recent flag
    rate reaches ``max(DRIFT_MIN_FLAG_RATE, baseline_flag_rate + DRIFT_FLAG_DELTA)``.
    ``profile`` is accepted for API symmetry and reserved for future
    per-profile thresholds; the baseline statistics come from ``stats``.
    """
    del profile
    stats = stats or {}
    try:
        baseline_mean = float(stats.get("baseline_anomaly_mean", 0.35) or 0.0)
    except (TypeError, ValueError):
        baseline_mean = 0.35
    try:
        baseline_flag_rate = float(stats.get("baseline_flag_rate", 0.0) or 0.0)
    except (TypeError, ValueError):
        baseline_flag_rate = 0.0

    recent = list(assessments or [])[-DRIFT_WINDOW:]
    scores: list[float] = []
    flags = 0
    for item in recent:
        if isinstance(item, dict):
            raw_score = item.get("anomaly_score")
            flagged = bool(item.get("is_anomaly"))
        else:
            raw_score = getattr(item, "anomaly_score", None)
            flagged = bool(getattr(item, "is_anomaly", False))
        if raw_score is None:
            continue
        try:
            scores.append(float(raw_score))
        except (TypeError, ValueError):
            continue
        flags += 1 if flagged else 0

    if not scores:
        return {
            "drift_detected": False,
            "drift_score": 0.0,
            "drift_reason": "",
            "recent_anomaly_mean": 0.0,
            "recent_flag_rate": 0.0,
            "recent_count": 0,
            "baseline_anomaly_mean": round(baseline_mean, 4),
            "baseline_flag_rate": round(baseline_flag_rate, 4),
            "mean_drift": False,
            "flag_rate_drift": False,
        }

    recent_mean = round(sum(scores) / len(scores), 4)
    recent_flag_rate = round(flags / len(scores), 4)
    enough = len(scores) >= DRIFT_MIN_ASSESSMENTS
    flag_threshold = max(DRIFT_MIN_FLAG_RATE, baseline_flag_rate + DRIFT_FLAG_DELTA)
    mean_drift = enough and recent_mean >= baseline_mean + DRIFT_MEAN_DELTA
    flag_drift = enough and recent_flag_rate >= flag_threshold

    reasons: list[str] = []
    if mean_drift:
        reasons.append(
            f"Recent mean anomaly score {recent_mean:.0%} exceeds the baseline mean "
            f"{baseline_mean:.0%} by at least {DRIFT_MEAN_DELTA:.2f} across {len(scores)} scored assessments."
        )
    if flag_drift:
        reasons.append(
            f"Recent anomaly flag rate {recent_flag_rate:.0%} reached the drift threshold "
            f"{flag_threshold:.0%} across {len(scores)} scored assessments."
        )
    drift_detected = mean_drift or flag_drift
    drift_score = round(max(0.0, recent_mean - baseline_mean, recent_flag_rate - baseline_flag_rate), 4)
    return {
        "drift_detected": drift_detected,
        "drift_score": drift_score,
        "drift_reason": " ".join(reasons),
        "recent_anomaly_mean": recent_mean,
        "recent_flag_rate": recent_flag_rate,
        "recent_count": len(scores),
        "baseline_anomaly_mean": round(baseline_mean, 4),
        "baseline_flag_rate": round(baseline_flag_rate, 4),
        "mean_drift": mean_drift,
        "flag_rate_drift": flag_drift,
    }


@dataclass(slots=True)
class BehaviorScoreResult:
    """Outcome of scoring one request (draft; nothing is persisted here)."""

    status: str = "cold_start"
    subject_id: str = ""
    subject_name: str = ""
    client_pk: uuid.UUID | None = None
    profile_id: uuid.UUID | None = None
    model_version_id: uuid.UUID | None = None
    model_version: str = ""
    anomaly_score: float | None = None
    raw_score: float | None = None
    iforest_score: float | None = None
    deviation_score: float | None = None
    threshold: float = DEFAULT_THRESHOLD
    is_anomaly: bool = False
    features: dict[str, float] = field(default_factory=dict)
    top_drivers: list[dict[str, Any]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    extra_category_scores: dict[str, float] = field(default_factory=dict)
    latency_ms: float = 0.0

    @property
    def scored(self) -> bool:
        return self.status == "active" and self.anomaly_score is not None

    def draft_assessment(self) -> dict[str, Any] | None:
        """Return the fields needed to persist an ``AnomalyAssessment``.

        Cold-start requests are not persisted; only scored assessments become
        behavioral evidence.
        """
        if not self.scored:
            return None
        return {
            "subject_id": self.subject_id,
            "subject_name": self.subject_name,
            "client_pk": self.client_pk,
            "profile_id": self.profile_id,
            "model_version_id": self.model_version_id,
            "model_version": self.model_version,
            "status": self.status,
            "features": self.features,
            "anomaly_score": self.anomaly_score,
            "raw_score": self.raw_score,
            "is_anomaly": self.is_anomaly,
            "threshold": self.threshold,
            "top_drivers": self.top_drivers,
            "latency_ms": self.latency_ms,
        }


class BehaviorEngine:
    def __init__(self, model_dir: str | Path | None = None):
        base = Path(model_dir) if model_dir else Path(app_settings.model_dir)
        self.model_dir = base
        self.artifact_dir = base / "behavior"
        self._artifact_cache: dict[str, tuple[tuple[int, int], IsolationForestBaseline]] = {}
        self._train_lock = asyncio.Lock()

    # ------------------------------------------------------------------
    # Artifact handling
    # ------------------------------------------------------------------
    def _resolve_artifact(self, artifact_path: str) -> Path | None:
        if not artifact_path:
            return None
        raw = Path(artifact_path)
        candidates = [raw] if raw.is_absolute() else [self.model_dir / raw]
        candidates.append(self.artifact_dir / raw.name)
        for candidate in candidates:
            if candidate.is_file():
                return candidate
        return None

    def _load_baseline(self, version: ModelVersion | None) -> IsolationForestBaseline | None:
        if version is None:
            return None
        path = self._resolve_artifact(version.artifact_path or "")
        if path is None:
            return None
        try:
            stat = path.stat()
        except OSError:
            return None
        key = str(path)
        cache_key = (stat.st_mtime_ns, stat.st_size)
        cached = self._artifact_cache.get(key)
        if cached is not None and cached[0] == cache_key:
            return cached[1]
        try:
            raw_bytes = path.read_bytes()
        except OSError:
            return None
        digest = hashlib.sha256(raw_bytes).hexdigest()
        expected = (version.artifact_sha256 or "").strip().lower()
        if expected and digest != expected:
            logger.warning(
                "Behavioral artifact integrity check failed for model version %s", version.version
            )
            return None
        try:
            bundle = joblib.load(path)
            if not isinstance(bundle, dict):
                raise ValueError("Behavioral artifact is not a bundle dictionary.")
            baseline = IsolationForestBaseline.from_bundle(bundle)
        except Exception:
            logger.exception("Failed to load behavioral artifact %s", path)
            return None
        self._artifact_cache[key] = (cache_key, baseline)
        return baseline

    def _write_artifact(self, version: str, bundle: dict[str, Any]) -> tuple[str, str]:
        self.artifact_dir.mkdir(parents=True, exist_ok=True)
        target = self.artifact_dir / f"{version}.joblib"
        tmp = self.artifact_dir / f".{version}.{uuid.uuid4().hex[:8]}.tmp"
        joblib.dump(bundle, tmp)
        os.replace(tmp, target)
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        relative = target.relative_to(self.model_dir).as_posix() if target.is_relative_to(self.model_dir) else str(target)
        return relative, digest

    # ------------------------------------------------------------------
    # Data access
    # ------------------------------------------------------------------
    async def get_profile(self, session: AsyncSession, subject_id: str) -> BehavioralProfile | None:
        return (
            await session.execute(
                select(BehavioralProfile).where(
                    BehavioralProfile.subject_type == SUBJECT_TYPE,
                    BehavioralProfile.subject_id == subject_id,
                )
            )
        ).scalar_one_or_none()

    async def load_history_events(
        self,
        session: AsyncSession,
        *,
        client_pk: uuid.UUID,
        until: datetime | None = None,
        limit: int = MAX_HISTORY_EVENTS,
        days: int = BASELINE_WINDOW_DAYS,
        allowed_completed_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Load a client's live event history as chronologically ordered feature events."""
        current_at = _as_utc(until)
        since = current_at - timedelta(days=days)
        query = select(RequestEvent).where(
            RequestEvent.data_origin == "live",
            RequestEvent.client_pk == client_pk,
            RequestEvent.created_at >= since,
            RequestEvent.created_at <= current_at,
        )
        if allowed_completed_only:
            query = query.where(
                RequestEvent.decision == "allow",
                RequestEvent.status.in_(COMPLETED_STATUSES),
            )
        rows = (
            await session.execute(
                query.order_by(RequestEvent.created_at.desc(), RequestEvent.id.desc()).limit(limit)
            )
        ).scalars().all()
        return [feature_event_from_request(row) for row in reversed(rows)]

    async def _recent_assessments(
        self,
        session: AsyncSession,
        subject_id: str,
        *,
        limit: int = DRIFT_WINDOW,
    ) -> list[AnomalyAssessment]:
        rows = (
            await session.execute(
                select(AnomalyAssessment)
                .where(
                    AnomalyAssessment.subject_id == subject_id,
                    AnomalyAssessment.status == "active",
                    AnomalyAssessment.anomaly_score.is_not(None),
                )
                .order_by(AnomalyAssessment.created_at.desc(), AnomalyAssessment.id.desc())
                .limit(limit)
            )
        ).scalars().all()
        return list(reversed(rows))

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------
    async def train_subject(
        self,
        session: AsyncSession,
        *,
        subject_id: str,
        subject_name: str | None = None,
        client_pk: uuid.UUID | None = None,
        force: bool = False,
        threshold: float | None = None,
        actor_id: uuid.UUID | None = None,
        commit: bool = False,
    ) -> dict[str, Any]:
        subject = (subject_id or "").strip()
        if not subject:
            raise ValueError("subject_id is required for behavioral training.")
        client = (
            await session.execute(select(Client).where(Client.client_id == subject).limit(1))
        ).scalar_one_or_none()
        if client is not None:
            client_pk = client.id
            subject_name = client.name
        if client_pk is None:
            raise ValueError("Unknown behavioral subject: no MCP client matches the supplied subject_id.")
        subject_name = subject_name or ""
        effective_threshold = (
            DEFAULT_THRESHOLD if threshold is None else _clamp01(float(threshold))
        )

        async with self._train_lock:
            now = datetime.now(timezone.utc)
            events = await self.load_history_events(
                session,
                client_pk=client_pk,
                until=now,
                limit=MAX_HISTORY_EVENTS,
                days=BASELINE_WINDOW_DAYS,
                allowed_completed_only=True,
            )
            profile = await self.get_profile(session, subject)
            available = len(events)

            if available < MIN_BASELINE_SAMPLES:
                if profile is None:
                    profile = BehavioralProfile(
                        subject_type=SUBJECT_TYPE,
                        subject_id=subject,
                        subject_name=subject_name,
                        status="cold_start",
                    )
                    session.add(profile)
                profile.subject_name = subject_name or profile.subject_name
                profile.sample_count = available
                profile.feature_names = list(FEATURE_NAMES)
                await session.flush()
                result = {
                    "status": "insufficient_events",
                    "reused": False,
                    "subject_id": subject,
                    "subject_name": subject_name,
                    "sample_count": available,
                    "required_samples": MIN_BASELINE_SAMPLES,
                    "model_version": None,
                    "profile": serialize_profile(profile),
                    "message": (
                        f"At least {MIN_BASELINE_SAMPLES} allowed, completed live requests are required; "
                        f"found {available}. The profile remains in cold_start."
                    ),
                }
                if commit:
                    await session.commit()
                return result

            matrix = training_matrix(events)
            matrix_digest = hashlib.sha256(
                json.dumps(matrix, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            version = f"{MODEL_VERSION_PREFIX}-{matrix_digest[:8]}"
            existing_version = (
                await session.execute(
                    select(ModelVersion).where(
                        ModelVersion.model_type == MODEL_TYPE,
                        ModelVersion.version == version,
                    )
                )
            ).scalar_one_or_none()

            if (
                not force
                and existing_version is not None
                and profile is not None
                and profile.status == "active"
                and profile.model_version_id == existing_version.id
            ):
                baseline = self._load_baseline(existing_version)
                if baseline is not None:
                    result = {
                        "status": "up_to_date",
                        "reused": True,
                        "subject_id": subject,
                        "subject_name": subject_name,
                        "sample_count": profile.sample_count,
                        "required_samples": MIN_BASELINE_SAMPLES,
                        "model_version": existing_version.version,
                        "artifact_sha256": existing_version.artifact_sha256,
                        "threshold": baseline.threshold,
                        "baseline_anomaly_mean": baseline.decision_stats.get("baseline_anomaly_mean"),
                        "baseline_flag_rate": baseline.decision_stats.get("baseline_flag_rate"),
                        "feature_stats": baseline.feature_stats,
                        "profile": serialize_profile(profile),
                    }
                    return result

            baseline = IsolationForestBaseline(threshold=effective_threshold).fit(
                matrix, threshold=effective_threshold
            )
            bundle = baseline.to_bundle(version=version)
            artifact_path, artifact_sha = self._write_artifact(version, bundle)
            training_meta = {
                "subject_id": subject,
                "subject_name": subject_name,
                "model_kind": MODEL_KIND,
                "feature_names": list(FEATURE_NAMES),
                "n_samples": available,
                "training_matrix_sha256": matrix_digest,
                "window_days": BASELINE_WINDOW_DAYS,
                "first_event_at": _iso(events[0]["at"]),
                "last_event_at": _iso(events[-1]["at"]),
                "seed": SEED,
                "n_estimators": N_ESTIMATORS,
                "threshold": effective_threshold,
                "training_data_policy": "live allowed completed requests only",
            }
            metrics = {
                "baseline_anomaly_mean": baseline.decision_stats.get("baseline_anomaly_mean"),
                "baseline_flag_rate": baseline.decision_stats.get("baseline_flag_rate"),
                "decision_stats": baseline.decision_stats,
            }
            if existing_version is None:
                existing_version = ModelVersion(
                    model_type=MODEL_TYPE,
                    name="Behavioral Isolation Forest Baseline",
                    version=version,
                    status="active",
                    artifact_path=artifact_path,
                    artifact_sha256=artifact_sha,
                    training_meta=training_meta,
                    metrics=metrics,
                    notes=(
                        "Per-subject causal baseline over 12 request features: a calibrated Isolation "
                        "Forest scored inside the 5th-95th percentile baseline envelope combined (max) "
                        "with directional robust deviation evidence. Unsupervised baseline; anomaly "
                        "scores are relative prioritization signals, not calibrated probabilities of "
                        "maliciousness."
                    ),
                    created_by=actor_id,
                    activated_at=now,
                )
                session.add(existing_version)
                await session.flush()
            else:
                existing_version.artifact_path = artifact_path
                existing_version.artifact_sha256 = artifact_sha
                existing_version.training_meta = training_meta
                existing_version.metrics = metrics
                existing_version.status = "active"
                existing_version.created_by = existing_version.created_by or actor_id
                existing_version.activated_at = existing_version.activated_at or now
                await session.flush()

            if profile is None:
                profile = BehavioralProfile(subject_type=SUBJECT_TYPE, subject_id=subject)
                session.add(profile)
            profile.subject_name = subject_name or profile.subject_name
            profile.status = "active"
            profile.model_version_id = existing_version.id
            profile.sample_count = available
            profile.feature_names = list(FEATURE_NAMES)
            profile.feature_stats = baseline.feature_stats
            profile.drift_detected = False
            profile.drift_score = 0.0
            profile.drift_reason = ""
            profile.recent_anomaly_mean = 0.0
            profile.recent_flag_rate = 0.0
            profile.baseline_started_at = events[0]["at"]
            profile.baseline_ended_at = events[-1]["at"]
            profile.last_trained_at = now
            await session.flush()

            result = {
                "status": "trained",
                "reused": False,
                "subject_id": subject,
                "subject_name": subject_name,
                "sample_count": available,
                "required_samples": MIN_BASELINE_SAMPLES,
                "model_version": existing_version.version,
                "artifact_sha256": existing_version.artifact_sha256,
                "threshold": baseline.threshold,
                "baseline_anomaly_mean": baseline.decision_stats.get("baseline_anomaly_mean"),
                "baseline_flag_rate": baseline.decision_stats.get("baseline_flag_rate"),
                "feature_stats": baseline.feature_stats,
                "profile": serialize_profile(profile),
            }
            if commit:
                await session.commit()
            return result

    async def maybe_autotrain_after_event(
        self,
        session: AsyncSession,
        *,
        event: RequestEvent,
        threshold: float | None = None,
        commit: bool = True,
    ) -> dict[str, Any] | None:
        """Train a cold-start profile once enough live history has accumulated.

        Called after an allowed request event has been persisted. Never raises:
        training failures are logged and must not affect the gateway response.
        """
        try:
            if (
                event.data_origin != "live"
                or event.decision != "allow"
                or event.status not in COMPLETED_STATUSES
                or event.client_pk is None
            ):
                return None
            client = await session.get(Client, event.client_pk)
            if client is None:
                return None
            profile = await self.get_profile(session, client.client_id)
            if profile is not None and profile.status == "active":
                return None
            result = await self.train_subject(
                session,
                subject_id=client.client_id,
                threshold=threshold,
                force=False,
                commit=commit,
            )
            if result.get("status") == "trained":
                logger.info(
                    "Auto-trained behavioral baseline %s for client %s on %s live events",
                    result.get("model_version"),
                    client.client_id,
                    result.get("sample_count"),
                )
                return result
            return None
        except Exception:
            logger.exception("Behavioral auto-training failed for event %s", getattr(event, "id", None))
            return None

    # ------------------------------------------------------------------
    # Scoring
    # ------------------------------------------------------------------
    async def score_request(
        self,
        session: AsyncSession,
        *,
        subject_id: str,
        subject_name: str = "",
        client_pk: uuid.UUID | None = None,
        server_slug: str | None = None,
        server_name: str | None = None,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        at: datetime | None = None,
        threshold: float | None = None,
    ) -> BehaviorScoreResult:
        """Score one candidate call against a subject's active baseline.

        Pure read: nothing is persisted. A cold-start subject, a missing
        artifact, or a failed integrity check returns ``status="cold_start"``
        with no score and no finding.
        """
        started = time.perf_counter()
        effective_threshold = (
            DEFAULT_THRESHOLD if threshold is None else _clamp01(float(threshold))
        )
        result = BehaviorScoreResult(
            subject_id=subject_id,
            subject_name=subject_name,
            client_pk=client_pk,
            threshold=effective_threshold,
        )
        if client_pk is None:
            result.latency_ms = round((time.perf_counter() - started) * 1000, 2)
            return result

        profile = await self.get_profile(session, subject_id)
        if profile is None or profile.status != "active" or profile.model_version_id is None:
            result.profile_id = profile.id if profile is not None else None
            result.model_version_id = profile.model_version_id if profile is not None else None
            result.latency_ms = round((time.perf_counter() - started) * 1000, 2)
            return result

        version = await session.get(ModelVersion, profile.model_version_id)
        baseline = self._load_baseline(version)
        if version is None or baseline is None:
            logger.warning(
                "Behavioral baseline unavailable for subject %s; falling back to cold_start",
                subject_id,
            )
            result.profile_id = profile.id
            result.model_version_id = profile.model_version_id
            result.latency_ms = round((time.perf_counter() - started) * 1000, 2)
            return result

        current_at = _as_utc(at)
        history = await self.load_history_events(
            session,
            client_pk=client_pk,
            until=current_at,
            limit=MAX_HISTORY_EVENTS,
            days=BASELINE_WINDOW_DAYS,
            allowed_completed_only=False,
        )
        current_event = {
            "at": current_at,
            "server": server_slug or server_name or "unknown",
            "tool": tool_name,
            "arguments": arguments or {},
            "decision": "allow",
            "risk_score": 0,
        }
        features = extract_features(history, current_event)
        scored = baseline.score(features, threshold=effective_threshold)

        result.status = "active"
        result.profile_id = profile.id
        result.model_version_id = version.id
        result.model_version = version.version
        result.features = features
        result.anomaly_score = scored["anomaly_score"]
        result.raw_score = scored["raw_score"]
        result.iforest_score = scored.get("iforest_score")
        result.deviation_score = scored.get("deviation_score")
        result.threshold = scored["threshold"]
        result.is_anomaly = bool(scored["is_anomaly"])
        result.top_drivers = scored["top_drivers"]

        if result.is_anomaly:
            high = float(result.anomaly_score) >= HIGH_ANOMALY_THRESHOLD
            result.findings = [
                self._build_finding(
                    subject_id=subject_id,
                    subject_name=subject_name,
                    tool_name=tool_name,
                    server_slug=server_slug or server_name or "unknown",
                    model_version=version.version,
                    anomaly_score=float(result.anomaly_score),
                    raw_score=float(result.raw_score),
                    iforest_score=result.iforest_score,
                    deviation_score=result.deviation_score,
                    threshold=float(result.threshold),
                    top_drivers=result.top_drivers,
                    high=high,
                )
            ]
            # Only a flagged anomaly contributes a numeric behavioral signal to
            # the risk engine; unflagged requests keep their weighted share at 0.
            result.extra_category_scores = {"behavioral": float(result.anomaly_score)}

        result.latency_ms = round((time.perf_counter() - started) * 1000, 2)
        return result

    @staticmethod
    def _build_finding(
        *,
        subject_id: str,
        subject_name: str,
        tool_name: str,
        server_slug: str,
        model_version: str,
        anomaly_score: float,
        raw_score: float,
        threshold: float,
        top_drivers: list[dict[str, Any]],
        high: bool,
        iforest_score: float | None = None,
        deviation_score: float | None = None,
    ) -> Finding:
        drivers_text = "; ".join(
            f"{driver['feature']}={driver['value']} (baseline median {driver['baseline_median']})"
            for driver in top_drivers
        ) or "no single feature exceeded the driver reporting threshold"
        components_text = ""
        if iforest_score is not None and deviation_score is not None:
            components_text = (
                f" components: isolation_forest={iforest_score:.2f} "
                f"deviation_evidence={deviation_score:.2f}"
            )
        evidence = (
            f"client={subject_id} call={server_slug}__{tool_name} "
            f"anomaly_score={anomaly_score:.2f} threshold={threshold:.2f} "
            f"model={model_version}{components_text}; top drivers: {drivers_text}"
        )
        if high:
            explanation = (
                f"Hybrid behavioral analytics (calibrated Isolation Forest with robust deviation "
                f"evidence) scored this call at {anomaly_score:.2f} (raw {raw_score:.4f}) against "
                f"baseline {model_version}, at or above the "
                f"{HIGH_ANOMALY_THRESHOLD:.2f} high-anomaly threshold. The score is calibrated on the "
                "client's allowed history and is a relative prioritization signal, not a probability "
                f"of maliciousness. Evidence: {evidence}. Behavioral anomalies never block on their "
                "own; this call is routed to human approval."
            )
            description = (
                "The current call strongly deviates from the client's learned behavioral baseline."
            )
            remediation = (
                "Verify with the client owner that this activity is expected; approve only the exact "
                "arguments that were reviewed or retrain the baseline after confirming a legitimate "
                "workflow change."
            )
        else:
            explanation = (
                f"Hybrid behavioral analytics (calibrated Isolation Forest with robust deviation "
                f"evidence) scored this call at {anomaly_score:.2f} (raw {raw_score:.4f}) against "
                f"baseline {model_version}, above the configured "
                f"threshold of {threshold:.2f}. The score is calibrated on the client's allowed "
                "history and is a relative prioritization signal, not a probability of maliciousness. "
                f"Evidence: {evidence}."
            )
            description = (
                "The current call deviates from the client's learned behavioral baseline."
            )
            remediation = (
                "Monitor subsequent calls and review the session if anomalies persist; behavioral "
                "signals never override ACLs, policies, or explicit authorization."
            )
        return Finding(
            rule_id="BEH-001",
            rule_name="Behavioral anomaly (Isolation Forest)",
            category="behavioral_anomaly",
            severity="high" if high else "medium",
            confidence=anomaly_score,
            description=description,
            evidence=evidence,
            explanation=explanation,
            recommended_action="require_approval" if high else "monitor",
            remediation=remediation,
            source="behavior",
            metadata={
                "engine": "behavior",
                "method": "hybrid_isolation_forest_deviation",
                "model_version": model_version,
                "anomaly_score": round(anomaly_score, 4),
                "raw_score": round(raw_score, 5),
                "iforest_score": round(iforest_score, 4) if iforest_score is not None else None,
                "deviation_score": round(deviation_score, 4) if deviation_score is not None else None,
                "scoring_rule": "max(calibrated_isolation_forest, deviation_evidence)",
                "threshold": round(threshold, 4),
                "top_drivers": top_drivers,
                "requires_human_review": high,
                "autonomous_block": False,
                "high_anomaly_threshold": HIGH_ANOMALY_THRESHOLD,
                "subject_id": subject_id,
                "subject_name": subject_name,
            },
        )

    # ------------------------------------------------------------------
    # Persistence and drift
    # ------------------------------------------------------------------
    async def record_assessment(
        self,
        session: AsyncSession,
        *,
        draft: dict[str, Any] | None,
        request_event_id: uuid.UUID | None = None,
        commit: bool = True,
    ) -> AnomalyAssessment | None:
        """Persist a scored assessment, then refresh profile drift statistics."""
        if not draft or draft.get("anomaly_score") is None:
            return None
        assessment = AnomalyAssessment(
            request_event_id=request_event_id,
            client_pk=draft.get("client_pk"),
            subject_id=str(draft.get("subject_id") or ""),
            subject_name=str(draft.get("subject_name") or ""),
            model_version_id=draft.get("model_version_id"),
            model_version=str(draft.get("model_version") or ""),
            status=str(draft.get("status") or "active"),
            features=draft.get("features") or {},
            anomaly_score=float(draft["anomaly_score"]),
            raw_score=float(draft["raw_score"]) if draft.get("raw_score") is not None else None,
            is_anomaly=bool(draft.get("is_anomaly")),
            threshold=float(draft.get("threshold", DEFAULT_THRESHOLD)),
            top_drivers=draft.get("top_drivers") or [],
            latency_ms=float(draft.get("latency_ms") or 0.0),
        )
        session.add(assessment)
        await session.flush()
        await self.refresh_profile_drift(
            session,
            subject_id=assessment.subject_id,
            model_version_id=assessment.model_version_id,
        )
        if commit:
            await session.commit()
        return assessment

    async def refresh_profile_drift(
        self,
        session: AsyncSession,
        *,
        subject_id: str,
        model_version_id: uuid.UUID | None,
    ) -> dict[str, Any]:
        profile = await self.get_profile(session, subject_id)
        if profile is None:
            return {}
        now = datetime.now(timezone.utc)
        profile.last_scored_at = now
        stats: dict[str, Any] = {}
        if model_version_id is not None:
            version = await session.get(ModelVersion, model_version_id)
            baseline = self._load_baseline(version)
            if baseline is not None:
                stats = baseline.decision_stats
        recent = await self._recent_assessments(session, subject_id, limit=DRIFT_WINDOW)
        drift = assess_drift(profile, stats, recent)
        profile.drift_detected = bool(drift["drift_detected"])
        profile.drift_score = float(drift["drift_score"])
        profile.drift_reason = str(drift["drift_reason"])
        profile.recent_anomaly_mean = float(drift["recent_anomaly_mean"])
        profile.recent_flag_rate = float(drift["recent_flag_rate"])
        await session.flush()
        return drift
