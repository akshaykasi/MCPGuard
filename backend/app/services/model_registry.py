"""Read-only model inventory: semantic classifier, behavioral baselines and registry rows.

Everything reported here is read from real sources: the bundled semantic
classifier artifact and its metadata file, the local semantic detector, behavior
profiles and model-version rows recorded by the training engine, and the latest
persisted MCPBench-Security test run. Missing artifacts are reported as
unavailable / cold-start rather than fabricated.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.behavior.engine import (
    BASELINE_WINDOW_DAYS,
    DRIFT_WINDOW,
    HIGH_ANOMALY_THRESHOLD,
    MIN_BASELINE_SAMPLES,
)
from app.behavior.engine import (
    MODEL_TYPE as BEHAVIOR_MODEL_TYPE,
)
from app.behavior.features import FEATURE_NAMES
from app.behavior.model import (
    DEFAULT_THRESHOLD,
    MODEL_VERSION_PREFIX,
    N_ESTIMATORS,
    SCORING_SCHEMA,
    SEED,
)
from app.config import PROJECT_ROOT, settings
from app.detectors.semantic import HIGH_CONFIDENCE_THRESHOLD, get_semantic_detector
from app.models import BehavioralProfile, EvaluationRun, ModelVersion

SEMANTIC_MODEL_ID = "semantic_classifier"
BEHAVIOR_MODEL_ID = "behavioral_baselines"

MODEL_NOTES = [
    "Model cards and research notes for these components are documented under docs/.",
    "The semantic classifier and behavioral baseline contribute probabilistic evidence to the six-factor risk model; neither is an autonomous authorization mechanism.",
    "Artifact checksums are recomputed from the files on disk; a missing or modified behavioral artifact degrades safely to cold_start.",
]


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _relative_path(path: Path) -> str:
    """Expose repository-relative artifact paths instead of absolute host paths."""
    try:
        return path.resolve().relative_to(PROJECT_ROOT.resolve()).as_posix()
    except ValueError:
        return path.name


def _artifact_integrity(relative_path: str, expected_sha256: str | None) -> dict[str, Any]:
    model_dir = Path(settings.model_dir).resolve()
    candidate = (model_dir / relative_path).resolve()
    try:
        candidate.relative_to(model_dir)
        inside_model_dir = True
    except ValueError:
        inside_model_dir = False
    exists = bool(inside_model_dir and candidate.is_file())
    actual_sha: str | None = None
    if exists:
        try:
            actual_sha = hashlib.sha256(candidate.read_bytes()).hexdigest()
        except OSError:
            actual_sha = None
    matches: bool | None = None
    if exists and actual_sha and expected_sha256:
        matches = actual_sha == expected_sha256
    return {
        "path": f"models/{relative_path}" if inside_model_dir else candidate.name,
        "exists": exists,
        "sha256": actual_sha,
        "expected_sha256": expected_sha256,
        "sha256_matches": matches,
    }


def semantic_model_info() -> dict[str, Any]:
    """Describe the bundled semantic classifier from its artifact and metadata."""
    detector = get_semantic_detector(settings.model_dir)
    metadata = detector.metadata()
    available = bool(metadata.get("available"))
    meta_doc = metadata.get("meta") or {}
    artifact_sha = metadata.get("artifact_sha256")
    expected_sha = meta_doc.get("artifact_sha256")
    matches = (
        artifact_sha == expected_sha
        if available and artifact_sha and expected_sha
        else None
    )
    return {
        "id": SEMANTIC_MODEL_ID,
        "model_type": "semantic_classifier",
        "name": meta_doc.get("name", "MCPGuard Semantic Injection Classifier"),
        "model_version": metadata.get("model_version"),
        "version": meta_doc.get("version"),
        "status": "active" if available else "unavailable",
        "available": available,
        "load_error": metadata.get("load_error"),
        "threshold": metadata.get("threshold"),
        "high_confidence_threshold": HIGH_CONFIDENCE_THRESHOLD,
        "action_policy": (
            "SEM-001 adds probabilistic evidence: monitor below 0.85, require_approval at or above 0.85. "
            "It never blocks autonomously and is not the sole authorization mechanism."
        ),
        "artifact": {
            "path": _relative_path(detector.artifact_path),
            "sha256": artifact_sha,
            "expected_sha256": expected_sha,
            "sha256_matches": matches,
        },
        "trained_at": meta_doc.get("trained_at"),
        "seed": meta_doc.get("seed"),
        "dataset": meta_doc.get("dataset") or {},
        "feature_config": meta_doc.get("feature_config") or {},
        "metrics": meta_doc.get("metrics") or {},
        "informative_negative_features": meta_doc.get("informative_negative_features") or [],
        "informative_positive_features": meta_doc.get("informative_positive_features") or [],
        "notes": list(meta_doc.get("notes") or []),
        "detector_rule_id": "SEM-001",
        "details_endpoint": "/api/v1/models/semantic",
    }


def serialize_model_version(row: ModelVersion) -> dict[str, Any]:
    integrity = _artifact_integrity(row.artifact_path, row.artifact_sha256)
    return {
        "id": str(row.id),
        "model_type": row.model_type,
        "name": row.name,
        "version": row.version,
        "status": row.status,
        "artifact": integrity,
        "training_meta": row.training_meta or {},
        "metrics": row.metrics or {},
        "notes": row.notes,
        "created_by": str(row.created_by) if row.created_by else None,
        "created_at": _iso(row.created_at),
        "activated_at": _iso(row.activated_at),
        "retired_at": _iso(row.retired_at),
    }


async def behavior_model_info(session: AsyncSession, *, version_limit: int = 50) -> dict[str, Any]:
    """Describe behavioral baselines and registered model versions from the database."""
    profiles = (await session.execute(select(BehavioralProfile))).scalars().all()
    versions = (
        await session.execute(
            select(ModelVersion)
            .where(ModelVersion.model_type == BEHAVIOR_MODEL_TYPE)
            .order_by(ModelVersion.created_at.desc())
            .limit(version_limit)
        )
    ).scalars().all()
    version_total = len(
        (
            await session.execute(
                select(ModelVersion.id).where(ModelVersion.model_type == BEHAVIOR_MODEL_TYPE)
            )
        ).all()
    )
    status_counts = Counter(profile.status for profile in profiles)
    serialized_versions = [serialize_model_version(row) for row in versions]
    latest = serialized_versions[0] if serialized_versions else None
    active_profiles = int(status_counts.get("active", 0))
    if active_profiles:
        status = "active"
    elif profiles:
        status = "cold_start"
    else:
        status = "not_trained"
    return {
        "id": BEHAVIOR_MODEL_ID,
        "model_type": BEHAVIOR_MODEL_TYPE,
        "name": "Behavioral Isolation Forest Baseline",
        "model_version_prefix": MODEL_VERSION_PREFIX,
        "scoring_schema": SCORING_SCHEMA,
        "status": status,
        "available": True,
        "default_threshold": DEFAULT_THRESHOLD,
        "high_anomaly_threshold": HIGH_ANOMALY_THRESHOLD,
        "min_baseline_samples": MIN_BASELINE_SAMPLES,
        "baseline_window_days": BASELINE_WINDOW_DAYS,
        "drift_window": DRIFT_WINDOW,
        "n_estimators": N_ESTIMATORS,
        "seed": SEED,
        "features": list(FEATURE_NAMES),
        "method": {
            "model": "IsolationForest + robust deviation evidence",
            "scoring_rule": "max(calibrated_isolation_forest, deviation_evidence)",
            "anomaly_score_note": "Relative prioritization score in [0, 1]; not a calibrated probability of maliciousness.",
            "training_data": "Live, allowed, completed requests only (per MCP client).",
            "action_policy": "BEH-001 never blocks; scores at or above 0.85 recommend human approval.",
        },
        "profiles": {
            "total": len(profiles),
            "active": active_profiles,
            "cold_start": int(status_counts.get("cold_start", 0)),
            "drift_detected": sum(1 for profile in profiles if profile.drift_detected),
            "by_status": dict(sorted(status_counts.items())),
        },
        "model_versions": {
            "total": version_total,
            "returned": len(serialized_versions),
            "latest": latest,
            "items": serialized_versions,
        },
        "details_endpoint": "/api/v1/models/behavior",
    }


async def evaluation_highlight(session: AsyncSession) -> dict[str, Any] | None:
    """Latest persisted test-split full_mcpguard run, if one exists."""
    run = (
        await session.execute(
            select(EvaluationRun)
            .where(
                EvaluationRun.baseline == "full_mcpguard",
                EvaluationRun.split == "test",
                EvaluationRun.status == "completed",
            )
            .order_by(EvaluationRun.completed_at.desc(), EvaluationRun.started_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if run is None:
        return None
    metrics = run.metrics or {}
    latency = run.latency or {}
    config = run.config or {}
    benchmark = config.get("benchmark") or {}
    target_results = config.get("target_results") or {}
    return {
        "run_id": str(run.id),
        "baseline": run.baseline,
        "split": run.split,
        "dataset_version": run.dataset_version,
        "dataset_sha256": benchmark.get("dataset_sha256"),
        "scenario_count": config.get("scenario_count"),
        "completed_at": _iso(run.completed_at),
        "data_origin": run.data_origin,
        "metrics": {
            key: metrics.get(key)
            for key in (
                "accuracy",
                "precision",
                "recall",
                "f1",
                "false_positive_rate",
                "false_negative_rate",
                "attack_success_rate",
                "benign_completion_rate",
                "exact_decision_accuracy",
                "tp",
                "fp",
                "fn",
                "tn",
            )
        },
        "latency": {
            "median_ms": latency.get("median_ms"),
            "p95_ms": latency.get("p95_ms"),
            "overhead_ms": latency.get("overhead_ms"),
        },
        "targets_passed": bool(target_results.get("all_passed")),
        "target_results": target_results,
    }


async def model_inventory(session: AsyncSession) -> dict[str, Any]:
    """Combined inventory used by the Models view and health summaries."""
    semantic = semantic_model_info()
    behavior = await behavior_model_info(session, version_limit=10)
    highlight = await evaluation_highlight(session)
    items = [
        {
            "id": semantic["id"],
            "model_type": semantic["model_type"],
            "name": semantic["name"],
            "version": semantic["model_version"] or semantic["version"],
            "status": semantic["status"],
            "available": semantic["available"],
            "threshold": semantic["threshold"],
            "artifact": semantic["artifact"],
            "test_metrics": {
                key: (semantic["metrics"].get("test") or {}).get(key)
                for key in ("n", "accuracy", "precision", "recall", "f1", "false_positive_rate")
            },
            "action_policy": semantic["action_policy"],
            "details_endpoint": semantic["details_endpoint"],
        },
        {
            "id": behavior["id"],
            "model_type": behavior["model_type"],
            "name": behavior["name"],
            "version": behavior["model_version_prefix"],
            "status": behavior["status"],
            "available": behavior["available"],
            "scoring_schema": behavior["scoring_schema"],
            "profiles": behavior["profiles"],
            "model_versions_total": behavior["model_versions"]["total"],
            "latest_version": (
                behavior["model_versions"]["latest"]["version"]
                if behavior["model_versions"]["latest"]
                else None
            ),
            "action_policy": behavior["method"]["action_policy"],
            "details_endpoint": behavior["details_endpoint"],
        },
    ]
    return {
        "generated_at": _iso(datetime.now(timezone.utc)),
        "items": items,
        "semantic": semantic,
        "behavior": behavior,
        "evaluation_highlight": highlight,
        "notes": list(MODEL_NOTES),
    }


__all__ = [
    "BEHAVIOR_MODEL_ID",
    "MODEL_NOTES",
    "SEMANTIC_MODEL_ID",
    "behavior_model_info",
    "evaluation_highlight",
    "model_inventory",
    "semantic_model_info",
    "serialize_model_version",
]
