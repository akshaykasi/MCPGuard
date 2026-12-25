"""Behavioral analytics tests: causal features, Isolation Forest, drift, engine and API."""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pytest
from helpers import login
from sqlalchemy import delete, select

from app.behavior.engine import (
    MIN_BASELINE_SAMPLES,
    BehaviorEngine,
    assess_drift,
)
from app.behavior.features import FEATURE_NAMES, extract_features, training_matrix
from app.behavior.model import MODEL_VERSION_PREFIX, IsolationForestBaseline
from app.config import settings as app_settings
from app.database import SessionLocal
from app.models import (
    AnomalyAssessment,
    AuditLog,
    BehavioralProfile,
    Client,
    ModelVersion,
    RequestEvent,
    Role,
)


def _event_row(
    client: Client,
    *,
    at: datetime,
    tool: str = "get_weather",
    server: str = "Pytest Docs",
    arguments: dict | None = None,
    decision: str = "allow",
    status: str = "completed",
    origin: str = "live",
    risk_score: int = 0,
) -> RequestEvent:
    return RequestEvent(
        created_at=at,
        client_pk=client.id,
        client_identity=client.name,
        client_role="developer",
        server_name=server,
        tool_name=tool,
        sanitized_payload={"arguments": arguments or {"city": "Pune"}},
        decision=decision,
        risk_score=risk_score,
        risk_level="low" if risk_score < 30 else "high",
        risk_breakdown={},
        matched_rules=[],
        latency_ms=1.0,
        status=status,
        data_origin=origin,
    )


async def _make_client(session, subject: str, name: str | None = None) -> Client:
    role_id = (await session.execute(select(Role.id).where(Role.name == "developer"))).scalar_one()
    client = Client(
        name=name or f"Behavior {subject}",
        client_id=subject,
        api_key_hash=hashlib.sha256(subject.encode("utf-8")).hexdigest(),
        api_key_prefix="mcp_pytest",
        role_id=role_id,
        description="Pytest-only behavioral analytics subject",
    )
    session.add(client)
    await session.flush()
    return client


async def _cleanup(versions: list[str], *, client_ids=(), subjects=(), engine=None) -> None:
    async with SessionLocal() as session:
        if subjects:
            await session.execute(delete(AnomalyAssessment).where(AnomalyAssessment.subject_id.in_(list(subjects))))
            await session.execute(delete(BehavioralProfile).where(BehavioralProfile.subject_id.in_(list(subjects))))
            await session.execute(
                delete(AuditLog).where(
                    AuditLog.action == "behavior.train",
                    AuditLog.resource_id.in_(list(subjects)),
                )
            )
        if client_ids:
            await session.execute(delete(RequestEvent).where(RequestEvent.client_pk.in_(list(client_ids))))
            await session.execute(delete(Client).where(Client.id.in_(list(client_ids))))
        if versions:
            await session.execute(delete(ModelVersion).where(ModelVersion.version.in_(list(versions))))
        await session.commit()
    directories = {Path(app_settings.model_dir) / "behavior"}
    if engine is not None:
        directories.add(Path(engine.model_dir) / "behavior")
    for version in versions:
        for directory in directories:
            artifact = directory / f"{version}.joblib"
            if artifact.exists():
                artifact.unlink()


# ------------------------------------------------------------------ pure units


def test_features_are_causal_and_windowed():
    base = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
    prior = [
        {
            "at": base - timedelta(minutes=8),
            "server": "docs",
            "tool": "get_weather",
            "arguments": {"city": "Pune"},
            "decision": "allow",
            "risk_score": 5,
        },
        {
            "at": base - timedelta(minutes=2),
            "server": "mail",
            "tool": "send_email",
            "arguments": {"customer_id": "CUST-0001"},
            "decision": "block",
            "risk_score": 70,
        },
        {
            "at": base + timedelta(minutes=1),
            "server": "docs",
            "tool": "future_tool",
            "arguments": {},
            "decision": "allow",
            "risk_score": 100,
        },
    ]
    current = {
        "at": base,
        "server": "docs",
        "tool": "get_weather",
        "arguments": {"city": "Pune"},
        "decision": "allow",
        "risk_score": 0,
    }
    features = extract_features(prior, current)
    assert list(features) == FEATURE_NAMES
    assert features["requests_last_10m"] == 3.0
    assert features["failed_request_ratio"] == round(1 / 3, 4)
    assert features["distinct_tools_20"] == 2.0
    assert features["distinct_servers_20"] == 2.0
    assert features["tool_sequence_novel"] == 0.0
    assert features["distinct_resources_20"] == 1.0
    assert features["seconds_since_previous"] == 120.0
    assert features["historical_risk_mean"] == 37.5

    matrix = training_matrix(
        [
            {"at": base - timedelta(minutes=8), "server": "docs", "tool": "get_weather", "decision": "allow"},
            {"at": base - timedelta(minutes=2), "server": "docs", "tool": "get_weather", "decision": "allow"},
        ]
    )
    assert len(matrix) == 2
    assert matrix[0][FEATURE_NAMES.index("requests_last_10m")] == 1.0
    assert matrix[0][FEATURE_NAMES.index("tool_sequence_novel")] == 1.0
    assert matrix[1][FEATURE_NAMES.index("tool_sequence_novel")] == 0.0
    assert matrix[1][FEATURE_NAMES.index("requests_last_10m")] == 2.0


def test_isolation_forest_baseline_fit_score_and_roundtrip():
    rng = np.random.default_rng(7)
    center = np.array([3.0, 0.6, 0.0, 2.0, 1.0, 0.1, 20.0, 80.0, 5.0, 0.0, 30.0, 1.0])
    matrix = np.clip(center + rng.normal(0, 0.05, size=(40, center.shape[0])), 0.0, None)
    baseline = IsolationForestBaseline(threshold=0.65).fit(matrix)
    assert baseline.is_fitted
    assert baseline.n_samples == 40
    assert baseline.decision_stats["baseline_flag_rate"] <= 0.1

    median_features = {
        name: float(np.median(matrix[:, index])) for index, name in enumerate(FEATURE_NAMES)
    }
    normal = baseline.score(median_features)
    assert 0.0 <= normal["anomaly_score"] <= 1.0
    assert normal["is_anomaly"] is False
    assert normal["anomaly_score"] < 0.65

    outlier_features = {
        **median_features,
        "requests_last_10m": 80.0,
        "requests_per_minute_5m": 16.0,
        "distinct_tools_20": 15.0,
        "distinct_servers_20": 6.0,
        "cross_server_transition_rate": 0.9,
        "payload_bytes": 50_000.0,
        "session_duration_seconds": 900.0,
    }
    outlier = baseline.score(outlier_features)
    assert outlier["anomaly_score"] > normal["anomaly_score"]
    assert outlier["is_anomaly"] is True
    assert outlier["threshold"] == 0.65
    driver_names = [driver["feature"] for driver in outlier["top_drivers"]]
    assert len(driver_names) >= 1
    assert "requests_last_10m" in driver_names

    restored = IsolationForestBaseline.from_bundle(baseline.to_bundle(version="test"))
    assert restored.score(outlier_features)["anomaly_score"] == outlier["anomaly_score"]
    assert restored.score(median_features)["anomaly_score"] == normal["anomaly_score"]


def test_constant_baseline_features_are_scored_by_deviation_evidence():
    """A client that only ever calls one tool on one server must still be scored
    when it suddenly crosses servers: zero-variance features get no forest splits."""
    now = datetime.now(timezone.utc)
    training = [
        {
            "at": now - timedelta(minutes=10 * (30 - index)),
            "server": "docs",
            "tool": "get_weather",
            "arguments": {"city": f"City{index:02d}"},
            "decision": "allow",
        }
        for index in range(30)
    ]
    baseline = IsolationForestBaseline(threshold=0.65).fit(training_matrix(training))
    normal_features = extract_features(
        training,
        {
            "at": now,
            "server": "docs",
            "tool": "get_weather",
            "arguments": {"city": "City99"},
            "decision": "allow",
        },
    )
    burst_events = list(training)
    for index in range(12):
        burst_events.append(
            {
                "at": now - timedelta(seconds=240 - index * 15),
                "server": ("crm", "mail", "database")[index % 3],
                "tool": ("export_records", "send_email", "delete_record")[index % 3],
                "arguments": {"customer_email": f"user{index}@example.com", "dataset": "customers"},
                "decision": "allow",
            }
        )
    burst_features = extract_features(
        burst_events,
        {
            "at": now + timedelta(seconds=5),
            "server": "messaging",
            "tool": "send_email",
            "arguments": {"to": "external@example.com", "customer_email": "x@example.com"},
            "decision": "allow",
        },
    )
    quiet = baseline.score(normal_features)
    burst = baseline.score(burst_features)
    assert quiet["is_anomaly"] is False
    assert burst["is_anomaly"] is True
    assert burst["anomaly_score"] > quiet["anomaly_score"]
    assert burst["deviation_score"] > 0.65
    deviating = {item["feature"] for item in burst["deviation_features"]}
    assert {"distinct_servers_20", "cross_server_transition_rate", "distinct_tools_20"} <= deviating
    assert burst["anomaly_score"] == max(burst["iforest_score"], burst["deviation_score"])
    assert baseline.decision_stats["baseline_flag_rate"] <= 0.1

    restored = IsolationForestBaseline.from_bundle(baseline.to_bundle(version="test-constant"))
    assert restored.score(burst_features)["anomaly_score"] == burst["anomaly_score"]


def test_idle_gap_and_quiet_activity_are_not_risk_evidence():
    """Returning after an idle gap is not risk evidence: features below the
    baseline and a long ``seconds_since_previous`` must not raise the score."""
    now = datetime.now(timezone.utc)
    training = []
    for index in range(40):
        day = index // 5
        training.append(
            {
                "at": now - timedelta(days=8) + timedelta(days=day, hours=(index % 5) * 5),
                "server": "docs",
                "tool": "get_weather",
                "arguments": {"city": f"City{index:02d}"},
                "decision": "allow",
            }
        )
    baseline = IsolationForestBaseline(threshold=0.65).fit(training_matrix(training))
    assert baseline.decision_stats["baseline_flag_rate"] <= 0.1
    later = extract_features(
        training,
        {
            "at": now,
            "server": "docs",
            "tool": "get_weather",
            "arguments": {"city": "City99"},
            "decision": "allow",
        },
    )
    scored = baseline.score(later)
    assert scored["deviation_score"] == 0.0
    assert scored["is_anomaly"] is False
    assert scored["anomaly_score"] < 0.65

    legacy_bundle = baseline.to_bundle(version="legacy")
    legacy_bundle.pop("scoring_schema")
    with pytest.raises(ValueError, match="scoring schema"):
        IsolationForestBaseline.from_bundle(legacy_bundle)


def test_drift_requires_minimum_history_and_threshold_breach():
    stats = {"baseline_anomaly_mean": 0.35, "baseline_flag_rate": 0.05}
    quiet = [{"anomaly_score": 0.36, "is_anomaly": False}] * 12
    quiet_result = assess_drift(None, stats, quiet)
    assert quiet_result["drift_detected"] is False
    assert quiet_result["recent_count"] == 12
    assert quiet_result["drift_reason"] == ""

    too_few = [{"anomaly_score": 0.8, "is_anomaly": True}] * 9
    assert assess_drift(None, stats, too_few)["drift_detected"] is False

    shifted = [{"anomaly_score": 0.7, "is_anomaly": False}] * 10
    shifted_result = assess_drift(None, stats, shifted)
    assert shifted_result["drift_detected"] is True
    assert shifted_result["mean_drift"] is True
    assert shifted_result["flag_rate_drift"] is False

    flagged = [{"anomaly_score": 0.5, "is_anomaly": True}] * 4 + [
        {"anomaly_score": 0.4, "is_anomaly": False}
    ] * 6
    flagged_result = assess_drift(None, stats, flagged)
    assert flagged_result["drift_detected"] is True
    assert flagged_result["flag_rate_drift"] is True
    assert flagged_result["mean_drift"] is False


# ------------------------------------------------------------- engine on DB


async def test_behavior_engine_training_scoring_persistence_and_integrity(live_server, tmp_path):
    suffix = uuid.uuid4().hex[:8]
    subject = f"pytest-behavior-{suffix}"
    now = datetime.now(timezone.utc)
    engine = BehaviorEngine(tmp_path)
    versions: list[str] = []
    async with SessionLocal() as session:
        client = await _make_client(session, subject)
        client_id = client.id
        rows = [
            _event_row(client, at=now - timedelta(minutes=45 - i), arguments={"city": f"City{i}"})
            for i in range(MIN_BASELINE_SAMPLES - 1)
        ]
        rows.append(
            _event_row(
                client,
                at=now - timedelta(minutes=20),
                decision="block",
                status="blocked",
                risk_score=70,
            )
        )
        rows.append(_event_row(client, at=now - timedelta(minutes=19), origin="security_lab"))
        session.add_all(rows)
        await session.commit()

    try:
        async with SessionLocal() as session:
            cold = await engine.score_request(
                session,
                subject_id=subject,
                subject_name=subject,
                client_pk=client_id,
                server_slug="docs",
                tool_name="get_weather",
                arguments={"city": "Pune"},
            )
            assert cold.status == "cold_start"
            assert cold.anomaly_score is None
            assert cold.findings == []
            assert cold.extra_category_scores == {}
            assert cold.draft_assessment() is None

            insufficient = await engine.train_subject(session, subject_id=subject, commit=True)
            assert insufficient["status"] == "insufficient_events"
            assert insufficient["sample_count"] == MIN_BASELINE_SAMPLES - 1
            assert insufficient["profile"]["status"] == "cold_start"
            assert insufficient["model_version"] is None

        async with SessionLocal() as session:
            client = await session.get(Client, client_id)
            assert client is not None
            session.add(_event_row(client, at=now - timedelta(minutes=1), arguments={"city": "Pune"}))
            await session.commit()

        async with SessionLocal() as session:
            trained = await engine.train_subject(session, subject_id=subject, commit=True)
            assert trained["status"] == "trained", trained
            assert trained["sample_count"] == MIN_BASELINE_SAMPLES
            version = trained["model_version"]
            versions.append(version)
            assert version.startswith(f"{MODEL_VERSION_PREFIX}-")

            version_row = (
                await session.execute(select(ModelVersion).where(ModelVersion.version == version))
            ).scalar_one()
            assert version_row.model_type == "behavioral_iforest"
            assert version_row.artifact_sha256 == trained["artifact_sha256"]
            assert len(version_row.artifact_sha256) == 64
            assert version_row.training_meta["n_samples"] == MIN_BASELINE_SAMPLES
            assert version_row.training_meta["training_data_policy"] == "live allowed completed requests only"
            artifact = Path(engine.model_dir) / "behavior" / f"{version}.joblib"
            assert artifact.is_file()
            assert hashlib.sha256(artifact.read_bytes()).hexdigest() == version_row.artifact_sha256

            again = await engine.train_subject(session, subject_id=subject, commit=True)
            assert again["status"] == "up_to_date"
            assert again["reused"] is True

            profile = await engine.get_profile(session, subject)
            assert profile is not None and profile.status == "active"
            assert profile.model_version_id == version_row.id
            assert profile.sample_count == MIN_BASELINE_SAMPLES

            normal = await engine.score_request(
                session,
                subject_id=subject,
                subject_name=subject,
                client_pk=client_id,
                server_slug="Pytest Docs",
                tool_name="get_weather",
                arguments={"city": "CityX"},
                at=now,
            )
            assert normal.status == "active"
            assert normal.model_version == version
            assert normal.anomaly_score is not None
            assert 0.0 <= normal.anomaly_score <= 1.0
            assert set(normal.features) == set(FEATURE_NAMES)
            assert normal.latency_ms >= 0.0
            assert normal.iforest_score is not None and normal.deviation_score is not None
            # A normal call is not flagged even though one blocked call (and its
            # risk score) is inside the trailing 20-event scoring window.
            assert normal.is_anomaly is False, normal
            assert normal.findings == []
            assert normal.extra_category_scores == {}

        # Accumulate a burst of cross-server calls after training to exercise scoring.
        async with SessionLocal() as session:
            client = await session.get(Client, client_id)
            assert client is not None
            burst_rows = []
            for i in range(15):
                burst_rows.append(
                    _event_row(
                        client,
                        at=now - timedelta(seconds=300 - i * 15),
                        tool=("export_records", "send_email", "delete_record")[i % 3],
                        server=("crm", "mail", "database")[i % 3],
                        arguments={"customer_email": f"user{i}@example.com", "dataset": "customers"},
                    )
                )
            session.add_all(burst_rows)
            await session.commit()

        async with SessionLocal() as session:
            burst = await engine.score_request(
                session,
                subject_id=subject,
                subject_name=subject,
                client_pk=client_id,
                server_slug="messaging",
                tool_name="send_email",
                arguments={"to": "external@example.com", "customer_email": "x@example.com"},
                at=now + timedelta(seconds=5),
            )
            assert burst.status == "active"
            assert burst.anomaly_score is not None
            assert burst.is_anomaly is True
            assert burst.anomaly_score >= 0.85
            assert burst.anomaly_score > float(normal.anomaly_score)
            assert burst.features["requests_last_10m"] >= 16.0
            assert burst.deviation_score is not None and burst.deviation_score > 0.85
            assert [finding.rule_id for finding in burst.findings] == ["BEH-001"]
            finding = burst.findings[0]
            assert finding.category == "behavioral_anomaly"
            assert finding.severity == "high"
            assert finding.recommended_action == "require_approval"
            assert finding.metadata["autonomous_block"] is False
            assert finding.metadata["requires_human_review"] is True
            assert finding.metadata["scoring_rule"] == "max(calibrated_isolation_forest, deviation_evidence)"
            assert finding.metadata["iforest_score"] == burst.iforest_score
            assert finding.metadata["deviation_score"] == burst.deviation_score
            driver_names = {driver["feature"] for driver in burst.top_drivers}
            assert driver_names & {"distinct_servers_20", "payload_bytes", "requests_last_10m"}
            assert burst.extra_category_scores == {"behavioral": burst.anomaly_score}

            draft = burst.draft_assessment()
            assert draft is not None
            assessment = await engine.record_assessment(
                session, draft=draft, request_event_id=None, commit=True
            )
            assert assessment is not None
            assert assessment.anomaly_score == burst.anomaly_score
            assert assessment.status == "active"
            refreshed = await engine.get_profile(session, subject)
            assert refreshed is not None
            assert refreshed.last_scored_at is not None

            # Tampering with the artifact disables scoring (integrity check fails).
            artifact.write_bytes(artifact.read_bytes() + b"tampered")
            tampered = await engine.score_request(
                session,
                subject_id=subject,
                subject_name=subject,
                client_pk=client_id,
                server_slug="docs",
                tool_name="get_weather",
                arguments={"city": "Pune"},
                at=now + timedelta(seconds=6),
            )
            assert tampered.status == "cold_start"
            assert tampered.anomaly_score is None
            assert tampered.findings == []
    finally:
        await _cleanup(versions, client_ids=[client_id], subjects=[subject], engine=engine)


async def test_auto_training_triggers_on_twentieth_allowed_live_event(live_server, tmp_path):
    suffix = uuid.uuid4().hex[:8]
    subject = f"pytest-autotrain-{suffix}"
    now = datetime.now(timezone.utc)
    engine = BehaviorEngine(tmp_path)
    versions: list[str] = []
    async with SessionLocal() as session:
        client = await _make_client(session, subject)
        client_id = client.id
        rows = [
            _event_row(client, at=now - timedelta(minutes=30 - i), arguments={"city": f"City{i}"})
            for i in range(MIN_BASELINE_SAMPLES - 1)
        ]
        session.add_all(rows)
        await session.commit()

    try:
        async with SessionLocal() as session:
            event_19 = (
                await session.execute(
                    select(RequestEvent)
                    .where(RequestEvent.client_pk == client_id)
                    .order_by(RequestEvent.created_at.desc())
                    .limit(1)
                )
            ).scalar_one()
            skipped = await engine.maybe_autotrain_after_event(session, event=event_19, commit=True)
            assert skipped is None
            cold = await engine.get_profile(session, subject)
            assert cold is not None
            assert cold.status == "cold_start"
            assert cold.sample_count == MIN_BASELINE_SAMPLES - 1

            client = await session.get(Client, client_id)
            assert client is not None
            event_20 = _event_row(client, at=now - timedelta(minutes=1), arguments={"city": "Pune"})
            session.add(event_20)
            await session.commit()
            await session.refresh(event_20)
            trained = await engine.maybe_autotrain_after_event(session, event=event_20, commit=True)
            assert trained is not None
            assert trained["status"] == "trained"
            assert trained["sample_count"] == MIN_BASELINE_SAMPLES
            versions.append(trained["model_version"])

            profile = await engine.get_profile(session, subject)
            assert profile is not None and profile.status == "active"

            client = await session.get(Client, client_id)
            assert client is not None
            later = _event_row(client, at=now, arguments={"city": "Pune"})
            session.add(later)
            await session.commit()
            await session.refresh(later)
            assert await engine.maybe_autotrain_after_event(session, event=later, commit=True) is None
    finally:
        await _cleanup(versions, client_ids=[client_id], subjects=[subject], engine=engine)


# ------------------------------------------------------------------ HTTP API


async def test_behavior_api_train_overview_score_and_rbac(
    http_client, admin_headers, gateway_server, live_server
):
    suffix = uuid.uuid4().hex[:8]
    tool_name = f"{gateway_server['slug']}__get_weather"
    created = await http_client.post(
        "/api/v1/clients",
        headers=admin_headers,
        json={
            "name": f"Behavior API Client {suffix}",
            "description": "Pytest-only behavioral API client",
            "role": "developer",
        },
    )
    assert created.status_code == 201, created.text
    client_body = created.json()["client"]
    subject = client_body["client_id"]
    db_client_id = uuid.UUID(client_body["id"])
    now = datetime.now(timezone.utc)
    async with SessionLocal() as session:
        for i in range(MIN_BASELINE_SAMPLES):
            session.add(
                RequestEvent(
                    created_at=now - timedelta(minutes=25 - i),
                    client_pk=db_client_id,
                    client_identity=client_body["name"],
                    client_role="developer",
                    server_name="Pytest Docs",
                    tool_name="get_weather",
                    sanitized_payload={"arguments": {"city": f"City{i}"}},
                    decision="allow",
                    risk_score=3,
                    risk_level="low",
                    risk_breakdown={},
                    matched_rules=[],
                    latency_ms=2.0,
                    status="completed",
                    data_origin="live",
                )
            )
        await session.commit()

    versions: list[str] = []
    try:
        overview = await http_client.get("/api/v1/behavior/overview", headers=admin_headers)
        assert overview.status_code == 200, overview.text
        overview_body = overview.json()
        assert overview_body["enabled"] is True
        assert overview_body["threshold"] == 0.65
        assert overview_body["min_baseline_samples"] == MIN_BASELINE_SAMPLES
        assert len(overview_body["method"]["features"]) == len(FEATURE_NAMES)
        assert overview_body["counts"]["clients_total"] >= 1
        assert "never block" in overview_body["action_policy"]

        train = await http_client.post(
            "/api/v1/behavior/train", headers=admin_headers, json={"subject_id": subject}
        )
        assert train.status_code == 200, train.text
        train_body = train.json()
        assert train_body["summary"] == {"trained": 1}
        result = train_body["results"][0]
        assert result["status"] == "trained"
        assert result["sample_count"] == MIN_BASELINE_SAMPLES
        model_version = result["model_version"]
        versions.append(model_version)
        assert model_version.startswith(f"{MODEL_VERSION_PREFIX}-")
        assert result["profile"]["status"] == "active"
        artifact = Path(app_settings.model_dir) / "behavior" / f"{model_version}.joblib"
        assert artifact.is_file()

        again = await http_client.post(
            "/api/v1/behavior/train", headers=admin_headers, json={"subject_id": subject}
        )
        assert again.json()["results"][0]["status"] == "up_to_date"
        forced = await http_client.post(
            "/api/v1/behavior/train",
            headers=admin_headers,
            json={"subject_id": subject, "force": True},
        )
        assert forced.json()["results"][0]["status"] == "trained"
        artifact = Path(app_settings.model_dir) / "behavior" / f"{forced.json()['results'][0]['model_version']}.joblib"
        assert artifact.is_file()

        subjects = await http_client.get("/api/v1/behavior/subjects", headers=admin_headers)
        assert subjects.status_code == 200
        item = next(row for row in subjects.json()["items"] if row["subject_id"] == subject)
        assert item["eligible_events"] == MIN_BASELINE_SAMPLES
        assert item["eligible_for_training"] is True
        assert item["status"] == "active"

        profiles = await http_client.get("/api/v1/behavior/profiles", headers=admin_headers)
        assert profiles.status_code == 200
        assert any(row["subject_id"] == subject for row in profiles.json()["items"])

        detail = await http_client.get(
            f"/api/v1/behavior/profiles/{subject}", headers=admin_headers
        )
        assert detail.status_code == 200, detail.text
        detail_body = detail.json()
        assert detail_body["profile"]["model_version_id"]
        assert detail_body["model"]["version"] == model_version
        assert len(detail_body["feature_definitions"]) == len(FEATURE_NAMES)
        assert isinstance(detail_body["assessments"], list)

        before = await http_client.get("/api/v1/behavior/assessments", headers=admin_headers)
        assert before.status_code == 200
        before_total = before.json()["total"]

        dry = await http_client.post(
            "/api/v1/behavior/score",
            headers=admin_headers,
            json={"subject_id": subject, "tool_name": tool_name, "arguments": {"city": "Pune"}},
        )
        assert dry.status_code == 200, dry.text
        dry_body = dry.json()
        assert dry_body["persisted"] is False
        assert dry_body["scored"] is True
        assert dry_body["status"] == "active"
        assert 0.0 <= dry_body["anomaly_score"] <= 1.0
        assert 0.0 <= dry_body["iforest_score"] <= 1.0
        assert 0.0 <= dry_body["deviation_score"] <= 1.0
        assert dry_body["anomaly_score"] == max(dry_body["iforest_score"], dry_body["deviation_score"])
        assert set(dry_body["features"]) == set(FEATURE_NAMES)
        assert "behavioral" in dry_body["risk_breakdown"]["categories"]
        assert dry_body["note"]

        after = await http_client.get("/api/v1/behavior/assessments", headers=admin_headers)
        assert after.json()["total"] == before_total

        missing_train = await http_client.post(
            "/api/v1/behavior/train", headers=admin_headers, json={"subject_id": "missing-client"}
        )
        assert missing_train.status_code == 404
        missing_profile = await http_client.get(
            "/api/v1/behavior/profiles/missing-client", headers=admin_headers
        )
        assert missing_profile.status_code == 404
        missing_tool = await http_client.post(
            "/api/v1/behavior/score",
            headers=admin_headers,
            json={"subject_id": subject, "tool_name": "missing__tool", "arguments": {}},
        )
        assert missing_tool.status_code == 404

        # RBAC: viewers can read and dry-run, but cannot train baselines.
        email = f"behavior-viewer-{suffix}@mcpguard.dev"
        password = "Behavior-viewer-password-123"
        user_response = await http_client.post(
            "/api/v1/users",
            headers=admin_headers,
            json={"email": email, "full_name": "Behavior Viewer", "password": password, "role": "viewer"},
        )
        assert user_response.status_code == 201, user_response.text
        user_id = user_response.json()["id"]
        try:
            token = await login(http_client, email, password)
            viewer_headers = {"Authorization": f"Bearer {token}"}
            assert (
                await http_client.get("/api/v1/behavior/overview", headers=viewer_headers)
            ).status_code == 200
            assert (
                await http_client.post(
                    "/api/v1/behavior/train",
                    headers=viewer_headers,
                    json={"subject_id": subject},
                )
            ).status_code == 403
        finally:
            await http_client.patch(
                f"/api/v1/users/{user_id}", headers=admin_headers, json={"is_active": False}
            )

        assert (await http_client.get("/api/v1/behavior/overview")).status_code == 401
    finally:
        await http_client.patch(
            f"/api/v1/clients/{client_body['id']}", headers=admin_headers, json={"is_active": False}
        )
        await _cleanup(versions, client_ids=[db_client_id], subjects=[subject])
