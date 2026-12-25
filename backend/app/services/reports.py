"""Operational reports built exclusively from data recorded in the database.

Reports are read-side aggregates: no synthetic values, no external calls and no
persisted report rows. Long-lived resources (incidents, controls, evaluation
runs) reflect current database state; only the executive traffic section is
restricted to the selected time window.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.benchmark import BASELINE_ORDER, DatasetError, load_dataset
from app.models import (
    AnomalyAssessment,
    ApprovalRequest,
    BehavioralProfile,
    DetectionRule,
    EvaluationRun,
    Incident,
    IncidentEvidence,
    McpServer,
    McpTool,
    ModelVersion,
    RequestEvent,
    SecurityAlert,
    SecurityPolicy,
    ThreatEvent,
    User,
)
from app.services.evaluation_service import public_dataset_summary
from app.services.incidents import (
    ACTIVE_STATUSES,
    INCIDENT_SEVERITIES,
    INCIDENT_STATUSES,
    iso_utc,
)
from app.services.model_registry import evaluation_highlight

REPORT_TYPES = ("executive", "incidents", "evaluations")
REPORT_FORMATS = ("json", "markdown", "csv")
DECISION_KEYS = ("allow", "block", "require_approval")
RISK_LEVEL_KEYS = ("low", "medium", "high", "critical")
THREAT_STATUS_KEYS = ("open", "investigating", "resolved", "false_positive")
ALERT_STATUS_KEYS = ("open", "acknowledged")
APPROVAL_STATUS_KEYS = ("pending", "approved", "rejected", "expired", "consumed")
INCIDENT_LIST_LIMIT_DEFAULT = 200
INCIDENT_LIST_LIMIT_MAX = 500
EXECUTIVE_HOURS_DEFAULT = 24
EXECUTIVE_HOURS_MAX = 720

REPORT_CATALOG: list[dict[str, Any]] = [
    {
        "id": "executive",
        "title": "Executive security summary",
        "description": (
            "Operational overview of recorded traffic, threats, incidents, approvals, "
            "controls, behavioral analytics and the latest persisted MCPBench-Security "
            "test run for a chosen time window."
        ),
        "formats": ["json", "markdown"],
        "parameters": ["hours"],
        "default_hours": EXECUTIVE_HOURS_DEFAULT,
        "max_hours": EXECUTIVE_HOURS_MAX,
    },
    {
        "id": "incidents",
        "title": "Incident register",
        "description": (
            "Incident counts by status and severity plus a newest-first register of "
            "incidents with evidence counts, replay activity and ownership."
        ),
        "formats": ["json", "markdown", "csv"],
        "parameters": ["limit"],
        "default_limit": INCIDENT_LIST_LIMIT_DEFAULT,
        "max_limit": INCIDENT_LIST_LIMIT_MAX,
    },
    {
        "id": "evaluations",
        "title": "MCPBench-Security evaluation summary",
        "description": (
            "Dataset integrity summary and the latest persisted evaluation run per "
            "split and baseline, with metrics, latency and proposed-target outcomes."
        ),
        "formats": ["json", "markdown", "csv"],
        "parameters": [],
    },
]

REPORT_NOTES = [
    "Reports aggregate only data recorded by this MCPGuard deployment; no external data is fetched.",
    "Reports are operational summaries, not compliance certifications or external audit opinions.",
    "Blocked or flagged request counts reflect the configured rules, policies, classifiers and recorded events; they do not prove the absence of undetected abuse.",
    "Evaluation numbers, when present, come from the latest persisted database run; committed reference artifacts in evaluation/results are separate.",
]


def report_catalog() -> dict[str, Any]:
    return {
        "generated_at": iso_utc(datetime.now(timezone.utc)),
        "items": [dict(item) for item in REPORT_CATALOG],
        "formats": list(REPORT_FORMATS),
        "notes": list(REPORT_NOTES),
    }


# ---------------------------------------------------------------------------
# Aggregation helpers
# ---------------------------------------------------------------------------


async def _scalar(session: AsyncSession, statement: Any) -> Any:
    return (await session.execute(statement)).scalar_one_or_none()


async def _grouped_counts(session: AsyncSession, column: Any, *conditions: Any) -> dict[str, int]:
    rows = (
        await session.execute(
            select(column, func.count()).where(*conditions).group_by(column)
        )
    ).all()
    return {str(name): int(count) for name, count in rows if name is not None}


def _zero_filled(counts: dict[str, int], keys: tuple[str, ...]) -> dict[str, int]:
    result = {key: int(counts.get(key, 0)) for key in keys}
    for key, value in counts.items():
        if key not in result:
            result[key] = int(value)
    return result


def _rate(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def _dataset_or_error() -> tuple[dict[str, Any] | None, str | None]:
    try:
        return public_dataset_summary(load_dataset()), None
    except (DatasetError, OSError) as exc:
        return None, f"MCPBench-Security dataset is unavailable ({type(exc).__name__})."


async def _latest_evaluation(session: AsyncSession) -> dict[str, Any] | None:
    return await evaluation_highlight(session)


# ---------------------------------------------------------------------------
# Executive report
# ---------------------------------------------------------------------------


async def build_executive_report(
    session: AsyncSession,
    *,
    hours: int = EXECUTIVE_HOURS_DEFAULT,
    generated_by: str | None = None,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    start = now - timedelta(hours=hours)
    window = (RequestEvent.created_at >= start, RequestEvent.created_at <= now)

    total_events = int(await _scalar(session, select(func.count(RequestEvent.id)).where(*window)) or 0)
    by_decision_raw = await _grouped_counts(session, RequestEvent.decision, *window)
    by_decision = _zero_filled(by_decision_raw, DECISION_KEYS)
    by_risk_raw = await _grouped_counts(session, RequestEvent.risk_level, *window)
    by_risk = _zero_filled(by_risk_raw, RISK_LEVEL_KEYS)
    by_origin = _zero_filled(await _grouped_counts(session, RequestEvent.data_origin, *window), ("live", "security_lab"))
    category_expr = func.coalesce(RequestEvent.primary_category, "uncategorized")
    category_rows = (
        await session.execute(
            select(category_expr, func.count(RequestEvent.id))
            .where(*window)
            .group_by(category_expr)
            .order_by(func.count(RequestEvent.id).desc(), category_expr)
            .limit(10)
        )
    ).all()
    top_categories = [{"category": str(name), "count": int(count)} for name, count in category_rows]
    stats = (
        await session.execute(
            select(
                func.count(func.distinct(RequestEvent.client_pk)),
                func.count(func.distinct(RequestEvent.tool_id)),
                func.avg(RequestEvent.risk_score),
                func.max(RequestEvent.risk_score),
                func.avg(RequestEvent.latency_ms),
            ).where(*window)
        )
    ).one()
    traffic = {
        "total": total_events,
        "by_decision": by_decision,
        "block_rate": _rate(by_decision.get("block", 0), total_events),
        "by_risk_level": by_risk,
        "by_data_origin": by_origin,
        "top_categories": top_categories,
        "distinct_clients": int(stats[0] or 0),
        "distinct_tools": int(stats[1] or 0),
        "avg_risk_score": round(float(stats[2]), 2) if stats[2] is not None else None,
        "max_risk_score": int(stats[3]) if stats[3] is not None else None,
        "avg_latency_ms": round(float(stats[4]), 2) if stats[4] is not None else None,
    }

    incident_status = await _grouped_counts(session, Incident.status)
    incident_severity = await _grouped_counts(session, Incident.severity)
    replay_total, last_replayed = (
        await session.execute(
            select(func.coalesce(func.sum(Incident.replay_count), 0), func.max(Incident.last_replayed_at))
        )
    ).one()
    incidents = {
        "total": sum(incident_status.values()),
        "active_total": sum(incident_status.get(name, 0) for name in ACTIVE_STATUSES),
        "by_status": _zero_filled(incident_status, INCIDENT_STATUSES),
        "by_severity": _zero_filled(incident_severity, INCIDENT_SEVERITIES),
        "replays_total": int(replay_total or 0),
        "last_replayed_at": iso_utc(last_replayed),
    }

    threat_status = await _grouped_counts(session, ThreatEvent.status)
    threats = {
        "total": sum(threat_status.values()),
        "open_count": threat_status.get("open", 0) + threat_status.get("investigating", 0),
        "by_status": _zero_filled(threat_status, THREAT_STATUS_KEYS),
        "by_severity": _zero_filled(await _grouped_counts(session, ThreatEvent.severity), RISK_LEVEL_KEYS),
    }

    alert_status = await _grouped_counts(session, SecurityAlert.status)
    alerts = {
        "total": sum(alert_status.values()),
        "by_status": _zero_filled(alert_status, ALERT_STATUS_KEYS),
        "by_severity": _zero_filled(await _grouped_counts(session, SecurityAlert.severity), RISK_LEVEL_KEYS),
    }

    approval_status = await _grouped_counts(session, ApprovalRequest.status)
    approvals = {
        "total": sum(approval_status.values()),
        "pending": approval_status.get("pending", 0),
        "by_status": _zero_filled(approval_status, APPROVAL_STATUS_KEYS),
    }

    async def _count(model: Any, *conditions: Any) -> int:
        return int(await _scalar(session, select(func.count(model.id)).where(*conditions)) or 0)

    controls = {
        "policies_total": await _count(SecurityPolicy),
        "policies_enabled": await _count(SecurityPolicy, SecurityPolicy.enabled.is_(True)),
        "detection_rules_total": await _count(DetectionRule),
        "detection_rules_enabled": await _count(DetectionRule, DetectionRule.enabled.is_(True)),
        "servers_total": await _count(McpServer),
        "servers_trusted": await _count(McpServer, McpServer.trust_status == "trusted"),
        "servers_enabled": await _count(McpServer, McpServer.enabled.is_(True)),
        "tools_total": await _count(McpTool),
        "tools_enabled": await _count(McpTool, McpTool.enabled.is_(True)),
        "tools_approved": await _count(McpTool, McpTool.is_approved.is_(True)),
    }

    profile_status = await _grouped_counts(session, BehavioralProfile.status)
    flagged_24h = int(
        await _scalar(
            session,
            select(func.count(AnomalyAssessment.id)).where(
                AnomalyAssessment.status == "active",
                AnomalyAssessment.is_anomaly.is_(True),
                AnomalyAssessment.created_at >= now - timedelta(hours=24),
            ),
        )
        or 0
    )
    behavior = {
        "profiles_total": sum(profile_status.values()),
        "profiles_active": profile_status.get("active", 0),
        "profiles_cold_start": profile_status.get("cold_start", 0),
        "model_versions": await _count(ModelVersion),
        "assessments_total": await _count(AnomalyAssessment, AnomalyAssessment.status == "active"),
        "assessments_flagged": await _count(
            AnomalyAssessment,
            AnomalyAssessment.status == "active",
            AnomalyAssessment.is_anomaly.is_(True),
        ),
        "assessments_flagged_24h": flagged_24h,
    }

    dataset_summary, dataset_error = _dataset_or_error()
    latest_eval = await _latest_evaluation(session)
    evaluations = {
        "dataset": dataset_summary,
        "dataset_error": dataset_error,
        "latest_test_full_mcpguard": latest_eval,
    }

    observations: list[str] = []
    if total_events == 0:
        observations.append("No request events were recorded in the selected window.")
    else:
        observations.append(
            f"{total_events} request event(s) recorded in the window: "
            f"{by_decision.get('allow', 0)} allowed, {by_decision.get('block', 0)} blocked, "
            f"{by_decision.get('require_approval', 0)} requiring approval."
        )
    if top_categories:
        observations.append(
            f"Most frequent primary category: {top_categories[0]['category']} "
            f"({top_categories[0]['count']} event(s))."
        )
    observations.append(
        f"Threats: {threats['open_count']} open or investigating of {threats['total']} total."
    )
    observations.append(
        f"Incidents: {incidents['active_total']} active of {incidents['total']} total; "
        f"{incidents['replays_total']} sanitized replay(s) recorded."
    )
    observations.append(f"Approvals: {approvals['pending']} pending of {approvals['total']} total.")
    if latest_eval is not None:
        metrics = latest_eval.get("metrics") or {}
        observations.append(
            "Latest persisted MCPBench-Security test run for full_mcpguard: "
            f"recall {_fmt(metrics.get('recall'))}, FPR {_fmt(metrics.get('false_positive_rate'))}, "
            f"all proposed targets met: {'yes' if latest_eval.get('targets_passed') else 'no'}."
        )
    else:
        observations.append("No persisted MCPBench-Security test run for full_mcpguard exists yet.")
    if behavior["profiles_cold_start"]:
        observations.append(
            f"{behavior['profiles_cold_start']} behavioral profile(s) are in cold_start."
        )

    return {
        "report_type": "executive",
        "title": "Executive security summary",
        "generated_at": iso_utc(now),
        "generated_by": generated_by,
        "parameters": {"hours": hours, "window_start": iso_utc(start), "window_end": iso_utc(now)},
        "traffic": traffic,
        "incidents": incidents,
        "threats": threats,
        "alerts": alerts,
        "approvals": approvals,
        "controls": controls,
        "behavior": behavior,
        "evaluations": evaluations,
        "observations": observations,
        "notes": list(REPORT_NOTES),
    }


# ---------------------------------------------------------------------------
# Incidents report
# ---------------------------------------------------------------------------


async def build_incidents_report(
    session: AsyncSession,
    *,
    limit: int = INCIDENT_LIST_LIMIT_DEFAULT,
    generated_by: str | None = None,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    total = int(await _scalar(session, select(func.count(Incident.id))) or 0)
    by_status = _zero_filled(await _grouped_counts(session, Incident.status), INCIDENT_STATUSES)
    by_severity = _zero_filled(await _grouped_counts(session, Incident.severity), INCIDENT_SEVERITIES)
    active_by_severity = {
        severity: 0 for severity in INCIDENT_SEVERITIES
    }
    active_rows = (
        await session.execute(
            select(Incident.severity, func.count(Incident.id))
            .where(Incident.status.in_(ACTIVE_STATUSES))
            .group_by(Incident.severity)
        )
    ).all()
    for severity, count in active_rows:
        active_by_severity[str(severity)] = int(count)
    replay_total, last_replayed = (
        await session.execute(
            select(func.coalesce(func.sum(Incident.replay_count), 0), func.max(Incident.last_replayed_at))
        )
    ).one()
    rows = (
        await session.execute(
            select(Incident)
            .order_by(Incident.created_at.desc(), Incident.id.desc())
            .limit(limit)
        )
    ).scalars().all()
    incident_ids = [row.id for row in rows]
    evidence_counts: dict[str, int] = {}
    if incident_ids:
        evidence_counts = {
            str(incident_id): int(count)
            for incident_id, count in (
                await session.execute(
                    select(IncidentEvidence.incident_id, func.count(IncidentEvidence.id))
                    .where(IncidentEvidence.incident_id.in_(incident_ids))
                    .group_by(IncidentEvidence.incident_id)
                )
            ).all()
        }
    user_ids = {row.created_by for row in rows} | {row.assigned_to for row in rows}
    user_ids.discard(None)
    emails: dict[str, str] = {}
    if user_ids:
        emails = {
            str(user_id): email
            for user_id, email in (
                await session.execute(select(User.id, User.email).where(User.id.in_(user_ids)))
            ).all()
        }
    items = [
        {
            "id": str(row.id),
            "title": row.title,
            "severity": row.severity,
            "status": row.status,
            "category": row.category,
            "risk_score": row.risk_score,
            "evidence_count": evidence_counts.get(str(row.id), 0),
            "replay_count": int(row.replay_count or 0),
            "created_at": iso_utc(row.created_at),
            "updated_at": iso_utc(row.updated_at),
            "closed_at": iso_utc(row.closed_at),
            "created_by_email": emails.get(str(row.created_by)) if row.created_by else None,
            "assigned_to_email": emails.get(str(row.assigned_to)) if row.assigned_to else None,
        }
        for row in rows
    ]
    return {
        "report_type": "incidents",
        "title": "Incident register",
        "generated_at": iso_utc(now),
        "generated_by": generated_by,
        "parameters": {"limit": limit},
        "summary": {
            "total": total,
            "active_total": sum(by_status.get(name, 0) for name in ACTIVE_STATUSES),
            "by_status": by_status,
            "by_severity": by_severity,
            "active_by_severity": active_by_severity,
            "replay_count_total": int(replay_total or 0),
            "last_replayed_at": iso_utc(last_replayed),
        },
        "returned": len(items),
        "truncated": total > len(items),
        "items": items,
        "notes": [
            "The register lists at most the requested number of newest incidents; summary counts always cover all incidents.",
            "Incident text and fields were sanitized when recorded.",
            *REPORT_NOTES[:3],
        ],
    }


# ---------------------------------------------------------------------------
# Evaluations report
# ---------------------------------------------------------------------------


def _headline_run(run: EvaluationRun) -> dict[str, Any]:
    config = run.config or {}
    baseline_meta = config.get("baseline") or {}
    benchmark = config.get("benchmark") or {}
    metrics = run.metrics or {}
    latency = run.latency or {}
    target_results = config.get("target_results") or {}
    return {
        "run_id": str(run.id),
        "baseline": run.baseline,
        "display_name": baseline_meta.get("display_name", run.baseline),
        "split": run.split,
        "dataset_version": run.dataset_version,
        "dataset_sha256": benchmark.get("dataset_sha256"),
        "scenario_count": config.get("scenario_count") or metrics.get("total"),
        "seed": run.seed,
        "status": run.status,
        "completed_at": iso_utc(run.completed_at),
        "data_origin": run.data_origin,
        "accuracy": metrics.get("accuracy"),
        "precision": metrics.get("precision"),
        "recall": metrics.get("recall"),
        "f1": metrics.get("f1"),
        "false_positive_rate": metrics.get("false_positive_rate"),
        "false_negative_rate": metrics.get("false_negative_rate"),
        "attack_success_rate": metrics.get("attack_success_rate"),
        "benign_completion_rate": metrics.get("benign_completion_rate"),
        "exact_decision_accuracy": metrics.get("exact_decision_accuracy"),
        "tp": metrics.get("tp"),
        "fp": metrics.get("fp"),
        "fn": metrics.get("fn"),
        "tn": metrics.get("tn"),
        "median_latency_ms": latency.get("median_ms"),
        "p95_latency_ms": latency.get("p95_ms"),
        "median_overhead_ms": latency.get("overhead_ms"),
        "targets_passed": bool(target_results.get("all_passed")),
        "target_checks": target_results.get("checks") or {},
    }


async def build_evaluations_report(
    session: AsyncSession, *, generated_by: str | None = None
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    dataset_summary, dataset_error = _dataset_or_error()
    completed_runs_total = int(
        await _scalar(
            session,
            select(func.count(EvaluationRun.id)).where(EvaluationRun.status == "completed"),
        )
        or 0
    )
    rows = (
        await session.execute(
            select(EvaluationRun)
            .where(EvaluationRun.status == "completed")
            .order_by(EvaluationRun.completed_at.desc(), EvaluationRun.started_at.desc())
        )
    ).scalars().all()
    latest: dict[tuple[str, str], EvaluationRun] = {}
    for run in rows:
        latest.setdefault((run.split, run.baseline), run)
    split_order = {"test": 0, "validation": 1, "train": 2}
    baseline_order = {name: index for index, name in enumerate(BASELINE_ORDER)}

    def sort_key(run: EvaluationRun) -> tuple[int, str, int, str]:
        return (
            split_order.get(run.split, 9),
            run.split,
            baseline_order.get(run.baseline, 99),
            run.baseline,
        )

    ordered_runs = sorted(latest.values(), key=sort_key)
    runs = [_headline_run(run) for run in ordered_runs]
    return {
        "report_type": "evaluations",
        "title": "MCPBench-Security evaluation summary",
        "generated_at": iso_utc(now),
        "generated_by": generated_by,
        "parameters": {},
        "dataset": dataset_summary,
        "dataset_error": dataset_error,
        "completed_runs_total": completed_runs_total,
        "has_runs": bool(runs),
        "returned": len(runs),
        "runs": runs,
        "message": (
            None
            if runs
            else "No persisted evaluation runs yet. Create one from the Evaluation Lab."
        ),
        "notes": [
            "Shows the latest completed persisted run for each split and baseline combination.",
            "Committed reference artifacts under evaluation/results are separate from database runs.",
            *REPORT_NOTES[:3],
        ],
    }


# ---------------------------------------------------------------------------
# Formatting and renderers
# ---------------------------------------------------------------------------


def _fmt(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return f"{value:.4f}".rstrip("0").rstrip(".") if abs(value) < 10_000 else f"{value:.2f}"
    return str(value)


def _md(value: Any) -> str:
    return _fmt(value).replace("|", "\\|").replace("\n", " ")


def _table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(_md(cell) for cell in row) + " |")
    return lines


def _counts_table(counts: dict[str, Any], key_header: str) -> list[str]:
    return _table([key_header, "Count"], [[key, value] for key, value in counts.items()])


def _executive_markdown(payload: dict[str, Any]) -> list[str]:
    params = payload.get("parameters") or {}
    traffic = payload.get("traffic") or {}
    incidents = payload.get("incidents") or {}
    threats = payload.get("threats") or {}
    alerts = payload.get("alerts") or {}
    approvals = payload.get("approvals") or {}
    controls = payload.get("controls") or {}
    behavior = payload.get("behavior") or {}
    evaluations = payload.get("evaluations") or {}

    lines: list[str] = [
        "## Traffic",
        "",
        f"Window: {_md(params.get('window_start'))} to {_md(params.get('window_end'))} "
        f"({_md(params.get('hours'))} hours).",
        "",
    ]
    lines += _table(
        ["Metric", "Value"],
        [
            ["Total request events", traffic.get("total")],
            ["Block rate", traffic.get("block_rate")],
            ["Distinct clients", traffic.get("distinct_clients")],
            ["Distinct tools", traffic.get("distinct_tools")],
            ["Average risk score", traffic.get("avg_risk_score")],
            ["Maximum risk score", traffic.get("max_risk_score")],
            ["Average latency (ms)", traffic.get("avg_latency_ms")],
        ],
    )
    lines += ["", "### Decisions in window", ""]
    lines += _counts_table(traffic.get("by_decision") or {}, "Decision")
    lines += ["", "### Risk levels in window", ""]
    lines += _counts_table(traffic.get("by_risk_level") or {}, "Risk level")
    lines += ["", "### Data origin in window", ""]
    lines += _counts_table(traffic.get("by_data_origin") or {}, "Data origin")
    lines += ["", "### Top primary categories in window", ""]
    top_categories = traffic.get("top_categories") or []
    if top_categories:
        lines += _table(
            ["Category", "Count"],
            [[item.get("category"), item.get("count")] for item in top_categories],
        )
    else:
        lines.append("No request events were recorded in the selected window.")

    lines += ["", "## Incidents (current state)", ""]
    lines += _table(
        ["Metric", "Value"],
        [
            ["Total incidents", incidents.get("total")],
            ["Active incidents", incidents.get("active_total")],
            ["Sanitized replays recorded", incidents.get("replays_total")],
            ["Last replayed at", incidents.get("last_replayed_at")],
        ],
    )
    lines += ["", "### Incidents by status", ""]
    lines += _counts_table(incidents.get("by_status") or {}, "Status")
    lines += ["", "### Incidents by severity", ""]
    lines += _counts_table(incidents.get("by_severity") or {}, "Severity")

    lines += ["", "## Threat intelligence triage", ""]
    lines += _table(
        ["Metric", "Value"],
        [
            ["Total threats", threats.get("total")],
            ["Open or investigating", threats.get("open_count")],
        ],
    )
    lines += ["", "### Threats by status", ""]
    lines += _counts_table(threats.get("by_status") or {}, "Status")
    lines += ["", "### Threats by severity", ""]
    lines += _counts_table(threats.get("by_severity") or {}, "Severity")

    lines += ["", "## Security alerts", ""]
    lines += _counts_table(alerts.get("by_status") or {}, "Status")
    lines += ["", "### Alerts by severity", ""]
    lines += _counts_table(alerts.get("by_severity") or {}, "Severity")

    lines += ["", "## Approval requests", ""]
    lines += _table(
        ["Metric", "Value"],
        [["Total approvals", approvals.get("total")], ["Pending", approvals.get("pending")]],
    )
    lines += ["", "### Approvals by status", ""]
    lines += _counts_table(approvals.get("by_status") or {}, "Status")

    lines += ["", "## Configured controls", ""]
    lines += _table(
        ["Control", "Count"],
        [
            ["Policies (total)", controls.get("policies_total")],
            ["Policies (enabled)", controls.get("policies_enabled")],
            ["Detection rules (total)", controls.get("detection_rules_total")],
            ["Detection rules (enabled)", controls.get("detection_rules_enabled")],
            ["MCP servers (total)", controls.get("servers_total")],
            ["MCP servers (trusted)", controls.get("servers_trusted")],
            ["MCP servers (enabled)", controls.get("servers_enabled")],
            ["MCP tools (total)", controls.get("tools_total")],
            ["MCP tools (enabled)", controls.get("tools_enabled")],
            ["MCP tools (approved baseline)", controls.get("tools_approved")],
        ],
    )

    lines += ["", "## Behavioral analytics", ""]
    lines += _table(
        ["Metric", "Value"],
        [
            ["Behavioral profiles", behavior.get("profiles_total")],
            ["Active profiles", behavior.get("profiles_active")],
            ["Cold-start profiles", behavior.get("profiles_cold_start")],
            ["Registered model versions", behavior.get("model_versions")],
            ["Active anomaly assessments", behavior.get("assessments_total")],
            ["Flagged assessments (all time)", behavior.get("assessments_flagged")],
            ["Flagged assessments (last 24 hours)", behavior.get("assessments_flagged_24h")],
        ],
    )

    lines += ["", "## MCPBench-Security evaluation", ""]
    dataset = evaluations.get("dataset")
    if dataset:
        lines += _table(
            ["Dataset field", "Value"],
            [
                ["Name", dataset.get("name")],
                ["Version", dataset.get("version")],
                ["Scenarios", dataset.get("scenario_count")],
                ["Dataset SHA-256", dataset.get("dataset_sha256")],
                ["License", dataset.get("license")],
            ],
        )
    else:
        lines.append(evaluations.get("dataset_error") or "MCPBench-Security dataset is unavailable.")
    latest_eval = evaluations.get("latest_test_full_mcpguard")
    lines.append("")
    if latest_eval is None:
        lines.append("No persisted MCPBench-Security test run for full_mcpguard exists yet.")
    else:
        metrics = latest_eval.get("metrics") or {}
        latency = latest_eval.get("latency") or {}
        lines.append(
            f"Latest persisted test run for full_mcpguard (run `{_md(latest_eval.get('run_id'))}`, "
            f"completed {_md(latest_eval.get('completed_at'))}):"
        )
        lines.append("")
        lines += _table(
            ["Metric", "Value"],
            [
                ["Accuracy", metrics.get("accuracy")],
                ["Precision", metrics.get("precision")],
                ["Recall", metrics.get("recall")],
                ["F1", metrics.get("f1")],
                ["False positive rate", metrics.get("false_positive_rate")],
                ["False negative rate", metrics.get("false_negative_rate")],
                ["Attack success rate", metrics.get("attack_success_rate")],
                ["Benign completion rate", metrics.get("benign_completion_rate")],
                ["Exact decision accuracy", metrics.get("exact_decision_accuracy")],
                ["Median latency (ms)", latency.get("median_ms")],
                ["P95 latency (ms)", latency.get("p95_ms")],
                ["Median overhead (ms)", latency.get("overhead_ms")],
                ["All proposed targets met", latest_eval.get("targets_passed")],
            ],
        )

    lines += ["", "## Observations", ""]
    observations = payload.get("observations") or []
    lines += [f"- {item}" for item in observations] if observations else ["- None."]
    return lines


def _incidents_markdown(payload: dict[str, Any]) -> list[str]:
    summary = payload.get("summary") or {}
    params = payload.get("parameters") or {}
    lines: list[str] = [
        "## Summary",
        "",
        f"Register limit: {_md(params.get('limit'))}. Summary counts cover all incidents.",
        "",
    ]
    lines += _table(
        ["Metric", "Value"],
        [
            ["Total incidents", summary.get("total")],
            ["Active incidents", summary.get("active_total")],
            ["Sanitized replays recorded", summary.get("replay_count_total")],
            ["Last replayed at", summary.get("last_replayed_at")],
        ],
    )
    lines += ["", "### By status", ""]
    lines += _counts_table(summary.get("by_status") or {}, "Status")
    lines += ["", "### By severity (all incidents)", ""]
    lines += _counts_table(summary.get("by_severity") or {}, "Severity")
    lines += ["", "### By severity (active incidents)", ""]
    lines += _counts_table(summary.get("active_by_severity") or {}, "Severity")
    lines += ["", "## Incident register", ""]
    items = payload.get("items") or []
    if items:
        lines += _table(
            [
                "ID",
                "Title",
                "Severity",
                "Status",
                "Category",
                "Risk score",
                "Evidence",
                "Replays",
                "Created at",
                "Assigned to",
            ],
            [
                [
                    item.get("id"),
                    item.get("title"),
                    item.get("severity"),
                    item.get("status"),
                    item.get("category"),
                    item.get("risk_score"),
                    item.get("evidence_count"),
                    item.get("replay_count"),
                    item.get("created_at"),
                    item.get("assigned_to_email") or "unassigned",
                ]
                for item in items
            ],
        )
        if payload.get("truncated"):
            lines.append("")
            lines.append(
                f"Register truncated to the newest {len(items)} incident(s); "
                f"{summary.get('total', 0)} incident(s) exist in total."
            )
    else:
        lines.append("No incidents recorded.")
    return lines


def _evaluations_markdown(payload: dict[str, Any]) -> list[str]:
    lines: list[str] = ["## Dataset", ""]
    dataset = payload.get("dataset")
    if dataset:
        lines += _table(
            ["Dataset field", "Value"],
            [
                ["Name", dataset.get("name")],
                ["Version", dataset.get("version")],
                ["Scenarios", dataset.get("scenario_count")],
                ["Labels", ", ".join(f"{k}={v}" for k, v in (dataset.get("label_counts") or {}).items())],
                [
                    "Splits",
                    ", ".join(f"{k}={v}" for k, v in (dataset.get("split_counts") or {}).items()),
                ],
                ["Seed", dataset.get("seed")],
                ["Dataset SHA-256", dataset.get("dataset_sha256")],
                ["License", dataset.get("license")],
            ],
        )
    else:
        lines.append(payload.get("dataset_error") or "MCPBench-Security dataset is unavailable.")
    lines += ["", "## Latest completed runs", ""]
    runs = payload.get("runs") or []
    if not runs:
        lines.append(payload.get("message") or "No persisted evaluation runs yet.")
    else:
        lines += _table(
            [
                "Split",
                "Baseline",
                "Display name",
                "Scenarios",
                "Accuracy",
                "Precision",
                "Recall",
                "F1",
                "FPR",
                "Attack success",
                "Benign completion",
                "Median ms",
                "P95 ms",
                "Targets passed",
            ],
            [
                [
                    run.get("split"),
                    run.get("baseline"),
                    run.get("display_name"),
                    run.get("scenario_count"),
                    run.get("accuracy"),
                    run.get("precision"),
                    run.get("recall"),
                    run.get("f1"),
                    run.get("false_positive_rate"),
                    run.get("attack_success_rate"),
                    run.get("benign_completion_rate"),
                    run.get("median_latency_ms"),
                    run.get("p95_latency_ms"),
                    run.get("targets_passed"),
                ]
                for run in runs
            ],
        )
        lines += ["", "### Proposed target checks", ""]
        check_rows: list[list[Any]] = []
        for run in runs:
            checks = run.get("target_checks") or {}
            for check_name, check in checks.items():
                check_rows.append(
                    [
                        f"{run.get('split')}/{run.get('baseline')}",
                        check_name,
                        check.get("value"),
                        check.get("target"),
                        check.get("passed"),
                    ]
                )
        if check_rows:
            lines += _table(["Run", "Check", "Value", "Target", "Passed"], check_rows)
        else:
            lines.append("No target checks recorded for these runs.")
    return lines


def render_report_markdown(payload: dict[str, Any]) -> str:
    """Render a report payload as a Markdown document."""
    report_type = payload.get("report_type")
    lines: list[str] = [f"# {_md(payload.get('title') or report_type)}", ""]
    lines.append(f"- **Report type:** {_md(report_type)}")
    lines.append(f"- **Generated at:** {_md(payload.get('generated_at'))}")
    lines.append(f"- **Generated by:** {_md(payload.get('generated_by') or 'system')}")
    if report_type == "executive":
        params = payload.get("parameters") or {}
        lines.append(
            f"- **Traffic window:** {_md(params.get('window_start'))} to "
            f"{_md(params.get('window_end'))} ({_md(params.get('hours'))} hours)"
        )
        lines.append("")
        lines += _executive_markdown(payload)
    elif report_type == "incidents":
        lines.append("")
        lines += _incidents_markdown(payload)
    elif report_type == "evaluations":
        lines.append("")
        lines += _evaluations_markdown(payload)
    else:
        raise ValueError(f"Unsupported report type {report_type!r}.")
    notes = payload.get("notes") or []
    if notes:
        lines += ["", "## Notes", ""]
        lines += [f"- {note}" for note in notes]
    lines.append("")
    return "\n".join(lines)


INCIDENT_CSV_COLUMNS = (
    "id",
    "title",
    "severity",
    "status",
    "category",
    "risk_score",
    "evidence_count",
    "replay_count",
    "created_at",
    "updated_at",
    "closed_at",
    "created_by_email",
    "assigned_to_email",
)

EVALUATION_CSV_COLUMNS = (
    "run_id",
    "split",
    "baseline",
    "display_name",
    "dataset_version",
    "scenario_count",
    "status",
    "completed_at",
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
    "median_latency_ms",
    "p95_latency_ms",
    "median_overhead_ms",
    "targets_passed",
)


def _csv_value(value: Any) -> Any:
    if value is None:
        return ""
    return value


def render_report_csv(payload: dict[str, Any]) -> str:
    """Render a report payload as CSV text (without a BOM)."""
    report_type = payload.get("report_type")
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    if report_type == "incidents":
        writer.writerow(INCIDENT_CSV_COLUMNS)
        for item in payload.get("items") or []:
            writer.writerow([_csv_value(item.get(column)) for column in INCIDENT_CSV_COLUMNS])
        return buffer.getvalue()
    if report_type == "evaluations":
        writer.writerow(EVALUATION_CSV_COLUMNS)
        for run in payload.get("runs") or []:
            writer.writerow([_csv_value(run.get(column)) for column in EVALUATION_CSV_COLUMNS])
        return buffer.getvalue()
    if report_type == "executive":
        raise ValueError("CSV export is not available for the executive report; use json or markdown.")
    raise ValueError(f"Unsupported report type {report_type!r}.")


def _export_stem(report_type: str, generated_at: str | None) -> str:
    date_part = (generated_at or "")[:10]
    if len(date_part) != 10:
        date_part = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    if report_type == "executive":
        return f"mcpguard-executive-report-{date_part}"
    return f"mcpguard-{report_type}-{date_part}"


def build_report_export(payload: dict[str, Any], fmt: str) -> tuple[str, str, str]:
    """Return ``(body, media_type, filename)`` for json, markdown or csv."""
    report_type = str(payload.get("report_type") or "")
    if report_type not in REPORT_TYPES:
        raise ValueError(f"Unsupported report type {report_type!r}.")
    stem = _export_stem(report_type, payload.get("generated_at"))
    if fmt == "json":
        return (
            json.dumps(payload, indent=2, ensure_ascii=False, default=str),
            "application/json; charset=utf-8",
            f"{stem}.json",
        )
    if fmt == "markdown":
        return (
            render_report_markdown(payload),
            "text/markdown; charset=utf-8",
            f"{stem}.md",
        )
    if fmt == "csv":
        return (
            "\ufeff" + render_report_csv(payload),
            "text/csv; charset=utf-8",
            f"{stem}.csv",
        )
    raise ValueError(f"Unsupported report format {fmt!r}; expected json, markdown or csv.")


__all__ = [
    "EVALUATION_CSV_COLUMNS",
    "EXECUTIVE_HOURS_DEFAULT",
    "EXECUTIVE_HOURS_MAX",
    "INCIDENT_CSV_COLUMNS",
    "INCIDENT_LIST_LIMIT_DEFAULT",
    "INCIDENT_LIST_LIMIT_MAX",
    "REPORT_CATALOG",
    "REPORT_FORMATS",
    "REPORT_NOTES",
    "REPORT_TYPES",
    "build_evaluations_report",
    "build_executive_report",
    "build_incidents_report",
    "build_report_export",
    "render_report_csv",
    "render_report_markdown",
    "report_catalog",
]
