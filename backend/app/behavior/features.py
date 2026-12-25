"""Causal feature extraction for client behavior analytics.

Every feature at time ``t`` is computed only from events at or before ``t``
(including the current request). Training vectors replay a subject's allowed
history in order so that a historical row never sees future events.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from app.graph.analyzer import classify_resources

SESSION_GAP_SECONDS = 1800
WINDOW_10M = 600
WINDOW_5M = 300
WINDOW_1H = 3600
RECENT_EVENTS = 20
MAX_SECONDS_SINCE_PREVIOUS = 3600.0

FEATURE_NAMES: list[str] = [
    "requests_last_10m",
    "requests_per_minute_5m",
    "failed_request_ratio",
    "distinct_tools_20",
    "distinct_servers_20",
    "cross_server_transition_rate",
    "session_duration_seconds",
    "payload_bytes",
    "historical_risk_mean",
    "tool_sequence_novel",
    "seconds_since_previous",
    "distinct_resources_20",
]

FEATURE_DEFINITIONS: list[dict[str, str]] = [
    {"name": "requests_last_10m", "description": "Requests by the subject in the trailing 10-minute window (including the current call)."},
    {"name": "requests_per_minute_5m", "description": "Requests per minute across the trailing 5-minute window."},
    {"name": "failed_request_ratio", "description": "Fraction of blocked or approval-gated calls among the trailing 20 events."},
    {"name": "distinct_tools_20", "description": "Distinct tool names among the trailing 20 events."},
    {"name": "distinct_servers_20", "description": "Distinct MCP servers among the trailing 20 events."},
    {"name": "cross_server_transition_rate", "description": "Fraction of consecutive trailing-20 event pairs that switch MCP server."},
    {"name": "session_duration_seconds", "description": "Duration of the current session, where a gap of 30+ minutes starts a new session."},
    {"name": "payload_bytes", "description": "UTF-8 JSON size of the current call's arguments."},
    {"name": "historical_risk_mean", "description": "Mean risk score of prior events (up to the trailing 20)."},
    {"name": "tool_sequence_novel", "description": "1.0 when the current tool has never appeared in the subject's prior history, else 0.0."},
    {"name": "seconds_since_previous", "description": "Seconds since the previous event, capped at 3600s (3600 when no prior event exists)."},
    {"name": "distinct_resources_20", "description": "Distinct coarse resource classes referenced in arguments across the trailing 20 events."},
]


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


def _payload_bytes(arguments: Any) -> float:
    if arguments is None:
        return 2.0
    try:
        return float(len(json.dumps(arguments, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")))
    except (TypeError, ValueError):
        return float(len(str(arguments).encode("utf-8")))


def normalize_feature_event(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize a raw event dictionary for feature extraction."""
    at = _as_utc(raw.get("at") or raw.get("created_at"))
    server = str(
        raw.get("server_slug")
        or raw.get("server")
        or raw.get("server_name")
        or "unknown"
    ).strip().lower()
    tool = str(raw.get("tool") or raw.get("tool_name") or "unknown")
    arguments = raw.get("arguments") if isinstance(raw.get("arguments"), dict) else {}
    decision = str(raw.get("decision") or "allow")
    resources = sorted({item["class"] for item in classify_resources(arguments)})
    return {
        "at": at,
        "server": server,
        "tool": tool,
        "arguments": arguments,
        "decision": decision,
        "risk_score": float(raw.get("risk_score") or 0),
        "payload_bytes": float(raw.get("payload_bytes") or _payload_bytes(arguments)),
        "resources": resources,
    }


def feature_event_from_request(row: Any) -> dict[str, Any]:
    """Convert a persisted RequestEvent ORM row into a feature event."""
    payload = row.sanitized_payload or {}
    arguments = payload.get("arguments") if isinstance(payload, dict) else {}
    return normalize_feature_event(
        {
            "at": row.created_at,
            "server": row.server_name,
            "tool": row.tool_name,
            "arguments": arguments if isinstance(arguments, dict) else {},
            "decision": row.decision,
            "risk_score": row.risk_score,
        }
    )


def extract_features(
    prior_events: list[dict[str, Any]],
    current_event: dict[str, Any],
) -> dict[str, float]:
    """Compute the 12 causal features for ``current_event``.

    ``prior_events`` may be unordered raw dictionaries; only events at or before
    the current timestamp are considered.
    """
    current = normalize_feature_event(current_event)
    current_at: datetime = current["at"]
    priors = [normalize_feature_event(item) for item in prior_events]
    priors = [event for event in priors if event["at"] <= current_at]
    priors.sort(key=lambda item: item["at"])
    timeline = [*priors, current]
    all_timeline = timeline

    window_10m = [event for event in all_timeline if current_at - timedelta(seconds=WINDOW_10M) <= event["at"] <= current_at]
    window_5m = [event for event in all_timeline if current_at - timedelta(seconds=WINDOW_5M) <= event["at"] <= current_at]
    trailing = all_timeline[-RECENT_EVENTS:]

    failed = sum(1 for event in trailing if event["decision"] != "allow")
    failed_ratio = failed / len(trailing) if trailing else 0.0
    distinct_tools = len({event["tool"] for event in trailing})
    distinct_servers = len({event["server"] for event in trailing})
    if len(trailing) >= 2:
        transitions = sum(
            1
            for first, second in zip(trailing, trailing[1:], strict=False)
            if first["server"] != second["server"]
        )
        cross_rate = transitions / (len(trailing) - 1)
    else:
        cross_rate = 0.0

    # Session duration: walk backwards until a gap larger than 30 minutes.
    session_start = current_at
    cursor = current_at
    for event in reversed(priors):
        if (cursor - event["at"]).total_seconds() > SESSION_GAP_SECONDS:
            break
        session_start = event["at"]
        cursor = event["at"]
    session_duration = max(0.0, (current_at - session_start).total_seconds())

    prior_tools = {event["tool"] for event in priors}
    novel = 0.0 if current["tool"] in prior_tools else 1.0
    if priors:
        seconds_since = max(0.0, min(MAX_SECONDS_SINCE_PREVIOUS, (current_at - priors[-1]["at"]).total_seconds()))
    else:
        seconds_since = MAX_SECONDS_SINCE_PREVIOUS

    prior_scores = [event["risk_score"] for event in priors[-RECENT_EVENTS:]]
    historical_risk_mean = sum(prior_scores) / len(prior_scores) if prior_scores else 0.0
    resources = {resource for event in trailing for resource in event["resources"]}

    features = {
        "requests_last_10m": float(len(window_10m)),
        "requests_per_minute_5m": round(len(window_5m) / 5.0, 4),
        "failed_request_ratio": round(failed_ratio, 4),
        "distinct_tools_20": float(distinct_tools),
        "distinct_servers_20": float(distinct_servers),
        "cross_server_transition_rate": round(cross_rate, 4),
        "session_duration_seconds": round(session_duration, 2),
        "payload_bytes": round(float(current["payload_bytes"]), 2),
        "historical_risk_mean": round(historical_risk_mean, 4),
        "tool_sequence_novel": novel,
        "seconds_since_previous": round(seconds_since, 2),
        "distinct_resources_20": float(len(resources)),
    }
    return {name: features[name] for name in FEATURE_NAMES}


def training_matrix(events: list[dict[str, Any]]) -> list[list[float]]:
    """Build causal feature rows for a chronological list of baseline events."""
    normalized = sorted((normalize_feature_event(item) for item in events), key=lambda item: item["at"])
    rows: list[list[float]] = []
    for index, event in enumerate(normalized):
        history = normalized[:index]
        features = extract_features(history, event)
        rows.append([features[name] for name in FEATURE_NAMES])
    return rows
