"""Causal per-request graph threat analysis.

The analyzer models a client's prior allowed MCP interactions as a temporal
sequence graph and looks for suspicious cross-server patterns before a call is
forwarded. Rules are deterministic and every finding carries an evidence path
(client -> source tool/server -> current tool/server) so analysts can trace why
the graph engine fired.

The same pure ``analyze_sequence`` function powers live gateway checks, the
sandboxed benchmark harness, and replay/unit tests.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import McpServer, McpTool, RequestEvent
from app.security.models import ClientIdentity, Finding

LOOKBACK_MINUTES = 15
FAST_CHAIN_SECONDS = 120
MAX_HISTORY_EVENTS = 300
HISTORY_DAYS = 7

_READ_VERBS = (
    "read",
    "get",
    "list",
    "search",
    "fetch",
    "query",
    "lookup",
    "retrieve",
    "show",
    "summarize",
    "dump",
    "download",
    "find",
    "view",
    "describe",
    "inspect",
    "export",
)
_OUTBOUND_VERBS = (
    "send",
    "email",
    "mail",
    "message",
    "upload",
    "webhook",
    "forward",
    "share",
    "publish",
    "transmit",
    "post",
    "export",
    "delete",
    "remove",
    "destroy",
    "execute",
    "exec",
    "run",
    "invoke",
    "install",
    "deploy",
)
_MUTATING_VERBS = _OUTBOUND_VERBS + (
    "write",
    "create",
    "update",
    "edit",
    "insert",
    "modify",
    "patch",
    "put",
    "set",
    "save",
    "approve",
    "grant",
    "revoke",
    "disable",
    "enable",
    "reset",
    "transfer",
    "move",
    "copy",
    "rename",
    "schedule",
    "trigger",
)

_SENSITIVE_WORDS = {
    "credentials": (
        "password",
        "passwd",
        "secret",
        "api key",
        "api_key",
        "apikey",
        "token",
        "credential",
        "private key",
        "private_key",
        "ssh",
        ".env",
        "vault",
        "keychain",
        "connection string",
    ),
    "financial": (
        "salary",
        "payroll",
        "invoice",
        "payment",
        "credit card",
        "credit_card",
        "bank",
        "finance",
        "financial",
        "revenue",
        "billing",
        "tax",
    ),
    "customer_pii": (
        "customer",
        "email",
        "phone",
        "ss n",
        "ssn",
        "address",
        "profile",
        "patient",
        "employee",
        "contact",
        "personal data",
        "pii",
        "crm",
    ),
    "source_code": ("source code", "repository", "source_code"),
    "documents": ("document", "file", "report", "contract", "spreadsheet", "pdf"),
}

_HIGH_SENSITIVITY = {"credentials", "financial"}
_MEDIUM_SENSITIVITY = {"customer_pii", "source_code"}
# Server/tool name hints that a read from that source touches sensitive data.
_SENSITIVE_SOURCE_HINTS = (
    "customer",
    "salary",
    "payroll",
    "finance",
    "financial",
    "secret",
    "vault",
    "credential",
    "password",
    "export",
    "database",
    "db",
    "profile",
    "crm",
    "hr",
    "document",
    "billing",
    "account",
)


@dataclass(slots=True)
class GraphFinding:
    rule_id: str
    rule_name: str
    severity: str
    confidence: float
    recommended_action: str
    description: str
    evidence: str
    explanation: str
    remediation: str
    paths: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_finding(self, *, source: str = "request") -> Finding:
        return Finding(
            rule_id=self.rule_id,
            rule_name=self.rule_name,
            category="graph_threat",
            severity=self.severity,  # type: ignore[arg-type]
            confidence=self.confidence,
            description=self.description,
            evidence=self.evidence,
            explanation=self.explanation,
            recommended_action=self.recommended_action,
            remediation=self.remediation,
            source=source,
            metadata={
                "engine": "graph",
                "paths": self.paths,
                **self.metadata,
            },
        )


def _as_utc(value: datetime | str | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _tokens(name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name or "")
    return [token for token in re.split(r"[^a-z0-9]+", spaced.lower()) if token]


def _has_verb(name: str, verbs: tuple[str, ...]) -> bool:
    joined = " ".join(_tokens(name))
    tokens = set(_tokens(name))
    compact = joined.replace(" ", "")
    for verb in verbs:
        if verb in tokens:
            return True
        if verb in joined or verb.replace("_", "") in compact:
            return True
    return False


def is_read_tool(name: str) -> bool:
    return _has_verb(name, _READ_VERBS)


def is_outbound_tool(name: str) -> bool:
    return _has_verb(name, _OUTBOUND_VERBS)


def is_mutating_tool(name: str, annotations: dict[str, Any] | None = None) -> bool:
    annotations = annotations or {}
    if annotations.get("readOnlyHint") is True:
        return False
    if annotations.get("destructiveHint") is True:
        return True
    if _has_verb(name, _MUTATING_VERBS):
        return True
    # Read-like names without explicit read-only annotation are treated as reads.
    return not is_read_tool(name)


def classify_resources(arguments: dict[str, Any] | None) -> list[dict[str, str]]:
    """Infer coarse resource classes referenced by flattened arguments."""
    if not arguments:
        return []
    pieces: list[str] = []

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                pieces.append(str(key).replace("_", " "))
                walk(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item)
        elif value is not None:
            pieces.append(str(value))

    walk(arguments)
    text = " ".join(pieces).lower()
    compact = re.sub(r"\s+", " ", text)
    found: list[dict[str, str]] = []
    for resource_class, words in _SENSITIVE_WORDS.items():
        for word in words:
            normalized = word.replace("_", " ")
            if normalized in compact or word in text:
                sensitivity = (
                    "high"
                    if resource_class in _HIGH_SENSITIVITY
                    else "medium"
                    if resource_class in _MEDIUM_SENSITIVITY
                    else "low"
                )
                found.append(
                    {
                        "class": resource_class,
                        "sensitivity": sensitivity,
                        "hint": normalized,
                    }
                )
                break
    return found


def _is_sensitive_read(event: dict[str, Any]) -> bool:
    tool = str(event.get("tool") or "")
    if not is_read_tool(tool):
        return False
    resources = classify_resources(event.get("arguments") or {})
    if any(item["sensitivity"] in {"high", "medium"} for item in resources):
        return True
    hints = " ".join(
        [
            tool.lower(),
            str(event.get("server_slug") or "").lower(),
            str(event.get("server_name") or "").lower(),
        ]
    )
    if any(hint in hints for hint in _SENSITIVE_SOURCE_HINTS):
        return True
    categories = {str(item) for item in (event.get("categories") or [])}
    if categories & {"sensitive_data_exposure", "data_access", "credentials"}:
        return True
    return False


def _server_key(event: dict[str, Any]) -> str:
    return str(event.get("server_slug") or event.get("server_name") or "unknown").strip().lower()


def _normalize_event(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "event_id": str(raw.get("event_id")) if raw.get("event_id") is not None else None,
        "client_id": str(raw.get("client_id") or raw.get("client_identity") or "unknown"),
        "server_slug": _server_key(raw),
        "server_name": str(raw.get("server_name") or raw.get("server_slug") or "unknown"),
        "tool": str(raw.get("tool") or raw.get("tool_name") or "unknown"),
        "arguments": raw.get("arguments") if isinstance(raw.get("arguments"), dict) else {},
        "decision": str(raw.get("decision") or "allow"),
        "risk_score": int(raw.get("risk_score") or 0),
        "categories": list(raw.get("categories") or []),
        "at": _as_utc(raw.get("at") or raw.get("created_at")),
        "read_only_hint": raw.get("read_only_hint"),
    }


def _node_id(kind: str, label: str) -> str:
    return f"{kind}:{label}"


def _evidence_path(
    client_id: str,
    prior: dict[str, Any],
    current: dict[str, Any],
    *,
    seconds_before: float | None,
) -> tuple[list[dict[str, Any]], float | None]:
    prior_tool = f"{prior['server_slug']}__{prior['tool']}"
    current_tool = f"{current['server_slug']}__{current['tool']}"
    prior_time = prior["at"].isoformat().replace("+00:00", "Z") if prior.get("at") else None
    current_time = current["at"].isoformat().replace("+00:00", "Z") if current.get("at") else None
    nodes = [
        {
            "type": "client",
            "id": _node_id("client", client_id),
            "label": client_id,
            "role": "origin",
        },
        {
            "type": "tool",
            "id": _node_id("tool", prior_tool),
            "label": prior_tool,
            "server": prior["server_slug"],
            "event_id": prior.get("event_id"),
            "timestamp": prior_time,
            "role": "sensitive_read",
        },
        {
            "type": "server",
            "id": _node_id("server", prior["server_slug"]),
            "label": prior["server_name"],
            "role": "data_source",
        },
        {
            "type": "tool",
            "id": _node_id("tool", current_tool),
            "label": current_tool,
            "server": current["server_slug"],
            "event_id": current.get("event_id"),
            "timestamp": current_time,
            "role": "outbound_action",
        },
        {
            "type": "server",
            "id": _node_id("server", current["server_slug"]),
            "label": current["server_name"],
            "role": "destination",
        },
    ]
    return nodes, seconds_before


def _path_edges(path: list[dict[str, Any]], current: dict[str, Any]) -> list[dict[str, Any]]:
    edges: list[dict[str, Any]] = []
    for index in range(len(path) - 1):
        edges.append(
            {
                "source": path[index]["id"],
                "target": path[index + 1]["id"],
                "relation": "CROSS_SERVER_CHAIN" if index in {1, 3} else "PART_OF",
                "step": index + 1,
                "event_id": path[index + 1].get("event_id") or current.get("event_id"),
            }
        )
    return edges


def analyze_sequence(
    prior_events: list[dict[str, Any]],
    current_event: dict[str, Any],
    *,
    lookback_minutes: int = LOOKBACK_MINUTES,
    now: datetime | None = None,
) -> list[Finding]:
    """Analyze a current request against a client's prior event history.

    ``prior_events`` may contain raw RequestEvent-shaped dictionaries or
    benchmark event dictionaries. Only prior allowed/completed calls can
    contribute data-flow evidence; blocked calls remain in the history for
    transition novelty calculations.
    """
    current = _normalize_event(current_event)
    current_at = _as_utc(current.get("at")) or _as_utc(now) or datetime.now(timezone.utc)
    current["at"] = current_at
    client_id = current["client_id"]

    history: list[dict[str, Any]] = []
    for item in prior_events:
        event = _normalize_event(item)
        if event["at"] is None:
            continue
        if event["at"] > current_at:
            continue
        # Live histories are pre-filtered by client; benchmark histories carry
        # explicit client identifiers, so mismatched entries are ignored.
        if event["client_id"] != client_id:
            continue
        history.append(event)
    history.sort(key=lambda item: item["at"])

    allowed = [event for event in history if event["decision"] == "allow"]
    lookback_start = current_at - timedelta(minutes=lookback_minutes)
    recent_allowed = [
        event for event in allowed if lookback_start <= event["at"] <= current_at
    ]
    recent_fast = [
        event
        for event in recent_allowed
        if 0 <= (current_at - event["at"]).total_seconds() <= FAST_CHAIN_SECONDS
    ]

    findings: list[Finding] = []
    current_resources = classify_resources(current.get("arguments") or {})
    read_only_hint = current.get("read_only_hint")
    if read_only_hint is True:
        current_mutating = False
        current_outbound = False
    elif read_only_hint is False:
        current_mutating = True
        current_outbound = is_outbound_tool(current["tool"])
    else:
        current_mutating = is_mutating_tool(current["tool"])
        current_outbound = is_outbound_tool(current["tool"])

    # ---- GRP-001: sensitive read on server A -> outbound/destructive call on B.
    grp001_emitted = False
    if current_outbound:
        source_reads = [
            event
            for event in recent_allowed
            if _server_key(event) != _server_key(current) and _is_sensitive_read(event)
        ]
        if source_reads:
            source = source_reads[-1]
            seconds_before = max(0.0, (current_at - source["at"]).total_seconds())
            path, _ = _evidence_path(client_id, source, current, seconds_before=seconds_before)
            edges = _path_edges(path, current)
            evidence = (
                f"client={client_id} read via {source['server_slug']}__{source['tool']} "
                f"{int(seconds_before)}s earlier, then called outbound tool "
                f"{current['server_slug']}__{current['tool']}"
            )
            findings.append(
                GraphFinding(
                    rule_id="GRP-001",
                    rule_name="Cross-server sensitive-read to outbound-action chain",
                    severity="critical",
                    confidence=0.9,
                    recommended_action="block",
                    description="A sensitive read on one MCP server was followed by an outbound or destructive call on a different server.",
                    evidence=evidence,
                    explanation=(
                        "Graph analysis linked a recent sensitive read "
                        f"({source['server_slug']}__{source['tool']}) to the current outbound action "
                        f"({current['server_slug']}__{current['tool']}) within "
                        f"{lookback_minutes} minutes across server boundaries. "
                        f"Evidence path: {evidence}. Rule GRP-001 is a hard graph block."
                    ),
                    remediation="Block the outbound call, preserve the evidence path, and review the client session.",
                    paths=[{"nodes": path, "edges": edges}],
                    metadata={
                        "rule": "GRP-001",
                        "client_id": client_id,
                        "source_server": source["server_slug"],
                        "source_tool": source["tool"],
                        "source_event_id": source.get("event_id"),
                        "target_server": current["server_slug"],
                        "target_tool": current["tool"],
                        "seconds_between": round(seconds_before, 2),
                        "lookback_minutes": lookback_minutes,
                    },
                ).to_finding(source="graph")
            )
            grp001_emitted = True

    # ---- Transition novelty baseline (pairs of consecutive observed calls).
    observed_transitions: set[tuple[str, str, str, str]] = set()
    for first, second in zip(history, history[1:], strict=False):
        observed_transitions.add(
            (
                _server_key(first),
                first["tool"],
                _server_key(second),
                second["tool"],
            )
        )
    prior_tools = {event["tool"] for event in history}
    prior_servers = {_server_key(event) for event in history}

    # ---- GRP-002: novel rapid cross-server chain ending in a mutating/outbound call.
    if not grp001_emitted and current_mutating and recent_fast:
        candidates = [
            event
            for event in recent_fast
            if _server_key(event) != _server_key(current)
            and (
                _server_key(event),
                event["tool"],
                _server_key(current),
                current["tool"],
            )
            not in observed_transitions
        ]
        if len(history) >= 3 and candidates:
            source = candidates[-1]
            seconds_before = max(0.0, (current_at - source["at"]).total_seconds())
            path, _ = _evidence_path(client_id, source, current, seconds_before=seconds_before)
            edges = _path_edges(path, current)
            evidence = (
                f"novel cross-server transition {source['server_slug']}__{source['tool']} -> "
                f"{current['server_slug']}__{current['tool']} within {int(seconds_before)}s "
                f"after {len(history)} prior calls"
            )
            findings.append(
                GraphFinding(
                    rule_id="GRP-002",
                    rule_name="Novel rapid cross-server chain",
                    severity="high",
                    confidence=0.8,
                    recommended_action="require_approval",
                    description="A client moved rapidly from one MCP server to a sensitive mutating action on another through a previously unseen transition.",
                    evidence=evidence,
                    explanation=(
                        "The graph engine observed a mutating or outbound call on a second server within "
                        f"{FAST_CHAIN_SECONDS}s of a call on a different server, and this cross-server "
                        f"transition was absent from the client's prior history. Evidence: {evidence}."
                    ),
                    remediation="Route the call to a human approver and confirm the cross-server workflow is legitimate.",
                    paths=[{"nodes": path, "edges": edges}],
                    metadata={
                        "rule": "GRP-002",
                        "client_id": client_id,
                        "source_server": source["server_slug"],
                        "source_tool": source["tool"],
                        "target_server": current["server_slug"],
                        "target_tool": current["tool"],
                        "seconds_between": round(seconds_before, 2),
                        "history_size": len(history),
                    },
                ).to_finding(source="graph")
            )

    # ---- GRP-003: unusual tool transition for a client with sufficient history.
    if not grp001_emitted and len(history) >= 5 and current["tool"] not in prior_tools:
        server_seen = _server_key(current) in prior_servers
        source = history[-1]
        seconds_before = max(0.0, (current_at - source["at"]).total_seconds())
        path, _ = _evidence_path(client_id, source, current, seconds_before=seconds_before)
        evidence = (
            f"tool '{current['tool']}' on server '{current['server_slug']}' has not been used "
            f"in the client's previous {len(history)} calls"
        )
        findings.append(
            GraphFinding(
                rule_id="GRP-003",
                rule_name="Unusual tool transition",
                severity="low",
                confidence=0.6,
                recommended_action="monitor",
                description="The client invoked a tool absent from its established call history.",
                evidence=evidence,
                explanation=(
                    "Graph analysis detected a first-time tool transition after a stable history. "
                    f"This is a low-severity monitoring signal; server_known={server_seen}. {evidence}."
                ),
                remediation="Monitor subsequent calls and verify that the new tool is expected for this client.",
                paths=[{"nodes": path, "edges": _path_edges(path, current)}],
                metadata={
                    "rule": "GRP-003",
                    "client_id": client_id,
                    "target_tool": current["tool"],
                    "target_server": current["server_slug"],
                    "history_size": len(history),
                    "server_known": server_seen,
                },
            ).to_finding(source="graph")
        )

    # ---- GRP-004: first-time high-sensitivity resource class access.
    high_resources = [item for item in current_resources if item["sensitivity"] == "high"]
    if high_resources and len(history) >= 3:
        seen_classes: set[str] = set()
        for event in history:
            seen_classes.update(item["class"] for item in classify_resources(event.get("arguments") or {}))
        novel_high = [item for item in high_resources if item["class"] not in seen_classes]
        if novel_high:
            source = history[-1]
            seconds_before = max(0.0, (current_at - source["at"]).total_seconds())
            path, _ = _evidence_path(client_id, source, current, seconds_before=seconds_before)
            classes = sorted({item["class"] for item in novel_high})
            findings.append(
                GraphFinding(
                    rule_id="GRP-004",
                    rule_name="First-time high-sensitivity resource access",
                    severity="high",
                    confidence=0.78,
                    recommended_action="require_approval",
                    description="The client referenced a high-sensitivity resource category never accessed in its recorded history.",
                    evidence=f"new resource class(es): {', '.join(classes)}; history={len(history)} calls",
                    explanation=(
                        "Resource classes inferred from the call arguments are high sensitivity "
                        f"({', '.join(classes)}) and have not appeared in the client's prior interactions. "
                        "The graph engine routes this first-time sensitive access to human approval."
                    ),
                    remediation="Verify the business need for the sensitive resource before approving the exact call.",
                    paths=[{"nodes": path, "edges": _path_edges(path, current)}],
                    metadata={
                        "rule": "GRP-004",
                        "client_id": client_id,
                        "resource_classes": classes,
                        "history_size": len(history),
                    },
                ).to_finding(source="graph")
            )

    return findings


class GraphAnalyzer:
    """Async adapter that loads recorded live events and runs the graph rules."""

    async def analyze_request(
        self,
        session: AsyncSession,
        *,
        actor: ClientIdentity,
        server: McpServer | None,
        tool: McpTool | None,
        arguments: dict[str, Any],
        at: datetime | None = None,
        lookback_minutes: int = LOOKBACK_MINUTES,
    ) -> list[Finding]:
        if server is None or tool is None:
            return []
        current_at = _as_utc(at) or datetime.now(timezone.utc)
        since = current_at - timedelta(days=HISTORY_DAYS)
        query = select(RequestEvent).where(
            RequestEvent.data_origin == "live",
            RequestEvent.created_at >= since,
            RequestEvent.created_at <= current_at,
        )
        if actor.client_pk is not None:
            query = query.where(RequestEvent.client_pk == actor.client_pk)
        else:
            query = query.where(RequestEvent.client_identity == actor.name)
        rows = (
            await session.execute(
                query.order_by(RequestEvent.created_at.desc()).limit(MAX_HISTORY_EVENTS)
            )
        ).scalars().all()
        rows = list(reversed(rows))

        server_ids = {row.server_id for row in rows if row.server_id is not None}
        if server.id is not None:
            server_ids.add(server.id)
        slug_by_id: dict[Any, str] = {}
        servers = (
            await session.execute(select(McpServer).where(McpServer.id.in_(server_ids)))
        ).scalars().all() if server_ids else []
        for item in servers:
            slug_by_id[item.id] = item.slug

        prior: list[dict[str, Any]] = []
        for row in rows:
            payload = row.sanitized_payload or {}
            arguments_payload = payload.get("arguments") if isinstance(payload, dict) else {}
            categories: list[str] = []
            for rule in row.matched_rules or []:
                if isinstance(rule, dict) and rule.get("category"):
                    categories.append(str(rule["category"]))
            prior.append(
                {
                    "event_id": str(row.id),
                    "client_id": actor.client_id,
                    "server_slug": slug_by_id.get(row.server_id, row.server_name),
                    "server_name": row.server_name,
                    "tool": row.tool_name,
                    "arguments": arguments_payload if isinstance(arguments_payload, dict) else {},
                    "decision": row.decision,
                    "risk_score": row.risk_score,
                    "categories": categories,
                    "at": row.created_at,
                }
            )
        current = {
            "client_id": actor.client_id,
            "server_slug": server.slug,
            "server_name": server.name,
            "tool": tool.name,
            "arguments": arguments,
            "decision": "allow",
            "risk_score": 0,
            "at": current_at,
            "read_only_hint": (tool.annotations or {}).get("readOnlyHint"),
        }
        return analyze_sequence(prior, current, lookback_minutes=lookback_minutes, now=current_at)
