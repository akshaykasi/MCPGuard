"""NetworkX threat-intelligence graph built from recorded MCP events.

The graph is a derived, read-only projection of the ``request_events`` table.
Nothing here generates data: empty databases produce an empty graph and UI
empty states. Node and edge types are stable identifiers consumed by the
dashboard and the optional Neo4j synchroniser.
"""

from __future__ import annotations

import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any

import networkx as nx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.graph.analyzer import classify_resources
from app.models import McpServer, RequestEvent

DEFAULT_GRAPH_EVENT_LIMIT = 500

CATEGORY_LABELS = {
    "prompt_injection": "Prompt injection",
    "suspicious_tool_response": "Suspicious tool response",
    "unauthorized_tool_access": "Unauthorized tool access",
    "suspicious_arguments": "Suspicious arguments",
    "excessive_tool_permissions": "Excessive permissions",
    "sensitive_data_exposure": "Sensitive data exposure",
    "tool_metadata_change": "Tool metadata change",
    "untrusted_server_activity": "Untrusted server activity",
    "suspicious_request_frequency": "Suspicious request frequency",
    "abnormal_tool_usage": "Abnormal tool usage",
    "behavioral_anomaly": "Behavioral anomaly",
    "graph_threat": "Graph threat",
}


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _slug(value: str) -> str:
    cleaned = "".join(ch.lower() if ch.isalnum() else "-" for ch in (value or "unknown"))
    return "-".join(part for part in cleaned.split("-") if part) or "unknown"


def _severity_rank(value: str | None) -> int:
    return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(str(value or "low"), 0)


async def build_threat_graph(
    session: AsyncSession,
    *,
    limit: int = DEFAULT_GRAPH_EVENT_LIMIT,
    data_origin: str | None = None,
) -> nx.MultiDiGraph:
    """Build a MultiDiGraph projection of recorded request events."""
    limit = max(1, min(int(limit), 2000))
    query = select(RequestEvent)
    if data_origin:
        query = query.where(RequestEvent.data_origin == data_origin)
    rows = list(
        reversed(
            (
                await session.execute(
                    query.order_by(RequestEvent.created_at.desc()).limit(limit)
                )
            ).scalars().all()
        )
    )

    server_ids = {row.server_id for row in rows if row.server_id is not None}
    servers = (
        (await session.execute(select(McpServer).where(McpServer.id.in_(server_ids)))).scalars().all()
        if server_ids
        else []
    )
    slug_by_id = {server.id: server.slug for server in servers}
    trust_by_slug = {server.slug: server.trust_status for server in servers}

    graph = nx.MultiDiGraph()
    graph.graph["generated_at"] = _iso(datetime.now(timezone.utc))
    graph.graph["event_limit"] = limit
    graph.graph["data_origin_filter"] = data_origin or "all"

    for event in rows:
        payload = event.sanitized_payload or {}
        arguments = payload.get("arguments") if isinstance(payload, dict) else {}
        resources = classify_resources(arguments if isinstance(arguments, dict) else {})
        slug = slug_by_id.get(event.server_id) or _slug(event.server_name)
        client_id = f"client:{event.client_identity or 'unknown'}"
        server_id = f"server:{slug}"
        tool_label = f"{slug}__{event.tool_name or 'unknown'}"
        tool_id = f"tool:{tool_label}"
        created = _iso(event.created_at)

        _merge_node(
            graph,
            client_id,
            node_type="client",
            label=event.client_identity or "unknown",
            role=event.client_role,
            events=1,
            max_risk=int(event.risk_score or 0),
            blocked=1 if event.decision == "block" else 0,
            approval_required=1 if event.decision == "require_approval" else 0,
            allowed=1 if event.decision == "allow" else 0,
            last_seen=created,
        )
        _merge_node(
            graph,
            server_id,
            node_type="server",
            label=event.server_name or slug,
            slug=slug,
            trust_status=trust_by_slug.get(slug, "unrecorded"),
            events=1,
            max_risk=int(event.risk_score or 0),
            last_seen=created,
        )
        _merge_node(
            graph,
            tool_id,
            node_type="tool",
            label=tool_label,
            tool_name=event.tool_name or "unknown",
            server=slug,
            events=1,
            max_risk=int(event.risk_score or 0),
            sensitive=bool(resources),
            resource_classes=sorted({item["class"] for item in resources}),
            last_seen=created,
        )
        graph.nodes[client_id]["last_seen"] = created or graph.nodes[client_id].get("last_seen")
        graph.nodes[server_id]["last_seen"] = created or graph.nodes[server_id].get("last_seen")
        graph.nodes[tool_id]["last_seen"] = created or graph.nodes[tool_id].get("last_seen")

        if not graph.has_edge(client_id, tool_id, key="hosted"):
            graph.add_edge(
                tool_id,
                server_id,
                key="hosted",
                type="HOSTED",
                relation="HOSTED_ON",
                label="hosted",
            )

        graph.add_edge(
            client_id,
            tool_id,
            key=f"invoked:{event.id}",
            type="INVOKED",
            relation="INVOKED",
            label=event.decision,
            event_id=str(event.id),
            timestamp=created,
            decision=event.decision,
            risk_score=int(event.risk_score or 0),
            risk_level=event.risk_level,
            data_origin=event.data_origin,
            status=event.status,
            matched_policy=event.matched_policy,
        )

        categories: dict[str, dict[str, Any]] = {}
        for rule in event.matched_rules or []:
            if not isinstance(rule, dict) or not rule.get("category"):
                continue
            category = str(rule["category"])
            entry = categories.setdefault(
                category,
                {"severity": "low", "rule_ids": set()},
            )
            if _severity_rank(rule.get("severity")) > _severity_rank(entry["severity"]):
                entry["severity"] = str(rule.get("severity"))
            entry["rule_ids"].add(str(rule.get("rule_id") or "unknown"))
        for category, entry in categories.items():
            threat_id = f"threat:{category}"
            _merge_node(
                graph,
                threat_id,
                node_type="threat",
                label=CATEGORY_LABELS.get(category, category),
                category=category,
                severity=entry["severity"],
                events=1,
                max_risk=int(event.risk_score or 0),
                rule_ids=set(),
                last_seen=created,
            )
            node = graph.nodes[threat_id]
            if _severity_rank(entry["severity"]) > _severity_rank(node.get("severity")):
                node["severity"] = entry["severity"]
            node["rule_ids"] = sorted(set(node.get("rule_ids", set())) | entry["rule_ids"])
            edge_key = f"triggered:{category}"
            if graph.has_edge(tool_id, threat_id, key=edge_key):
                edge = graph.get_edge_data(tool_id, threat_id, key=edge_key)
                edge["count"] = int(edge.get("count", 1)) + 1
                edge["max_risk"] = max(int(edge.get("max_risk", 0)), int(event.risk_score or 0))
                edge["last_seen"] = created
            else:
                graph.add_edge(
                    tool_id,
                    threat_id,
                    key=edge_key,
                    type="TRIGGERED",
                    relation="TRIGGERED",
                    label=category,
                    count=1,
                    max_risk=int(event.risk_score or 0),
                    rule_ids=sorted(entry["rule_ids"]),
                    last_seen=created,
                )

    # Convert transient sets to sorted lists for JSON/Neo4j friendliness.
    for _, attrs in graph.nodes(data=True):
        if isinstance(attrs.get("rule_ids"), set):
            attrs["rule_ids"] = sorted(attrs["rule_ids"])
        if isinstance(attrs.get("resource_classes"), set):
            attrs["resource_classes"] = sorted(attrs["resource_classes"])
    return graph


def _merge_node(graph: nx.MultiDiGraph, node_id: str, **attrs: Any) -> None:
    if node_id not in graph:
        graph.add_node(node_id, id=node_id, **attrs)
        return
    node = graph.nodes[node_id]
    for key, value in attrs.items():
        if key in {"node_type", "label", "role", "slug", "trust_status", "tool_name", "server", "category", "severity", "resource_classes", "last_seen"}:
            if key == "severity" and _severity_rank(value) <= _severity_rank(node.get("severity")):
                continue
            if value not in (None, ""):
                node[key] = value
        elif key in {"events", "blocked", "approval_required", "allowed"}:
            node[key] = int(node.get(key, 0)) + int(value)
        elif key == "max_risk":
            node[key] = max(int(node.get(key, 0)), int(value))
        elif key == "rule_ids":
            existing = node.get("rule_ids", [])
            if isinstance(existing, set):
                existing.update(value if isinstance(value, set) else [value])
            else:
                node[key] = sorted(set(existing) | set(value if isinstance(value, set) else [value]))
        elif key == "sensitive":
            node[key] = bool(node.get(key)) or bool(value)
        elif value is not None:
            node[key] = value


def _node_sort_key(node: dict[str, Any]) -> tuple[int, str]:
    order = {"client": 0, "server": 1, "tool": 2, "threat": 3}
    return order.get(str(node.get("type")), 9), str(node.get("label") or node.get("id"))


def graph_to_json(graph: nx.MultiDiGraph) -> dict[str, Any]:
    nodes: list[dict[str, Any]] = []
    for node_id, attrs in graph.nodes(data=True):
        node = {"id": node_id, **{k: v for k, v in attrs.items() if k != "id"}}
        node.pop("type", None)
        node["type"] = str(attrs.get("node_type") or "unknown")
        node.pop("node_type", None)
        nodes.append(node)
    nodes.sort(key=_node_sort_key)

    edges: list[dict[str, Any]] = []
    for source, target, key, attrs in graph.edges(keys=True, data=True):
        edges.append(
            {
                "id": f"{source}->{target}:{key}",
                "source": source,
                "target": target,
                "key": str(key),
                **{k: v for k, v in attrs.items() if k not in {"event_id"}},
                "event_id": attrs.get("event_id"),
            }
        )
    edges.sort(key=lambda item: (item["type"], item["source"], item["target"], item["id"]))

    node_counts = Counter(node["type"] for node in nodes)
    edge_counts = Counter(edge["type"] for edge in edges)
    type_order = {"client": 0, "server": 1, "tool": 2, "threat": 3}
    riskiest = sorted(
        nodes,
        key=lambda node: (
            -int(node.get("max_risk") or 0),
            -int(node.get("events") or 0),
            type_order.get(node["type"], 9),
            node["id"],
        ),
    )[:8]

    suspicious_paths: list[dict[str, Any]] = []
    for edge in sorted(
        (item for item in edges if item["type"] == "INVOKED"),
        key=lambda item: (-int(item.get("risk_score") or 0), item["id"]),
    ):
        if int(edge.get("risk_score") or 0) < 60 and edge.get("decision") == "allow":
            continue
        target_node = graph.nodes.get(edge["target"], {})
        threat_edges = [
            item
            for item in edges
            if item["source"] == edge["target"] and item["type"] == "TRIGGERED"
        ]
        threat_id = threat_edges[0]["target"] if threat_edges else None
        step_nodes = [
            {"id": edge["source"], "type": "client", "label": graph.nodes.get(edge["source"], {}).get("label", edge["source"])},
            {"id": edge["target"], "type": "tool", "label": target_node.get("label", edge["target"])},
        ]
        if threat_id:
            step_nodes.append(
                {"id": threat_id, "type": "threat", "label": graph.nodes.get(threat_id, {}).get("label", threat_id)}
            )
        suspicious_paths.append(
            {
                "event_id": edge.get("event_id"),
                "risk_score": edge.get("risk_score"),
                "decision": edge.get("decision"),
                "timestamp": edge.get("timestamp"),
                "data_origin": edge.get("data_origin"),
                "nodes": step_nodes,
            }
        )
        if len(suspicious_paths) >= 6:
            break

    return {
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "nodes": len(nodes),
            "edges": len(edges),
            "node_types": dict(node_counts),
            "edge_types": dict(edge_counts),
            "events_projected": int(edge_counts.get("INVOKED", 0)),
            "flagged_events": sum(
                1
                for edge in edges
                if edge["type"] == "INVOKED"
                and (edge.get("decision") != "allow" or int(edge.get("risk_score") or 0) >= 60)
            ),
        },
        "riskiest_nodes": riskiest,
        "suspicious_paths": suspicious_paths,
        "generated_at": graph.graph.get("generated_at"),
        "backend": "networkx",
        "data_origin_filter": graph.graph.get("data_origin_filter", "all"),
    }


def node_detail(graph: nx.MultiDiGraph, node_id: str) -> dict[str, Any] | None:
    if node_id not in graph:
        return None
    attrs = dict(graph.nodes[node_id])
    attrs["id"] = node_id
    attrs["type"] = attrs.pop("node_type", "unknown")
    outgoing = [
        {
            "source": source,
            "target": target,
            "id": f"{source}->{target}:{key}",
            **data,
        }
        for source, target, key, data in graph.out_edges(node_id, keys=True, data=True)
    ]
    incoming = [
        {
            "source": source,
            "target": target,
            "id": f"{source}->{target}:{key}",
            **data,
        }
        for source, target, key, data in graph.in_edges(node_id, keys=True, data=True)
    ]
    neighbors: set[str] = set()
    for edge in outgoing:
        neighbors.add(str(edge["target"]))
    for edge in incoming:
        neighbors.add(str(edge["source"]))
    neighbor_nodes = [
        {
            "id": neighbor,
            "type": graph.nodes[neighbor].get("node_type", "unknown"),
            "label": graph.nodes[neighbor].get("label", neighbor),
        }
        for neighbor in sorted(neighbors)
        if neighbor in graph
    ]
    return {
        "node": attrs,
        "incoming": incoming[:100],
        "outgoing": outgoing[:100],
        "neighbors": neighbor_nodes,
    }


def parse_node_id(node_id: str) -> uuid.UUID | None:
    """Extract a UUID from an edge/event identifier when present."""
    try:
        return uuid.UUID(node_id)
    except (ValueError, AttributeError, TypeError):
        return None
