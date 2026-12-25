"""Optional Neo4j synchronisation for the threat-intelligence graph.

NetworkX is always the source of truth. When ``NEO4J_URI`` is configured,
operators can explicitly push the current graph projection to Neo4j for
interactive exploration. Synchronisation is never started implicitly and no
claim is made that it has been integration-tested against a live Neo4j server
when none is available in the deployment environment.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from app.config import Settings
from app.config import settings as app_settings

ALLOWED_RELATIONSHIP_TYPES = {"INVOKED", "HOSTED", "TRIGGERED"}
ALLOWED_NODE_LABELS = {"client": "Client", "server": "Server", "tool": "Tool", "threat": "Threat"}


class Neo4jSyncError(RuntimeError):
    """Raised for configuration, connectivity or query errors during sync."""


def _safe_uri(uri: str) -> str:
    try:
        parsed = urlparse(uri)
        host = parsed.hostname or ""
        port = f":{parsed.port}" if parsed.port else ""
        return f"{parsed.scheme}://{host}{port}" if parsed.scheme else ""
    except ValueError:
        return ""


def neo4j_status(settings: Settings | None = None) -> dict[str, Any]:
    settings = settings or app_settings
    configured = settings.neo4j_configured
    driver_available = False
    try:
        import neo4j  # noqa: F401

        driver_available = True
    except Exception:  # pragma: no cover - dependency is pinned in requirements
        driver_available = False
    return {
        "configured": configured,
        "uri": _safe_uri(settings.neo4j_uri) if configured else "",
        "database": settings.neo4j_database if configured else "",
        "driver_available": driver_available,
        "ready": bool(configured and driver_available and settings.neo4j_password),
        "detail": (
            "NEO4J_URI is not configured; NetworkX remains the active graph backend."
            if not configured
            else (
                "NEO4J_PASSWORD is empty."
                if not settings.neo4j_password
                else "Neo4j is configured. Run an explicit sync to write the current graph projection."
            )
        ),
        "checked_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


def _neo4j_value(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (list, tuple)):
        if all(item is None or isinstance(item, (str, int, float, bool)) for item in value):
            return list(value)
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def _clean_props(data: dict[str, Any], excluded: set[str]) -> dict[str, Any]:
    return {
        key: _neo4j_value(value)
        for key, value in data.items()
        if key not in excluded and value is not None
    }


def _node_label(node_type: str) -> str:
    label = ALLOWED_NODE_LABELS.get(node_type, "Node")
    return re.sub(r"[^A-Za-z]", "", label) or "Node"


def _prepare_rows(graph_json: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    nodes: list[dict[str, Any]] = []
    for node in graph_json.get("nodes", []):
        label = _node_label(str(node.get("type") or "unknown"))
        nodes.append(
            {
                "label": label,
                "id": str(node["id"]),
                "props": _clean_props(node, {"id", "type"}),
            }
        )
    edges_by_type: dict[str, list[dict[str, Any]]] = {}
    for edge in graph_json.get("edges", []):
        relation = str(edge.get("type") or "INVOKED").upper()
        if relation not in ALLOWED_RELATIONSHIP_TYPES:
            continue
        edges_by_type.setdefault(relation, []).append(
            {
                "source": str(edge["source"]),
                "target": str(edge["target"]),
                "key": str(edge.get("key") or edge.get("id") or ""),
                "props": _clean_props(edge, {"id", "source", "target", "key", "type"}),
            }
        )
    return nodes, edges_by_type


def sync_graph_to_neo4j(
    graph_json: dict[str, Any],
    *,
    settings: Settings | None = None,
    driver: Any | None = None,
) -> dict[str, Any]:
    """Push a graph projection into Neo4j and return write statistics.

    ``driver`` may be injected by tests; otherwise the official ``neo4j`` Python
    driver is created from environment-managed settings.
    """
    settings = settings or app_settings
    if not settings.neo4j_configured:
        raise Neo4jSyncError(
            "NEO4J_URI is not configured. Set NEO4J_URI, NEO4J_USER and NEO4J_PASSWORD to enable sync."
        )
    if driver is None and not settings.neo4j_password:
        raise Neo4jSyncError("NEO4J_PASSWORD is required before syncing to Neo4j.")

    nodes, edges_by_type = _prepare_rows(graph_json)
    create_driver = driver is None
    try:
        if driver is None:
            from neo4j import GraphDatabase

            driver = GraphDatabase.driver(settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password))
        driver.verify_connectivity()

        def _write(tx: Any) -> dict[str, int]:
            for label in sorted(set(ALLOWED_NODE_LABELS.values())):
                batch = [row for row in nodes if row["label"] == label]
                if batch:
                    tx.run(
                        f"UNWIND $rows AS row MERGE (n:MCPGuard:{label} {{id: row.id}}) SET n += row.props",
                        rows=batch,
                    )
            edge_count = 0
            for relation, batch in edges_by_type.items():
                tx.run(
                    f"UNWIND $rows AS row MATCH (a:MCPGuard {{id: row.source}}), (b:MCPGuard {{id: row.target}}) "
                    f"MERGE (a)-[r:{relation} {{key: row.key}}]->(b) SET r += row.props",
                    rows=batch,
                )
                edge_count += len(batch)
            return {"nodes": len(nodes), "edges": edge_count}

        with driver.session(database=settings.neo4j_database) as session:
            stats = session.execute_write(_write)
        return {
            "synced": True,
            "backend": "neo4j",
            "nodes_written": int(stats.get("nodes", len(nodes))),
            "edges_written": int(stats.get("edges", sum(len(v) for v in edges_by_type.values()))),
            "uri": _safe_uri(settings.neo4j_uri),
            "database": settings.neo4j_database,
            "synced_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
    except Neo4jSyncError:
        raise
    except Exception as exc:
        message = str(exc)
        # Never surface credentials or full connection URIs in errors.
        message = re.sub(r"://[^\s/@]+@", "://***@", message)
        raise Neo4jSyncError(f"Neo4j sync failed: {type(exc).__name__}: {message[:240]}") from exc
    finally:
        if create_driver and driver is not None:
            try:
                driver.close()
            except Exception:
                pass
