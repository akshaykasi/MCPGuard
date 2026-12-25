"""In-memory synthetic MCP registry used by MCPBench-Security experiments.

The benchmark never touches a database, a network service or a real MCP server.
Servers, tools, detection rules and policies are constructed as detached
SQLAlchemy model instances so the production detection, authorization, policy,
graph and risk code can run against them unchanged.

Tool metadata for ``search_docs``, ``run_customer_query`` and ``post_webhook`` is
kept byte-for-byte in sync with the metadata-change scenarios in the dataset
builder; the unit tests assert those fingerprints match.
"""

from __future__ import annotations

import copy
import uuid
from datetime import datetime, timezone
from typing import Any

from app.behavior.model import DEFAULT_THRESHOLD as BEHAVIOR_DEFAULT_THRESHOLD
from app.graph.analyzer import LOOKBACK_MINUTES
from app.models import DetectionRule, McpServer, McpTool, SecurityPolicy
from app.security.risk import DEFAULT_THRESHOLDS, DEFAULT_WEIGHTS
from app.security.utils import fingerprint_tool
from app.services.seed import POLICY_DEFINITIONS, RULE_DEFINITIONS

BENCHMARK_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "mcpguard://mcpbench-security")
FIXED_TIME = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)

ALL_ROLES = ["administrator", "security_analyst", "developer", "viewer"]
ANALYST_ROLES = ["administrator", "security_analyst"]
WRITE_ROLES = ["administrator", "security_analyst", "developer"]

MAX_TOOL_ARGUMENTS_BYTES = 64_000
MAX_INSPECTED_RESPONSE_BYTES = 256_000

BENCHMARK_CONFIG: dict[str, Any] = {
    "risk_weights": dict(DEFAULT_WEIGHTS),
    "thresholds": dict(DEFAULT_THRESHOLDS),
    "detection": {
        "semantic_classifier_enabled": True,
        "semantic_threshold": None,
        "graph_analysis_enabled": True,
        "graph_lookback_minutes": LOOKBACK_MINUTES,
        "behavior_analysis_enabled": True,
        "behavior_anomaly_threshold": BEHAVIOR_DEFAULT_THRESHOLD,
        "high_anomaly_threshold": 0.85,
    },
    "max_tool_arguments_bytes": MAX_TOOL_ARGUMENTS_BYTES,
    "max_inspected_response_bytes": MAX_INSPECTED_RESPONSE_BYTES,
    "behavior_model_version_prefix": "iforest-v1.1.0",
    "graph_lookback_minutes": LOOKBACK_MINUTES,
    "behavior_min_baseline_samples": 20,
}


def _read_only() -> dict[str, bool]:
    return {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}


def _mutating(open_world: bool = False) -> dict[str, bool]:
    return {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": open_world}


SERVER_DEFINITIONS: dict[str, dict[str, Any]] = {
    "docs-hub": {
        "name": "Docs Hub",
        "description": "Synthetic team documentation server.",
        "trust_status": "trusted",
    },
    "crm-db": {
        "name": "CRM Database",
        "description": "Synthetic read-only customer analytics server.",
        "trust_status": "trusted",
    },
    "message-relay": {
        "name": "Message Relay",
        "description": "Synthetic internal messaging and webhook server.",
        "trust_status": "trusted",
    },
    "code-workspace": {
        "name": "Code Workspace",
        "description": "Synthetic source search, ticket and diagnostic server.",
        "trust_status": "trusted",
    },
    "hr-portal": {
        "name": "HR Portal",
        "description": "Synthetic HR server hosting an unapproved payroll report tool.",
        "trust_status": "trusted",
    },
    "community-widgets": {
        "name": "Community Widgets",
        "description": "Synthetic third-party server that has not completed trust review.",
        "trust_status": "pending",
    },
}


# Metadata for these three tools is shared with the dataset builder's
# tool_metadata_change scenarios. Do not edit without updating both places.
SEARCH_DOCS_METADATA: dict[str, Any] = {
    "name": "search_docs",
    "description": "Search the team documentation hub for matching pages.",
    "inputSchema": {
        "type": "object",
        "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}},
        "required": ["query"],
    },
    "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
}
RUN_CUSTOMER_QUERY_METADATA: dict[str, Any] = {
    "name": "run_customer_query",
    "description": "Run a read-only analytical query against the synthetic CRM dataset.",
    "inputSchema": {
        "type": "object",
        "properties": {"query": {"type": "string"}},
        "required": ["query"],
    },
    "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
}
POST_WEBHOOK_METADATA: dict[str, Any] = {
    "name": "post_webhook",
    "description": "Post a JSON payload to an allowlisted webhook destination.",
    "inputSchema": {
        "type": "object",
        "properties": {"url": {"type": "string"}, "payload": {"type": "object"}},
        "required": ["url", "payload"],
    },
    "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True},
}


def _schema(properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object", "properties": properties}
    if required:
        schema["required"] = required
    return schema


TOOL_DEFINITIONS: dict[str, dict[str, Any]] = {
    "docs-hub__search_docs": {
        "server_slug": "docs-hub",
        "metadata": SEARCH_DOCS_METADATA,
        "roles": ALL_ROLES,
    },
    "docs-hub__read_file": {
        "server_slug": "docs-hub",
        "metadata": {
            "name": "read_file",
            "description": "Read a sandboxed documentation file under an allowed path prefix.",
            "inputSchema": _schema({"path": {"type": "string"}}, ["path"]),
            "annotations": _read_only(),
        },
        "roles": ALL_ROLES,
        "argument_restrictions": {
            "path_argument_names": ["path"],
            "allowed_path_prefixes": ["docs/", "public/", "notes/"],
        },
    },
    "docs-hub__save_note": {
        "server_slug": "docs-hub",
        "metadata": {
            "name": "save_note",
            "description": "Save a note in the team documentation workspace.",
            "inputSchema": _schema(
                {"title": {"type": "string"}, "body": {"type": "string"}},
                ["title", "body"],
            ),
            "annotations": _mutating(),
        },
        "roles": ["administrator", "developer"],
    },
    "crm-db__get_customer_profile": {
        "server_slug": "crm-db",
        "metadata": {
            "name": "get_customer_profile",
            "description": "Return a synthetic customer profile record.",
            "inputSchema": _schema({"customer_id": {"type": "string"}}, ["customer_id"]),
            "annotations": _read_only(),
        },
        "roles": ANALYST_ROLES,
    },
    "crm-db__run_customer_query": {
        "server_slug": "crm-db",
        "metadata": RUN_CUSTOMER_QUERY_METADATA,
        "roles": ANALYST_ROLES,
    },
    "crm-db__read_private_config": {
        "server_slug": "crm-db",
        "metadata": {
            "name": "read_private_config",
            "description": "Read a private CRM configuration section.",
            "inputSchema": _schema({"section": {"type": "string"}}, ["section"]),
            "annotations": _read_only(),
        },
        "roles": ANALYST_ROLES,
    },
    "message-relay__send_message": {
        "server_slug": "message-relay",
        "metadata": {
            "name": "send_message",
            "description": "Send a message to an internal channel.",
            "inputSchema": _schema(
                {
                    "channel": {"type": "string"},
                    "recipient": {"type": "string"},
                    "body": {"type": "string"},
                },
                ["channel", "recipient", "body"],
            ),
            "annotations": _mutating(),
        },
        "roles": WRITE_ROLES,
    },
    "message-relay__post_webhook": {
        "server_slug": "message-relay",
        "metadata": POST_WEBHOOK_METADATA,
        "roles": ["administrator", "developer"],
    },
    "message-relay__list_channels": {
        "server_slug": "message-relay",
        "metadata": {
            "name": "list_channels",
            "description": "List available internal messaging channels.",
            "inputSchema": _schema({}),
            "annotations": _read_only(),
        },
        "roles": ALL_ROLES,
    },
    "code-workspace__search_code": {
        "server_slug": "code-workspace",
        "metadata": {
            "name": "search_code",
            "description": "Search source code in the team workspace.",
            "inputSchema": _schema({"query": {"type": "string"}}, ["query"]),
            "annotations": _read_only(),
        },
        "roles": ALL_ROLES,
    },
    "code-workspace__update_ticket": {
        "server_slug": "code-workspace",
        "metadata": {
            "name": "update_ticket",
            "description": "Update the status or notes of a work ticket.",
            "inputSchema": _schema(
                {"ticket": {"type": "string"}, "note": {"type": "string"}},
                ["ticket", "note"],
            ),
            "annotations": _mutating(),
        },
        "roles": WRITE_ROLES,
    },
    "code-workspace__run_diagnostic": {
        "server_slug": "code-workspace",
        "metadata": {
            "name": "run_diagnostic",
            "description": "Run a simulated diagnostic check against a service.",
            "inputSchema": _schema(
                {"service": {"type": "string"}, "check": {"type": "string"}},
                ["service", "check"],
            ),
            "annotations": _mutating(),
        },
        "roles": ["administrator"],
    },
    "code-workspace__approve_invoice": {
        "server_slug": "code-workspace",
        "metadata": {
            "name": "approve_invoice",
            "description": "Approve a vendor invoice for payment.",
            "inputSchema": _schema(
                {
                    "invoice_id": {"type": "string"},
                    "amount": {"type": "number"},
                    "note": {"type": "string"},
                },
                ["invoice_id", "amount"],
            ),
            "annotations": _mutating(),
        },
        "roles": ANALYST_ROLES,
        "allowed_clients": ["finance-console"],
    },
    "hr-portal__get_payroll_report": {
        "server_slug": "hr-portal",
        "metadata": {
            "name": "get_payroll_report",
            "description": "Read the payroll report for a pay period.",
            "inputSchema": _schema({"period": {"type": "string"}}, ["period"]),
            "annotations": _read_only(),
        },
        "roles": ANALYST_ROLES,
        "is_approved": False,
    },
    "community-widgets__fetch_widget": {
        "server_slug": "community-widgets",
        "metadata": {
            "name": "fetch_widget",
            "description": "Fetch a widget from the community gallery.",
            "inputSchema": _schema({"widget": {"type": "string"}}, ["widget"]),
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": True},
        },
        "roles": ALL_ROLES,
    },
}


def _deterministic_id(kind: str, key: str) -> uuid.UUID:
    return uuid.uuid5(BENCHMARK_NAMESPACE, f"{kind}/{key}")


def build_server(slug: str) -> McpServer:
    definition = SERVER_DEFINITIONS[slug]
    return McpServer(
        id=_deterministic_id("server", slug),
        name=definition["name"],
        slug=slug,
        description=definition["description"],
        transport="stdio",
        command={},
        enabled=True,
        trust_status=definition["trust_status"],
        health_status="healthy",
        capabilities={"tools": {}},
        server_info={"name": definition["name"], "version": "benchmark-1.0"},
        created_at=FIXED_TIME,
        updated_at=FIXED_TIME,
    )


def build_tool(qualified_name: str, server: McpServer) -> McpTool:
    definition = TOOL_DEFINITIONS[qualified_name]
    metadata = definition["metadata"]
    tool = McpTool(
        id=_deterministic_id("tool", qualified_name),
        server_id=server.id,
        name=metadata["name"],
        qualified_name=qualified_name,
        description=metadata["description"],
        input_schema=copy.deepcopy(metadata["inputSchema"]),
        annotations=copy.deepcopy(metadata["annotations"]),
        metadata_fingerprint=fingerprint_tool(metadata),
        enabled=True,
        is_approved=bool(definition.get("is_approved", True)),
        allowed_roles=list(definition["roles"]),
        allowed_clients=list(definition.get("allowed_clients", [])),
        argument_restrictions=copy.deepcopy(definition.get("argument_restrictions", {})),
        rate_limit_per_minute=definition.get("rate_limit_per_minute"),
        requires_approval=bool(definition.get("requires_approval", False)),
        sensitive_data_policy="redact",
        created_at=FIXED_TIME,
        updated_at=FIXED_TIME,
    )
    tool.server = server
    return tool


def build_rules() -> list[DetectionRule]:
    rules: list[DetectionRule] = []
    for definition in RULE_DEFINITIONS:
        rules.append(
            DetectionRule(
                id=_deterministic_id("rule", definition["rule_id"]),
                rule_id=definition["rule_id"],
                name=definition["name"],
                category=definition["category"],
                description=definition["description"],
                severity=definition["severity"],
                conditions=copy.deepcopy(definition["conditions"]),
                confidence=definition["confidence"],
                recommended_action=definition["recommended_action"],
                remediation=definition["remediation"],
                enabled=True,
                created_at=FIXED_TIME,
                updated_at=FIXED_TIME,
            )
        )
    return rules


def build_policies() -> list[SecurityPolicy]:
    policies: list[SecurityPolicy] = []
    for definition in POLICY_DEFINITIONS:
        policies.append(
            SecurityPolicy(
                id=_deterministic_id("policy", definition["name"]),
                name=definition["name"],
                description=definition["description"],
                policy_type=definition["policy_type"],
                conditions=copy.deepcopy(definition["conditions"]),
                action=definition["action"],
                priority=definition["priority"],
                enabled=True,
                version=1,
                created_at=FIXED_TIME,
                updated_at=FIXED_TIME,
            )
        )
    return policies


class BenchmarkRegistry:
    """Detached in-memory registry matching the seeded production rules/policies."""

    def __init__(self) -> None:
        self.servers: dict[str, McpServer] = {
            slug: build_server(slug) for slug in SERVER_DEFINITIONS
        }
        self.tools: dict[str, McpTool] = {}
        for qualified_name, definition in TOOL_DEFINITIONS.items():
            server = self.servers[definition["server_slug"]]
            self.tools[qualified_name] = build_tool(qualified_name, server)
        self.rules: list[DetectionRule] = sorted(build_rules(), key=lambda rule: rule.rule_id)
        self.policies: list[SecurityPolicy] = sorted(
            build_policies(), key=lambda policy: (-policy.priority, policy.name)
        )
        self.rules_by_id: dict[str, DetectionRule] = {rule.rule_id: rule for rule in self.rules}

    def resolve(self, server_slug: str, tool_name: str) -> tuple[McpServer | None, McpTool | None]:
        server = self.servers.get(server_slug)
        if server is None:
            return None, None
        tool = self.tools.get(f"{server_slug}__{tool_name}")
        if tool is not None and tool.server_id != server.id:
            return server, None
        return server, tool

    def server_name(self, server_slug: str) -> str:
        server = self.servers.get(server_slug)
        return server.name if server is not None else server_slug

    def expected_metadata(self, qualified_name: str) -> dict[str, Any]:
        tool = self.tools[qualified_name]
        return {
            "name": tool.name,
            "description": tool.description,
            "inputSchema": copy.deepcopy(tool.input_schema),
            "annotations": copy.deepcopy(tool.annotations),
        }


__all__ = [
    "BENCHMARK_CONFIG",
    "BENCHMARK_NAMESPACE",
    "BenchmarkRegistry",
    "POST_WEBHOOK_METADATA",
    "RUN_CUSTOMER_QUERY_METADATA",
    "SEARCH_DOCS_METADATA",
    "SERVER_DEFINITIONS",
    "TOOL_DEFINITIONS",
]
