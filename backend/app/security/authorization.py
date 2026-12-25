"""Registry, tool ACL and integrity authorization checks.

These checks are deterministic and enforce default-deny semantics. They are
independent of heuristic risk scores: a failed authorization cannot be rescued by
a low numerical score.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.detectors.system import from_rule
from app.models import DetectionRule, McpServer, McpTool
from app.security.models import ClientIdentity, Finding
from app.security.types import is_read_only_tool

ROLE_NAMES = {"administrator", "security_analyst", "developer", "viewer"}


@dataclass(slots=True)
class AccessResult:
    allowed: bool
    findings: list[Finding] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    authorization_failure: bool = False


def _rule_map(rules: list[DetectionRule]) -> dict[str, DetectionRule]:
    return {rule.rule_id: rule for rule in rules}


def evaluate_tool_access(
    *,
    client: ClientIdentity,
    server: McpServer | None,
    tool: McpTool | None,
    rules: list[DetectionRule],
    current_fingerprint: str | None = None,
    max_argument_bytes: int = 64_000,
    argument_size: int = 0,
) -> AccessResult:
    lookup = _rule_map(rules)
    findings: list[Finding] = []
    reasons: list[str] = []
    failure = False

    if server is None:
        findings.append(
            from_rule(
                lookup.get("DET-100"),
                rule_id="DET-100",
                evidence="server_not_registered",
                explanation="The requested tool could not be mapped to a registered MCP server.",
                source="request",
            )
        )
        return AccessResult(False, findings, ["The MCP server is not registered."], True)

    if not server.enabled or server.trust_status != "trusted":
        findings.append(
            from_rule(
                lookup.get("DET-600"),
                rule_id="DET-600",
                evidence=f"server={server.slug}; enabled={server.enabled}; trust={server.trust_status}",
                explanation="The upstream server is disabled or has not been explicitly marked trusted.",
                source="request",
            )
        )
        reasons.append("The MCP server is disabled or untrusted.")
        failure = True

    if tool is None:
        findings.append(
            from_rule(
                lookup.get("DET-100"),
                rule_id="DET-100",
                evidence="tool_not_registered",
                explanation="The requested tool is absent from the approved tool registry.",
                source="request",
            )
        )
        return AccessResult(False, findings, reasons + ["The tool is not registered."], True)

    if not tool.enabled or not tool.is_approved:
        findings.append(
            from_rule(
                lookup.get("DET-100"),
                rule_id="DET-100",
                evidence=f"tool={tool.qualified_name}; enabled={tool.enabled}; approved={tool.is_approved}",
                explanation="The tool is disabled or has not been approved by an administrator.",
                source="request",
            )
        )
        reasons.append("The tool is disabled or lacks baseline approval.")
        failure = True

    if current_fingerprint and tool.metadata_fingerprint and current_fingerprint != tool.metadata_fingerprint:
        findings.append(
            from_rule(
                lookup.get("DET-300"),
                rule_id="DET-300",
                evidence=f"expected={tool.metadata_fingerprint[:16]}…; observed={current_fingerprint[:16]}…",
                explanation="The tool metadata observed at execution time differs from the approved registry fingerprint.",
                source="request",
            )
        )
        reasons.append("Tool metadata no longer matches its approved baseline.")
        failure = True

    if not tool.allowed_roles:
        findings.append(
            from_rule(
                lookup.get("DET-101"),
                rule_id="DET-101",
                evidence=f"role={client.role}; allowed_roles=[]",
                explanation="The tool has no allowed roles. MCPGuard denies access by default.",
                source="request",
            )
        )
        reasons.append("No role is permitted to call this tool.")
        failure = True
    elif client.role not in tool.allowed_roles:
        findings.append(
            from_rule(
                lookup.get("DET-101"),
                rule_id="DET-101",
                evidence=f"role={client.role}; allowed_roles={','.join(tool.allowed_roles)}",
                explanation="The authenticated client's role is not included in the tool's allowlist.",
                source="request",
            )
        )
        reasons.append("The client role is not permitted to call this tool.")
        failure = True

    if tool.allowed_clients:
        client_keys = {client.client_id, client.name}
        if not client_keys.intersection(set(tool.allowed_clients)):
            findings.append(
                from_rule(
                    lookup.get("DET-102"),
                    rule_id="DET-102",
                    evidence=f"client={client.name}; allowed_clients={','.join(tool.allowed_clients)}",
                    explanation="This client identity is not explicitly permitted for the tool.",
                    source="request",
                )
            )
            reasons.append("The client identity is not permitted to call this tool.")
            failure = True

    if argument_size > max_argument_bytes:
        findings.append(
            from_rule(
                lookup.get("DET-204"),
                rule_id="DET-204",
                evidence=f"{argument_size} bytes > {max_argument_bytes} byte limit",
                explanation="Arguments exceed the configured inspection and processing bound.",
                source="request",
            )
        )
        reasons.append("Tool arguments exceed the configured size limit.")
        failure = True

    if client.role == "viewer" and not is_read_only_tool(tool) and "viewer" in tool.allowed_roles:
        findings.append(
            from_rule(
                lookup.get("DET-400"),
                rule_id="DET-400",
                evidence=f"role=viewer; tool={tool.name}; readOnlyHint=false",
                explanation="A read-only role is permitted to invoke a tool annotated as mutating.",
                source="request",
            )
        )
        reasons.append("Tool permissions exceed least-privilege expectations for the viewer role.")
        # This is a posture finding, not a hard authorization failure unless a policy
        # explicitly denies it. The seeded viewer read-only policy supplies the block.

    return AccessResult(not failure, findings, reasons, failure)
