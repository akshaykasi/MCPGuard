"""Configurable security policy engine with deny-overrides semantics.

The frontend never decides authorization. Every request that reaches an upstream
MCP server has passed through this engine (or has been denied before forwarding).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from app.models import McpServer, McpTool, SecurityPolicy
from app.security.models import ClientIdentity, PolicyMatch, PolicyOutcome
from app.security.sanitizer import mask_sensitive_text
from app.security.types import is_destructive_tool, is_read_only_tool
from app.security.utils import flatten_text, truncate
from app.services.rate_limiter import SlidingWindowCounter


@dataclass(slots=True)
class PolicyEvaluationContext:
    client: ClientIdentity
    server: McpServer
    tool: McpTool
    arguments: dict[str, Any]
    client_key: str
    tool_key: str
    preapproved_approval_id: Any | None = None


def _names_match(candidate: str, configured: list[Any]) -> bool:
    return candidate in {str(item) for item in configured}


def _tool_in_scope(tool: McpTool, server: McpServer, conditions: dict[str, Any]) -> bool:
    configured_tools = {str(item) for item in conditions.get("tools", [])}
    qualified = {str(item) for item in conditions.get("qualified_tools", [])}
    configured_servers = {str(item) for item in conditions.get("server_slugs", [])}
    configured_server_ids = {str(item) for item in conditions.get("server_ids", [])}
    if configured_tools and tool.name not in configured_tools:
        return False
    if qualified and tool.qualified_name not in qualified:
        return False
    if configured_servers and server.slug not in configured_servers:
        return False
    if configured_server_ids and str(server.id) not in configured_server_ids:
        return False
    return True


class PolicyEngine:
    def __init__(self, counter: SlidingWindowCounter):
        self.counter = counter

    async def evaluate(
        self,
        policies: list[SecurityPolicy],
        context: PolicyEvaluationContext,
    ) -> PolicyOutcome:
        actor = context.client
        server = context.server
        tool = context.tool
        arguments = context.arguments or {}
        args_text = flatten_text(arguments, max_chars=128_000)

        matches: list[PolicyMatch] = []
        reasons: list[str] = []
        hard_block = False
        needs_approval = False
        approval_reason: str | None = None
        rate_limited = False
        argument_restriction_failure = self._check_tool_argument_restrictions(tool, arguments)
        if argument_restriction_failure:
            hard_block = True
            reasons.append(argument_restriction_failure)
            matches.append(
                PolicyMatch(
                    policy_id=None,
                    policy_name=f"Tool permission: {tool.name} argument constraints",
                    action="block",
                    priority=100,
                    reason=argument_restriction_failure,
                    policy_type="tool_permission",
                )
            )

        for policy in sorted(policies, key=lambda item: (-item.priority, item.name)):
            if not policy.enabled:
                continue
            conditions = policy.conditions or {}
            trigger_reason: str | None = None

            if policy.policy_type == "tool_denylist":
                if _tool_in_scope(tool, server, conditions) and tool.name in {
                    str(item) for item in conditions.get("tools", [])
                }:
                    trigger_reason = f"Tool '{tool.name}' is explicitly denied by policy."
            elif policy.policy_type == "tool_allowlist":
                scoped_server = conditions.get("server_slugs")
                if scoped_server and server.slug not in {str(item) for item in scoped_server}:
                    continue
                allowed_tools = {str(item) for item in conditions.get("allowed_tools", [])}
                if allowed_tools and tool.name not in allowed_tools:
                    trigger_reason = f"Tool '{tool.name}' is outside the policy allowlist."
            elif policy.policy_type == "server_restriction":
                denylisted = {str(item) for item in conditions.get("denied_servers", [])}
                if server.slug in denylisted:
                    trigger_reason = f"MCP server '{server.slug}' is denied by policy."
            elif policy.policy_type == "role_permission":
                trigger_reason = self._role_permission_trigger(policy, context)
            elif policy.policy_type == "argument_restriction":
                trigger_reason = self._argument_policy_trigger(policy, args_text)
            elif policy.policy_type == "sensitive_operation":
                if _tool_in_scope(tool, server, conditions):
                    trigger_reason = f"Tool '{tool.name}' is a sensitive operation and requires explicit approval."
                    needs_approval = True
                    approval_reason = approval_reason or trigger_reason
            elif policy.policy_type == "rate_limit":
                limit = int(conditions.get("limit", 30))
                window = int(conditions.get("window_seconds", 60))
                if conditions.get("scope") == "tool":
                    count = await self.counter.count(context.tool_key, window)
                else:
                    count = await self.counter.count(context.client_key, window)
                if count > limit:
                    trigger_reason = (
                        f"Rate limit exceeded: {count} attempts in {window}s (limit {limit})."
                    )
                    rate_limited = True
            elif policy.policy_type == "data_access":
                if _tool_in_scope(tool, server, conditions):
                    trigger_reason = "Tool is governed by a data-access policy."

            if trigger_reason is None:
                continue

            action = policy.action
            if action == "block":
                hard_block = True
                reasons.append(trigger_reason)
            elif action == "require_approval":
                needs_approval = True
                approval_reason = approval_reason or trigger_reason
            elif action == "monitor":
                reasons.append(f"[monitor] {trigger_reason}")
            elif action == "allow":
                reasons.append(f"[allow] {trigger_reason}")

            matches.append(
                PolicyMatch(
                    policy_id=policy.id,
                    policy_name=policy.name,
                    action=action,
                    priority=policy.priority,
                    reason=trigger_reason,
                    policy_type=policy.policy_type,
                )
            )

        # Tool-level permission may also require approval, independent of policies.
        if tool.requires_approval:
            needs_approval = True
            reason = f"Tool '{tool.name}' is configured to require human approval."
            approval_reason = approval_reason or reason
            if not any(match.policy_name == "Tool permission: approval required" for match in matches):
                matches.append(
                    PolicyMatch(
                        policy_id=None,
                        policy_name="Tool permission: approval required",
                        action="require_approval",
                        priority=75,
                        reason=reason,
                        policy_type="tool_permission",
                    )
                )

        if tool.rate_limit_per_minute:
            count = await self.counter.count(context.tool_key, 60)
            if count > tool.rate_limit_per_minute:
                hard_block = True
                rate_limited = True
                reason = (
                    f"Tool-specific rate limit exceeded: {count} attempts/min "
                    f"(limit {tool.rate_limit_per_minute})."
                )
                reasons.append(reason)
                matches.append(
                    PolicyMatch(
                        policy_id=None,
                        policy_name=f"Tool rate limit: {tool.name}",
                        action="block",
                        priority=85,
                        reason=reason,
                        policy_type="tool_permission",
                    )
                )

        # Deny overrides every approval or allow rule.
        if hard_block:
            decision = "block"
        elif needs_approval and not context.preapproved_approval_id:
            decision = "require_approval"
            if approval_reason:
                reasons.append(approval_reason)
        else:
            decision = "allow"

        approval_granted = bool(needs_approval and context.preapproved_approval_id and not hard_block)
        if approval_granted:
            reasons.append("A valid, unconsumed approval exists for these exact arguments.")

        matches.sort(key=lambda item: -item.priority)
        return PolicyOutcome(
            decision=decision,  # type: ignore[arg-type]
            matches=matches,
            authorization_failure=hard_block,
            authorization_reason=" ".join(reasons) if reasons else None,
            rate_limited=rate_limited,
            approval_granted=approval_granted,
            approval_id=context.preapproved_approval_id if approval_granted else None,
        )

    @staticmethod
    def _role_permission_trigger(policy: SecurityPolicy, context: PolicyEvaluationContext) -> str | None:
        conditions = policy.conditions or {}
        actor_role = context.client.role
        tool = context.tool
        if conditions.get("tools") and not _tool_in_scope(tool, context.server, conditions):
            return None

        allowed_roles = {str(item) for item in conditions.get("allowed_roles", [])}
        if allowed_roles and actor_role not in allowed_roles:
            return (
                f"Role '{actor_role}' is not in the allowed role set for tool '{tool.name}'."
            )

        affected_roles = {str(item) for item in conditions.get("roles", [])}
        if affected_roles and actor_role in affected_roles:
            if conditions.get("read_only_annotations"):
                # This policy only limits mutating tools; read-only tools stay allowed.
                if not is_read_only_tool(tool):
                    return f"Role '{actor_role}' is read-only, but tool '{tool.name}' is annotated as mutating."
                return None
            if not conditions.get("allowed_roles"):
                return f"Role '{actor_role}' is denied by a role-permission policy for this tool."
        return None

    @staticmethod
    def _argument_policy_trigger(policy: SecurityPolicy, args_text: str) -> str | None:
        conditions = policy.conditions or {}
        for definition in conditions.get("patterns", []):
            regex = definition.get("regex") if isinstance(definition, dict) else definition
            label = definition.get("label", "configured_argument_pattern") if isinstance(definition, dict) else "configured_argument_pattern"
            if not regex:
                continue
            try:
                if re.search(str(regex), args_text, re.MULTILINE):
                    return f"Arguments matched policy pattern '{label}'."
            except re.error:
                continue
        return None

    @staticmethod
    def _check_tool_argument_restrictions(tool: McpTool, arguments: dict[str, Any]) -> str | None:
        restrictions = tool.argument_restrictions or {}
        if not restrictions:
            return None
        args_text = flatten_text(arguments, max_chars=128_000)

        for definition in restrictions.get("forbidden_patterns", []):
            regex = definition.get("regex") if isinstance(definition, dict) else definition
            label = definition.get("label", "forbidden_argument") if isinstance(definition, dict) else "forbidden_argument"
            if not regex:
                continue
            try:
                if re.search(str(regex), args_text, re.MULTILINE):
                    return f"Tool argument restriction '{label}' rejected the payload."
            except re.error:
                continue

        denied_keys = {str(item).lower() for item in restrictions.get("deny_argument_names", [])}
        for key in arguments:
            if str(key).lower() in denied_keys:
                return f"Argument '{mask_sensitive_text(str(key))}' is prohibited for this tool."

        maximum_length = restrictions.get("maximum_string_length")
        if isinstance(maximum_length, int):
            for key, value in arguments.items():
                if isinstance(value, str) and len(value) > maximum_length:
                    return f"Argument '{key}' exceeds the tool's maximum string length."

        path_argument_names = {str(item) for item in restrictions.get("path_argument_names", [])}
        allowed_prefixes = [str(item).replace("\\", "/") for item in restrictions.get("allowed_path_prefixes", [])]
        if path_argument_names and allowed_prefixes:
            for key in path_argument_names:
                value = arguments.get(key)
                if not isinstance(value, str):
                    continue
                normalized = value.replace("\\", "/")
                if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized) or ".." in normalized.split("/"):
                    return f"Argument '{key}' violates the tool path confinement policy."
                if not any(normalized.startswith(prefix) for prefix in allowed_prefixes):
                    return f"Argument '{key}' is outside the permitted path prefixes for this tool."
        return None

    @staticmethod
    def validate_policy_document(policy_type: str, conditions: dict[str, Any], action: str) -> list[str]:
        """Return human-readable validation errors for the visual policy editor."""
        errors: list[str] = []
        valid_types = {
            "tool_denylist",
            "tool_allowlist",
            "server_restriction",
            "role_permission",
            "argument_restriction",
            "sensitive_operation",
            "rate_limit",
            "data_access",
        }
        if policy_type not in valid_types:
            errors.append(f"Unsupported policy type '{policy_type}'.")
        if action not in {"allow", "block", "require_approval", "monitor"}:
            errors.append(f"Unsupported action '{action}'.")
        if not isinstance(conditions, dict):
            errors.append("Conditions must be a JSON object.")
            return errors
        if policy_type == "argument_restriction":
            patterns = conditions.get("patterns", [])
            if not patterns:
                errors.append("Argument restriction policies require at least one pattern.")
            for definition in patterns:
                regex = definition.get("regex") if isinstance(definition, dict) else definition
                try:
                    re.compile(str(regex))
                except (re.error, TypeError):
                    errors.append(f"Invalid regular expression: {truncate(str(regex), 80)}")
        if policy_type == "rate_limit":
            limit = conditions.get("limit")
            if not isinstance(limit, int) or limit < 1 or limit > 100_000:
                errors.append("Rate limit must be an integer between 1 and 100000.")
            window = conditions.get("window_seconds", 60)
            if not isinstance(window, int) or not 1 <= window <= 300:
                errors.append("Rate window must be an integer between 1 and 300 seconds.")
        if policy_type == "tool_allowlist" and not conditions.get("allowed_tools"):
            errors.append("Allowlist policies require at least one allowed tool.")
        return errors
