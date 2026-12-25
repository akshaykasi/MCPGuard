"""Small type predicates shared across the security engine."""

from __future__ import annotations

from typing import Any


def _truthy(annotations: dict[str, Any] | None, key: str) -> bool:
    annotations = annotations or {}
    snake = "".join(("_" + character.lower()) if character.isupper() else character for character in key)
    return bool(annotations.get(key) or annotations.get(snake))


def is_read_only_tool(tool: Any) -> bool:
    """Use MCP tool annotations but default to mutating when no hint is present."""
    if tool is None:
        return False
    annotations = getattr(tool, "annotations", None) or {}
    return _truthy(annotations, "readOnlyHint")


def is_destructive_tool(tool: Any) -> bool:
    if tool is None:
        return False
    annotations = getattr(tool, "annotations", None) or {}
    return _truthy(annotations, "destructiveHint")


def is_open_world_tool(tool: Any) -> bool:
    if tool is None:
        return False
    annotations = getattr(tool, "annotations", None) or {}
    return _truthy(annotations, "openWorldHint")
