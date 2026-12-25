"""Security utility functions: canonicalization, normalization, digests."""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import json
import re
import unicodedata
from typing import Any

TOOL_FINGERPRINT_FIELDS = ("name", "description", "inputSchema", "annotations")


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def sha256_hex(value: str | bytes) -> str:
    if isinstance(value, str):
        value = value.encode("utf-8")
    return hashlib.sha256(value).hexdigest()


def canonical_tool_metadata(tool: dict[str, Any]) -> dict[str, Any]:
    """Canonicalize security-relevant MCP tool metadata for fingerprinting.

    Odd runtime fields (icons, titles) may change frequently and are deliberately
    excluded from the baseline. Name, description, schema and annotations are the
    fields that determine what an MCP client sees and are what an attacker would
    alter to poison a tool.
    """
    normalized = {
        "name": tool.get("name", ""),
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", tool.get("input_schema", {})),
        "annotations": tool.get("annotations", {}),
    }
    return normalized


def fingerprint_tool(tool: dict[str, Any]) -> str:
    return sha256_hex(canonical_json(canonical_tool_metadata(tool)))


def fingerprint_arguments(arguments: Any) -> str:
    return sha256_hex(canonical_json(arguments))


def truncate(value: str, limit: int = 500) -> str:
    value = value.strip()
    if len(value) <= limit:
        return value
    return value[: max(0, limit - 1)] + "…"


def normalize_text(text: str) -> str:
    """Normalize common evasions without destroying security-relevant structure."""
    text = html.unescape(text)
    text = unicodedata.normalize("NFKC", text)
    # Zero-width and bidi control manipulation commonly hides instructions.
    text = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]", "", text)
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def decode_embedded_base64(text: str) -> str:
    """Extract safe, printable base64 fragments for secondary inspection.

    Decoding is bounded to prevent CPU/memory abuse. Invalid or binary fragments
    are ignored. The decoded content is only ever inspected; it is never executed.
    """
    decoded_fragments: list[str] = []
    for match in re.finditer(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,4096}={0,2})(?![A-Za-z0-9+/=])", text):
        fragment = match.group(1)
        try:
            raw = base64.b64decode(fragment, validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(raw) < 12:
            continue
        try:
            candidate = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        printable_ratio = sum(ch.isprintable() or ch in "\n\t" for ch in candidate) / max(len(candidate), 1)
        if printable_ratio > 0.9:
            decoded_fragments.append(normalize_text(candidate))
    return "\n".join(decoded_fragments)


def flatten_text(value: Any, max_chars: int = 250_000) -> str:
    """Serialize a JSON-like value into bounded, human-readable text for inspection."""
    parts: list[str] = []

    def visit(node: Any) -> None:
        if sum(len(p) for p in parts) > max_chars:
            return
        if isinstance(node, str):
            parts.append(node)
        elif isinstance(node, dict):
            for key, child in node.items():
                parts.append(str(key))
                visit(child)
        elif isinstance(node, (list, tuple, set)):
            for child in node:
                visit(child)
        elif node is not None:
            parts.append(str(node))

    visit(value)
    return "\n".join(parts)[:max_chars]


DEFANGED_MARKERS = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")


def contains_hidden_markers(text: str) -> bool:
    return bool(DEFANGED_MARKERS.search(text))
