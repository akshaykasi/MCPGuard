"""Deterministic secret and personal-data masking.

Raw credentials must never reach audit storage, WebSocket payloads, exports, or
structured logs. This module is intentionally independent from detection rules so
that sanitization cannot be disabled by a detection-rule toggle.
"""

from __future__ import annotations

import re
from typing import Any

REDACTION = "[REDACTED:{kind}]"

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "private_key",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", re.DOTALL),
        r"\1",
    ),
    ("openai_key", re.compile(r"\b(sk-(?:ant-)?[A-Za-z0-9_-]{20,})\b"), r"\1"),
    ("anthropic_key", re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b"), r"\1"),
    ("aws_access_key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), r"\1"),
    ("github_token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b"), r"\1"),
    ("google_api_key", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"), r"\1"),
    ("slack_token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"), r"\1"),
    ("jwt", re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"), r"\1"),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{16,})"), r"\1"),
    (
        "connection_string",
        re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)://[^\s\"'<>]{4,}",
        ),
        r"\1",
    ),
    (
        "credential_assignment",
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret)\b"
            r"(\s*[:=]\s*)([\"']?)([^\s\"',;]{3,})\3"
        ),
        r"\1\2\3\4\3",
    ),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), r"\1"),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), r"\1"),
    ("phone", re.compile(r"\b(?:\+?1[-. ]?)?\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}\b"), r"\1"),
    (
        "aadhaar_like_id",
        re.compile(r"\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b"),
        r"\1",
    ),
]


def _redact_pattern(text: str, patterns: list[tuple[str, re.Pattern[str], str]]) -> str:
    for kind, pattern, _ in patterns:
        replacement = REDACTION.format(kind=kind)
        text = pattern.sub(replacement, text)
    return text


def mask_sensitive_text(text: str) -> str:
    """Mask known secret formats before persistence or browser transmission."""
    if not text:
        return text
    return _redact_pattern(text, _SECRET_PATTERNS)


SENSITIVE_KEY_NAMES = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "id_token",
    "authorization",
    "cookie",
    "set-cookie",
    "private_key",
    "credentials",
    "session_token",
    "auth_token",
}


def sanitize_value(value: Any, depth: int = 0) -> Any:
    if depth > 12:
        return "[TRUNCATED:MAX_DEPTH]"
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, child in value.items():
            if str(key).lower() in SENSITIVE_KEY_NAMES:
                cleaned[str(key)] = REDACTION.format(kind="secret_field")
            else:
                cleaned[str(key)] = sanitize_value(child, depth + 1)
        return cleaned
    if isinstance(value, list):
        return [sanitize_value(child, depth + 1) for child in value[:500]]
    if isinstance(value, tuple):
        return [sanitize_value(child, depth + 1) for child in value[:500]]
    if isinstance(value, str):
        return mask_sensitive_text(value)[:50_000]
    return value


def sanitize_error(error: BaseException | str, limit: int = 500) -> str:
    text = str(error) or error.__class__.__name__
    return mask_sensitive_text(text)[:limit]
