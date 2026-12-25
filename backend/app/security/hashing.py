"""Password and MCP API-key hashing helpers."""

from __future__ import annotations

import hashlib
import hmac
import re

import bcrypt

API_KEY_PREFIX = "mcp_"
_MIN_CLIENT_KEY_LENGTH = 32


def hash_password(password: str) -> str:
    if len(password) < 10:
        raise ValueError("Passwords must contain at least 10 characters")
    return bcrypt.hashpw(password.encode("utf-8")[:72], bcrypt.gensalt(rounds=12)).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8")[:72], password_hash.encode("ascii"))
    except (ValueError, TypeError):
        return False


def hash_client_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def generate_client_key() -> str:
    import secrets

    return API_KEY_PREFIX + secrets.token_urlsafe(36)


def validate_client_key_format(api_key: str) -> bool:
    return api_key.startswith(API_KEY_PREFIX) and len(api_key) >= _MIN_CLIENT_KEY_LENGTH


def constant_time_subject_match(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def slugify(value: str) -> str:
    slug = value.strip().lower()
    slug = re.sub(r"[^a-z0-9]+", "-", slug).strip("-")
    return slug[:60] or "server"
