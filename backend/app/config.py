"""Application configuration.

Secrets are loaded from environment variables or a local, git-ignored .env file.
No production credentials belong in source control.
"""

from __future__ import annotations

import ipaddress
import os
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = PROJECT_ROOT / "backend"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(PROJECT_ROOT / ".env", PROJECT_ROOT / "backend" / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "MCPGuard"
    environment: str = "development"
    debug: bool = False
    api_host: str = "127.0.0.1"
    api_port: int = 8000

    database_url: str = "sqlite+aiosqlite:///./mcpguard.db"
    auto_bootstrap: bool = True

    jwt_secret: str = ""
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 480
    ws_ticket_seconds: int = 60
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    # Seeded only in development when the database has no administrator.
    admin_email: str = "admin@mcpguard.dev"
    admin_password: str = ""
    demo_client_key: str = ""
    demo_client_name: str = "Local Demo Client"

    allowed_server_root: str = str(PROJECT_ROOT / "mcp_servers")
    allowed_http_server_hosts: str = ""
    upstream_timeout_seconds: float = 20.0
    max_tool_arguments_bytes: int = 64_000
    max_inspected_response_bytes: int = 256_000

    log_level: str = "INFO"
    log_retention_days: int = 30
    rate_limit_per_minute: int = 30
    blocked_burst_threshold: int = 5
    failed_auth_threshold: int = 10

    # Local ML model artifacts (semantic classifier, Isolation Forest baselines).
    model_dir: str = str(PROJECT_ROOT / "models")

    # Graph threat intelligence. NetworkX is always available; Neo4j sync is
    # optional and only attempted when NEO4J_URI is configured.
    graph_backend: str = "networkx"
    neo4j_uri: str = ""
    neo4j_user: str = "neo4j"
    neo4j_password: str = ""
    neo4j_database: str = "neo4j"

    # Docker sandbox runner (optional; fails closed when Docker is unavailable).
    sandbox_enabled: bool = False
    sandbox_image: str = "mcpguard-sandbox:local"
    sandbox_timeout_seconds: int = 30
    sandbox_memory_limit: str = "256m"
    sandbox_cpu_limit: str = "0.5"
    sandbox_pids_limit: int = 64

    @field_validator("jwt_secret")
    @classmethod
    def validate_secret(cls, value: str) -> str:
        if value and len(value) < 32:
            raise ValueError("JWT_SECRET must contain at least 32 characters")
        return value

    @field_validator("database_url")
    @classmethod
    def resolve_sqlite_path(cls, value: str) -> str:
        """Resolve relative SQLite files against the backend directory.

        Without this, ``sqlite+aiosqlite:///./mcpguard.db`` would silently point
        at a different file depending on the process working directory (for
        example when running maintenance scripts from the repository root).
        Absolute SQLite paths, in-memory databases and PostgreSQL URLs are left
        untouched.
        """
        prefix, separator, raw_path = value.partition(":///")
        if not separator or not prefix.lower().startswith("sqlite"):
            return value
        if not raw_path or raw_path == ":memory:" or raw_path.startswith("file:"):
            return value
        path = Path(raw_path)
        if path.is_absolute():
            return value
        resolved = (BACKEND_ROOT / path).resolve()
        return f"{prefix}:///{resolved.as_posix()}"

    @field_validator("allowed_server_root")
    @classmethod
    def resolve_allowed_server_root(cls, value: str) -> str:
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        return str(path.resolve())

    @field_validator("model_dir")
    @classmethod
    def resolve_model_dir(cls, value: str) -> str:
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        return str(path.resolve())

    @property
    def neo4j_configured(self) -> bool:
        return bool(self.neo4j_uri.strip())

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def allowed_http_host_list(self) -> list[str]:
        return [host.strip().lower() for host in self.allowed_http_server_hosts.split(",") if host.strip()]

    @property
    def is_production(self) -> bool:
        return self.environment.lower() == "production"

    def validate_runtime_secrets(self) -> None:
        if not self.jwt_secret:
            raise RuntimeError(
                "JWT_SECRET is not configured. Run scripts/generate_env.ps1 or copy .env.example to .env."
            )
        if self.is_production and (not self.admin_password or self.admin_password == "change-me"):
            raise RuntimeError("Configure a strong ADMIN_PASSWORD before running in production.")

    def validate_upstream_http_url(self, url: str) -> str:
        """Validate an upstream MCP HTTP URL against explicit allowlisting.

        This intentionally rejects credentials in URLs, non-HTTP schemes, and any
        host not explicitly allowlisted. Redirects are disabled by the upstream client.
        """
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("MCP server URL must be an absolute http(s) URL")
        if parsed.username or parsed.password:
            raise ValueError("Credentials must not be embedded in MCP server URLs")
        host = parsed.hostname.lower()
        allowed = self.allowed_http_host_list
        if host not in allowed:
            raise ValueError(
                f"Host '{host}' is not allowlisted. Configure ALLOWED_HTTP_SERVER_HOSTS explicitly."
            )
        # Even an allowlisted hostname must not resolve to credentials/link-local
        # ranges implicitly. Loopback is permitted only for explicit local testing.
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        if address and not address.is_loopback and (address.is_private or address.is_link_local):
            raise ValueError("Private/link-local IP addresses require a hostname-based explicit allowlist entry")
        return url

    def resolve_server_path(self, relative_path: str) -> Path:
        root = Path(self.allowed_server_root).resolve()
        candidate = (root / relative_path).resolve()
        try:
            candidate.relative_to(root)
        except ValueError as exc:
            raise ValueError("MCP server entrypoint must reside inside the allowed server root") from exc
        if candidate.suffix.lower() != ".py" or not candidate.is_file():
            raise ValueError("MCP server entrypoint must be an existing Python file")
        return candidate


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    return settings


def ensure_local_secrets_for_development() -> Settings:
    """Create stable local development secrets in memory only when explicitly allowed.

    Production deployments must provide secrets through the environment. This helper
    is used by the test harness and the setup script, never to silently weaken a
    production runtime.
    """
    settings = get_settings()
    if not settings.jwt_secret:
        os.environ.setdefault("JWT_SECRET", "dev-only-insecure-secret-change-me-32chars")
        get_settings.cache_clear()
        settings = get_settings()
    return settings


settings = get_settings()
