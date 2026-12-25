"""Controlled MCP upstream client.

The gateway speaks real MCP to registered servers using the official Python SDK.
Stdio servers are launched from an allowlisted project directory with a minimal
environment. HTTP servers must be explicitly host-allowlisted. Redirects stay
within the configured origin by using the SDK's HTTP client factory.
"""

from __future__ import annotations

import os
import sys
import time
from dataclasses import dataclass
from typing import Any

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamablehttp_client

from app.config import Settings
from app.models import McpServer
from app.security.sanitizer import sanitize_error


class UpstreamError(RuntimeError):
    pass


class UpstreamTimeout(UpstreamError):
    pass


@dataclass(slots=True)
class DiscoveryResult:
    tools: list[dict[str, Any]]
    capabilities: dict[str, Any]
    server_info: dict[str, Any]
    protocol_version: str
    latency_ms: float


@dataclass(slots=True)
class ToolCallResult:
    content: list[dict[str, Any]]
    structured_content: dict[str, Any] | None
    is_error: bool
    latency_ms: float
    raw: dict[str, Any]


def _minimal_child_env() -> dict[str, str]:
    allowed = {
        "PATH",
        "SYSTEMROOT",
        "WINDIR",
        "TEMP",
        "TMP",
        "PATHEXT",
        "COMSPEC",
        "PYTHONUTF8",
        "PYTHONIOENCODING",
    }
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    # Deliberately excludes JWT_SECRET, database credentials and all other
    # backend secrets. Child MCP servers receive only process essentials.
    return env


class UpstreamMCPClient:
    def __init__(self, settings: Settings):
        self.settings = settings

    def _stdio_params(self, server: McpServer) -> StdioServerParameters:
        entrypoint = str((server.command or {}).get("entrypoint", ""))
        if not entrypoint:
            raise UpstreamError("Stdio server has no configured entrypoint.")
        path = self.settings.resolve_server_path(entrypoint)
        return StdioServerParameters(
            command=sys.executable,
            args=[str(path)],
            env=_minimal_child_env(),
            cwd=str(path.parent),
            encoding="utf-8",
            encoding_error_handler="replace",
        )

    async def discover(self, server: McpServer) -> DiscoveryResult:
        started = time.perf_counter()
        timeout = self.settings.upstream_timeout_seconds

        async def _run() -> DiscoveryResult:
            if server.transport == "stdio":
                params = self._stdio_params(server)
                async with stdio_client(params) as (read_stream, write_stream):
                    async with ClientSession(read_stream, write_stream) as session:
                        initialization = await session.initialize()
                        listing = await session.list_tools()
                        tools = [
                            tool.model_dump(by_alias=True, exclude_none=True)
                            for tool in listing.tools
                        ]
                        capabilities = initialization.capabilities.model_dump(
                            by_alias=True, exclude_none=True
                        )
                        server_info = initialization.serverInfo.model_dump(
                            by_alias=True, exclude_none=True
                        )
                        return DiscoveryResult(
                            tools=tools,
                            capabilities=capabilities,
                            server_info=server_info,
                            protocol_version=initialization.protocolVersion,
                            latency_ms=round((time.perf_counter() - started) * 1000, 2),
                        )
            if server.transport == "streamable_http":
                if not server.url:
                    raise UpstreamError("HTTP server has no configured URL.")
                validated_url = self.settings.validate_upstream_http_url(server.url)
                async with streamablehttp_client(
                    validated_url,
                    timeout=timeout,
                ) as (read_stream, write_stream, _get_session_id):
                    async with ClientSession(read_stream, write_stream) as session:
                        initialization = await session.initialize()
                        listing = await session.list_tools()
                        tools = [
                            tool.model_dump(by_alias=True, exclude_none=True)
                            for tool in listing.tools
                        ]
                        capabilities = initialization.capabilities.model_dump(
                            by_alias=True, exclude_none=True
                        )
                        server_info = initialization.serverInfo.model_dump(
                            by_alias=True, exclude_none=True
                        )
                        return DiscoveryResult(
                            tools=tools,
                            capabilities=capabilities,
                            server_info=server_info,
                            protocol_version=initialization.protocolVersion,
                            latency_ms=round((time.perf_counter() - started) * 1000, 2),
                        )
            raise UpstreamError(f"Unsupported MCP transport '{server.transport}'.")

        try:
            with anyio.fail_after(timeout):
                return await _run()
        except TimeoutError as exc:
            raise UpstreamTimeout(
                f"MCP discovery timed out after {timeout:.1f} seconds."
            ) from exc
        except UpstreamError:
            raise
        except BaseException as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            raise UpstreamError(
                f"Unable to discover MCP tools: {sanitize_error(exc, 450)}"
            ) from exc

    async def call_tool(
        self,
        server: McpServer,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> ToolCallResult:
        started = time.perf_counter()
        timeout = self.settings.upstream_timeout_seconds

        async def _run() -> ToolCallResult:
            if server.transport == "stdio":
                params = self._stdio_params(server)
                async with stdio_client(params) as (read_stream, write_stream):
                    async with ClientSession(read_stream, write_stream) as session:
                        await session.initialize()
                        result = await session.call_tool(tool_name, arguments, read_timeout_seconds=None)
                        dumped = result.model_dump(by_alias=True, exclude_none=True)
                        content = dumped.get("content", []) or []
                        return ToolCallResult(
                            content=content,
                            structured_content=dumped.get("structuredContent"),
                            is_error=bool(dumped.get("isError", False)),
                            latency_ms=round((time.perf_counter() - started) * 1000, 2),
                            raw=dumped,
                        )
            if server.transport == "streamable_http":
                if not server.url:
                    raise UpstreamError("HTTP server has no configured URL.")
                validated_url = self.settings.validate_upstream_http_url(server.url)
                async with streamablehttp_client(
                    validated_url,
                    timeout=timeout,
                ) as (read_stream, write_stream, _get_session_id):
                    async with ClientSession(read_stream, write_stream) as session:
                        await session.initialize()
                        result = await session.call_tool(tool_name, arguments, read_timeout_seconds=None)
                        dumped = result.model_dump(by_alias=True, exclude_none=True)
                        content = dumped.get("content", []) or []
                        return ToolCallResult(
                            content=content,
                            structured_content=dumped.get("structuredContent"),
                            is_error=bool(dumped.get("isError", False)),
                            latency_ms=round((time.perf_counter() - started) * 1000, 2),
                            raw=dumped,
                        )
            raise UpstreamError(f"Unsupported MCP transport '{server.transport}'.")

        try:
            with anyio.fail_after(timeout):
                return await _run()
        except TimeoutError as exc:
            raise UpstreamTimeout(
                f"MCP tool call timed out after {timeout:.1f} seconds."
            ) from exc
        except UpstreamError:
            raise
        except BaseException as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            raise UpstreamError(
                f"Upstream MCP tool call failed: {sanitize_error(exc, 450)}"
            ) from exc


def extract_response_text(result: ToolCallResult) -> str:
    parts: list[str] = []
    for item in result.content:
        if not isinstance(item, dict):
            continue
        item_type = item.get("type")
        if item_type == "text":
            parts.append(str(item.get("text", "")))
        elif item_type == "resource":
            resource = item.get("resource", {})
            if isinstance(resource, dict) and resource.get("text"):
                parts.append(str(resource["text"]))
            else:
                parts.append(f"[embedded resource: {resource.get('uri', 'unknown')}]")
        elif item_type == "image":
            parts.append(f"[image content: {item.get('mimeType', 'unknown')}]")
        else:
            parts.append(f"[{item_type} content]")
    if result.structured_content:
        import json

        parts.append(json.dumps(result.structured_content, ensure_ascii=False, default=str))
    return "\n".join(part for part in parts if part)[:256_000]
