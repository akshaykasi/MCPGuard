"""Optional Docker-backed sandbox runner for small untrusted Python snippets.

The sandbox is a defense-in-depth convenience for analysts who want to execute a
short synthetic snippet (for example a payload observed during an investigation)
without touching the gateway host. It is **fail-closed**: when ``SANDBOX_ENABLED``
is false, Docker is missing/unreachable, or the configured image is not present
locally, no code is executed and the caller receives an explicit reason.

The runner launches a disposable container with no network, a read-only root
filesystem, all Linux capabilities dropped, ``no-new-privileges``, a non-root
user, PID/memory/CPU limits and a host-enforced wall-clock timeout. Program code
is written to the container's stdin (``python -I -``), never interpolated into
the Docker argument list or a shell.

This module has not been verified against a live Docker daemon in the delivery
environment. It reduces risk but is not a hardened multi-tenant isolation
boundary; see ``docs/LIMITATIONS.md``.
"""

from __future__ import annotations

import asyncio
import hashlib
import shutil
import subprocess
import time
import uuid
from typing import Any

from app.config import settings

DOCKER_PROBE_TIMEOUT_SECONDS = 3.0
DOCKER_PROBE_CACHE_SECONDS = 10.0
KILL_TIMEOUT_SECONDS = 5.0
MAX_OUTPUT_CHARS = 16_000
SANDBOX_USER = "65534:65534"
# Container-side tmpfs mount option, not a host temp directory (B108 false positive).
TMPFS_OPTIONS = "/tmp:rw,noexec,nosuid,size=16m"  # nosec B108

SANDBOX_NOTES = [
    "Code is passed to `python -I -` on stdin and is never interpolated into the Docker command line or a shell.",
    "The container runs with no network, a read-only root filesystem, all capabilities dropped, no-new-privileges and non-root user 65534:65534.",
    "The runner fails closed when SANDBOX_ENABLED is false, Docker is unavailable or the configured image is missing locally.",
    "Resource limits and image hardening reduce risk but are not a hardened multi-tenant isolation boundary.",
    "Output is untrusted text from executed code; do not render it as HTML.",
]

_probe_cache: tuple[float, dict[str, Any]] | None = None


class SandboxRuntimeError(RuntimeError):
    """The sandbox could not be started; no code was executed."""


def probe_docker() -> dict[str, Any]:
    """Probe the Docker CLI and daemon without raising."""
    cli = shutil.which("docker")
    if not cli:
        return {
            "cli_found": False,
            "daemon_reachable": False,
            "server_version": None,
            "reason": "Docker CLI was not found on PATH.",
        }
    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv, no shell, explicit timeout
            [cli, "version", "--format", "{{.Server.Version}}"],
            capture_output=True,
            text=True,
            timeout=DOCKER_PROBE_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "cli_found": True,
            "daemon_reachable": False,
            "server_version": None,
            "reason": f"Docker probe failed: {type(exc).__name__}.",
        }
    version = (completed.stdout or "").strip().splitlines()
    server_version = version[0].strip() if version else ""
    if completed.returncode == 0 and server_version:
        return {
            "cli_found": True,
            "daemon_reachable": True,
            "server_version": server_version,
            "reason": None,
        }
    return {
        "cli_found": True,
        "daemon_reachable": False,
        "server_version": None,
        "reason": "Docker daemon is not reachable.",
    }


def cached_docker_probe(ttl_seconds: float = DOCKER_PROBE_CACHE_SECONDS) -> dict[str, Any]:
    """Short-lived cache of :func:`probe_docker` for status and health polling."""
    global _probe_cache
    now = time.monotonic()
    if _probe_cache is not None and (now - _probe_cache[0]) < ttl_seconds:
        return dict(_probe_cache[1])
    result = probe_docker()
    _probe_cache = (now, dict(result))
    return dict(result)


def clear_docker_probe_cache() -> None:
    global _probe_cache
    _probe_cache = None


def probe_image(image: str) -> bool | None:
    """Return whether ``image`` exists locally; ``None`` when Docker is unavailable."""
    cli = shutil.which("docker")
    if not cli:
        return None
    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv, no shell, explicit timeout
            [cli, "image", "inspect", image, "--format", "{{.Id}}"],
            capture_output=True,
            text=True,
            timeout=DOCKER_PROBE_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return completed.returncode == 0 and bool((completed.stdout or "").strip())


def sandbox_status(*, fresh: bool = False) -> dict[str, Any]:
    """Return configuration, Docker availability and the fail-closed decision."""
    docker = probe_docker() if fresh else cached_docker_probe()
    enabled = bool(settings.sandbox_enabled)
    image_present: bool | None = None
    if docker["daemon_reachable"]:
        image_present = probe_image(settings.sandbox_image)

    execution_available = bool(enabled and docker["daemon_reachable"] and image_present)
    if not enabled:
        reason = "Sandbox execution is disabled (SANDBOX_ENABLED=false). No code was executed."
    elif not docker["cli_found"] or not docker["daemon_reachable"]:
        reason = f"Sandbox unavailable: {docker['reason']} No code was executed."
    elif image_present is False:
        reason = (
            f"Sandbox unavailable: image '{settings.sandbox_image}' is not present locally. "
            "No code was executed."
        )
    elif image_present is None:
        reason = "Sandbox unavailable: Docker image state could not be determined. No code was executed."
    else:
        reason = None

    return {
        "enabled": enabled,
        "docker": {
            "cli_found": bool(docker["cli_found"]),
            "daemon_reachable": bool(docker["daemon_reachable"]),
            "server_version": docker["server_version"],
        },
        "image": {"name": settings.sandbox_image, "present": image_present},
        "limits": {
            "timeout_seconds": int(settings.sandbox_timeout_seconds),
            "memory_limit": settings.sandbox_memory_limit,
            "cpu_limit": settings.sandbox_cpu_limit,
            "pids_limit": int(settings.sandbox_pids_limit),
            "network": "none",
            "read_only_root": True,
            "cap_drop": ["ALL"],
            "no_new_privileges": True,
            "user": SANDBOX_USER,
        },
        "execution_available": execution_available,
        "fail_closed": True,
        "reason": reason,
        "invocation": "python -I - (program code is sent on stdin)",
        "notes": list(SANDBOX_NOTES),
    }


def build_docker_command(container_name: str) -> list[str]:
    """Build the fixed Docker argument list. Program code is never included."""
    return [
        "docker",
        "run",
        "--rm",
        "--name",
        container_name,
        "--network",
        "none",
        "--memory",
        str(settings.sandbox_memory_limit),
        "--cpus",
        str(settings.sandbox_cpu_limit),
        "--pids-limit",
        str(int(settings.sandbox_pids_limit)),
        "--read-only",
        "--tmpfs",
        TMPFS_OPTIONS,
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        SANDBOX_USER,
        "-i",
        str(settings.sandbox_image),
        "python",
        "-I",
        "-",
    ]


def _decode_output(raw: bytes | None) -> tuple[str, bool]:
    text = (raw or b"").decode("utf-8", errors="replace")
    truncated = len(text) > MAX_OUTPUT_CHARS
    return text[:MAX_OUTPUT_CHARS], truncated


async def _kill_container(container_name: str) -> None:
    """Best-effort cleanup when the Docker CLI process is killed on timeout."""
    try:
        process = await asyncio.create_subprocess_exec(
            "docker",
            "kill",
            container_name,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await asyncio.wait_for(process.wait(), timeout=KILL_TIMEOUT_SECONDS)
    except Exception:  # noqa: BLE001 - cleanup is best effort only
        return


async def run_sandbox(code: str, *, timeout_seconds: int | None = None) -> dict[str, Any]:
    """Execute ``code`` inside a disposable container with enforced limits.

    Raises :class:`SandboxRuntimeError` when the Docker process cannot be started.
    Callers must verify availability via :func:`sandbox_status` first; this
    function performs no availability check of its own.
    """
    effective_timeout = int(timeout_seconds or settings.sandbox_timeout_seconds)
    container_name = f"mcpguard-sandbox-{uuid.uuid4().hex[:16]}"
    command = build_docker_command(container_name)
    started = time.monotonic()
    try:
        process = await asyncio.create_subprocess_exec(
            *command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except OSError as exc:
        raise SandboxRuntimeError(
            f"Sandbox runtime failed to start ({type(exc).__name__}). No code was executed."
        ) from exc

    timed_out = False
    stdout_raw: bytes | None = b""
    stderr_raw: bytes | None = b""
    try:
        stdout_raw, stderr_raw = await asyncio.wait_for(
            process.communicate(code.encode("utf-8")), timeout=effective_timeout
        )
    except asyncio.TimeoutError:
        timed_out = True
        try:
            process.kill()
        except ProcessLookupError:
            pass
        try:
            await asyncio.wait_for(process.wait(), timeout=KILL_TIMEOUT_SECONDS)
        except asyncio.TimeoutError:
            pass
        await _kill_container(container_name)
    duration_ms = round((time.monotonic() - started) * 1000, 2)
    stdout, stdout_truncated = _decode_output(stdout_raw)
    stderr, stderr_truncated = _decode_output(stderr_raw)
    exit_code = None if timed_out else process.returncode

    return {
        "executed": True,
        "timed_out": timed_out,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "timeout_seconds": effective_timeout,
        "stdout": stdout,
        "stderr": stderr,
        "stdout_truncated": stdout_truncated,
        "stderr_truncated": stderr_truncated,
        "code_sha256": hashlib.sha256(code.encode("utf-8")).hexdigest(),
        "code_bytes": len(code.encode("utf-8")),
        "container": {"name": container_name, "image": settings.sandbox_image},
        "isolation": {
            "network": "none",
            "read_only_root": True,
            "cap_drop": ["ALL"],
            "no_new_privileges": True,
            "user": SANDBOX_USER,
            "memory_limit": settings.sandbox_memory_limit,
            "cpu_limit": settings.sandbox_cpu_limit,
            "pids_limit": int(settings.sandbox_pids_limit),
        },
        "notes": list(SANDBOX_NOTES),
    }


__all__ = [
    "MAX_OUTPUT_CHARS",
    "SANDBOX_NOTES",
    "SandboxRuntimeError",
    "build_docker_command",
    "cached_docker_probe",
    "clear_docker_probe_cache",
    "probe_docker",
    "probe_image",
    "run_sandbox",
    "sandbox_status",
]
