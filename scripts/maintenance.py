"""Operational maintenance tasks for MCPGuard.

Commands
--------
status
    Read-only database posture: retained evidence, open findings, lab runs and
    the configured retention windows.

retention [--apply]
    Count records older than the retention windows stored in Settings. Without
    ``--apply`` this is a dry run. Applying the policy deletes only the three
    configured classes (audit logs, request events, Security Lab results),
    nulls optional references to removed request events, never removes threats
    or approvals, and writes a ``maintenance.retention`` audit record.

dataset --output FILE [--format json|csv]
benchmark [--output FILE] [--iterations N]
    Call the running backend as the configured administrator so exports and
    benchmarks are authenticated, audited and use the same code path as the
    dashboard. Requires the API to be reachable.

Examples (PowerShell, repository root):

    .venv\\Scripts\\python.exe scripts\\maintenance.py status
    .venv\\Scripts\\python.exe scripts\\maintenance.py retention
    .venv\\Scripts\\python.exe scripts\\maintenance.py retention --apply
    .venv\\Scripts\\python.exe scripts\\maintenance.py dataset --output exports/corpus.json
    .venv\\Scripts\\python.exe scripts\\maintenance.py benchmark --iterations 8 --output exports/benchmark.json

Retention relationships are deliberately conservative: aggregated threat
records survive even when their sample request event is removed. Back up the
database before the first ``--apply`` run.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import httpx  # noqa: E402
from sqlalchemy import delete, func, select, update  # noqa: E402

from app.config import settings  # noqa: E402
from app.database import SessionLocal, engine  # noqa: E402
from app.models import (  # noqa: E402
    ApprovalRequest,
    AuditLog,
    DetectionRule,
    GatewaySetting,
    McpServer,
    McpTool,
    RequestEvent,
    SecurityAlert,
    TestResult,
    ThreatEvent,
)
from app.services.audit import write_audit  # noqa: E402


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _serialize_timestamp(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


async def _scalar_count(session, statement) -> int:
    return int((await session.execute(statement)).scalar_one())


async def _retention_config(session) -> dict[str, int]:
    row = (
        await session.execute(select(GatewaySetting).where(GatewaySetting.key == "retention"))
    ).scalar_one_or_none()
    values = row.value if row is not None else {}
    return {
        "audit_log_days": int(values.get("audit_log_days", settings.log_retention_days)),
        "request_event_days": int(values.get("request_event_days", settings.log_retention_days)),
        "test_result_days": int(values.get("test_result_days", 90)),
    }


async def command_status() -> int:
    async with SessionLocal() as session:
        retention = await _retention_config(session)
        counts = {
            "request_events": await _scalar_count(session, select(func.count(RequestEvent.id))),
            "threats_open": await _scalar_count(
                session,
                select(func.count(ThreatEvent.id)).where(
                    ThreatEvent.status.in_(["open", "investigating"])
                ),
            ),
            "alerts_open": await _scalar_count(
                session,
                select(func.count(SecurityAlert.id)).where(SecurityAlert.status == "open"),
            ),
            "approvals_pending": await _scalar_count(
                session,
                select(func.count(ApprovalRequest.id)).where(ApprovalRequest.status == "pending"),
            ),
            "audit_logs": await _scalar_count(session, select(func.count(AuditLog.id))),
            "lab_results": await _scalar_count(session, select(func.count(TestResult.id))),
            "lab_runs": await _scalar_count(
                session, select(func.count(func.distinct(TestResult.run_id)))
            ),
            "servers_trusted": await _scalar_count(
                session,
                select(func.count(McpServer.id)).where(McpServer.trust_status == "trusted"),
            ),
            "servers_enabled": await _scalar_count(
                session,
                select(func.count(McpServer.id)).where(McpServer.enabled.is_(True)),
            ),
            "tools_approved": await _scalar_count(
                session,
                select(func.count(McpTool.id)).where(McpTool.is_approved.is_(True)),
            ),
            "detection_rules_enabled": await _scalar_count(
                session,
                select(func.count(DetectionRule.id)).where(DetectionRule.enabled.is_(True)),
            ),
        }
        oldest_events = (
            await session.execute(select(func.min(RequestEvent.created_at)))
        ).scalar_one_or_none()
        newest_events = (
            await session.execute(select(func.max(RequestEvent.created_at)))
        ).scalar_one_or_none()
        oldest_audit = (
            await session.execute(select(func.min(AuditLog.created_at)))
        ).scalar_one_or_none()
        oldest_lab = (
            await session.execute(select(func.min(TestResult.created_at)))
        ).scalar_one_or_none()
        print(
            json.dumps(
                {
                    "database": settings.database_url.split("://", 1)[0],
                    "environment": settings.environment,
                    "counts": counts,
                    "oldest": {
                        "request_event": _serialize_timestamp(oldest_events),
                        "audit_log": _serialize_timestamp(oldest_audit),
                        "test_result": _serialize_timestamp(oldest_lab),
                    },
                    "newest_request_event": _serialize_timestamp(newest_events),
                    "retention_days": retention,
                    "data_policy": (
                        "No records are deleted by status. Lab results are counted separately "
                        "from live request events."
                    ),
                },
                indent=2,
            )
        )
    await engine.dispose()
    return 0


async def command_retention(apply: bool) -> int:
    now = _utcnow()
    async with SessionLocal() as session:
        retention = await _retention_config(session)
        cutoffs = {
            "audit_logs": now - timedelta(days=retention["audit_log_days"]),
            "request_events": now - timedelta(days=retention["request_event_days"]),
            "test_results": now - timedelta(days=retention["test_result_days"]),
        }

        audit_ids = select(AuditLog.id).where(AuditLog.created_at < cutoffs["audit_logs"])
        event_ids = select(RequestEvent.id).where(
            RequestEvent.created_at < cutoffs["request_events"]
        )
        result_ids = select(TestResult.id).where(
            TestResult.created_at < cutoffs["test_results"]
        )

        counts = {
            "audit_logs": await _scalar_count(session, select(func.count()).select_from(audit_ids.subquery())),
            "request_events": await _scalar_count(session, select(func.count()).select_from(event_ids.subquery())),
            "test_results": await _scalar_count(session, select(func.count()).select_from(result_ids.subquery())),
            "threat_sample_links": await _scalar_count(
                session,
                select(func.count(ThreatEvent.id)).where(ThreatEvent.sample_event_id.in_(event_ids)),
            ),
            "alert_links": await _scalar_count(
                session,
                select(func.count(SecurityAlert.id)).where(SecurityAlert.related_event_id.in_(event_ids)),
            ),
            "approval_links": await _scalar_count(
                session,
                select(func.count(ApprovalRequest.id)).where(ApprovalRequest.request_event_id.in_(event_ids)),
            ),
        }
        summary = {
            "generated_at": _serialize_timestamp(now),
            "applied": apply,
            "retention_days": retention,
            "cutoffs": {key: _serialize_timestamp(value) for key, value in cutoffs.items()},
            "matched": counts,
        }
        print(json.dumps(summary, indent=2))

        if not apply:
            print("\nDry run only. Re-run with --apply to delete the matched records.")
            return 0

        # Preserve aggregated findings and audit context while removing optional
        # pointers to request evidence that is about to expire.
        await session.execute(
            update(ThreatEvent)
            .where(ThreatEvent.sample_event_id.in_(event_ids))
            .values(sample_event_id=None)
        )
        await session.execute(
            update(SecurityAlert)
            .where(SecurityAlert.related_event_id.in_(event_ids))
            .values(related_event_id=None)
        )
        await session.execute(
            update(ApprovalRequest)
            .where(ApprovalRequest.request_event_id.in_(event_ids))
            .values(request_event_id=None)
        )
        await session.execute(delete(RequestEvent).where(RequestEvent.id.in_(event_ids)))
        await session.execute(delete(TestResult).where(TestResult.id.in_(result_ids)))
        # Audit logs are removed last so this maintenance operation can itself be
        # recorded after the old entries are gone.
        await session.execute(delete(AuditLog).where(AuditLog.id.in_(audit_ids)))
        await write_audit(
            session,
            action="maintenance.retention",
            actor_type="system",
            actor_email="maintenance",
            resource_type="database",
            details={**counts, "retention_days": retention},
            outcome="success",
        )
        await session.commit()
        print("\nRetention applied. A maintenance.retention audit record was written.")
        print("Threats and approvals were preserved; only optional evidence links were cleared.")
    await engine.dispose()
    return 0


async def _login(base_url: str) -> str:
    if not (settings.admin_email and settings.admin_password):
        raise SystemExit("ADMIN_EMAIL and ADMIN_PASSWORD must be configured in .env")
    async with httpx.AsyncClient(base_url=base_url, timeout=60.0) as client:
        response = await client.post(
            "/api/auth/login",
            json={"email": settings.admin_email, "password": settings.admin_password},
        )
        response.raise_for_status()
        return response.json()["access_token"]


async def command_dataset(base_url: str, output: Path, fmt: str) -> int:
    token = await _login(base_url)
    async with httpx.AsyncClient(base_url=base_url, timeout=120.0) as client:
        response = await client.get(
            "/api/research/dataset",
            headers={"Authorization": f"Bearer {token}"},
            params={"format": fmt},
        )
        response.raise_for_status()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(response.content)
        data_origin = response.headers.get("x-mcpguard-data-origin")
        print(
            json.dumps(
                {
                    "output": str(output.resolve()),
                    "bytes": len(response.content),
                    "format": fmt,
                    "data_origin": data_origin,
                    "note": "Synthetic Security Lab corpus exported from the authenticated API.",
                },
                indent=2,
            )
        )
    return 0


async def command_benchmark(
    base_url: str, output: Path | None, iterations: int, tool_name: str | None
) -> int:
    token = await _login(base_url)
    payload: dict[str, Any] = {"iterations": iterations}
    if tool_name:
        payload["tool_name"] = tool_name
    async with httpx.AsyncClient(base_url=base_url, timeout=180.0) as client:
        response = await client.post(
            "/api/research/benchmark",
            headers={"Authorization": f"Bearer {token}"},
            json=payload,
        )
        response.raise_for_status()
        result = response.json()
    report = {
        "generated_at": _serialize_timestamp(_utcnow()),
        "base_url": base_url,
        "benchmark": result,
    }
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(
            json.dumps(
                {
                    "output": str(output.resolve()),
                    "cases": result["cases"],
                    "iterations": result["iterations"],
                    "mean_ms": result["latency_ms"]["mean"],
                    "p95_ms": result["latency_ms"]["p95"],
                    "data_origin": result["data_origin"],
                    "note": "Benchmark ran through the authenticated API and is audited.",
                },
                indent=2,
            )
        )
    else:
        print(json.dumps(report, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("status", help="Read-only database posture.")

    retention_parser = subparsers.add_parser("retention", help="Dry-run or apply retention.")
    retention_parser.add_argument(
        "--apply",
        action="store_true",
        help="Delete matched records. Without this flag the command is a dry run.",
    )

    dataset_parser = subparsers.add_parser("dataset", help="Export the labelled corpus.")
    dataset_parser.add_argument("--output", type=Path, required=True)
    dataset_parser.add_argument("--format", choices=["json", "csv"], default="json")
    dataset_parser.add_argument("--base-url", default="http://127.0.0.1:8000")

    benchmark_parser = subparsers.add_parser("benchmark", help="Run the lexical benchmark.")
    benchmark_parser.add_argument("--output", type=Path, default=None)
    benchmark_parser.add_argument("--iterations", type=int, default=8)
    benchmark_parser.add_argument("--tool", dest="tool_name", default=None)
    benchmark_parser.add_argument("--base-url", default="http://127.0.0.1:8000")

    args = parser.parse_args()
    if args.command == "status":
        return asyncio.run(command_status())
    if args.command == "retention":
        return asyncio.run(command_retention(args.apply))
    if args.command == "dataset":
        return asyncio.run(command_dataset(args.base_url, args.output, args.format))
    if args.command == "benchmark":
        if not 3 <= args.iterations <= 20:
            parser.error("--iterations must be between 3 and 20")
        return asyncio.run(
            command_benchmark(args.base_url, args.output, args.iterations, args.tool_name)
        )
    parser.error("Unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
