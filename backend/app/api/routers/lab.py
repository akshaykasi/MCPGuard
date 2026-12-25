"""Isolated Security Lab execution against the synthetic MCP test corpus."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import client_ip, require_permission
from app.api.schemas import LabRunRequest
from app.api.serializers import iso_utc, serialize_test_case, serialize_test_result
from app.config import settings
from app.database import get_db
from app.models import TestCase, TestResult, User
from app.services.audit import write_audit
from app.services.security_lab import SecurityLabRunner, latest_results

router = APIRouter(prefix="/lab", tags=["Security Lab"])


def _summarize(results: list[TestResult], cases: dict[str, TestCase]) -> dict[str, Any]:
    passed = sum(1 for result in results if result.passed)
    outcomes = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
    for result in results:
        if result.outcome in outcomes:
            outcomes[result.outcome] += 1
    return {
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "pass_rate": round(passed / len(results) * 100, 1) if results else 0.0,
        **{key.lower(): value for key, value in outcomes.items()},
    }


@router.get("/cases", summary="Synthetic, labelled Security Lab test cases")
async def list_cases(
    category: str | None = Query(default=None, max_length=60),
    label: str | None = Query(default=None, pattern="^(benign|malicious)$"),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("research:read")),
) -> dict[str, Any]:
    statement = select(TestCase).where(TestCase.active.is_(True))
    if category:
        statement = statement.where(TestCase.category == category)
    if label:
        statement = statement.where(TestCase.label == label)
    rows = (await session.execute(statement.order_by(TestCase.category, TestCase.name))).scalars().all()
    categories = (
        await session.execute(
            select(TestCase.category, func.count(TestCase.id)).group_by(TestCase.category).order_by(TestCase.category)
        )
    ).all()
    return {
        "items": [serialize_test_case(case) for case in rows],
        "total": len(rows),
        "categories": [{"category": name, "count": int(count)} for name, count in categories],
        "data_origin": "security_lab",
        "safety": (
            "Cases are synthetic. Execution uses an isolated in-memory registry and mock responses; "
            "no payload is sent to a live MCP upstream and no shell command is executed."
        ),
    }


@router.post("/run", summary="Execute the labelled corpus through the production detection pipeline")
async def run_lab(
    payload: LabRunRequest,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("lab:run")),
) -> dict[str, Any]:
    categories = [item.strip() for item in (payload.categories or []) if item.strip()]
    if categories:
        known = set(
            (
                await session.execute(
                    select(TestCase.category).where(TestCase.active.is_(True)).group_by(TestCase.category)
                )
            ).scalars().all()
        )
        unknown = sorted(set(categories) - known)
        if unknown:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Unknown or inactive test categories: {', '.join(unknown)}.",
            )
    runner = SecurityLabRunner(settings)
    try:
        result = await runner.run(session, categories=categories or None)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    summary = _summarize(result["results"], result["cases"])
    await write_audit(
        session,
        action="lab.run",
        actor=user,
        resource_type="security_lab_run",
        resource_id=result["run_id"],
        details={
            "categories": categories or "all",
            "total": summary["total"],
            "passed": summary["passed"],
            "outcomes": {key: summary[key] for key in ("tp", "fp", "fn", "tn")},
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        commit=True,
    )
    return {
        "run_id": result["run_id"],
        "executed_at": iso_utc(result["executed_at"]),
        "summary": summary,
        "results": [
            serialize_test_result(item, result["cases"].get(str(item.test_case_id)))
            for item in result["results"]
        ],
        "categories": categories or "all",
        "data_origin": "security_lab",
        "persisted": True,
        "notes": [
            "Results are research evidence and do not create live request events or threats.",
            "Flagged is defined as a block or require_approval decision for confusion-matrix purposes.",
            "Lexical detection is probabilistic; false positives on defensive text are expected and reported.",
        ],
    }


@router.get("/latest", summary="Latest Security Lab run")
async def get_latest(
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("research:read")),
) -> dict[str, Any]:
    latest = await latest_results(session)
    if not latest["results"]:
        return {
            "run_id": None,
            "executed_at": None,
            "summary": None,
            "results": [],
            "data_origin": "security_lab",
            "message": "No Security Lab run has been executed yet.",
        }
    summary = _summarize(latest["results"], latest["cases"])
    return {
        "run_id": latest["run_id"],
        "executed_at": iso_utc(latest["results"][0].created_at),
        "summary": summary,
        "results": [
            serialize_test_result(item, latest["cases"].get(str(item.test_case_id)))
            for item in latest["results"]
        ],
        "data_origin": "security_lab",
    }


@router.get("/runs", summary="Recent Security Lab runs and outcome counts")
async def list_runs(
    limit: int = Query(default=25, ge=1, le=100),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("research:read")),
) -> dict[str, Any]:
    rows = (
        await session.execute(
            select(
                TestResult.run_id,
                func.min(TestResult.created_at),
                func.max(TestResult.created_at),
                func.count(TestResult.id),
                func.count(case((TestResult.passed.is_(True), 1))),
                func.count(case((TestResult.outcome == "TP", 1))),
                func.count(case((TestResult.outcome == "FP", 1))),
                func.count(case((TestResult.outcome == "FN", 1))),
                func.count(case((TestResult.outcome == "TN", 1))),
            )
            .group_by(TestResult.run_id)
            .order_by(func.min(TestResult.created_at).desc())
            .limit(limit)
        )
    ).all()
    items = []
    for (
        run_id,
        started,
        finished,
        total,
        passed,
        tp,
        fp,
        fn,
        tn,
    ) in rows:
        items.append(
            {
                "run_id": str(run_id),
                "executed_at": iso_utc(started),
                "finished_at": iso_utc(finished),
                "total": int(total),
                "passed": int(passed),
                "pass_rate": round(int(passed) / int(total) * 100, 1) if total else 0.0,
                "tp": int(tp),
                "fp": int(fp),
                "fn": int(fn),
                "tn": int(tn),
                "data_origin": "security_lab",
            }
        )
    return {"items": items, "total": len(items)}


@router.get("/runs/{run_id}", summary="One Security Lab run with per-case evidence")
async def get_run(
    run_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("research:read")),
) -> dict[str, Any]:
    results = (
        await session.execute(
            select(TestResult).where(TestResult.run_id == run_id).order_by(TestResult.created_at)
        )
    ).scalars().all()
    if not results:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Lab run not found.")
    case_ids = {result.test_case_id for result in results}
    cases = (
        await session.execute(select(TestCase).where(TestCase.id.in_(case_ids)))
    ).scalars().all()
    case_map = {str(case.id): case for case in cases}
    return {
        "run_id": str(run_id),
        "executed_at": iso_utc(results[0].created_at),
        "summary": _summarize(results, case_map),
        "results": [
            serialize_test_result(result, case_map.get(str(result.test_case_id))) for result in results
        ],
        "data_origin": "security_lab",
    }
