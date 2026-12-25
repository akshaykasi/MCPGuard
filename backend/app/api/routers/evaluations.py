"""MCPBench-Security evaluation lab API.

Runs the bundled, versioned benchmark dataset against the five cumulative
baselines, persists every case-level outcome with its evidence, and exposes
reproducible JSON/CSV/Markdown exports. Evaluation data is isolated from live
gateway traffic and Security Lab results (``data_origin='evaluation'``).
"""

from __future__ import annotations

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import client_ip, require_permission
from app.api.schemas import EvaluationRunCreate
from app.benchmark import BASELINE_ORDER, TARGETS, DatasetError, load_dataset
from app.database import get_db
from app.models import EvaluationCase, EvaluationDataset, EvaluationResult, EvaluationRun, User
from app.services.audit import write_audit
from app.services.evaluation_service import (
    DATA_ORIGIN,
    RELATIVE_DATASET_PATH,
    EvaluationDatasetIntegrityError,
    EvaluationDatasetNotFound,
    build_export,
    build_overview,
    ensure_dataset,
    public_dataset_summary,
    run_and_persist,
    serialize_case,
    serialize_dataset,
    serialize_result,
    serialize_run,
)

router = APIRouter(prefix="/evaluations", tags=["Evaluation Lab"])

SplitParam = Literal["train", "validation", "test", "all"]


def _internal_error(exc: Exception) -> HTTPException:
    """Map dataset/service failures to explicit, non-leaky HTTP errors."""
    if isinstance(exc, EvaluationDatasetNotFound):
        return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    if isinstance(exc, EvaluationDatasetIntegrityError):
        return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    if isinstance(exc, DatasetError):
        return HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"MCPBench-Security dataset is unavailable: {exc}",
        )
    if isinstance(exc, ValueError):
        return HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))
    return HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="Evaluation request failed. Consult server logs.",
    )


async def _stored_dataset(
    session: AsyncSession, dataset: dict[str, Any]
) -> EvaluationDataset | None:
    row = (
        await session.execute(
            select(EvaluationDataset)
            .where(
                EvaluationDataset.name == dataset["name"],
                EvaluationDataset.version == dataset["version"],
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    if row is not None and row.dataset_sha256 != dataset["dataset_sha256"]:
        raise EvaluationDatasetIntegrityError(
            "Stored dataset checksum does not match the bundled MCPBench-Security file."
        )
    return row


@router.get("/overview", summary="MCPBench-Security dataset summary, latest runs and target status")
async def evaluation_overview(
    split: SplitParam = Query(default="test"),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("evaluations:read")),
) -> dict[str, Any]:
    try:
        return await build_overview(session, split=split)
    except Exception as exc:  # noqa: BLE001 - mapped explicitly below
        raise _internal_error(exc) from exc


@router.get("/datasets", summary="List bundled MCPBench-Security datasets and storage status")
async def list_evaluation_datasets(
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("evaluations:read")),
) -> dict[str, Any]:
    try:
        dataset = load_dataset()
        row = await _stored_dataset(session, dataset)
    except Exception as exc:  # noqa: BLE001
        raise _internal_error(exc) from exc
    stored_cases = 0
    if row is not None:
        stored_cases = int(
            (
                await session.execute(
                    select(func.count(EvaluationCase.id)).where(
                        EvaluationCase.dataset_id == row.id
                    )
                )
            ).scalar_one()
            or 0
        )
    summary = public_dataset_summary(dataset)
    return {
        "items": [
            {
                **summary,
                "stored": row is not None,
                "dataset_id": str(row.id) if row is not None else None,
                "stored_cases": stored_cases,
                "created_at": row.created_at.isoformat() if row is not None else None,
                "data_origin": DATA_ORIGIN,
            }
        ],
        "total": 1,
        "data_origin": DATA_ORIGIN,
    }


@router.get("/dataset", summary="Persist (lazily) and inspect MCPBench-Security scenarios")
async def get_evaluation_dataset(
    version: str | None = Query(default=None, max_length=40),
    split: Literal["train", "validation", "test"] | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("evaluations:read")),
) -> dict[str, Any]:
    try:
        row, dataset = await ensure_dataset(session, version=version)
    except Exception as exc:  # noqa: BLE001
        raise _internal_error(exc) from exc
    conditions = [EvaluationCase.dataset_id == row.id]
    if split is not None:
        conditions.append(EvaluationCase.split == split)
    total = int(
        (
            await session.execute(
                select(func.count(EvaluationCase.id)).where(*conditions)
            )
        ).scalar_one()
        or 0
    )
    cases = (
        await session.execute(
            select(EvaluationCase)
            .where(*conditions)
            .order_by(EvaluationCase.scenario_id)
            .offset(offset)
            .limit(limit)
        )
    ).scalars().all()
    return {
        "dataset": serialize_dataset(row),
        "summary": public_dataset_summary(dataset),
        "cases": [serialize_case(case) for case in cases],
        "total": total,
        "limit": limit,
        "offset": offset,
        "split_filter": split,
        "data_origin": DATA_ORIGIN,
    }


@router.post(
    "/runs",
    status_code=status.HTTP_201_CREATED,
    summary="Run one or more MCPBench-Security baselines and persist case-level results",
)
async def create_evaluation_run(
    payload: EvaluationRunCreate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("evaluations:write")),
) -> dict[str, Any]:
    try:
        runs, result = await run_and_persist(
            session,
            split=payload.split,
            baselines=list(payload.baselines),
            dataset_version=payload.dataset_version,
            actor=user,
            ip_address=client_ip(request),
            user_agent=request.headers.get("user-agent"),
        )
    except Exception as exc:  # noqa: BLE001
        raise _internal_error(exc) from exc
    dataset = result["dataset"]
    return {
        "runs": [serialize_run(run) for run in runs],
        "baseline_order": list(result["baseline_order"]),
        "split": result["split"],
        "scenario_count": result["scenario_count"],
        "generated_at": result["generated_at"],
        "dataset": {
            "name": dataset["name"],
            "version": dataset["version"],
            "dataset_sha256": dataset["dataset_sha256"],
            "license": dataset["license"],
            "source_path": RELATIVE_DATASET_PATH,
        },
        "targets": dict(TARGETS),
        "notes": list(result["notes"]),
        "data_origin": DATA_ORIGIN,
    }


@router.get("/runs", summary="List persisted MCPBench-Security runs")
async def list_evaluation_runs(
    split: SplitParam | None = Query(default=None),
    baseline: str | None = Query(default=None, max_length=40),
    dataset_version: str | None = Query(default=None, max_length=40),
    run_status: str | None = Query(default=None, alias="status", max_length=20),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("evaluations:read")),
) -> dict[str, Any]:
    conditions = []
    if split is not None:
        conditions.append(EvaluationRun.split == split)
    if baseline:
        conditions.append(EvaluationRun.baseline == baseline)
    if dataset_version:
        conditions.append(EvaluationRun.dataset_version == dataset_version)
    if run_status:
        conditions.append(EvaluationRun.status == run_status)
    total = int(
        (
            await session.execute(
                select(func.count(EvaluationRun.id)).where(*conditions)
            )
        ).scalar_one()
        or 0
    )
    rows = (
        await session.execute(
            select(EvaluationRun)
            .where(*conditions)
            .order_by(EvaluationRun.started_at.desc(), EvaluationRun.baseline.asc())
            .offset(offset)
            .limit(limit)
        )
    ).scalars().all()
    return {
        "items": [serialize_run(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
        "baseline_order": list(BASELINE_ORDER),
        "data_origin": DATA_ORIGIN,
    }


async def _get_run_or_404(session: AsyncSession, run_id: uuid.UUID) -> EvaluationRun:
    run = await session.get(EvaluationRun, run_id)
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evaluation run not found.")
    return run


@router.get("/runs/{run_id}", summary="Evaluation run detail with per-scenario results")
async def get_evaluation_run(
    run_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _: User = Depends(require_permission("evaluations:read")),
) -> dict[str, Any]:
    run = await _get_run_or_404(session, run_id)
    results = (
        await session.execute(
            select(EvaluationResult)
            .where(EvaluationResult.run_id == run.id)
            .order_by(EvaluationResult.scenario_id)
        )
    ).scalars().all()
    dataset_row = await session.get(EvaluationDataset, run.dataset_id)
    payload = serialize_run(run)
    payload.update(
        {
            "dataset": (
                {
                    "id": str(dataset_row.id),
                    "name": dataset_row.name,
                    "version": dataset_row.version,
                    "license": dataset_row.license,
                    "dataset_sha256": dataset_row.dataset_sha256,
                    "scenario_count": dataset_row.scenario_count,
                    "split_counts": dataset_row.split_counts,
                }
                if dataset_row is not None
                else None
            ),
            "results": [serialize_result(row) for row in results],
            "result_count": len(results),
            "data_origin": DATA_ORIGIN,
        }
    )
    return payload


@router.get("/runs/{run_id}/export", summary="Export a persisted run as JSON, CSV or Markdown")
async def export_evaluation_run(
    run_id: uuid.UUID,
    request: Request,
    fmt: str = Query(default="json", alias="format", pattern="^(json|csv|markdown|md)$"),
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("evaluations:read")),
) -> Response:
    run = await _get_run_or_404(session, run_id)
    export_format = "markdown" if fmt == "md" else fmt
    results = (
        await session.execute(
            select(EvaluationResult)
            .where(EvaluationResult.run_id == run.id)
            .order_by(EvaluationResult.scenario_id)
        )
    ).scalars().all()
    dataset_row = await session.get(EvaluationDataset, run.dataset_id)
    body, media_type, filename = build_export(run, list(results), dataset_row, export_format)
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "Cache-Control": "no-store",
        "X-MCPGuard-Export-Rows": str(len(results)),
        "X-MCPGuard-Data-Origin": DATA_ORIGIN,
    }
    await write_audit(
        session,
        action="evaluation.run.export",
        actor=user,
        resource_type="evaluation_run",
        resource_id=str(run.id),
        details={
            "format": export_format,
            "rows": len(results),
            "baseline": run.baseline,
            "split": run.split,
            "dataset_version": run.dataset_version,
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        commit=True,
    )
    return Response(content=body, media_type=media_type, headers=headers)
