"""Shared pagination and timestamp helpers for API routers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from fastapi import HTTPException, Query, status
from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession


def pagination_query(
    page: int = Query(default=1, ge=1, le=100_000),
    page_size: int = Query(default=25, ge=1, le=200),
) -> tuple[int, int]:
    return page, page_size


def page_meta(total: int, page: int, page_size: int) -> dict[str, Any]:
    pages = (total + page_size - 1) // page_size if page_size else 0
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": pages,
        "has_next": page < pages,
        "has_previous": page > 1,
    }


def paginated(items: Iterable[Any], total: int, page: int, page_size: int) -> dict[str, Any]:
    return {"items": list(items), "pagination": page_meta(total, page, page_size)}


async def count_statement(session: AsyncSession, statement: Select) -> int:
    subquery = statement.order_by(None).limit(None).offset(None).subquery()
    return int(
        (await session.execute(select(func.count()).select_from(subquery))).scalar_one()
    )


async def paginate_statement(
    session: AsyncSession,
    statement: Select,
    page: int,
    page_size: int,
) -> tuple[list[Any], int]:
    total = await count_statement(session, statement)
    rows = (
        await session.execute(statement.offset((page - 1) * page_size).limit(page_size))
    ).scalars().all()
    return list(rows), total


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def validate_window(
    start: datetime | None,
    end: datetime | None,
    *,
    default_hours: int | None = None,
) -> tuple[datetime | None, datetime | None]:
    start = ensure_utc(start)
    end = ensure_utc(end)
    if start and end and start >= end:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="The start of the window must be before the end.",
        )
    if start is None and default_hours:
        start = utcnow() - timedelta(hours=default_hours)
    if end is None:
        end = utcnow()
    return start, end


def bounded_hours(hours: int = Query(default=24, ge=1, le=24 * 90)) -> int:
    return hours
