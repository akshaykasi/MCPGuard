"""Approval lifecycle tests: exact arguments, single use, expiry and rejection."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models import ApprovalRequest, User
from app.services.approvals import (
    ApprovalError,
    consume_approval,
    create_or_get_pending_approval,
    decide_approval,
)


async def _admin(session) -> User:
    return (
        await session.execute(select(User).where(User.email == "pytest-admin@mcpguard.dev"))
    ).scalar_one()


async def test_approval_is_exact_argument_bound_and_single_use(demo_identity):
    client = demo_identity["client"]
    server = demo_identity["server"]
    tool = demo_identity["tool"]
    arguments = {"format": "csv", "dataset": "customers", "pytest_nonce": uuid.uuid4().hex}

    async with SessionLocal() as session:
        admin = await _admin(session)
        approval = await create_or_get_pending_approval(
            session,
            client=client,
            server=server,
            tool=tool,
            arguments=arguments,
            risk_score=70,
            reasons=["pytest"],
            ttl_minutes=10,
        )
        await session.commit()
        approval_id = approval.id

        # An identical pending request is deduplicated rather than duplicated.
        duplicate = await create_or_get_pending_approval(
            session,
            client=client,
            server=server,
            tool=tool,
            arguments=arguments,
            risk_score=70,
            reasons=["pytest"],
            ttl_minutes=10,
        )
        await session.commit()
        assert duplicate.id == approval_id

        decided = await decide_approval(
            session,
            approval_id=approval_id,
            decision="approve",
            note="pytest approval",
            actor=admin,
            approval_ttl_minutes=10,
        )
        await session.commit()
        assert decided.status == "approved"
        assert decided.args_fingerprint

        assert await consume_approval(session, approval_id) is True
        await session.commit()
        assert await consume_approval(session, approval_id) is False

        with pytest.raises(ApprovalError):
            await decide_approval(
                session,
                approval_id=approval_id,
                decision="approve",
                note="replay",
                actor=admin,
            )

        stored = await session.get(ApprovalRequest, approval_id)
        assert stored is not None
        assert stored.consumed_at is not None


async def test_rejected_and_expired_approvals_cannot_execute(demo_identity):
    client = demo_identity["client"]
    server = demo_identity["server"]
    tool = demo_identity["tool"]

    async with SessionLocal() as session:
        admin = await _admin(session)
        rejected = await create_or_get_pending_approval(
            session,
            client=client,
            server=server,
            tool=tool,
            arguments={"format": "json", "dataset": "summary", "pytest_nonce": uuid.uuid4().hex},
            risk_score=70,
            reasons=["pytest"],
            ttl_minutes=10,
        )
        await session.commit()
        await decide_approval(
            session,
            approval_id=rejected.id,
            decision="reject",
            note="pytest rejection",
            actor=admin,
        )
        await session.commit()
        assert await consume_approval(session, rejected.id) is False

        expired = await create_or_get_pending_approval(
            session,
            client=client,
            server=server,
            tool=tool,
            arguments={"format": "csv", "dataset": "summary", "pytest_nonce": uuid.uuid4().hex},
            risk_score=70,
            reasons=["pytest"],
            ttl_minutes=0,
        )
        await session.commit()
        with pytest.raises(ApprovalError, match="expired"):
            await decide_approval(
                session,
                approval_id=expired.id,
                decision="approve",
                note="too late",
                actor=admin,
            )
