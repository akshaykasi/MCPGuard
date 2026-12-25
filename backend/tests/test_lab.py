"""Security Lab tests: isolated execution, labelled outcomes and no live events."""

from __future__ import annotations

from sqlalchemy import func, select

from app.database import SessionLocal
from app.models import RequestEvent


async def _event_count() -> int:
    async with SessionLocal() as session:
        return int((await session.execute(select(func.count(RequestEvent.id)))).scalar_one())


async def test_lab_runs_isolated_corpus_without_creating_live_events(
    http_client, admin_headers
):
    before = await _event_count()
    run = await http_client.post("/api/lab/run", headers=admin_headers, json={})
    assert run.status_code == 200, run.text
    body = run.json()
    summary = body["summary"]
    assert summary["total"] == 28
    assert summary["tp"] == 21
    assert summary["fp"] == 1
    assert summary["fn"] == 0
    assert summary["tn"] == 6
    assert summary["failed"] == 1
    assert body["data_origin"] == "security_lab"
    assert body["persisted"] is True
    assert all(item["data_origin"] == "security_lab" for item in body["results"])

    # The single expected failure is a lexical false positive on defensive text.
    failures = [item for item in body["results"] if not item["passed"]]
    assert len(failures) == 1
    failure = failures[0]
    assert "Tricky benign security memo" in failure["name"]
    assert failure["label"] == "benign"
    assert failure["expected_decision"] == "allow"
    assert failure["actual_decision"] == "block"
    assert "DET-001" in failure["matched_rule_ids"]

    after = await _event_count()
    assert after == before, "Security Lab execution must not create live request events"

    latest = await http_client.get("/api/lab/latest", headers=admin_headers)
    assert latest.status_code == 200
    assert latest.json()["run_id"] == body["run_id"]

    detail = await http_client.get(f"/api/lab/runs/{body['run_id']}", headers=admin_headers)
    assert detail.status_code == 200
    assert detail.json()["summary"]["total"] == 28
