"""Exports, savings events, the activity list and the dashboard off their main
paths: ranges that are refused, a build that fails, an export that expires
before it is fetched, savings events that are not usable, every activity
filter, and a dashboard asked for while the record stream is unreachable."""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import select, update

from app.db import redis as redis_module
from app.db.models import CallRecord, Export, SavingsEvent
from app.db.redis import Purpose
from app.db.session import session_scope
from app.modules.exports import build as exports_build
from app.modules.exports import jobs as export_jobs
from app.modules.savings.service import record_savings
from tests.integration.conftest import application, requires_db
from tests.integration.conftest import owner as sign_up_owner
from tests.integration.test_operations import calls

pytestmark = [requires_db]

Browser = Callable[..., httpx.AsyncClient]
NOW = datetime.now(UTC)


def span(**change: Any) -> dict[str, Any]:
    now = datetime.now(UTC)
    return {
        "kind": "calls",
        "format": "json",
        "since": (now - timedelta(days=1)).isoformat(),
        "until": (now + timedelta(hours=1)).isoformat(),
        **change,
    }


async def with_calls(client: httpx.AsyncClient, count: int = 2) -> tuple[str, str]:
    me = await sign_up_owner(client)
    organization = me["organization"]["id"]
    app_id = await application(client)
    now = datetime.now(UTC)
    await calls(
        organization,
        app_id,
        [(now - timedelta(minutes=i + 1), f"c{i}", "allowed") for i in range(count)],
    )
    return organization, app_id


# --------------------------------------------------------------------------
# exports
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ({"since": "2026-11-01T00:00:00"}, "time zone"),
        ({"until": (NOW - timedelta(days=2)).isoformat()}, "after since"),
        ({"since": (NOW - timedelta(days=500)).isoformat()}, "at most 400 days"),
        ({"format": "zip"}, "csv or json"),
    ],
)
async def test_an_export_range_that_cannot_be_served_is_refused(
    client: httpx.AsyncClient, clean_db: None, change: dict[str, Any], why: str
) -> None:
    await sign_up_owner(client)
    refused = await client.post("/api/v1/exports", json=span(**change))
    assert refused.status_code == 422
    assert why in refused.text
    assert (await client.get("/api/v1/exports")).json() == []


async def test_an_export_over_the_row_ceiling_is_refused_before_anything_is_queued(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    await with_calls(client)
    monkeypatch.setattr(exports_build, "MAX_ROWS", 1)
    refused = await client.post("/api/v1/exports", json=span())
    assert refused.status_code == 400
    assert refused.json()["error"]["param"] == "until"
    assert (await client.get("/api/v1/exports")).json() == []


async def test_a_build_that_fails_is_marked_failed_and_cannot_be_downloaded(
    client: httpx.AsyncClient,
    clean_db: None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    await with_calls(client)
    queued = await client.post("/api/v1/exports", json=span(kind="evidence", format="csv"))
    assert queued.status_code == 202
    assert queued.json()["format"] == "zip"
    export_id = queued.json()["id"]

    async def broken(export: Export) -> Any:
        raise RuntimeError("disk full")

    monkeypatch.setattr(export_jobs, "produce", broken)
    with caplog.at_level(logging.ERROR, logger=export_jobs.__name__):
        assert await export_jobs.run_once() == 1
    assert [r.getMessage() for r in caplog.records] == ["could not build an export"]
    (row,) = (await client.get("/api/v1/exports")).json()
    assert row["status"] == "failed"
    assert (await client.get(f"/api/v1/exports/{export_id}/download")).status_code == 410


async def test_a_built_export_not_fetched_in_time_expires_and_its_archive_is_dropped(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    await with_calls(client)
    queued = await client.post("/api/v1/exports", json=span(kind="evidence"))
    export_id = queued.json()["id"]
    assert await export_jobs.run_once() == 1
    async with session_scope() as db:
        built = await db.get(Export, uuid.UUID(export_id))
        assert built is not None
        assert built.status == "ready"
        expires_at = built.expires_at
    assert expires_at is not None

    other = new_browser()
    await sign_up_owner(other, organization="Other Co", username="owner-b")
    assert (await other.get(f"/api/v1/exports/{export_id}/download")).status_code == 404

    assert await export_jobs.run_once(expires_at + timedelta(seconds=1)) == 0
    async with session_scope() as db:
        expired = await db.get(Export, uuid.UUID(export_id))
        assert expired is not None
        assert (expired.status, expired.archive) == ("expired", None)
    assert (await client.get(f"/api/v1/exports/{export_id}/download")).status_code == 410


# --------------------------------------------------------------------------
# savings events, as the worker derives them
# --------------------------------------------------------------------------


def record_with(events: Any, **values: Any) -> dict[str, Any]:
    return {
        "call_id": str(uuid.uuid4()),
        "organization_id": str(uuid.uuid4()),
        "application_id": str(uuid.uuid4()),
        "created_at": datetime.now(UTC).isoformat(),
        "provider": "groq",
        "model": "openai/gpt-oss-20b",
        "savings": events,
        **values,
    }


async def test_only_well_formed_savings_of_accepted_records_are_written(clean_db: None) -> None:
    kept = record_with(
        [
            {"mechanism": "cache", "basis": "measured", "tokens": 12, "cost_usd": "0.001"},
            "not an event",
            {"mechanism": "telepathy", "basis": "measured", "tokens": 5},
            {"mechanism": "cache", "basis": "guessed", "tokens": 5},
        ]
    )
    redelivered = record_with([{"mechanism": "cache", "basis": "measured", "tokens": 3}])
    odd = record_with({"mechanism": "cache"})
    accepted = {uuid.UUID(kept["call_id"]), uuid.UUID(odd["call_id"])}
    async with session_scope() as db:
        assert await record_savings(db, [kept, redelivered, odd], accepted=accepted) == 1
    async with session_scope() as db:
        (event,) = (await db.execute(select(SavingsEvent))).scalars()
    assert (event.mechanism, event.basis, event.tokens) == ("cache", "measured", 12)
    assert str(event.call_id) == kept["call_id"]


async def test_savings_that_cannot_be_written_cost_the_batch_nothing(
    clean_db: None, caplog: pytest.LogCaptureFixture
) -> None:
    broken = record_with(
        [{"mechanism": "cache", "basis": "measured", "tokens": 1}], created_at="not a time"
    )
    with caplog.at_level(logging.ERROR):
        async with session_scope() as db:
            written = await record_savings(db, [broken], accepted={uuid.UUID(broken["call_id"])})
    assert written == 0
    assert "could not write savings" in [r.getMessage() for r in caplog.records]


# --------------------------------------------------------------------------
# the activity list and the dashboard
# --------------------------------------------------------------------------


async def test_every_activity_filter_narrows_the_list(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    _, app_id = await with_calls(client, count=3)
    policy_id = uuid.uuid4()
    async with session_scope() as db:
        first = (
            await db.execute(select(CallRecord).order_by(CallRecord.created_at.desc()).limit(1))
        ).scalar_one()
        await db.execute(
            update(CallRecord)
            .where(CallRecord.call_id == first.call_id)
            .values(
                outcome="blocked",
                policy_id=policy_id,
                signals={
                    "findings": {"pii.aadhaar": {"prompt": 1}},
                    "decided_by": {"rules": ["no-aadhaar"]},
                },
            )
        )
    target = str(first.call_id)

    async def ids(**params: Any) -> list[str]:
        page = await client.get("/api/v1/activity", params={"application_id": app_id, **params})
        assert page.status_code == 200, page.text
        return [r["call_id"] for r in page.json()["items"]]

    assert len(await ids()) == 3
    assert await ids(outcome="blocked") == [target]
    assert await ids(policy_id=str(policy_id)) == [target]
    assert await ids(rule="no-aadhaar") == [target]
    assert await ids(category="indian_identifiers") == [target]
    assert await ids(category="secrets") == []
    assert await ids(customer=first.customer_id) == [target]
    assert await ids(since=(datetime.now(UTC) + timedelta(minutes=1)).isoformat()) == []
    assert len(await ids(until=(datetime.now(UTC) + timedelta(minutes=1)).isoformat())) == 3


@pytest.mark.parametrize(
    "params",
    [
        {"range": "custom"},
        {"range": "custom", "since": "2026-11-01T00:00:00", "until": "2026-11-02T00:00:00"},
        {"range": "custom", "since": "2026-11-02T00:00:00Z", "until": "2026-11-01T00:00:00Z"},
    ],
)
async def test_a_custom_dashboard_range_must_be_whole_zoned_and_forwards(
    client: httpx.AsyncClient, clean_db: None, params: dict[str, str]
) -> None:
    await sign_up_owner(client)
    refused = await client.get("/api/v1/dashboard", params=params)
    assert refused.status_code == 400
    assert refused.json()["error"]["param"] in ("since", "until")


async def test_the_dashboard_reads_redis_as_down_not_as_an_empty_queue(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await with_calls(client)
    up = (await client.get("/api/v1/dashboard")).json()
    assert up["health"]["redis"]["status"] == "up"
    redis_module._clients[Purpose.STREAM] = Redis.from_url(
        "redis://127.0.0.1:1/0", socket_connect_timeout=0.2, socket_timeout=0.2
    )
    try:
        down = (await client.get("/api/v1/dashboard")).json()
    finally:
        redis_module._clients.pop(Purpose.STREAM, None)
    assert down["health"]["redis"] == {"status": "down"}
    assert down["health"]["queue"] is None
