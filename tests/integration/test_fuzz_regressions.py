"""The three requests Schemathesis found crashing with 500 (seed 7, 8,938 cases)."""

from __future__ import annotations

import httpx
import pytest

from tests.integration.conftest import application, drain, mint, owner, policy, requires_db
from tests.integration.test_refusals_and_savings import ask, live_app, live_key

pytestmark = [requires_db, pytest.mark.asyncio]


async def test_a_month_outside_this_century_is_refused_not_crashed(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    for month in ("0000-01", "0001-01", "9999-12", "1999-12"):
        answered = await client.get("/api/v1/reports/monthly", params={"month": month})
        assert answered.status_code == 422, (month, answered.text)
    assert (
        await client.get("/api/v1/reports/monthly", params={"month": "2026-11"})
    ).status_code == 200


async def test_the_review_queue_filters_by_rule_and_detector(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    await policy(client, app_id, [{"id": "watch", "action": "flag", "when": {"type": "always"}}])
    assert (await ask(client, key)).status_code == 200
    await drain()

    totals = []
    for params in ({"rule": "watch"}, {"rule": "other"}, {"detector": "injection"}):
        listed = await client.get("/api/v1/review/items", params=params)
        assert listed.status_code == 200, listed.text
        totals.append(listed.json()["total"])
    assert totals == [1, 0, 0]


async def test_a_sandbox_version_past_postgres_integers_is_refused(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    app_id = await application(client)
    answered = await client.post(
        "/api/v1/sandbox",
        json={"application_id": app_id, "text": "hello", "version": 3910209568244},
    )
    assert answered.status_code == 422, answered.text
    assert answered.json()["error"]["param"] == "version"


async def test_a_nul_byte_or_a_budget_past_its_column_is_refused(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    """Found by the fuzz check: Postgres refuses NUL in text, and NUMERIC(10, 4)
    holds at most 999,999.9999. Both once answered 500."""
    await owner(client)
    named = await client.post("/api/v1/applications", json={"name": "Support\u0000Bot"})
    assert named.status_code == 422, named.text
    over = await client.post(
        "/api/v1/applications", json={"name": "Budget bot", "monthly_budget_usd": 1_000_000}
    )
    assert over.status_code == 422, over.text
    most = await client.post(
        "/api/v1/applications", json={"name": "Budget bot", "monthly_budget_usd": "999999.9999"}
    )
    assert most.status_code == 201, most.text


async def test_a_message_that_is_not_an_object_is_refused(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    """Found by the fuzz check: a string, null or an object-valued role or content
    among the messages answered 500."""
    await owner(client)
    app_id = await application(client)
    key = str((await mint(client, app_id, mode="test"))["api_key"])
    for messages in (
        ["hello"],
        [None],
        [1],
        [[{"role": "user", "content": "hi"}]],
        [{"role": {}, "content": "hi"}],
        [{"role": "user", "content": {"text": "hi"}}],
    ):
        answered = await client.post(
            "/v1/chat/completions",
            headers={"authorization": f"Bearer {key}", "x-sentrara-user": "cust-1"},
            json={"model": "demo", "messages": messages},
        )
        assert answered.status_code == 400, (messages, answered.text)
        assert answered.json()["error"]["param"] == "messages"
