"""A dispute sent the moment a block arrives, before the worker has written the
call, was answered 404 "No such call for this customer"; the same request a second
later got 201. Now a customer's own call of the last ten minutes can be disputed
before it is written: the dispute is held and filed when the record arrives. It is
still impossible to dispute another customer's call."""

from __future__ import annotations

import asyncio
import uuid

import httpx
import pytest
from sqlalchemy import select

from app.db.models import Dispute, ReviewItem
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.db.session import session_scope
from app.modules.review import held
from tests.integration.conftest import application, drain, mint, owner, policy, requires_db
from tests.integration.test_customer_safety import PHONE
from tests.integration.test_refusals_and_savings import live_app, live_key

pytestmark = [requires_db, pytest.mark.asyncio]

MODEL = "groq/openai/gpt-oss-20b"
BLOCK_PHONE = {
    "id": "no-phone",
    "action": "block",
    "when": {"type": "signal", "signal": "pii.phone", "where": "prompt"},
    "customer_message": "Please don't share phone numbers here.",
}


async def blocked_call(client: httpx.AsyncClient, key: str, customer: str) -> str:
    response = await client.post(
        "/v1/chat/completions",
        headers={"authorization": f"Bearer {key}", "x-sentrara-user": customer},
        json={"model": MODEL, "messages": [{"role": "user", "content": PHONE}]},
    )
    assert response.status_code == 403
    return response.headers["x-sentrara-call-id"]


async def dispute(
    client: httpx.AsyncClient, key: str, call_id: str, customer: str
) -> httpx.Response:
    return await client.post(
        f"/v1/calls/{call_id}/disputes",
        headers={"authorization": f"Bearer {key}", "x-sentrara-user": customer},
        json={"reason": "did_not_mean_that"},
    )


async def test_a_dispute_before_the_record_is_written_is_held_and_filed(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    await policy(client, app_id, [BLOCK_PHONE])
    call_id = await blocked_call(client, key, "quick")

    # At once, before the worker: accepted, and held.
    early = await dispute(client, key, call_id, "quick")
    assert early.status_code == 201, early.text
    body = early.json()
    assert (body["status"], body["filed_by"], body["call_id"]) == ("open", "customer", call_id)
    # Pressed twice: one dispute.
    assert (await dispute(client, key, call_id, "quick")).status_code == 409
    async with session_scope() as db:
        assert (await db.execute(select(Dispute))).scalars().all() == []

    await drain()
    async with session_scope() as db:
        (row,) = (await db.execute(select(Dispute))).scalars().all()
        (item,) = (await db.execute(select(ReviewItem))).scalars().all()
    # The same dispute the customer was given, filed with its review item.
    assert str(row.id) == body["id"]
    assert str(row.call_id) == call_id
    assert (row.customer_id, row.reason, row.filed_by) == ("quick", "did_not_mean_that", "customer")
    assert (item.source, item.dispute_id) == ("dispute", row.id)
    assert await redis_client(Purpose.RATELIMIT).get(f"dispute:held:{call_id}") is None
    # And once written, a second dispute is refused as before.
    assert (await dispute(client, key, call_id, "quick")).status_code == 409


async def test_nobody_can_dispute_another_customers_unwritten_call(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client)
    other_app = await live_app(client, "Other bot")
    key = await live_key(client, app_id)
    other_key = await live_key(client, other_app)
    await policy(client, app_id, [BLOCK_PHONE])
    call_id = await blocked_call(client, key, "victim")

    # Another customer, another application, a call that never was: one answer.
    for api_key, customer, target in (
        (key, "intruder", call_id),
        (other_key, "victim", call_id),
        (key, "victim", str(uuid.uuid4())),
    ):
        refused = await dispute(client, api_key, target, customer)
        assert refused.status_code == 404
        assert refused.json()["error"]["message"] == "No such call for this customer."
    await drain()
    async with session_scope() as db:
        assert (await db.execute(select(Dispute))).scalars().all() == []


async def test_the_race_a_dispute_and_the_worker_at_the_same_moment(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    """The worker writing the call and the dispute arriving together still file
    exactly one dispute, whoever gets there first."""
    await owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    await policy(client, app_id, [BLOCK_PHONE])
    calls = [await blocked_call(client, key, f"racer-{i}") for i in range(6)]
    results = await asyncio.gather(
        drain(), *(dispute(client, key, c, f"racer-{i}") for i, c in enumerate(calls))
    )
    answers = results[1:]
    assert [a.status_code for a in answers] == [201] * 6, [a.text for a in answers]
    await drain()
    async with session_scope() as db:
        filed = (await db.execute(select(Dispute))).scalars().all()
        items = (await db.execute(select(ReviewItem))).scalars().all()
    assert sorted(str(d.call_id) for d in filed) == sorted(calls)
    assert {str(d.id) for d in filed} == {a.json()["id"] for a in answers}
    assert len(items) == 6


async def test_a_dispute_for_a_call_that_never_arrives_expires(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    """Held with an expiry: nothing to attach it to, nothing left behind."""
    await owner(client)
    app_id = await application(client)
    key = (await mint(client, app_id, mode="test"))["api_key"]
    ghost = uuid.uuid4()
    # The gateway remembered the call (its record queued), then lost it.
    await held.remember({"call_id": str(ghost), "application_id": app_id, "customer_id": "lost"})
    accepted = await dispute(client, key, str(ghost), "lost")
    assert accepted.status_code == 201
    redis = redis_client(Purpose.RATELIMIT)
    ttl = await redis.ttl(f"dispute:held:{ghost}")
    assert 0 < ttl <= held.HOLD_S
    assert 0 < await redis.ttl(f"call:owner:{ghost}") <= held.RECENT_S
    await drain()
    async with session_scope() as db:
        assert (await db.execute(select(Dispute))).scalars().all() == []


async def test_the_customer_sees_where_their_dispute_stands_and_nobody_else_does(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    await policy(client, app_id, [BLOCK_PHONE])
    call_id = await blocked_call(client, key, "asker")

    async def status(customer: str) -> httpx.Response:
        return await client.get(
            f"/v1/calls/{call_id}/disputes",
            headers={"authorization": f"Bearer {key}", "x-sentrara-user": customer},
        )

    assert (await status("asker")).status_code == 404
    filed = await dispute(client, key, call_id, "asker")
    # Held, not yet written: still shown, as open.
    held_view = await status("asker")
    assert held_view.status_code == 200
    assert held_view.json()["status"] == "open"
    assert held_view.json()["id"] == filed.json()["id"]
    await drain()
    written = await status("asker")
    assert written.json()["status"] == "open"
    assert written.json()["id"] == filed.json()["id"]
    assert (await status("someone-else")).status_code == 404


async def test_a_dispute_being_filed_still_reads_as_open(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    """The worker takes a held dispute before its filing commits; a status asked
    for in between answered 404 for a dispute the customer had just filed."""
    await owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    await policy(client, app_id, [BLOCK_PHONE])
    call_id = await blocked_call(client, key, "between")
    filed = await dispute(client, key, call_id, "between")
    assert filed.status_code == 201

    # Claimed as the worker claims it, the row not yet written.
    claimed = await held.claim(uuid.UUID(call_id))
    assert claimed is not None
    assert str(claimed.id) == filed.json()["id"]
    assert await held.claim(uuid.UUID(call_id)) is None
    seen = await client.get(
        f"/v1/calls/{call_id}/disputes",
        headers={"authorization": f"Bearer {key}", "x-sentrara-user": "between"},
    )
    assert seen.status_code == 200, seen.text
    assert (seen.json()["status"], seen.json()["id"]) == ("open", filed.json()["id"])
    ttl = await redis_client(Purpose.RATELIMIT).ttl(f"dispute:filing:{call_id}")
    assert 0 < ttl <= held.FILING_S
