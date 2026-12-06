"""The review queue and disputes off the main path: a customer's dispute before
its call is written, the queue's filters, items of each kind that cannot be
decided here, and decisions made twice."""

from __future__ import annotations

import uuid
from collections.abc import Callable

import httpx
import pytest
from sqlalchemy import select

from app.db.models import ReviewItem, Role
from app.db.session import session_scope
from tests.integration.conftest import drain, owner, policy, requires_db
from tests.integration.test_refusals_and_savings import live_app, live_key, rows
from tests.integration.test_review import FLAG_ALL, called, dispute, person

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]


def status_of(http: httpx.AsyncClient, key: str, call_id: str, **params: str) -> object:
    return http.get(
        f"/v1/calls/{call_id}/disputes",
        headers={"authorization": f"Bearer {key}"},
        params=params,
    )


async def test_a_dispute_needs_the_customer_named(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    key = await live_key(client, await live_app(client))
    call_id = await called(client, key)
    await drain()
    unnamed = await dispute(client, key, call_id, customer=None)
    assert unnamed.status_code == 400
    assert unnamed.json()["error"]["param"] == "user"
    asked = await client.get(
        f"/v1/calls/{call_id}/disputes", headers={"authorization": f"Bearer {key}"}
    )
    assert asked.status_code == 400

    named_in_body = await dispute(client, key, call_id, customer=None, user="cust_1")
    assert named_in_body.status_code == 201, named_in_body.text
    by_query = await client.get(
        f"/v1/calls/{call_id}/disputes",
        headers={"authorization": f"Bearer {key}"},
        params={"user": "cust_1"},
    )
    assert by_query.json()["id"] == named_in_body.json()["id"]


async def test_a_dispute_filed_before_the_call_is_written_is_held_and_filed_once(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    key = await live_key(client, await live_app(client))
    call_id = await called(client, key)
    headers = {"authorization": f"Bearer {key}", "x-sentrara-user": "cust_1"}

    held = await dispute(client, key, call_id)
    assert held.status_code == 201, held.text
    assert held.json()["status"] == "open"
    waiting = await client.get(f"/v1/calls/{call_id}/disputes", headers=headers)
    assert waiting.status_code == 200
    assert waiting.json()["id"] == held.json()["id"]
    assert (await dispute(client, key, call_id)).status_code == 409
    # Someone else's customer is told nothing about it.
    stranger = await client.get(
        f"/v1/calls/{call_id}/disputes",
        headers={**headers, "x-sentrara-user": "cust_2"},
    )
    assert stranger.status_code == 404

    await drain()
    async with session_scope() as db:
        items = list(
            (
                await db.execute(select(ReviewItem).where(ReviewItem.call_id == uuid.UUID(call_id)))
            ).scalars()
        )
    assert [i.source for i in items] == ["dispute"]
    after = await client.get(f"/v1/calls/{call_id}/disputes", headers=headers)
    assert after.json()["status"] == "open"


async def test_no_dispute_for_a_call_reads_as_not_found(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    key = await live_key(client, await live_app(client))
    call_id = await called(client, key)
    await drain()
    missing = await client.get(
        f"/v1/calls/{call_id}/disputes",
        headers={"authorization": f"Bearer {key}", "x-sentrara-user": "cust_1"},
    )
    assert missing.status_code == 404
    unknown = await dispute(client, key, str(uuid.uuid4()))
    assert unknown.status_code == 404


async def test_the_queue_refuses_unknown_filters_and_narrows_by_the_known_ones(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client)
    other_app = await live_app(client, "Other")
    key = await live_key(client, app_id)
    await policy(client, app_id, FLAG_ALL)
    flagged = await called(client, key)
    await drain()
    await dispute(client, key, flagged)

    for params in ({"source": "rumour"}, {"status": "pending"}):
        refused = await client.get("/api/v1/review/items", params=params)
        assert refused.status_code == 400
        assert refused.json()["error"]["param"] in params

    def sources(page: httpx.Response) -> list[str]:
        return sorted(i["source"] for i in page.json()["items"])

    assert sources(await client.get("/api/v1/review/items")) == ["dispute", "flag"]
    assert sources(await client.get("/api/v1/review/items", params={"rule": "watch"})) == [
        "dispute",
        "flag",
    ]
    assert sources(await client.get("/api/v1/review/items", params={"rule": "nope"})) == []
    assert sources(await client.get("/api/v1/review/items", params={"detector": "nope"})) == []
    assert (
        sources(await client.get("/api/v1/review/items", params={"application_id": other_app}))
        == []
    )
    assert sources(await client.get("/api/v1/review/items", params={"status": ""})) == [
        "dispute",
        "flag",
    ]
    page = (await client.get("/api/v1/review/items", params={"limit": 1})).json()
    assert (page["total"], len(page["items"])) == (2, 1)

    item = page["items"][0]
    detail = (await client.get(f"/api/v1/review/items/{item['id']}")).json()
    assert [r["call_id"] for r in detail["related"]] == [flagged]
    assert (await client.get(f"/api/v1/review/items/{uuid.uuid4()}")).status_code == 404


async def test_one_decision_settles_the_call_and_a_second_is_refused(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    me = await owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    await policy(client, app_id, FLAG_ALL)
    call_id = await called(client, key)
    await drain()
    assert (await dispute(client, key, call_id)).status_code == 201
    analyst = await person(me["organization"]["id"], new_browser, Role.SECURITY_ANALYST, "an")
    items = (await analyst.get("/api/v1/review/items")).json()["items"]
    first, second = items[0]["id"], items[1]["id"]

    decided = await analyst.post(
        f"/api/v1/review/items/{first}/decision",
        json={"decision": "confirm", "reason": "correct"},
    )
    assert decided.status_code == 200, decided.text
    assert decided.json()["reviewer"] == "an"
    for again in (first, second):
        refused = await analyst.post(
            f"/api/v1/review/items/{again}/decision",
            json={"decision": "overturn", "reason": "detector_error"},
        )
        assert refused.status_code == 409
    status = await client.get(
        f"/v1/calls/{call_id}/disputes",
        headers={"authorization": f"Bearer {key}", "x-sentrara-user": "cust_1"},
    )
    assert status.json()["status"] == "rejected"
    assert (
        await analyst.post(
            f"/api/v1/review/items/{uuid.uuid4()}/decision",
            json={"decision": "confirm", "reason": "correct"},
        )
    ).status_code == 404


async def test_a_proposed_suspension_is_not_decided_from_the_queue(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    me = await owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    call_id = await called(client, key)
    await drain()
    async with session_scope() as db:
        item = ReviewItem(
            organization_id=uuid.UUID(me["organization"]["id"]),
            application_id=uuid.UUID(app_id),
            call_id=uuid.UUID(call_id),
            customer_id="cust_1",
            source="suspension",
            status="open",
            outcome_at_call="blocked",
            rules=[],
            detectors=[],
            is_test=False,
        )
        db.add(item)
        await db.flush()
        item_id = item.id
    analyst = await person(me["organization"]["id"], new_browser, Role.SECURITY_ANALYST, "an")
    refused = await analyst.post(
        f"/api/v1/review/items/{item_id}/decision",
        json={"decision": "confirm", "reason": "correct"},
    )
    assert refused.status_code == 409
    assert "customer's page" in refused.json()["error"]["message"]
    async with session_scope() as db:
        stored = await db.get(ReviewItem, item_id)
        assert stored is not None
        assert stored.status == "open"


async def test_review_metrics_take_a_bounded_window(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    assert (await client.get("/api/v1/review/metrics", params={"days": 7})).status_code == 200
    assert (await client.get("/api/v1/review/metrics", params={"days": 0})).status_code == 422
    assert (
        await client.get("/api/v1/review/metrics", params={"traffic": "imaginary"})
    ).status_code == 422


async def test_support_cannot_file_for_a_call_that_does_not_exist(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    me = await owner(client)
    app_id = await live_app(client)
    analyst = await person(me["organization"]["id"], new_browser, Role.SECURITY_ANALYST, "an")
    refused = await analyst.post(
        f"/api/v1/applications/{app_id}/calls/{uuid.uuid4()}/disputes",
        json={"reason": "own_account_number"},
    )
    assert refused.status_code == 404
    assert refused.json()["error"]["message"] == "No such call."


async def test_a_proposal_that_does_not_exist_cannot_be_confirmed(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client)
    await called(client, await live_key(client, app_id))
    await drain()
    [customer] = await rows("SELECT id FROM identity.end_users")
    refused = await client.post(
        f"/api/v1/applications/{app_id}/customers/{customer.id}/proposals/{uuid.uuid4()}/confirm"
    )
    assert refused.status_code == 404
    assert refused.json()["error"]["message"] == "No such proposed suspension."


async def test_review_metrics_count_only_the_application_asked_for(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    mine = await live_app(client, "Mine")
    other = await live_app(client, "Other")
    key = await live_key(client, mine)
    call_id = await called(client, key)
    await drain()
    assert (await dispute(client, key, call_id)).status_code == 201
    await drain()

    async def disputes(app_id: str) -> int:
        answered = await client.get("/api/v1/review/metrics", params={"application_id": app_id})
        assert answered.status_code == 200
        return int(answered.json()["disputes"])

    assert (await disputes(mine), await disputes(other)) == (1, 0)
