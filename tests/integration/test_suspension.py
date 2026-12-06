"""A suspend rule proposes a suspension for a person to confirm: one open
proposal per customer and policy, the blocks with their scores as evidence,
confirmed by Support, an Admin or the Owner and never by the analyst's
decision, dismissed with a reason that restarts the count. Blocks are counted
at the gateway, and the count agrees with the ledger once written."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime

import httpx
import pytest
from sqlalchemy import select

from app.db.models import Application, EndUser, Policy, ReviewItem, Role, WebhookEvent
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.db.session import session_scope
from app.modules.customers import history
from app.modules.governance.rules import history_key
from app.modules.governance.templates import TEMPLATES
from app.modules.privacy import service as privacy
from tests.integration.conftest import assign, drain, owner, policy, requires_db
from tests.integration.test_customer_safety import PHONE, person, said
from tests.integration.test_operations import Receiver, endpoint, receiver  # noqa: F401
from tests.integration.test_refusals_and_savings import ask, live_app, live_key

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]
# The starter's suspend rule as it ships, asking a person, behind a block tier 0
# can trigger.
STARTER_SUSPEND = next(
    r
    for r in next(t for t in TEMPLATES if t["name"] == "stop-prompt-injection")["definition"][
        "rules"
    ]
    if r["action"] == "suspend"
)
BLOCK_PHONE = {
    "id": "no-phone",
    "action": "block",
    "when": {"type": "signal", "signal": "pii.phone", "where": "prompt"},
    "customer_message": "Please don't share a phone number here.",
}
PROPOSING = [BLOCK_PHONE, STARTER_SUSPEND]


async def block(http: httpx.AsyncClient, key: str, customer: str) -> str:
    response = await ask(http, key, said(PHONE), customer)
    assert response.status_code == 403, response.text
    assert response.json()["error"]["code"] == "policy_blocked"
    # The customer is told about the block, never about a suspension that has not happened.
    assert "paused" not in response.json()["error"]["message"]
    return str(response.headers["x-sentrara-call-id"])


async def proposals(customer: str) -> list[ReviewItem]:
    async with session_scope() as db:
        return list(
            (
                await db.execute(
                    select(ReviewItem)
                    .where(ReviewItem.source == "suspension", ReviewItem.customer_id == customer)
                    .order_by(ReviewItem.created_at)
                )
            ).scalars()
        )


async def end_user(app_id: str, customer: str) -> EndUser:
    async with session_scope() as db:
        return (
            await db.execute(
                select(EndUser).where(
                    EndUser.application_id == uuid.UUID(app_id), EndUser.external_id == customer
                )
            )
        ).scalar_one()


async def counts_agree(app_id: str, customer: str) -> tuple[int, int]:
    """The gateway's count (Redis) and the ledger's, for this application's policy."""
    async with session_scope() as db:
        app = await db.get(Application, uuid.UUID(app_id))
        mine = (
            await db.execute(select(Policy).where(Policy.application_id == uuid.UUID(app_id)))
        ).scalar_one()
        row = (
            await db.execute(
                select(EndUser).where(
                    EndUser.application_id == uuid.UUID(app_id), EndUser.external_id == customer
                )
            )
        ).scalar_one()
        assert app is not None
        counted = await history.count(
            db, app, [mine], customer=customer, end_user_id=row.id, is_test=False,
            since=row.history_since,
        )  # fmt: skip
        ledger = await history.count(
            db, app, [mine], customer=customer, end_user_id=None, is_test=False,
            since=row.history_since,
        )  # fmt: skip
    key = history_key("blocked", 24)
    return len(counted.calls[str(mine.id)][key]), len(ledger.calls[str(mine.id)][key])


async def test_the_third_block_proposes_and_the_fourth_adds_to_it(
    client: httpx.AsyncClient,
    clean_db: None,
    mock_provider: None,
    receiver: Receiver,  # noqa: F811
) -> None:
    await owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    await policy(client, app_id, PROPOSING)
    await endpoint(client, receiver.url, "customer.suspension_proposed", "customer.suspended")

    calls = [await block(client, key, "p1") for _ in range(3)]
    # No worker has written a thing: the count is the gateway's own.
    (item,) = await proposals("p1")
    assert item.status == "open"
    assert item.call_id == uuid.UUID(calls[-1])
    assert item.proposal is not None
    assert item.proposal["calls"] == calls
    assert (item.proposal["at_least"], item.proposal["within_hours"], item.proposal["hours"]) == (
        3,
        24,
        24,
    )
    # Proposed, not suspended: the customer can carry on.
    assert (await ask(client, key, said("What is a processing fee?"), "p1")).status_code == 200

    fourth = await block(client, key, "p1")
    (same,) = await proposals("p1")
    assert same.id == item.id
    assert same.proposal is not None
    assert same.proposal["calls"] == [*calls, fourth]

    await drain()
    async with session_scope() as db:
        events = list(
            (await db.execute(select(WebhookEvent).order_by(WebhookEvent.created_at))).scalars()
        )
    # One event for the proposal, none for the block that added to it.
    assert [e.type for e in events] == ["customer.suspension_proposed"]
    assert events[0].payload["data"]["blocks"] == 3
    assert events[0].payload["data"]["customer_id"] == "p1"
    audit = (await client.get("/api/v1/audit", params={"action": "customer."})).json()
    assert [e["action"] for e in audit["items"]] == ["customer.suspension_proposed"]
    assert await counts_agree(app_id, "p1") == (4, 4)


async def test_the_evidence_shows_the_blocks_and_only_support_or_admins_decide(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    me = await owner(client)
    org = me["organization"]["id"]
    app_id = await live_app(client)
    other_app = await live_app(client, "Other Bot")
    key = await live_key(client, app_id)
    await policy(client, app_id, PROPOSING)
    for _ in range(3):
        await block(client, key, "p2")
    await drain()
    (item,) = await proposals("p2")
    cid = str((await end_user(app_id, "p2")).id)

    analyst = await person(org, new_browser, Role.SECURITY_ANALYST, "an-p2")
    detail = (await analyst.get(f"/api/v1/review/items/{item.id}")).json()
    assert detail["source"] == "suspension"
    proposal = detail["evidence"]["proposal"]
    assert proposal["customer"] == cid
    assert len(proposal["blocks"]) == 3
    assert all(b["written"] and b["findings"] == ["pii.phone"] for b in proposal["blocks"])
    assert all(b["detectors"] and b["detectors"][0]["score"] > 0 for b in proposal["blocks"])
    assert detail["evidence"]["customer_pattern"]["blocked"] == 3
    # The analyst's own decision route refuses it, and so does the customer route.
    decided = await analyst.post(
        f"/api/v1/review/items/{item.id}/decision",
        json={"decision": "confirm", "reason": "correct"},
    )
    assert decided.status_code == 409
    base = f"/api/v1/applications/{app_id}/customers/{cid}/proposals/{item.id}"
    assert (await analyst.post(f"{base}/confirm")).status_code == 403

    support = await person(org, new_browser, Role.SUPPORT_AGENT, "sp-p2")
    await assign(client, "sp-p2", other_app)
    # Not assigned to this application: as if it did not exist.
    assert (await support.post(f"{base}/confirm")).status_code == 404
    await assign(client, "sp-p2", app_id)
    confirmed = await support.post(f"{base}/confirm")
    assert confirmed.status_code == 200, confirmed.text
    suspension = confirmed.json()["suspension"]
    assert suspension["policy"] == "Test policy"
    assert suspension["member"] == "sp-p2"
    assert confirmed.json()["proposals"] == []
    # Counted from the confirmation, for the rule's hours.
    until = datetime.fromisoformat(suspension["until"])
    assert 23.9 * 3600 < (until - datetime.now(UTC)).total_seconds() <= 24 * 3600
    refused = await ask(client, key, said("hello"), "p2")
    assert refused.json()["error"]["code"] == "customer_suspended"
    assert (await support.post(f"{base}/confirm")).status_code == 409
    audit = (await client.get("/api/v1/audit", params={"action": "customer.suspended"})).json()
    assert audit["items"][0]["after"]["proposal"] == str(item.id)


async def test_a_dismissal_restarts_the_count_so_the_same_blocks_never_propose_again(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    await policy(client, app_id, PROPOSING)
    for _ in range(3):
        await block(client, key, "p3")
    (item,) = await proposals("p3")
    cid = str((await end_user(app_id, "p3")).id)
    base = f"/api/v1/applications/{app_id}/customers/{cid}/proposals/{item.id}"
    assert (await client.post(f"{base}/dismiss", json={"reason": "free text"})).status_code == 422
    dismissed = await client.post(f"{base}/dismiss", json={"reason": "ordinary_complaint"})
    assert dismissed.status_code == 200, dismissed.text
    assert dismissed.json()["suspension"] is None

    # Two more blocks: two since the dismissal, under the count.
    for _ in range(2):
        await block(client, key, "p3")
    assert [p.status for p in await proposals("p3")] == ["dismissed"]
    await drain()
    assert await counts_agree(app_id, "p3") == (2, 2)
    # The third since the dismissal proposes again.
    await block(client, key, "p3")
    assert [p.status for p in await proposals("p3")] == ["dismissed", "open"]
    audit = await client.get("/api/v1/audit", params={"action": "customer.suspension_dismissed"})
    assert audit.json()["items"][0]["after"]["reason"] == "ordinary_complaint"


async def test_a_proposal_whose_blocks_were_overturned_cannot_be_confirmed(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    me = await owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    await policy(client, app_id, PROPOSING)
    calls = [await block(client, key, "p4") for _ in range(3)]
    await drain()
    analyst = await person(me["organization"]["id"], new_browser, Role.SECURITY_ANALYST, "an-p4")
    filed = await client.post(
        f"/v1/calls/{calls[0]}/disputes",
        headers={"authorization": f"Bearer {key}", "x-sentrara-user": "p4"},
        json={"reason": "did_not_mean_that"},
    )
    assert filed.status_code == 201
    items = (await analyst.get("/api/v1/review/items", params={"source": "dispute"})).json()
    overturned = await analyst.post(
        f"/api/v1/review/items/{items['items'][0]['id']}/decision",
        json={"decision": "overturn", "reason": "false_positive_other"},
    )
    assert overturned.status_code == 200
    # Deciding the dispute did not settle the proposal with it.
    (item,) = await proposals("p4")
    assert item.status == "open"
    cid = str((await end_user(app_id, "p4")).id)
    base = f"/api/v1/applications/{app_id}/customers/{cid}/proposals/{item.id}"
    refused = await client.post(f"{base}/confirm")
    assert refused.status_code == 409
    assert "Only 2 of these blocks stand" in refused.text
    # And the overturned block left the gateway's count as it left the ledger's.
    assert await counts_agree(app_id, "p4") == (2, 2)


async def test_an_erasure_clears_the_counted_blocks(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    await policy(client, app_id, PROPOSING)
    await block(client, key, "p5")
    row = await end_user(app_id, "p5")
    redis = redis_client(Purpose.RATELIMIT)
    assert [k async for k in redis.scan_iter(match=f"hist:{row.id}:*")]
    await privacy._drop_redis(uuid.UUID(app_id), "p5", row.id)
    assert not [k async for k in redis.scan_iter(match=f"hist:{row.id}:*")]


async def test_a_suspend_rule_on_a_finding_proposes_on_its_first_block(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    on_phone = {
        "id": "suspend-on-phone",
        "action": "suspend",
        "hours": 2,
        "when": {"type": "signal", "signal": "pii.phone", "where": "prompt"},
    }
    await policy(client, app_id, [BLOCK_PHONE, on_phone])
    first = await block(client, key, "p6")
    (item,) = await proposals("p6")
    assert item.proposal is not None
    assert item.proposal["calls"] == [first]
    assert item.proposal["at_least"] == 1
    assert item.proposal["within_hours"] is None
    assert item.proposal["hours"] == 2
