"""Which webhook events the worker writes from a batch of records, the receiver's
signature check, and deliveries whose secret or endpoint is gone by the time
they are sent or settled."""

from __future__ import annotations

import logging
import time
import uuid
from datetime import UTC, datetime

import httpx
import pytest
from sqlalchemy import select, update

from app.core import outbound
from app.db.models import WebhookDelivery, WebhookEndpoint, WebhookEvent
from app.db.session import session_scope
from app.modules.webhooks import delivery
from app.modules.webhooks import service as webhooks
from tests.integration.conftest import drain, requires_db
from tests.integration.conftest import owner as sign_up_owner
from tests.integration.test_customers_and_limits import ask, ready
from tests.integration.test_operations import Receiver, endpoint, receiver  # noqa: F401

pytestmark = [requires_db]


def test_the_receivers_check_refuses_a_timestamp_that_is_not_a_number_or_is_old() -> None:
    body = b'{"id": "e"}'
    now = time.time()
    good = webhooks.signature("whsec_x", int(now), body)
    assert webhooks.verify("whsec_x", str(int(now)), body, f"v1={good}", now=now)
    assert not webhooks.verify("whsec_x", "yesterday", body, f"v1={good}", now=now)
    assert not webhooks.verify("whsec_x", str(int(now)), body, f"v1={good}", now=now + 301)


@pytest.mark.parametrize(
    ("signals", "code"),
    [
        ({"capacity_only": True, "findings": {"pii.email": {}}}, "not_fully_checked"),
        ({"findings": {}, "partially_checked": True}, "not_fully_checked"),
        ({"findings": {"secret.aws": {}, "pii.email": {}}}, "credential"),
        ({"findings": {"quality.empty_response": {}}}, "policy_blocked"),
        ({}, "policy_blocked"),
    ],
)
def test_a_blocked_calls_reason_code_names_the_most_serious_finding(
    signals: dict[str, object], code: str
) -> None:
    assert webhooks.reason_code(signals) == code


async def test_an_event_type_nobody_defined_is_a_programming_error(clean_db: None) -> None:
    async with session_scope() as db:
        with pytest.raises(ValueError, match="unknown webhook event"):
            await webhooks.enqueue(db, organization_id=uuid.uuid4(), kind="call.text", data={})


async def test_no_batch_or_no_subscriber_writes_no_event(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    record = {"organization_id": me["organization"]["id"], "call_id": str(uuid.uuid4())}
    async with session_scope() as db:
        assert await webhooks.from_records(db, [], accepted=set()) == 0
        assert await webhooks.from_records(db, [record], accepted=set()) == 0
        assert (await db.execute(select(WebhookEvent))).first() is None


async def test_a_batch_that_cannot_be_turned_into_events_is_logged_and_skipped(
    client: httpx.AsyncClient,
    clean_db: None,
    receiver: Receiver,  # noqa: F811
    caplog: pytest.LogCaptureFixture,
) -> None:
    me = await sign_up_owner(client)
    await endpoint(client, receiver.url, "call.blocked")
    call_id = uuid.uuid4()
    broken = {
        "organization_id": me["organization"]["id"],
        "application_id": str(uuid.uuid4()),
        "call_id": str(call_id),
        "created_at": "not a time",
        "outcome": "blocked",
    }
    with caplog.at_level(logging.ERROR, logger=webhooks.__name__):
        async with session_scope() as db:
            assert await webhooks.from_records(db, [broken], accepted={call_id}) == 0
    assert [r.getMessage() for r in caplog.records] == ["could not write webhook events"]
    async with session_scope() as db:
        assert (await db.execute(select(WebhookEvent))).first() is None


async def test_a_customer_crossing_80_percent_of_their_allowance_is_announced_once(
    client: httpx.AsyncClient,
    clean_db: None,
    receiver: Receiver,  # noqa: F811
) -> None:
    """The mock answers this question for 14 tokens: 14 of 35 is 40%, 28 is 80%."""
    _, key = await ready(client, default_monthly_allowance_tokens=35)
    await endpoint(client, receiver.url, "customer.allowance_warning")
    assert (await ask(client, key)).status_code == 200
    await drain()
    assert await delivery.run_once() == 0

    assert (await ask(client, key)).status_code == 200
    await drain()
    assert await delivery.run_once() == 1
    (event,) = receiver.bodies()
    assert event["type"] == "customer.allowance_warning"
    assert event["test"] is True
    assert event["data"]["customer_id"] == "cust_1"
    assert event["data"]["used_percent"] == 80


async def test_a_delivery_whose_secret_cannot_be_opened_fails_without_sending(
    client: httpx.AsyncClient,
    clean_db: None,
    receiver: Receiver,  # noqa: F811
) -> None:
    me = await sign_up_owner(client)
    hook = await endpoint(client, receiver.url, "incident.opened")
    async with session_scope() as db:
        await db.execute(
            update(WebhookEndpoint)
            .where(WebhookEndpoint.id == uuid.UUID(hook["id"]))
            .values(secret_ciphertext="v1.sealed-under-a-key-this-server-lost")
        )
        await webhooks.enqueue(
            db, organization_id=uuid.UUID(me["organization"]["id"]), kind="incident.opened", data={}
        )
    assert await delivery.run_once() == 1
    assert receiver.seen == []
    log = (await client.get(f"/api/v1/webhooks/{hook['id']}/deliveries")).json()
    assert log[0]["log"][0]["error"] == "secret_unreadable"
    assert log[0]["state"] == "pending"


async def test_settling_a_delivery_that_is_gone_or_finished_changes_nothing(
    client: httpx.AsyncClient,
    clean_db: None,
    receiver: Receiver,  # noqa: F811
) -> None:
    me = await sign_up_owner(client)
    await endpoint(client, receiver.url, "incident.opened")
    async with session_scope() as db:
        await webhooks.enqueue(
            db, organization_id=uuid.UUID(me["organization"]["id"]), kind="incident.opened", data={}
        )
    assert await delivery.run_once() == 1
    async with session_scope() as db:
        delivered = (await db.execute(select(WebhookDelivery))).scalar_one()
    now = datetime.now(UTC)
    failed = outbound.Sent(500, 3)
    await delivery.settle(delivered.id, failed, now)
    await delivery.settle(uuid.uuid4(), failed, now)
    async with session_scope() as db:
        again = await db.get(WebhookDelivery, delivered.id)
        assert again is not None
        assert (again.state, again.attempts) == ("delivered", 1)
