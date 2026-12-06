"""Webhook endpoints through the API: changing, rotating, removing and resending,
with the refusals each owes and what each leaves in the audit log."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from app.db.models import AuditEvent, Role, WebhookEndpoint
from app.db.session import session_scope
from app.modules.webhooks import delivery
from app.modules.webhooks import service as webhooks
from tests.integration.conftest import application, requires_db
from tests.integration.conftest import owner as sign_up_owner
from tests.integration.test_customer_safety import person
from tests.integration.test_operations import Receiver, endpoint, receiver  # noqa: F401

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]


async def audited(action: str) -> list[AuditEvent]:
    async with session_scope() as db:
        return list(
            (await db.execute(select(AuditEvent).where(AuditEvent.action == action))).scalars()
        )


async def other_organisation(new_browser: Browser) -> httpx.AsyncClient:
    http = new_browser()
    await sign_up_owner(http, organization="Other Co", username="owner-b")
    return http


async def an_event(organization: str, kind: str = "incident.opened") -> None:
    async with session_scope() as db:
        made = await webhooks.enqueue(
            db, organization_id=uuid.UUID(organization), kind=kind, data={"kind": "system"}
        )
    assert made is not None


async def test_an_endpoint_for_another_organisations_application_is_refused(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    await sign_up_owner(client)
    other = await other_organisation(new_browser)
    theirs = await application(other, "Theirs")
    refused = await client.post(
        "/api/v1/webhooks",
        json={
            "url": "https://1.1.1.1/hook",
            "events": ["call.blocked"],
            "application_id": theirs,
        },
    )
    assert refused.status_code == 404
    assert refused.json()["error"]["param"] == "application_id"
    assert (await client.get("/api/v1/webhooks")).json() == []


async def test_an_endpoint_on_a_loopback_name_is_refused_without_the_development_allowance(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await sign_up_owner(client)
    refused = await client.post(
        "/api/v1/webhooks", json={"url": "https://localhost/hook", "events": ["call.blocked"]}
    )
    assert refused.status_code == 400
    assert refused.json()["error"]["param"] == "url"


async def test_an_application_endpoint_only_hears_its_own_applications_events(
    client: httpx.AsyncClient,
    clean_db: None,
    receiver: Receiver,  # noqa: F811
) -> None:
    me = await sign_up_owner(client)
    organization = uuid.UUID(me["organization"]["id"])
    mine, sibling = await application(client, "Mine"), await application(client, "Sibling")
    made = await client.post(
        "/api/v1/webhooks",
        json={
            "url": receiver.url,
            "events": ["incident.opened", "incident.opened"],
            "application_id": mine,
            "description": "Mine only",
        },
    )
    assert made.status_code == 201, made.text
    assert made.json()["events"] == ["incident.opened"]
    assert made.json()["application_id"] == mine
    (created,) = await audited("webhook.created")
    assert created.after is not None
    assert created.after["application_id"] == mine

    async with session_scope() as db:
        assert (
            await webhooks.enqueue(
                db,
                organization_id=organization,
                application_id=uuid.UUID(sibling),
                kind="incident.opened",
                data={},
            )
            is None
        )
        assert (
            await webhooks.enqueue(
                db,
                organization_id=organization,
                application_id=uuid.UUID(mine),
                kind="incident.opened",
                data={},
            )
            is not None
        )
    assert await delivery.run_once() == 1


async def test_changing_an_endpoint_is_checked_audited_and_turning_it_back_on_clears_why_it_was_off(
    client: httpx.AsyncClient,
    clean_db: None,
    receiver: Receiver,  # noqa: F811
) -> None:
    await sign_up_owner(client)
    hook = await endpoint(client, f"{receiver.url}?token=abc", "call.blocked")

    bad = await client.patch(f"/api/v1/webhooks/{hook['id']}", json={"url": "http://example.com/x"})
    assert bad.status_code == 400
    unknown = await client.patch(f"/api/v1/webhooks/{hook['id']}", json={"events": ["call.text"]})
    assert unknown.status_code == 422

    off = await client.patch(
        f"/api/v1/webhooks/{hook['id']}",
        json={
            "url": receiver.url,
            "events": ["incident.opened", "call.blocked"],
            "description": "Ops",
            "enabled": False,
        },
    )
    assert off.status_code == 200, off.text
    body = off.json()
    assert body["enabled"] is False
    assert body["disabled_reason"] == "turned_off"
    assert body["disabled_at"] is not None
    assert body["events"] == ["call.blocked", "incident.opened"]
    assert body["description"] == "Ops"
    (changed,) = await audited("webhook.updated")
    # The query string, where a company may keep a token, never reaches the log.
    assert changed.before == {"url": receiver.url, "events": ["call.blocked"], "enabled": True}
    assert "token" not in str(changed.after)

    on = await client.patch(f"/api/v1/webhooks/{hook['id']}", json={"enabled": True})
    assert on.json()["enabled"] is True
    assert on.json()["disabled_reason"] is None
    assert on.json()["disabled_at"] is None


async def test_a_rotated_secret_signs_the_next_delivery_and_the_old_one_does_not(
    client: httpx.AsyncClient,
    clean_db: None,
    receiver: Receiver,  # noqa: F811
) -> None:
    me = await sign_up_owner(client)
    hook = await endpoint(client, receiver.url, "incident.opened")
    rotated = await client.post(f"/api/v1/webhooks/{hook['id']}/rotate-secret")
    assert rotated.status_code == 200
    new = rotated.json()["secret"]
    assert new != hook["secret"]
    assert rotated.json()["secret_hint"] != hook["secret_hint"]
    assert len(await audited("webhook.secret_rotated")) == 1

    await an_event(me["organization"]["id"])
    assert await delivery.run_once() == 1
    (got,) = receiver.seen
    headers: dict[str, Any] = got["headers"]
    stamp, signature = headers["x-sentrara-timestamp"], headers["x-sentrara-signature"]
    now = float(stamp)
    assert webhooks.verify(new, stamp, got["body"], signature, now=now)
    assert not webhooks.verify(hook["secret"], stamp, got["body"], signature, now=now)


async def test_the_list_counts_each_endpoints_deliveries_by_state(
    client: httpx.AsyncClient,
    clean_db: None,
    receiver: Receiver,  # noqa: F811
) -> None:
    me = await sign_up_owner(client)
    hook = await endpoint(client, receiver.url, "incident.opened")
    await an_event(me["organization"]["id"])
    await delivery.run_once()
    await an_event(me["organization"]["id"])

    (listed,) = (await client.get("/api/v1/webhooks")).json()
    assert (listed["delivered_7d"], listed["failed_7d"], listed["pending"]) == (1, 0, 1)
    assert listed["last_success_at"] is not None
    log = (await client.get(f"/api/v1/webhooks/{hook['id']}/deliveries?limit=1")).json()
    assert len(log) == 1
    assert (
        await client.get(f"/api/v1/webhooks/{hook['id']}/deliveries?limit=201")
    ).status_code == 422


async def test_an_endpoint_with_no_deliveries_has_an_empty_log(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await sign_up_owner(client)
    hook = await endpoint(client, "https://1.1.1.1/hook", "call.blocked")
    assert (await client.get(f"/api/v1/webhooks/{hook['id']}/deliveries")).json() == []


async def test_resending_refuses_a_pending_delivery_and_one_from_another_endpoint(
    client: httpx.AsyncClient,
    clean_db: None,
    receiver: Receiver,  # noqa: F811
) -> None:
    me = await sign_up_owner(client)
    hook = await endpoint(client, receiver.url, "incident.opened")
    await an_event(me["organization"]["id"])
    (pending,) = (await client.get(f"/api/v1/webhooks/{hook['id']}/deliveries")).json()
    base = f"/api/v1/webhooks/{hook['id']}/deliveries"

    still = await client.post(f"{base}/{pending['id']}/resend")
    assert still.status_code == 409
    assert (await client.post(f"{base}/{uuid.uuid4()}/resend")).status_code == 404
    elsewhere = await endpoint(client, receiver.url, "call.blocked")
    assert (
        await client.post(f"/api/v1/webhooks/{elsewhere['id']}/deliveries/{pending['id']}/resend")
    ).status_code == 404

    await delivery.run_once()
    resent = await client.post(f"{base}/{pending['id']}/resend")
    assert resent.status_code == 202
    (event,) = await audited("webhook.resent")
    assert event.after == {
        "event_id": pending["event_id"],
        "delivery_id": resent.json()["delivery_id"],
    }
    log = (await client.get(base)).json()
    assert [d["resent"] for d in log] == [True, False]


async def test_removing_an_endpoint_stops_it_hearing_events_and_is_audited(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    hook = await endpoint(client, "https://1.1.1.1/hook?key=1", "incident.opened")
    assert (await client.delete(f"/api/v1/webhooks/{hook['id']}")).status_code == 204
    async with session_scope() as db:
        assert await db.get(WebhookEndpoint, uuid.UUID(hook["id"])) is None
        assert (
            await webhooks.enqueue(
                db,
                organization_id=uuid.UUID(me["organization"]["id"]),
                kind="incident.opened",
                data={},
            )
            is None
        )
    (deleted,) = await audited("webhook.deleted")
    assert deleted.before == {"url": "https://1.1.1.1/hook", "events": ["incident.opened"]}


async def test_another_organisations_endpoint_is_not_found_for_every_action(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    await sign_up_owner(client)
    hook = await endpoint(client, "https://1.1.1.1/hook", "call.blocked")
    other = await other_organisation(new_browser)
    base = f"/api/v1/webhooks/{hook['id']}"
    for response in (
        await other.patch(base, json={"enabled": False}),
        await other.post(f"{base}/rotate-secret"),
        await other.delete(base),
        await other.get(f"{base}/deliveries"),
        await other.post(f"{base}/deliveries/{uuid.uuid4()}/resend"),
    ):
        assert response.status_code == 404
    (still,) = (await client.get("/api/v1/webhooks")).json()
    assert still["enabled"] is True
    assert still["secret_hint"] == hook["secret_hint"]


async def test_a_security_analyst_cannot_manage_webhooks(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await sign_up_owner(client)
    analyst = await person(me["organization"]["id"], new_browser, Role.SECURITY_ANALYST, "sec-a")
    refused = await analyst.get("/api/v1/webhooks")
    assert refused.status_code == 403
    assert refused.json()["error"]["code"] == "INSUFFICIENT_SCOPE"
