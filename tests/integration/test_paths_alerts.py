"""Alert rules, channels and incidents through the API: the refusals each route
owes (validation, another organisation's ids, built-ins, stale states) and what
a change leaves in the audit log."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from app.db.models import AlertRule, AuditEvent, Role
from app.db.session import session_scope
from app.modules.alerts.incidents import open_incident
from tests.integration.conftest import application, requires_db
from tests.integration.conftest import owner as sign_up_owner
from tests.integration.test_customer_safety import person
from tests.integration.test_operations import Receiver, channel, receiver  # noqa: F401

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]

RULE: dict[str, Any] = {"name": "Refusals", "metric": "refusals", "threshold": 5}


async def audited(action: str) -> list[AuditEvent]:
    async with session_scope() as db:
        return list(
            (await db.execute(select(AuditEvent).where(AuditEvent.action == action))).scalars()
        )


async def other_organisation(new_browser: Browser) -> httpx.AsyncClient:
    http = new_browser()
    await sign_up_owner(http, organization="Other Co", username="owner-b")
    return http


async def incident_in(organization: str, title: str = "Disk filling") -> str:
    async with session_scope() as db:
        made = await open_incident(
            db,
            organization_id=uuid.UUID(organization),
            kind="system",
            title=title,
            detail={"host": "db"},
        )
        return str(made.id)


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ({"metric": "not_a_metric"}, "unknown metric"),
        ({"threshold": None}, "give a threshold or a multiple"),
        ({"baseline_multiple": 2}, "give a threshold or a multiple"),
        (
            {"metric": "spend_vs_budget", "threshold": None, "baseline_multiple": 2},
            "no 7-day average",
        ),
        ({"metric": "block_rate", "code": "rate_limited"}, "only with the refusals metric"),
    ],
)
async def test_a_rule_that_cannot_be_judged_is_refused(
    client: httpx.AsyncClient, clean_db: None, change: dict[str, Any], why: str
) -> None:
    await sign_up_owner(client)
    refused = await client.post("/api/v1/alerts/rules", json={**RULE, **change})
    assert refused.status_code == 422
    assert why in refused.text
    assert await audited("alert_rule.created") == []


async def test_the_metric_list_names_every_metric_and_refusal_code(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await sign_up_owner(client)
    listed = (await client.get("/api/v1/alerts/metrics")).json()
    keys = {m["key"] for m in listed["metrics"]}
    assert {"refusals", "spend_vs_budget", "coverage"} <= keys
    assert "rate_limited" in listed["refusal_codes"]


async def test_a_rule_cannot_point_at_another_organisations_application_or_channel(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    await sign_up_owner(client)
    other = await other_organisation(new_browser)
    theirs = await application(other, "Theirs")

    app = await client.post("/api/v1/alerts/rules", json={**RULE, "application_id": theirs})
    assert app.status_code == 404
    assert app.json()["error"]["param"] == "application_id"
    unknown = await client.post(
        "/api/v1/alerts/rules", json={**RULE, "channel_ids": [str(uuid.uuid4())]}
    )
    assert unknown.status_code == 404
    assert unknown.json()["error"]["param"] == "channel_ids"
    assert await audited("alert_rule.created") == []


async def test_a_rule_scoped_to_an_application_with_a_refusal_code_is_kept_as_given(
    client: httpx.AsyncClient,
    clean_db: None,
    receiver: Receiver,  # noqa: F811
) -> None:
    await sign_up_owner(client)
    app_id = await application(client)
    to = await channel(client, receiver.url)
    made = await client.post(
        "/api/v1/alerts/rules",
        json={
            **RULE,
            "application_id": app_id,
            "code": "rate_limited",
            "channel_ids": [to, to],
        },
    )
    assert made.status_code == 201, made.text
    body = made.json()
    assert body["application_id"] == app_id
    assert body["channel_ids"] == [to]
    async with session_scope() as db:
        stored = await db.get(AlertRule, uuid.UUID(body["id"]))
        assert stored is not None
        assert stored.params == {"code": "rate_limited"}


async def test_changing_a_rule_checks_its_channels_and_is_audited(
    client: httpx.AsyncClient,
    clean_db: None,
    receiver: Receiver,  # noqa: F811
    new_browser: Browser,
) -> None:
    await sign_up_owner(client)
    to = await channel(client, receiver.url)
    rule = (await client.post("/api/v1/alerts/rules", json=RULE)).json()

    unknown = await client.patch(
        f"/api/v1/alerts/rules/{rule['id']}", json={"channel_ids": [str(uuid.uuid4())]}
    )
    assert unknown.status_code == 404

    changed = await client.patch(
        f"/api/v1/alerts/rules/{rule['id']}", json={"channel_ids": [to, to], "enabled": False}
    )
    assert changed.status_code == 200, changed.text
    assert changed.json()["channel_ids"] == [to]
    assert changed.json()["enabled"] is False
    (event,) = await audited("alert_rule.updated")
    assert event.before == {"channel_ids": [], "enabled": True}
    assert event.after == {"channel_ids": [to], "enabled": False}

    other = await other_organisation(new_browser)
    assert (
        await other.patch(f"/api/v1/alerts/rules/{rule['id']}", json={"enabled": True})
    ).status_code == 404
    assert (await other.delete(f"/api/v1/alerts/rules/{rule['id']}")).status_code == 404


async def test_a_built_in_rule_is_switched_off_never_removed_and_a_custom_one_is_removed(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await sign_up_owner(client)
    listed = (await client.get("/api/v1/alerts/rules")).json()
    built_in = next(r for r in listed if r["built_in"])
    refused = await client.delete(f"/api/v1/alerts/rules/{built_in['id']}")
    assert refused.status_code == 409
    assert (
        await client.patch(f"/api/v1/alerts/rules/{built_in['id']}", json={"enabled": False})
    ).status_code == 200

    custom = (await client.post("/api/v1/alerts/rules", json=RULE)).json()
    assert (await client.delete(f"/api/v1/alerts/rules/{custom['id']}")).status_code == 204
    after = {r["id"] for r in (await client.get("/api/v1/alerts/rules")).json()}
    assert custom["id"] not in after
    assert built_in["id"] in after
    (deleted,) = await audited("alert_rule.deleted")
    assert deleted.before == {"name": "Refusals", "metric": "refusals"}


async def test_a_listed_rule_names_its_open_incident(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    rule = (await client.post("/api/v1/alerts/rules", json=RULE)).json()
    async with session_scope() as db:
        made = await open_incident(
            db,
            organization_id=uuid.UUID(me["organization"]["id"]),
            kind="alert",
            title="Refusals is 9 calls",
            detail={},
            rule_id=uuid.UUID(rule["id"]),
        )
        incident = str(made.id)
    listed = {r["id"]: r for r in (await client.get("/api/v1/alerts/rules")).json()}
    assert listed[rule["id"]]["open_incident"] == incident


# --------------------------------------------------------------------------
# channels
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "url", "why"),
    [
        ("slack", "https://example.com/services/x", "hooks.slack.com"),
        ("discord", "https://discord.com/other/path", "/api/webhooks/"),
        ("slack", "ftp://hooks.slack.com/services/x", "https"),
        # The right shape, but the name resolves only to a loopback address.
        ("slack", "https://localhost/services/x", "private, local or reserved"),
    ],
)
async def test_a_channel_url_that_is_not_a_public_slack_or_discord_hook_is_refused(
    client: httpx.AsyncClient, clean_db: None, kind: str, url: str, why: str
) -> None:
    await sign_up_owner(client)
    refused = await client.post(
        "/api/v1/alerts/channels", json={"kind": kind, "name": "Ops", "url": url}
    )
    assert refused.status_code == 400
    assert why in refused.json()["error"]["message"]
    assert (await client.get("/api/v1/alerts/channels")).json() == []


async def test_a_test_message_reaches_the_channel_and_only_its_owners_can_send_it(
    client: httpx.AsyncClient,
    clean_db: None,
    receiver: Receiver,  # noqa: F811
    new_browser: Browser,
) -> None:
    await sign_up_owner(client)
    to = await channel(client, receiver.url)
    listed = (await client.get("/api/v1/alerts/channels")).json()
    assert [c["id"] for c in listed] == [to]
    assert "secret" not in listed[0]
    assert receiver.url not in str(listed)

    sent = await client.post(f"/api/v1/alerts/channels/{to}/test")
    assert sent.json() == {"ok": True, "status": 200, "error": None}
    (message,) = receiver.bodies()
    assert message["text"].startswith("Sentrara: a test message.")

    other = await other_organisation(new_browser)
    assert (await other.post(f"/api/v1/alerts/channels/{to}/test")).status_code == 404
    assert (await other.delete(f"/api/v1/alerts/channels/{to}")).status_code == 404
    assert len(receiver.seen) == 1


async def test_removing_a_channel_takes_it_off_every_rule_that_used_it(
    client: httpx.AsyncClient,
    clean_db: None,
    receiver: Receiver,  # noqa: F811
) -> None:
    await sign_up_owner(client)
    first = await channel(client, receiver.url)
    second = await channel(client, receiver.url)
    rule = (
        await client.post("/api/v1/alerts/rules", json={**RULE, "channel_ids": [first, second]})
    ).json()

    assert (await client.delete(f"/api/v1/alerts/channels/{first}")).status_code == 204
    listed = {r["id"]: r for r in (await client.get("/api/v1/alerts/rules")).json()}
    assert listed[rule["id"]]["channel_ids"] == [second]
    assert [c["id"] for c in (await client.get("/api/v1/alerts/channels")).json()] == [second]
    (deleted,) = await audited("alert_channel.deleted")
    assert deleted.before == {"kind": "slack", "name": "Ops"}


# --------------------------------------------------------------------------
# incidents
# --------------------------------------------------------------------------


async def test_an_incident_is_acknowledged_once_then_resolved_once(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    incident = await incident_in(me["organization"]["id"])

    acked = await client.post(f"/api/v1/incidents/{incident}/acknowledge")
    assert acked.status_code == 200
    assert acked.json()["status"] == "acknowledged"
    assert acked.json()["acknowledged_by"] == "owner-a"
    again = await client.post(f"/api/v1/incidents/{incident}/acknowledge")
    assert again.status_code == 409

    resolved = await client.post(f"/api/v1/incidents/{incident}/resolve", json={"reason": "fixed"})
    assert resolved.status_code == 200
    assert resolved.json()["resolved_by"] == "owner-a"
    assert resolved.json()["acknowledged_by"] == "owner-a"
    twice = await client.post(f"/api/v1/incidents/{incident}/resolve", json={"reason": "fixed"})
    assert twice.status_code == 409
    late = await client.post(f"/api/v1/incidents/{incident}/acknowledge")
    assert late.status_code == 409

    detail = (await client.get(f"/api/v1/incidents/{incident}")).json()
    assert [(t["kind"], t["member"]) for t in detail["timeline"]] == [
        ("opened", None),
        ("acknowledged", "owner-a"),
        ("resolved", "owner-a"),
    ]
    assert detail["timeline"][-1]["detail"] == {"reason": "fixed"}
    actions = [e.action for e in await audited("incident.acknowledged")] + [
        e.action for e in await audited("incident.resolved")
    ]
    assert actions == ["incident.acknowledged", "incident.resolved"]


async def test_an_unknown_resolution_reason_is_refused(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    incident = await incident_in(me["organization"]["id"])
    refused = await client.post(f"/api/v1/incidents/{incident}/resolve", json={"reason": "bored"})
    assert refused.status_code == 422
    assert (await client.get(f"/api/v1/incidents/{incident}")).json()["status"] == "open"


async def test_incidents_filter_by_state_and_kind(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    organization = me["organization"]["id"]
    first = await incident_in(organization, "First")
    second = await incident_in(organization, "Second")
    await client.post(f"/api/v1/incidents/{second}/resolve", json={"reason": "duplicate"})

    def ids(response: httpx.Response) -> set[str]:
        return {i["id"] for i in response.json()}

    assert ids(await client.get("/api/v1/incidents?status=unresolved")) == {first}
    assert ids(await client.get("/api/v1/incidents?status=resolved")) == {second}
    assert ids(await client.get("/api/v1/incidents?status=open")) == {first}
    assert ids(await client.get("/api/v1/incidents?kind=system")) == {first, second}
    assert ids(await client.get("/api/v1/incidents?kind=security")) == set()
    assert len((await client.get("/api/v1/incidents?limit=1")).json()) == 1
    assert (await client.get("/api/v1/incidents?limit=0")).status_code == 422
    assert (await client.get("/api/v1/incidents?status=closed")).status_code == 422


async def test_another_organisations_incident_cannot_be_read_or_changed(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await sign_up_owner(client)
    incident = await incident_in(me["organization"]["id"])
    other = await other_organisation(new_browser)
    assert (await other.get(f"/api/v1/incidents/{incident}")).status_code == 404
    assert (await other.post(f"/api/v1/incidents/{incident}/acknowledge")).status_code == 404
    assert (
        await other.post(f"/api/v1/incidents/{incident}/resolve", json={"reason": "fixed"})
    ).status_code == 404
    assert (await other.get("/api/v1/incidents")).json() == []
    assert (await client.get(f"/api/v1/incidents/{incident}")).json()["status"] == "open"


async def test_a_privacy_officer_reads_alerts_but_cannot_change_them(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await sign_up_owner(client)
    organization = me["organization"]["id"]
    rule = (await client.post("/api/v1/alerts/rules", json=RULE)).json()
    privacy = await person(organization, new_browser, Role.PRIVACY_OFFICER, "priv-a")
    assert (await privacy.get("/api/v1/alerts/rules")).status_code == 200
    for refused in (
        await privacy.post("/api/v1/alerts/rules", json=RULE),
        await privacy.patch(f"/api/v1/alerts/rules/{rule['id']}", json={"enabled": False}),
        await privacy.delete(f"/api/v1/alerts/rules/{rule['id']}"),
    ):
        assert refused.status_code == 403
        assert refused.json()["error"]["code"] == "INSUFFICIENT_SCOPE"
    developer = await person(organization, new_browser, Role.DEVELOPER, "dev-a")
    assert (await developer.get("/api/v1/incidents")).status_code == 403


async def test_a_security_incident_records_what_was_affected(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await sign_up_owner(client)
    opened = await client.post(
        "/api/v1/incidents/security",
        json={
            "title": "Export left on a shared drive",
            "severity": "warning",
            "categories": ["customer_ids", "customer_ids"],
            "customers_affected": 3,
            "calls_affected": 10,
            "started_at": datetime(2026, 11, 1, tzinfo=UTC).isoformat(),
            "detected_at": datetime(2026, 11, 2, tzinfo=UTC).isoformat(),
        },
    )
    assert opened.status_code == 201, opened.text
    body = opened.json()
    assert body["opened_by"] == "owner-a"
    assert body["detail"]["affected"]["categories"] == ["customer_ids"]
    assert body["detail"]["affected"]["started_at"].startswith("2026-11-01")
    (event,) = await audited("incident.security_opened")
    assert event.after is not None
    assert event.after["severity"] == "warning"
