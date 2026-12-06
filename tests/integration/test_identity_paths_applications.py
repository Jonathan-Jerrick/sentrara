"""Applications, their provider connection and API keys: the refusals and edges
the gateway-key tests leave out, against real Postgres. The provider is mocked."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select, update

from app.db.models import ApiKey, AuditEvent, ProviderConnection, Role
from app.db.session import session_scope
from app.providers import client as provider_client
from tests.integration.conftest import (
    add_member,
    application,
    connect,
    key,
    mint,
    owner,
    requires_db,
    sign_in,
)
from tests.integration.test_security_fixes import stale

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]


async def audited(action: str) -> list[AuditEvent]:
    async with session_scope() as db:
        rows = await db.execute(
            select(AuditEvent).where(AuditEvent.action == action).order_by(AuditEvent.at)
        )
        return list(rows.scalars().all())


def error(response: httpx.Response) -> dict[str, Any]:
    body: dict[str, Any] = response.json()["error"]
    return body


def provider_answers(monkeypatch: pytest.MonkeyPatch, status: int) -> None:
    """The provider's key check, answering `status` from now on."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json={"data": []})

    monkeypatch.setattr(
        provider_client, "_singleton", httpx.AsyncClient(transport=httpx.MockTransport(handler))
    )


# --------------------------------------------------------------------------
# applications
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "required"),
    [
        ({}, True),
        ({"use_case": "customer_facing"}, True),
        ({"use_case": "internal"}, False),
        ({"use_case": "decision_support"}, False),
        ({"use_case": "internal", "require_customer_id": True}, True),
        ({"require_customer_id": False}, False),
    ],
)
async def test_customer_ids_are_required_by_default_only_for_customer_facing_apps(
    client: httpx.AsyncClient, clean_db: None, body: dict[str, Any], required: bool
) -> None:
    await owner(client)
    created = await client.post("/api/v1/applications", json={"name": "Bot", **body})
    assert created.status_code == 201, created.text
    assert created.json()["require_customer_id"] is required


async def test_settings_given_at_creation_are_stored_and_audited(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    created = await client.post(
        "/api/v1/applications",
        json={
            "name": "  Loans Bot  ",
            "topic_scope": ["personal loans"],
            "allowed_models": ["openai/gpt-oss-20b"],
            "monthly_budget_usd": "125.5",
            "latency_budget_ms": None,
        },
    )
    assert created.status_code == 201
    body = created.json()
    assert (body["name"], body["slug"]) == ("Loans Bot", "loans-bot")
    assert body["topic_scope"] == ["personal loans"]
    assert body["monthly_budget_usd"] == 125.5
    # An explicit null keeps the default rather than writing nothing.
    assert body["latency_budget_ms"] > 0
    assert (body["connection"], body["live_keys"]) == (None, 0)
    (event,) = await audited("application.created")
    assert event.after is not None
    assert event.after["monthly_budget_usd"] == "125.5000"


async def test_slugs_are_unique_within_an_organisation_only(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    await owner(client)
    slugs = []
    for name in ["Support Bot", "support bot", "!!!"]:
        created = await client.post("/api/v1/applications", json={"name": name})
        slugs.append(created.json()["slug"])
    assert slugs == ["support-bot", "support-bot-2", "application"]
    async with new_browser() as other:
        await owner(other, organization="Other Co", username="owner-b")
        theirs = await other.post("/api/v1/applications", json={"name": "Support Bot"})
    assert theirs.json()["slug"] == "support-bot"


async def test_a_key_rate_limit_above_the_platform_ceiling_is_refused(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    created = await client.post(
        "/api/v1/applications", json={"name": "Bot", "key_rate_limit_rpm": 6001}
    )
    assert created.status_code == 400
    assert error(created)["param"] == "key_rate_limit_rpm"
    assert (await client.get("/api/v1/applications")).json() == []

    app_id = await application(client)
    patched = await client.patch(
        f"/api/v1/applications/{app_id}", json={"key_rate_limit_rpm": 6001}
    )
    assert patched.status_code == 400
    at_ceiling = await client.patch(
        f"/api/v1/applications/{app_id}", json={"key_rate_limit_rpm": 6000}
    )
    assert at_ceiling.json()["key_rate_limit_rpm"] == 6000


async def test_starter_topics_are_written_only_into_an_empty_scope(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    app_id = await application(client)
    starter = {"topic_scope": ["loans", "EMIs"], "topics_if_empty": True}

    first = await client.patch(f"/api/v1/applications/{app_id}", json=starter)
    assert first.status_code == 200
    assert first.json()["topic_scope"] == ["loans", "EMIs"]

    await client.patch(f"/api/v1/applications/{app_id}", json={"topic_scope": ["mine"]})
    again = await client.patch(
        f"/api/v1/applications/{app_id}", json={**starter, "topic_scope": ["other"]}
    )
    assert again.status_code == 409
    assert (await client.get(f"/api/v1/applications/{app_id}")).json()["topic_scope"] == ["mine"]


async def test_a_patch_that_changes_nothing_is_not_audited_and_one_that_does_names_only_that(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    app_id = await application(client)
    current = (await client.get(f"/api/v1/applications/{app_id}")).json()

    same = await client.patch(
        f"/api/v1/applications/{app_id}",
        json={"cache_enabled": current["cache_enabled"], "name": None},
    )
    assert same.status_code == 200
    assert await audited("application.updated") == []

    flipped = not current["cache_enabled"]
    renamed = await client.patch(
        f"/api/v1/applications/{app_id}", json={"name": "  Loans Bot ", "cache_enabled": flipped}
    )
    assert renamed.json()["name"] == "Loans Bot"
    (event,) = await audited("application.updated")
    assert event.after == {"name": "Loans Bot", "cache_enabled": flipped}
    assert event.before == {"name": "Support Bot", "cache_enabled": current["cache_enabled"]}


async def test_an_unknown_setting_cannot_be_written(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    app_id = await application(client)
    other_org = str(uuid.uuid4())
    response = await client.patch(
        f"/api/v1/applications/{app_id}", json={"organization_id": other_org}
    )
    assert response.status_code == 422


async def test_deleting_an_application_audits_what_it_was_and_it_is_gone(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    await owner(client)
    app_id = await application(client)
    await connect(client, app_id)
    await mint(client, app_id)

    assert (await client.delete(f"/api/v1/applications/{app_id}")).status_code == 204
    assert (await client.get(f"/api/v1/applications/{app_id}")).status_code == 404
    (event,) = await audited("application.deleted")
    assert event.before is not None
    assert event.before["name"] == "Support Bot"
    async with session_scope() as db:
        assert (await db.execute(select(ApiKey))).first() is None
        assert (await db.execute(select(ProviderConnection))).first() is None


async def test_a_developer_reads_applications_but_cannot_change_them(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    app_id = await application(client)
    secret = await add_member(me["organization"]["id"], Role.DEVELOPER, "dev-1")
    async with new_browser() as dev:
        assert (await sign_in(dev, "dev-1", secret)).status_code == 200
        assert (await dev.get(f"/api/v1/applications/{app_id}")).status_code == 200
        writes = [
            await dev.patch(f"/api/v1/applications/{app_id}", json={"name": "Mine"}),
            await dev.delete(f"/api/v1/applications/{app_id}"),
            await dev.post("/api/v1/applications", json={"name": "New"}),
        ]
    assert [r.status_code for r in writes] == [403, 403, 403]
    assert {error(r)["code"] for r in writes} == {"INSUFFICIENT_SCOPE"}
    assert len((await client.get("/api/v1/applications")).json()) == 1


# --------------------------------------------------------------------------
# the provider connection
# --------------------------------------------------------------------------


async def test_an_unknown_provider_or_a_missing_key_is_refused(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    await owner(client)
    app_id = await application(client)
    unknown = await client.put(
        f"/api/v1/applications/{app_id}/provider", json={"provider": "acme-ai", "api_key": key()}
    )
    keyless = await client.put(f"/api/v1/applications/{app_id}/provider", json={"provider": "groq"})
    blank = await client.put(
        f"/api/v1/applications/{app_id}/provider", json={"provider": "groq", "api_key": " " * 9}
    )
    assert (unknown.status_code, keyless.status_code, blank.status_code) == (404, 400, 400)
    assert error(unknown)["param"] == "provider"
    assert error(keyless)["param"] == error(blank)["param"] == "api_key"
    state = (await client.get(f"/api/v1/applications/{app_id}/provider")).json()
    assert state["connection"] is None
    # The choices offered say which providers need a key.
    needs = {p["id"]: p["needs_key"] for p in state["providers"]}
    assert (needs["demo"], needs["groq"]) == (False, True)


async def test_the_demo_model_connects_without_a_key_and_checks_without_a_call(
    client: httpx.AsyncClient, clean_db: None, provider_rejects: None
) -> None:
    """The provider would reject anything; the demo model never asks it."""
    await owner(client)
    app_id = await application(client)
    connected = await client.put(
        f"/api/v1/applications/{app_id}/provider",
        json={"provider": "demo", "api_key": "ignored-key-value", "default_model": " demo "},
    )
    assert connected.status_code == 200
    body = connected.json()
    assert (body["demo"], body["verified"], body["key_hint"]) == (True, True, "")
    assert body["default_model"] == "demo"
    checked = await client.post(f"/api/v1/applications/{app_id}/provider/check")
    assert checked.json()["verified"] is True
    async with session_scope() as db:
        row = (await db.execute(select(ProviderConnection))).scalar_one()
    assert (row.ciphertext, row.nonce) == ("", "")


async def test_replacing_the_key_needs_a_fresh_code_and_keeps_the_old_one_without(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    await owner(client)
    app_id = await application(client)
    await connect(client, app_id)
    before = (await client.get(f"/api/v1/applications/{app_id}/provider")).json()["connection"]
    await stale("owner-a")

    refused = await client.put(
        f"/api/v1/applications/{app_id}/provider", json={"provider": "groq", "api_key": key()}
    )
    assert error(refused)["code"] == "STEP_UP_REQUIRED"
    after = (await client.get(f"/api/v1/applications/{app_id}/provider")).json()["connection"]
    assert after["key_revision"] == before["key_revision"]


async def test_a_replaced_key_is_audited_and_its_retention_confirmation_is_redone(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    await owner(client)
    app_id = await application(client)
    await connect(client, app_id)
    first = (await client.get(f"/api/v1/applications/{app_id}/provider")).json()["connection"]
    confirmed = await client.put(
        f"/api/v1/applications/{app_id}/provider/zero-data-retention",
        json={"zero_data_retention": True, "key_revision": first["key_revision"]},
    )
    assert confirmed.json()["zero_data_retention"] is True
    assert confirmed.json()["zdr_confirmed_at"] is not None

    await connect(client, app_id)
    second = (await client.get(f"/api/v1/applications/{app_id}/provider")).json()["connection"]
    assert second["key_revision"] != first["key_revision"]
    assert (second["zero_data_retention"], second["zdr_confirmed_at"]) == (False, None)
    events = await audited("provider.connected")
    assert events[0].before is None
    assert events[1].before == {
        "provider": "groq",
        "key_hint": first["key_hint"],
        "default_model": "",
    }

    # A confirmation made against the replaced key is refused.
    stale_confirmation = await client.put(
        f"/api/v1/applications/{app_id}/provider/zero-data-retention",
        json={"zero_data_retention": True, "key_revision": first["key_revision"]},
    )
    assert stale_confirmation.status_code == 409
    shown = (await client.get(f"/api/v1/applications/{app_id}/provider")).json()["connection"]
    assert shown["zero_data_retention"] is False


async def test_retention_can_be_turned_off_and_is_audited_both_ways(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    await owner(client)
    app_id = await application(client)
    await connect(client, app_id)
    revision = (await client.get(f"/api/v1/applications/{app_id}/provider")).json()["connection"][
        "key_revision"
    ]
    url = f"/api/v1/applications/{app_id}/provider/zero-data-retention"
    await client.put(url, json={"zero_data_retention": True, "key_revision": revision})
    off = await client.put(url, json={"zero_data_retention": False, "key_revision": revision})
    assert (off.json()["zero_data_retention"], off.json()["zdr_confirmed_at"]) == (False, None)
    async with session_scope() as db:
        row = (await db.execute(select(ProviderConnection))).scalar_one()
    assert row.zdr_confirmed_by is None
    assert [(e.before, e.after) for e in await audited("provider.zero_data_retention")] == [
        ({"zero_data_retention": False}, {"zero_data_retention": True, "provider": "groq"}),
        ({"zero_data_retention": True}, {"zero_data_retention": False, "provider": "groq"}),
    ]


async def test_retention_and_checks_need_a_connection_first(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    app_id = await application(client)
    retention = await client.put(
        f"/api/v1/applications/{app_id}/provider/zero-data-retention",
        json={"zero_data_retention": True, "key_revision": "0" * 16},
    )
    check = await client.post(f"/api/v1/applications/{app_id}/provider/check")
    assert (retention.status_code, check.status_code) == (400, 400)


async def test_a_check_asks_the_provider_about_the_stored_key_now(
    client: httpx.AsyncClient,
    clean_db: None,
    provider_accepts: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await owner(client)
    app_id = await application(client)
    await connect(client, app_id)
    check = f"/api/v1/applications/{app_id}/provider/check"
    assert (await client.post(check)).json()["verified"] is True

    # The key was revoked at the provider since it was connected.
    provider_answers(monkeypatch, 401)
    revoked = await client.post(check)
    assert revoked.status_code == 200
    assert revoked.json()["verified"] is False
    assert "rejected" in revoked.json()["detail"]
    # Recorded, so the page shows it without asking again.
    shown = (await client.get(f"/api/v1/applications/{app_id}")).json()["connection"]
    assert (shown["verified"], shown["checked_at"]) == (False, revoked.json()["checked_at"])


async def test_a_connection_to_a_provider_no_longer_offered_is_shown_and_not_checked(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    await owner(client)
    app_id = await application(client)
    await connect(client, app_id)
    async with session_scope() as db:
        await db.execute(update(ProviderConnection).values(provider="retired-ai"))

    shown = (await client.get(f"/api/v1/applications/{app_id}/provider")).json()["connection"]
    assert (shown["provider"], shown["label"], shown["notes"]) == ("retired-ai", "retired-ai", "")
    assert (shown["demo"], shown["processing_note"]) == (False, "")
    check = await client.post(f"/api/v1/applications/{app_id}/provider/check")
    assert check.status_code == 400
    assert "retired-ai" in error(check)["message"]


# --------------------------------------------------------------------------
# API keys
# --------------------------------------------------------------------------


async def test_a_test_key_needs_no_fresh_code_but_a_live_one_does(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    app_id = await application(client)
    await stale("owner-a")

    test_key = await client.post(f"/api/v1/applications/{app_id}/keys", json={"mode": "test"})
    live_key = await client.post(f"/api/v1/applications/{app_id}/keys", json={"mode": "live"})
    assert test_key.status_code == 201
    assert test_key.json()["key"]["mode"] == "test"
    assert error(live_key)["code"] == "STEP_UP_REQUIRED"
    assert [
        k["mode"] for k in (await client.get(f"/api/v1/applications/{app_id}/keys")).json()
    ] == ["test"]


async def test_a_minted_key_carries_its_expiry_and_normalised_allow_list(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    app_id = await application(client)
    minted = await mint(
        client,
        app_id,
        name="  backend  ",
        expires_in_days=30,
        ip_allowlist=[" 10.0.0.1 ", "10.0.0.0/24", "10.0.0.1", "2001:db8::1"],
    )
    shown = minted["key"]
    assert shown["name"] == "backend"
    assert shown["ip_allowlist"] == ["10.0.0.0/24", "10.0.0.1/32", "2001:db8::1/128"]
    ends = datetime.fromisoformat(shown["expires_at"])
    assert timedelta(days=29, hours=23) < ends - datetime.now(UTC) <= timedelta(days=30)
    (event,) = await audited("api_key.created")
    assert event.after is not None
    assert event.after["expires_at"] == shown["expires_at"]
    # Only the prefix is ever stored or shown again.
    assert minted["api_key"] not in str(event.after)


async def test_revoking_twice_is_recorded_once_and_an_unknown_key_is_a_404(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    await owner(client)
    app_id = await application(client)
    other_app = await application(client, "Other Bot")
    minted = await mint(client, app_id)
    key_id = minted["key"]["id"]

    first = await client.delete(f"/api/v1/applications/{app_id}/keys/{key_id}")
    second = await client.delete(f"/api/v1/applications/{app_id}/keys/{key_id}")
    assert first.json()["revoked_at"] == second.json()["revoked_at"] is not None
    assert len(await audited("api_key.revoked")) == 1

    # A real key, through the wrong application, looks as missing as a made-up one.
    wrong_app = await client.delete(f"/api/v1/applications/{other_app}/keys/{key_id}")
    made_up = await client.delete(f"/api/v1/applications/{app_id}/keys/{uuid.uuid4()}")
    assert (wrong_app.status_code, made_up.status_code) == (404, 404)


async def test_only_a_working_key_can_be_rotated(client: httpx.AsyncClient, clean_db: None) -> None:
    await owner(client)
    app_id = await application(client)
    revoked = await mint(client, app_id)
    expired = await mint(client, app_id)
    await client.delete(f"/api/v1/applications/{app_id}/keys/{revoked['key']['id']}")
    async with session_scope() as db:
        await db.execute(
            update(ApiKey)
            .where(ApiKey.id == uuid.UUID(expired["key"]["id"]))
            .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )

    for dead in (revoked, expired):
        response = await client.post(
            f"/api/v1/applications/{app_id}/keys/{dead['key']['id']}/rotate"
        )
        assert response.status_code == 409
    assert len((await client.get(f"/api/v1/applications/{app_id}/keys")).json()) == 2
    assert await audited("api_key.rotated") == []
    missing = await client.post(f"/api/v1/applications/{app_id}/keys/{uuid.uuid4()}/rotate")
    assert missing.status_code == 404


async def test_rotation_never_extends_a_key_that_ends_sooner_than_the_overlap(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    app_id = await application(client)
    old = await mint(client, app_id, name="short-lived", expires_in_days=1)
    soon = datetime.now(UTC) + timedelta(hours=2)
    async with session_scope() as db:
        await db.execute(
            update(ApiKey).where(ApiKey.id == uuid.UUID(old["key"]["id"])).values(expires_at=soon)
        )

    rotated = await client.post(f"/api/v1/applications/{app_id}/keys/{old['key']['id']}/rotate")
    assert rotated.status_code == 201
    # The replacement inherits the old key's end, as its other settings.
    assert datetime.fromisoformat(rotated.json()["key"]["expires_at"]) == soon
    keys = {k["id"]: k for k in (await client.get(f"/api/v1/applications/{app_id}/keys")).json()}
    assert datetime.fromisoformat(keys[old["key"]["id"]]["expires_at"]) == soon
    (event,) = await audited("api_key.rotated")
    assert event.after is not None
    assert event.after["old_key_expires_at"] == soon.isoformat()


async def test_rotating_a_test_key_needs_no_fresh_code_but_a_live_one_does(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    app_id = await application(client)
    test_key = await mint(client, app_id, mode="test")
    live_key = await mint(client, app_id, mode="live")
    await stale("owner-a")

    test_rotated = await client.post(
        f"/api/v1/applications/{app_id}/keys/{test_key['key']['id']}/rotate"
    )
    live_rotated = await client.post(
        f"/api/v1/applications/{app_id}/keys/{live_key['key']['id']}/rotate"
    )
    assert test_rotated.status_code == 201
    assert test_rotated.json()["key"]["mode"] == "test"
    assert error(live_rotated)["code"] == "STEP_UP_REQUIRED"
    keys = {k["id"]: k for k in (await client.get(f"/api/v1/applications/{app_id}/keys")).json()}
    # The live key was left exactly as it was.
    assert keys[live_key["key"]["id"]]["expires_at"] is None
    assert len(keys) == 3
