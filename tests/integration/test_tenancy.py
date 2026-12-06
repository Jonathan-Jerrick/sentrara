"""Organisation A can never read or change organisation B's data.

Each test gives B something real — an application, a key, a policy, a call, an
audit trail — then has A's Owner ask for it by id. Every answer must be the same
404 a missing id gets, so A cannot even learn that B's ids exist.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from sqlalchemy import select, text

from app.db.models import CallRecord
from app.db.session import session_scope
from app.modules.ledger.writer import append_batch
from app.modules.review.service import from_call, queue
from tests.integration.conftest import application, mint, owner, requires_db

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]


def call(org: str, app: str, **overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "call_id": str(uuid.uuid4()),
        "organization_id": org,
        "application_id": app,
        "created_at": datetime.now(UTC).isoformat(),
        "provider": "groq",
        "model": "openai/gpt-oss-20b",
        "status": "ok",
        "tokens_in": 10,
        "tokens_out": 5,
        "cost_usd": "0.001",
        "latency_ms": 120.0,
        "prompt_sha256": "a" * 64,
        "risk_score": 0.0,
        "outcome": "allowed",
    }
    body.update(overrides)
    return body


async def record(org: str, app: str, count: int = 1) -> list[str]:
    calls = [call(org, app) for _ in range(count)]
    async with session_scope() as db:
        await append_batch(db, uuid.UUID(org), calls)
    return [c["call_id"] for c in calls]


@pytest.fixture
async def two_orgs(client: httpx.AsyncClient, clean_db: None, new_browser: Browser) -> Any:
    a = await owner(client, organization="Lender A", username="owner-a")
    a_app = await application(client, "A Bot")

    b_http = new_browser()
    b = await owner(b_http, organization="Lender B", username="owner-b")
    b_app = await application(b_http, "B Bot")
    b_key = (await mint(b_http, b_app))["key"]["id"]
    b_policy = (
        await b_http.post(
            "/api/v1/policies",
            json={
                "name": "b-guard",
                "display_name": "B guard",
                "application_id": b_app,
                "definition": {"rules": []},
            },
        )
    ).json()["id"]
    b_invite = (await b_http.post("/api/v1/invites", json={"role": "viewer"})).json()["invite"][
        "id"
    ]
    b_session = (await b_http.get("/api/v1/auth/sessions")).json()[0]["id"]
    b_member = (await b_http.get("/api/v1/members")).json()[0]["id"]
    b_calls = await record(b["organization"]["id"], b_app, 3)
    async with session_scope() as db:
        b_item = await queue(
            db,
            from_call(
                (
                    await db.execute(
                        select(CallRecord).where(CallRecord.call_id == uuid.UUID(b_calls[0]))
                    )
                ).scalar_one(),
                "quality_report",
            ),
        )

    yield {
        "a": a,
        "a_app": a_app,
        "b": b,
        "b_app": b_app,
        "b_key": b_key,
        "b_policy": b_policy,
        "b_invite": b_invite,
        "b_session": b_session,
        "b_member": b_member,
        "b_calls": b_calls,
        "b_item": str(b_item),
        "b_http": b_http,
    }
    await b_http.aclose()


async def test_another_organisations_ids_all_look_missing(
    client: httpx.AsyncClient, two_orgs: dict[str, Any]
) -> None:
    t = two_orgs
    app, key, policy, call_id = t["b_app"], t["b_key"], t["b_policy"], t["b_calls"][0]
    attempts = [
        ("GET", f"/api/v1/applications/{app}", None),
        ("PATCH", f"/api/v1/applications/{app}", {"name": "mine now"}),
        ("DELETE", f"/api/v1/applications/{app}", None),
        ("GET", f"/api/v1/applications/{app}/provider", None),
        ("PUT", f"/api/v1/applications/{app}/provider", {"provider": "groq", "api_key": "x" * 20}),
        ("GET", f"/api/v1/applications/{app}/keys", None),
        ("POST", f"/api/v1/applications/{app}/keys", {"name": "stolen"}),
        ("DELETE", f"/api/v1/applications/{app}/keys/{key}", None),
        ("POST", f"/api/v1/applications/{app}/keys/{key}/rotate", None),
        ("GET", f"/api/v1/applications/{app}/calls", None),
        ("GET", f"/api/v1/applications/{app}/calls/{call_id}", None),
        ("GET", f"/api/v1/applications/{app}/metrics", None),
        ("GET", f"/api/v1/applications/{app}/usage", None),
        ("GET", f"/api/v1/reports/monthly?month=2026-11&application_id={app}", None),
        ("GET", f"/api/v1/policies?application_id={app}", None),
        ("GET", f"/api/v1/policies/{policy}", None),
        ("PATCH", f"/api/v1/policies/{policy}", {"version": 1, "display_name": "mine now"}),
        ("POST", f"/api/v1/policies/{policy}/state", {"to": "draft"}),
        ("POST", f"/api/v1/policies/{policy}/request-approval", {}),
        ("POST", f"/api/v1/policies/{policy}/approve", {"version": 1}),
        ("POST", f"/api/v1/policies/{policy}/off", {}),
        ("POST", f"/api/v1/policies/{policy}/revisions/1/restore", {}),
        ("DELETE", f"/api/v1/policies/{policy}", None),
        ("POST", "/api/v1/sandbox", {"application_id": app, "text": "hi"}),
        (
            "POST",
            "/api/v1/sandbox",
            {"application_id": t["a_app"], "text": "hi", "policy_id": policy},
        ),
        ("GET", f"/api/v1/review/items/{t['b_item']}", None),
        ("GET", f"/api/v1/policies/{policy}/revisions", None),
        ("GET", f"/api/v1/policies/{policy}/impact", None),
        ("DELETE", f"/api/v1/invites/{t['b_invite']}", None),
        ("DELETE", f"/api/v1/auth/sessions/{t['b_session']}", None),
        ("PATCH", f"/api/v1/members/{t['b_member']}", {"role": "viewer"}),
        ("DELETE", f"/api/v1/members/{t['b_member']}", None),
        ("GET", f"/api/v1/members/{t['b_member']}/sessions", None),
    ]
    leaks = []
    for method, path, body in attempts:
        response = await client.request(method, path, json=body)
        if response.status_code != 404:
            leaks.append(f"{method} {path}: {response.status_code}")
    assert leaks == []


async def test_a_calls_id_does_not_open_through_your_own_application(
    client: httpx.AsyncClient, two_orgs: dict[str, Any]
) -> None:
    """The call lookup filters on the application in the path, not only the id."""
    t = two_orgs
    response = await client.get(f"/api/v1/applications/{t['a_app']}/calls/{t['b_calls'][0]}")
    assert response.status_code == 404


async def test_a_key_cannot_dispute_another_organisations_call(
    client: httpx.AsyncClient, two_orgs: dict[str, Any]
) -> None:
    t = two_orgs
    key = (await mint(client, t["a_app"]))["api_key"]
    response = await client.post(
        f"/v1/calls/{t['b_calls'][0]}/disputes",
        headers={"authorization": f"Bearer {key}", "x-sentrara-user": "cust_1"},
        json={"reason": "other"},
    )
    assert response.status_code == 404
    assert (await client.get("/api/v1/review/items")).json()["total"] == 0


async def test_lists_only_ever_contain_your_own_organisation(
    client: httpx.AsyncClient, two_orgs: dict[str, Any]
) -> None:
    t = two_orgs
    b_org = t["b"]["organization"]["id"]

    apps = (await client.get("/api/v1/applications")).json()
    assert [a["id"] for a in apps] == [t["a_app"]]

    policies = (await client.get("/api/v1/policies")).json()
    assert policies == []

    members = (await client.get("/api/v1/members")).json()
    assert {m["username"] for m in members} == {"owner-a"}

    invites = (await client.get("/api/v1/invites")).json()
    assert invites == []

    audit = (await client.get("/api/v1/audit?limit=200")).json()
    assert audit["total"] > 0
    async with session_scope() as db:
        b_events = {
            str(r[0])
            for r in (
                await db.execute(
                    text("SELECT id FROM audit.events WHERE organization_id = :o"), {"o": b_org}
                )
            ).all()
        }
    assert b_events
    assert not b_events & {e["id"] for e in audit["items"]}

    me = (await client.get("/api/v1/auth/me")).json()
    assert [a["id"] for a in me["applications"]] == [t["a_app"]]


async def test_a_policy_cannot_be_scoped_to_another_organisations_application(
    client: httpx.AsyncClient, two_orgs: dict[str, Any]
) -> None:
    response = await client.post(
        "/api/v1/policies",
        json={
            "name": "sneaky",
            "display_name": "Sneaky",
            "application_id": two_orgs["b_app"],
            "definition": {"rules": []},
        },
    )
    assert response.status_code == 404


async def test_the_database_refuses_a_row_that_mixes_two_organisations(
    two_orgs: dict[str, Any],
) -> None:
    """The composite foreign key: an application child must carry its
    application's organisation, whatever the code above it does."""
    t = two_orgs
    with pytest.raises(Exception, match="fk_api_keys_application"):
        async with session_scope() as db:
            await db.execute(
                text(
                    "INSERT INTO identity.api_keys "
                    "(id, organization_id, application_id, name, key_hash, key_prefix) "
                    "VALUES (gen_random_uuid(), :org, :app, 'x', :h, 'sentrara_live_x')"
                ),
                {"org": t["a"]["organization"]["id"], "app": t["b_app"], "h": "f" * 64},
            )


# --------------------------------------------------------------------------
# one chain per organisation
# --------------------------------------------------------------------------


async def test_each_organisation_has_its_own_chain_and_both_verify(
    client: httpx.AsyncClient, two_orgs: dict[str, Any]
) -> None:
    t = two_orgs
    a_org = t["a"]["organization"]["id"]
    # Interleaved with B's, which already has 3.
    await record(a_org, t["a_app"], 4)
    await record(t["b"]["organization"]["id"], t["b_app"], 2)
    await record(a_org, t["a_app"], 1)

    mine = (await client.get("/api/v1/ledger/verify")).json()
    theirs = (await t["b_http"].get("/api/v1/ledger/verify")).json()

    assert mine["valid"] is True
    assert mine["records"] == 5
    assert theirs["valid"] is True
    assert theirs["records"] == 5

    async with session_scope() as db:
        seqs = (
            (
                await db.execute(
                    text(
                        "SELECT seq FROM ledger.call_records WHERE organization_id = :o ORDER BY seq"
                    ),
                    {"o": a_org},
                )
            )
            .scalars()
            .all()
        )
    assert list(seqs) == [1, 2, 3, 4, 5]


async def test_tampering_in_one_organisation_does_not_touch_the_other(
    client: httpx.AsyncClient, two_orgs: dict[str, Any]
) -> None:
    t = two_orgs
    await record(t["a"]["organization"]["id"], t["a_app"], 3)
    async with session_scope() as db:
        await db.execute(
            text("UPDATE ledger.call_records SET tokens_out = 9999 WHERE call_id = :c"),
            {"c": uuid.UUID(t["b_calls"][1])},
        )

    assert (await t["b_http"].get("/api/v1/ledger/verify")).json()["valid"] is False
    assert (await client.get("/api/v1/ledger/verify")).json()["valid"] is True
