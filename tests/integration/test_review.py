"""Disputes, answer-quality reports, the review queue and its two metrics."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest

from app.db.models import Role
from tests.integration.conftest import (
    add_member,
    assign,
    drain,
    owner,
    policy,
    requires_db,
    sign_in,
)
from tests.integration.test_refusals_and_savings import ask, live_app, live_key

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]
BLOCK_EMAIL = [
    {
        "id": "no-email",
        "action": "block",
        "when": {"type": "signal", "signal": "pii.email", "where": "prompt"},
    }
]
FLAG_ALL = [{"id": "watch", "action": "flag", "when": {"type": "always"}}]


async def called(
    http: httpx.AsyncClient, key: str, customer: str = "cust_1", text: str = "hi"
) -> str:
    response = await ask(http, key, [{"role": "user", "content": text}], customer=customer)
    assert response.status_code in (200, 403), response.text
    return response.headers["x-sentrara-call-id"]


async def dispute(
    http: httpx.AsyncClient, key: str, call_id: str, customer: str | None = "cust_1", **body: Any
) -> httpx.Response:
    headers = {"authorization": f"Bearer {key}"}
    if customer:
        headers["x-sentrara-user"] = customer
    return await http.post(
        f"/v1/calls/{call_id}/disputes",
        headers=headers,
        json={"reason": "own_account_number", **body},
    )


async def person(org: str, browser: Browser, role: Role, username: str) -> httpx.AsyncClient:
    secret = await add_member(org, role, username)
    http = browser()
    assert (await sign_in(http, username, secret)).status_code == 200
    return http


async def test_a_customer_disputes_only_their_own_call_in_this_application(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    mine = await live_app(client, "Mine")
    other = await live_app(client, "Other")
    key, other_key = await live_key(client, mine), await live_key(client, other)
    call_id = await called(client, key)
    await drain()

    assert (await dispute(client, other_key, call_id)).status_code == 404
    assert (await dispute(client, key, call_id, customer="cust_2")).status_code == 404
    assert (await dispute(client, key, call_id, customer=None)).status_code == 400
    assert (await dispute(client, key, call_id, note="it was mine")).status_code == 422
    assert (await dispute(client, key, call_id, reason="because")).status_code == 422

    filed = await dispute(client, key, call_id)
    assert filed.status_code == 201, filed.text
    assert filed.json()["status"] == "open"
    assert filed.json()["filed_by"] == "customer"
    assert (await dispute(client, key, call_id)).status_code == 409

    # The customer id may come in the body instead of the header.
    second = await called(client, key)
    await drain()
    by_body = await dispute(client, key, second, customer=None, user="cust_1")
    assert by_body.status_code == 201

    queue = (await client.get("/api/v1/review/items", params={"source": "dispute"})).json()
    assert queue["total"] == 2
    assert {i["dispute_reason"] for i in queue["items"]} == {"own_account_number"}

    detail = (await client.get(f"/api/v1/applications/{mine}/calls/{call_id}")).json()
    assert detail["disputes"][0]["status"] == "open"
    assert detail["reviews"] == [{"source": "dispute", "status": "open"}]


async def test_support_files_for_an_assigned_application_and_never_sees_the_queue(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    me = await owner(client)
    org = me["organization"]["id"]
    # Anonymous calls allowed, so one can be recorded with no customer.
    mine = await live_app(client, "Assigned", require_customer_id=False)
    other = await live_app(client, "Not assigned")
    key, other_key = await live_key(client, mine), await live_key(client, other)
    call_id = await called(client, key)
    elsewhere = await called(client, other_key)
    anonymous = await called(client, key, customer="")
    await drain()

    support = await person(org, new_browser, Role.SUPPORT_AGENT, "agent")
    await assign(client, "agent", mine)
    try:
        base = f"/api/v1/applications/{mine}/calls"
        filed = await support.post(
            f"{base}/{call_id}/disputes", json={"reason": "did_not_mean_that"}
        )
        assert filed.status_code == 201, filed.text
        assert filed.json()["filed_by"] == "support"
        assert (
            await support.post(f"{base}/{call_id}/disputes", json={"reason": "other"})
        ).status_code == 409
        assert (
            await support.post(f"{base}/{anonymous}/disputes", json={"reason": "other"})
        ).status_code == 400

        report = await support.post(f"{base}/{call_id}/quality-reports", json={})
        assert report.status_code == 201
        assert (await support.post(f"{base}/{call_id}/quality-reports", json={})).status_code == 409

        unassigned = await support.post(
            f"/api/v1/applications/{other}/calls/{elsewhere}/disputes", json={"reason": "other"}
        )
        assert unassigned.status_code == 404
        assert (await support.get("/api/v1/review/items")).status_code == 403
        assert (await support.get("/api/v1/review/metrics")).status_code == 403

        detail = (await support.get(f"{base}/{call_id}")).json()
        assert detail["disputes"][0]["filed_by"] == "support"
    finally:
        await support.aclose()

    sources = {i["source"] for i in (await client.get("/api/v1/review/items")).json()["items"]}
    assert sources == {"dispute", "quality_report"}
    audit = (await client.get("/api/v1/audit", params={"limit": 100})).json()["items"]
    assert {"dispute.filed", "review.quality_reported"} <= {e["action"] for e in audit}


async def test_a_call_an_enforcing_rule_flags_is_queued_with_its_revision(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    await policy(client, app_id, FLAG_ALL)
    call_id = await called(client, key)
    await drain()
    # Redelivery does not queue it twice.
    await drain()

    items = (await client.get("/api/v1/review/items", params={"source": "flag"})).json()
    assert items["total"] == 1
    item = items["items"][0]
    assert item["call_id"] == call_id
    assert item["outcome_at_call"] == "flagged"
    assert item["rules"] == ["watch"]
    assert item["policy_version"] == 1

    detail = (await client.get(f"/api/v1/review/items/{item['id']}")).json()
    evidence = detail["evidence"]
    assert evidence["call"]["outcome"] == "flagged"
    assert evidence["rule"]["rules"] == ["watch"]
    assert evidence["rule"]["actions"] == ["flag"]
    assert evidence["customer_pattern"] == {"days": 30, "blocked": 0, "flagged": 1, "disputes": 0}
    assert isinstance(evidence["detectors"], list)


async def test_a_blocked_calls_review_names_its_documents_and_why_they_were_not_checked(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    await policy(client, app_id, BLOCK_EMAIL)
    documents = [{"id": f"doc-{n}", "text": f"Policy passage number {n}."} for n in range(3)]
    blocked = await ask(
        client,
        key,
        [{"role": "user", "content": "write to me at someone@example.com"}],
        extra={"sentrara": {"context": documents}},
    )
    assert blocked.status_code == 403
    await drain()
    assert (await dispute(client, key, blocked.headers["x-sentrara-call-id"])).status_code in (
        200,
        201,
    )
    await drain()
    items = (await client.get("/api/v1/review/items", params={"source": "dispute"})).json()
    (item,) = items["items"]
    evidence = (await client.get(f"/api/v1/review/items/{item['id']}")).json()["evidence"]
    assert evidence["call"]["outcome"] == "blocked"
    assert evidence["documents"] == {"count": 3, "ids": ["doc-0", "doc-1", "doc-2"]}
    assert evidence["grounding"] is None


async def test_decisions_resolve_the_dispute_and_feed_both_metrics(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    me = await owner(client)
    org = me["organization"]["id"]
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    await policy(client, app_id, BLOCK_EMAIL)
    blocked = await called(client, key, text="write to me at someone@example.com")
    kept = await called(client, key, text="mail a.b@example.org please")
    for _ in range(8):
        await called(client, key)
    await drain()
    first = (await dispute(client, key, blocked)).json()
    second = (await dispute(client, key, kept)).json()

    analyst = await person(org, new_browser, Role.SECURITY_ANALYST, "analyst")
    privacy = await person(org, new_browser, Role.PRIVACY_OFFICER, "privacy")
    try:
        items = (await analyst.get("/api/v1/review/items", params={"source": "dispute"})).json()
        by_call = {i["call_id"]: i for i in items["items"]}
        one, two = by_call[blocked], by_call[kept]
        assert one["outcome_at_call"] == "blocked"
        assert one["rules"] == ["no-email"]
        assert one["detectors"]

        # Privacy reads the queue but does not decide.
        assert (await privacy.get(f"/api/v1/review/items/{one['id']}")).status_code == 200
        refused = await privacy.post(
            f"/api/v1/review/items/{one['id']}/decision",
            json={"decision": "overturn", "reason": "rule_too_broad"},
        )
        assert refused.status_code == 403

        # A reason must fit the decision, and must be a code.
        mismatched = await analyst.post(
            f"/api/v1/review/items/{one['id']}/decision",
            json={"decision": "confirm", "reason": "rule_too_broad"},
        )
        assert mismatched.status_code == 400
        typed = await analyst.post(
            f"/api/v1/review/items/{one['id']}/decision",
            json={"decision": "confirm", "reason": "looked fine to me"},
        )
        assert typed.status_code == 422

        overturned = await analyst.post(
            f"/api/v1/review/items/{one['id']}/decision",
            json={"decision": "overturn", "reason": "false_positive_other"},
        )
        assert overturned.status_code == 200, overturned.text
        assert overturned.json()["status"] == "overturned"
        assert overturned.json()["reviewer"] == "analyst"
        again = await analyst.post(
            f"/api/v1/review/items/{one['id']}/decision",
            json={"decision": "confirm", "reason": "correct"},
        )
        assert again.status_code == 409
        confirmed = await analyst.post(
            f"/api/v1/review/items/{two['id']}/decision",
            json={"decision": "confirm", "reason": "correct"},
        )
        assert confirmed.status_code == 200

        metrics = (await privacy.get("/api/v1/review/metrics")).json()
    finally:
        await analyst.aclose()
        await privacy.aclose()

    detail = (await client.get(f"/api/v1/applications/{app_id}/calls/{blocked}")).json()
    assert detail["disputes"][0]["status"] == "upheld"
    assert detail["disputes"][0]["resolved_at"]
    other = (await client.get(f"/api/v1/applications/{app_id}/calls/{kept}")).json()
    assert other["disputes"][0]["status"] == "rejected"
    assert {first["id"], second["id"]} == {detail["disputes"][0]["id"], other["disputes"][0]["id"]}

    assert metrics["calls"] == 10
    assert metrics["disputes"] == 2
    assert metrics["disputes_per_1000_calls"] == 200.0
    rule = next(r for r in metrics["by_rule"] if r["rule"] == "no-email")
    assert (rule["decided"], rule["overturned"], rule["false_positives"]) == (2, 1, 1)
    assert rule["overturn_rate"] == 0.5
    assert rule["policy"] == "Test policy"
    for detector in one["detectors"]:
        row = next(d for d in metrics["by_detector"] if d["detector"] == detector)
        assert row["false_positives"] >= 1

    audit = (await client.get("/api/v1/audit", params={"limit": 100})).json()["items"]
    assert {"review.overturned", "review.confirmed"} <= {e["action"] for e in audit}
