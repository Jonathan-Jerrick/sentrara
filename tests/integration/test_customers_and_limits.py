"""Customers, allowances, limits and suspension, end to end on test keys.

Test keys answer from the mock provider, so these run the whole live path —
key, customer, limits, scan, policy, provider, record, worker, usage — with no
network. `drain()` does what the worker does between calls.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import date
from typing import Any

import httpx
import pytest
from sqlalchemy import text

from app.db.models import Role
from app.db.session import session_scope
from app.modules.governance.templates import TEMPLATES
from tests.integration.conftest import (
    add_member,
    application,
    assign,
    drain,
    mint,
    owner,
    policy,
    requires_db,
    sign_in,
    stored_secret,
)

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]
MODEL = "groq/openai/gpt-oss-20b"


async def ready(http: httpx.AsyncClient, **settings: Any) -> tuple[str, str]:
    """An application with a test key; returns (application id, key)."""
    await owner(http)
    app_id = await application(http)
    if settings:
        patched = await http.patch(f"/api/v1/applications/{app_id}", json=settings)
        assert patched.status_code == 200, patched.text
    return app_id, (await mint(http, app_id, mode="test"))["api_key"]


async def ask(
    http: httpx.AsyncClient,
    key: str,
    customer: str | None = "cust_1",
    content: str = "what is my EMI",
    **headers: str,
) -> httpx.Response:
    sent = {"authorization": f"Bearer {key}", **headers}
    if customer:
        sent["x-sentrara-user"] = customer
    return await http.post(
        "/v1/chat/completions",
        headers=sent,
        json={"model": MODEL, "messages": [{"role": "user", "content": content}]},
    )


async def customer_row(external_id: str) -> Any:
    async with session_scope() as db:
        return (
            await db.execute(
                text("SELECT * FROM identity.end_users WHERE external_id = :e"),
                {"e": external_id},
            )
        ).one()


async def customer_id(http: httpx.AsyncClient, app_id: str, external_id: str) -> str:
    page = (await http.get(f"/api/v1/applications/{app_id}/customers?q={external_id}")).json()
    return str(page["items"][0]["id"])


# --------------------------------------------------------------------------
# customers
# --------------------------------------------------------------------------


async def test_a_customer_is_created_on_first_sight_and_consent_follows_each_call(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    _, key = await ready(client)

    await ask(client, key, "cust_1", **{"x-sentrara-consent": "training"})
    assert (await customer_row("cust_1")).consent_training is True

    await ask(client, key, "cust_1")
    row = await customer_row("cust_1")
    assert row.consent_training is False
    assert row.last_seen_at >= row.first_seen_at

    records = await drain()
    assert [r["consent_training"] for r in records] == [True, False]


async def test_openais_user_field_identifies_the_customer_too(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    _, key = await ready(client)
    await client.post(
        "/v1/chat/completions",
        headers={"authorization": f"Bearer {key}"},
        json={
            "model": MODEL,
            "user": "cust_via_field",
            "messages": [{"role": "user", "content": "hi"}],
        },
    )
    assert (await customer_row("cust_via_field")).external_id == "cust_via_field"


# --------------------------------------------------------------------------
# allowances
# --------------------------------------------------------------------------


async def test_an_allowance_runs_out_mid_month_and_a_top_up_restores_it(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    app_id, key = await ready(client, default_monthly_allowance_tokens=40)

    lefts: list[int] = []
    refusal = None
    for _ in range(10):
        response = await ask(client, key)
        if response.status_code == 429:
            refusal = response
            break
        assert response.status_code == 200
        lefts.append(int(response.headers["x-sentrara-allowance-left"]))
        await drain()

    assert refusal is not None, "the allowance never ran out"
    # Each call costs 14 tokens and reserves 17 for its prompt (bytes / 3): the
    # third does not fit in the 12 left, so it is refused before the provider.
    assert lefts == [26, 12]
    error = refusal.json()["error"]
    assert error["code"] == "allowance_exhausted"
    # Resets on the 1st of next month, IST.
    resets = date.fromisoformat(error["resets_on"])
    assert resets.day == 1
    assert resets > date.today().replace(day=1)
    assert "resets on" in error["message"]

    cid = await customer_id(client, app_id, "cust_1")
    granted = await client.post(
        f"/api/v1/applications/{app_id}/customers/{cid}/top-ups",
        json={"tokens": 100, "reason": "goodwill"},
    )
    assert granted.status_code == 201
    assert (await ask(client, key)).status_code == 200


async def test_the_warning_header_appears_at_80_percent(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    """The mock is deterministic: this question and its answer cost 14 tokens, and
    its prompt reserves 17."""
    _, key = await ready(client, default_monthly_allowance_tokens=35)

    first = await ask(client, key)
    assert first.headers["x-sentrara-allowance-left"] == "21"
    assert "x-sentrara-allowance-warning" not in first.headers  # 14 of 35 is 40%
    await drain()

    second = await ask(client, key)
    assert second.headers["x-sentrara-allowance-left"] == "7"
    assert second.headers["x-sentrara-allowance-warning"] == "true"  # 28 of 35
    await drain()

    assert (await ask(client, key)).status_code == 429


async def test_an_override_replaces_the_default(client: httpx.AsyncClient, clean_db: None) -> None:
    app_id, key = await ready(client, default_monthly_allowance_tokens=5)
    await ask(client, key)
    await drain()
    assert (await ask(client, key)).status_code == 429

    cid = await customer_id(client, app_id, "cust_1")
    response = await client.put(
        f"/api/v1/applications/{app_id}/customers/{cid}/allowance", json={"override": 10_000}
    )
    assert response.json()["allowance"]["limit"] == 10_000
    assert (await ask(client, key)).status_code == 200


async def test_test_traffic_never_spends_a_live_allowance(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    app_id, key = await ready(client)
    await ask(client, key)
    await drain()
    async with session_scope() as db:
        rows = (
            await db.execute(
                text("SELECT is_test, tokens_in + tokens_out FROM telemetry.customer_usage")
            )
        ).all()
    assert [(row[0], row[1] > 0) for row in rows] == [(True, True)]
    cid = await customer_id(client, app_id, "cust_1")
    shown = (await client.get(f"/api/v1/applications/{app_id}/customers/{cid}")).json()
    assert shown["allowance"]["used"] == 0


async def test_usage_is_split_into_input_output_and_reasoning(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    _, key = await ready(client)
    await ask(client, key, **{"x-mock-reasoning-tokens": "9"})
    records = await drain()
    assert records[0]["tokens_reasoning"] == 9
    async with session_scope() as db:
        row = (await db.execute(text("SELECT * FROM telemetry.customer_usage"))).one()
    assert row.tokens_reasoning == 9
    assert row.tokens_in > 0
    assert row.tokens_out >= 9
    assert row.month.day == 1


async def test_a_blocked_request_costs_no_allowance(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    app_id, key = await ready(client)
    await policy(
        client,
        app_id,
        [
            {
                "id": "no-secrets",
                "action": "block",
                "when": {"type": "signal", "signal": "secret.*", "where": "prompt"},
                "customer_message": "Please remove the key and try again.",
            }
        ],
    )
    response = await ask(client, key, content="my key is " + "AKIA" + "IOSFODNN7EXAMPLE")
    assert response.status_code == 403
    assert response.json()["error"]["message"] == "Please remove the key and try again."

    records = await drain()
    assert records[0]["outcome"] == "blocked"
    assert records[0]["tokens_in"] == records[0]["tokens_out"] == 0
    cid = await customer_id(client, app_id, "cust_1")
    shown = (await client.get(f"/api/v1/applications/{app_id}/customers/{cid}")).json()
    assert shown["usage"]["calls"] == 0


# --------------------------------------------------------------------------
# rate and suspension
# --------------------------------------------------------------------------


async def test_each_customer_has_their_own_request_rate(
    fresh_minute: None, client: httpx.AsyncClient, clean_db: None
) -> None:
    _, key = await ready(client, customer_rpm_limit=2)
    statuses = [(await ask(client, key, "busy")).status_code for _ in range(3)]
    assert statuses == [200, 200, 429]
    third = await ask(client, key, "busy")
    assert third.json()["error"]["code"] == "rate_limited"
    assert (await ask(client, key, "calm")).status_code == 200


async def test_a_suspended_customer_is_refused_until_lifted(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    app_id, key = await ready(client)
    await ask(client, key)
    cid = await customer_id(client, app_id, "cust_1")

    suspended = await client.post(
        f"/api/v1/applications/{app_id}/customers/{cid}/suspend",
        json={"hours": 24, "reason": "repeated_abuse"},
    )
    assert suspended.status_code == 200
    refused = await ask(client, key)
    assert refused.status_code == 403
    error = refused.json()["error"]
    assert error["code"] == "customer_suspended"
    assert error["suspended_until"] == suspended.json()["suspended_until"]
    # The reason is for staff; the customer is not told it.
    assert "injection" not in refused.text

    lifted = await client.post(
        f"/api/v1/applications/{app_id}/customers/{cid}/unsuspend",
        json={"reason": "account_holds_up"},
    )
    assert lifted.status_code == 200
    assert (await ask(client, key)).status_code == 200

    actions = [e["action"] for e in (await client.get("/api/v1/audit")).json()["items"]]
    assert "customer.suspended" in actions
    assert "customer.unsuspended" in actions


async def test_support_tops_up_only_within_the_admins_limit(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    app_id, key = await ready(client, top_up_limit_tokens=100)
    await ask(client, key)
    cid = await customer_id(client, app_id, "cust_1")
    me = (await client.get("/api/v1/auth/me")).json()
    await add_member(me["organization"]["id"], Role.SUPPORT_AGENT, "support-a")
    await assign(client, "support-a", app_id)

    async with new_browser() as support:
        await sign_in(support, "support-a", await stored_secret("support-a"))
        url = f"/api/v1/applications/{app_id}/customers/{cid}"
        assert (await support.get(url)).status_code == 200
        assert (
            await support.post(f"{url}/top-ups", json={"tokens": 60, "reason": "goodwill"})
        ).status_code == 201
        over = await support.post(f"{url}/top-ups", json={"tokens": 50, "reason": "goodwill"})
        assert over.status_code == 403
        # Support may lift a suspension but not impose one.
        assert (
            await support.post(f"{url}/suspend", json={"hours": 1, "reason": "other"})
        ).status_code == 403
        # Nor change the allowance itself.
        assert (await support.put(f"{url}/allowance", json={"override": 1})).status_code == 403

    # The Owner is not limited.
    assert (
        await client.post(
            f"/api/v1/applications/{app_id}/customers/{cid}/top-ups",
            json={"tokens": 500, "reason": "service_issue"},
        )
    ).status_code == 201


async def test_another_organisations_customers_are_invisible(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    app_a, key_a = await ready(client)
    await ask(client, key_a, "theirs")
    cid = await customer_id(client, app_a, "theirs")

    async with new_browser() as other:
        await owner(other, organization="Other Lender", username="owner-b")
        app_b = await application(other)
        page = (await other.get(f"/api/v1/applications/{app_b}/customers")).json()
        assert page["items"] == []
        for method, path, body in [
            ("GET", f"/api/v1/applications/{app_a}/customers", None),
            ("GET", f"/api/v1/applications/{app_a}/customers/{cid}", None),
            ("GET", f"/api/v1/applications/{app_b}/customers/{cid}", None),
            (
                "POST",
                f"/api/v1/applications/{app_b}/customers/{cid}/top-ups",
                {"tokens": 1, "reason": "other"},
            ),
            (
                "POST",
                f"/api/v1/applications/{app_b}/customers/{cid}/suspend",
                {"hours": 1, "reason": "other"},
            ),
            ("PUT", f"/api/v1/applications/{app_b}/customers/{cid}/allowance", {"override": 1}),
        ]:
            response = await other.request(method, path, json=body)
            assert response.status_code == 404, f"{method} {path}: {response.status_code}"


async def test_the_third_block_in_a_day_suspends_the_customer_when_automatic(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    """The starter's suspend rule set to automatic, behind a rule that blocks everything."""
    starter = next(t for t in TEMPLATES if t["name"] == "stop-prompt-injection")
    suspend = {
        **next(r for r in starter["definition"]["rules"] if r["action"] == "suspend"),
        "confirm": False,
    }
    app_id, key = await ready(client)
    await policy(
        client, app_id, [{"id": "stop", "action": "block", "when": {"type": "always"}}, suspend]
    )

    for _ in range(2):
        blocked = await ask(client, key, customer="repeat")
        assert "paused" not in blocked.json()["error"]["message"]
        await drain()
    # The third block reaches the count: it is blocked and it suspends.
    third = await ask(client, key, customer="repeat")
    assert third.json()["error"]["code"] == "policy_blocked"
    assert "paused for 24 hours" in third.json()["error"]["message"]
    fourth = await ask(client, key, customer="repeat")
    assert fourth.status_code == 403
    assert fourth.json()["error"]["code"] == "customer_suspended"
    # Someone else's history is their own.
    other = await ask(client, key, customer="someone-else")
    assert other.json()["error"]["code"] == "policy_blocked"

    audit = (await client.get("/api/v1/audit", params={"action": "customer.suspended"})).json()
    assert audit["total"] == 1
    assert audit["items"][0]["after"]["hours"] == 24
