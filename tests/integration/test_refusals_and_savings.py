"""Refused calls, the answer cache, usage by reason, the usage API and savings.

Live keys here answer from the mock provider through the real provider client,
so a call is priced and counted as live traffic, which is what the savings and
the dashboards count.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest
from sqlalchemy import text

from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.db.session import session_scope
from app.providers import client as provider_client
from app.providers import mock
from tests.integration.conftest import (
    application,
    connect,
    drain,
    mint,
    owner,
    policy,
    requires_db,
)

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]
MODEL = "groq/openai/gpt-oss-20b"
RESPONSE_AADHAAR = {"type": "signal", "signal": "pii.aadhaar", "where": "response"}


async def live_app(http: httpx.AsyncClient, name: str = "Support Bot", **settings: Any) -> str:
    app_id = await application(http, name)
    await connect(http, app_id)
    if settings:
        patched = await http.patch(f"/api/v1/applications/{app_id}", json=settings)
        assert patched.status_code == 200, patched.text
    return app_id


async def live_key(http: httpx.AsyncClient, app_id: str) -> str:
    return str((await mint(http, app_id))["api_key"])


async def ask(
    http: httpx.AsyncClient,
    key: str,
    messages: list[dict[str, Any]] | None = None,
    customer: str | None = "cust_1",
    extra: dict[str, Any] | None = None,
    **headers: str,
) -> httpx.Response:
    sent = {"authorization": f"Bearer {key}", **headers}
    if customer:
        sent["x-sentrara-user"] = customer
    return await http.post(
        "/v1/chat/completions",
        headers=sent,
        json={
            "model": MODEL,
            "messages": messages or [{"role": "user", "content": "is my loan due"}],
            **(extra or {}),
        },
    )


async def rows(sql: str, **params: Any) -> list[Any]:
    async with session_scope() as db:
        return list((await db.execute(text(sql), params)).all())


async def call_row(call_id: str) -> Any:
    found = await rows("SELECT * FROM ledger.call_records WHERE call_id = :c", c=call_id)
    assert len(found) == 1, f"no record for {call_id}"
    return found[0]


async def answer_keys() -> list[str]:
    return [k async for k in redis_client(Purpose.CACHE).scan_iter(match="answer:*")]


# --------------------------------------------------------------------------
# every refusal has a call id, and every recordable one is recorded
# --------------------------------------------------------------------------


async def assert_refused(response: httpx.Response, status: int, code: str) -> Any:
    assert response.status_code == status, response.text
    assert response.json()["error"]["code"] == code
    assert response.headers["x-sentrara-outcome"] == "refused"
    call_id = response.headers["x-sentrara-call-id"]
    await drain()
    row = await call_row(call_id)
    assert (row.outcome, row.status, row.error_code) == ("refused", "refused", code)
    assert (row.tokens_in, row.tokens_out, float(row.cost_usd)) == (0, 0, 0.0)
    assert row.signals["refusal"] == code
    return row


async def test_a_suspended_customer_is_refused_with_a_recorded_call_id(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    await ask(client, key)
    cid = (await client.get(f"/api/v1/applications/{app_id}/customers?q=cust_1")).json()["items"][
        0
    ]["id"]
    await client.post(
        f"/api/v1/applications/{app_id}/customers/{cid}/suspend",
        json={"hours": 1, "reason": "repeated_abuse"},
    )
    row = await assert_refused(await ask(client, key), 403, "customer_suspended")
    assert row.customer_id == "cust_1"


async def test_customer_and_key_rate_limits_are_recorded_refusals(
    fresh_minute: None,
    client: httpx.AsyncClient,
    clean_db: None,
    mock_provider: None,
    monkeypatch: Any,
) -> None:
    await owner(client)
    app_id = await live_app(client, customer_rpm_limit=1)
    key = await live_key(client, app_id)
    assert (await ask(client, key)).status_code == 200
    await assert_refused(await ask(client, key), 429, "rate_limited")

    # A fresh per-key window, and the application's own key limit set to one.
    limiter = redis_client(Purpose.RATELIMIT)
    async for counter in limiter.scan_iter(match="rl:*"):
        await limiter.delete(counter)
    patched = await client.patch(f"/api/v1/applications/{app_id}", json={"key_rate_limit_rpm": 1})
    assert patched.json()["key_rate_limit_rpm"] == 1
    assert (await ask(client, key, customer="cust_2")).status_code == 200
    row = await assert_refused(await ask(client, key, customer="cust_3"), 429, "rate_limited")
    assert row.api_key_id is not None


async def test_an_exhausted_allowance_is_a_recorded_refusal_with_an_estimated_saving(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    # The prompt reserves 17 tokens (bytes / 3) and the call costs 14, leaving 6.
    app_id = await live_app(client, default_monthly_allowance_tokens=20)
    key = await live_key(client, app_id)
    assert (await ask(client, key)).status_code == 200
    await drain()
    row = await assert_refused(await ask(client, key), 429, "allowance_exhausted")

    saved = await rows(
        "SELECT mechanism, basis, tokens FROM telemetry.savings_events WHERE call_id = :c",
        c=row.call_id,
    )
    # Prompt (4 words, about 4 tokens by characters) plus the average answer
    # of the one answered call.
    answered = (await rows("SELECT tokens_out FROM ledger.call_records WHERE status = 'ok'"))[0]
    assert [(m, b) for m, b, _ in saved] == [("refusal", "estimated")]
    assert saved[0][2] == 4 + answered.tokens_out


async def test_a_spent_budget_is_a_recorded_refusal(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client, monthly_budget_usd="0.0001")
    key = await live_key(client, app_id)
    # Enough answered calls to pass a budget of a hundredth of a cent.
    for n in range(60):
        await ask(client, key, customer=f"c{n}")
        await drain()
        if (await ask(client, key, customer="probe")).status_code == 402:
            break
    else:
        pytest.fail("the budget was never reached")
    await assert_refused(await ask(client, key), 402, "budget_exhausted")


async def test_a_policy_block_carries_the_recorded_call_id(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    await policy(
        client,
        app_id,
        [
            {
                "id": "no-secrets",
                "action": "block",
                "when": {"type": "signal", "signal": "secret.*", "where": "prompt"},
            }
        ],
    )
    leaked = "my key is sk-proj-" + "Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7" * 2
    response = await ask(client, key, [{"role": "user", "content": leaked}])
    assert response.status_code == 403
    assert response.headers["x-sentrara-outcome"] == "blocked"
    await drain()
    row = await call_row(response.headers["x-sentrara-call-id"])
    assert row.outcome == "blocked"


async def test_refused_rows_keep_the_chain_valid(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client, customer_rpm_limit=1)
    key = await live_key(client, app_id)
    await ask(client, key)
    await ask(client, key)
    await ask(client, key)
    await drain()
    verified = (await client.get("/api/v1/ledger/verify")).json()
    assert verified["valid"] is True
    outcomes = await rows("SELECT outcome FROM ledger.call_records ORDER BY seq")
    assert [o for (o,) in outcomes] == ["allowed", "refused", "refused"]


# --------------------------------------------------------------------------
# the answer cache
# --------------------------------------------------------------------------


async def test_an_identical_question_is_answered_from_the_cache(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client, cache_enabled=True, default_monthly_allowance_tokens=10_000)
    key = await live_key(client, app_id)

    first = await ask(client, key)
    second = await ask(client, key)
    assert first.headers["x-sentrara-cache"] == "miss"
    assert second.headers["x-sentrara-cache"] == "hit"
    assert (
        second.json()["choices"][0]["message"]["content"]
        == first.json()["choices"][0]["message"]["content"]
    )
    assert second.json()["usage"]["total_tokens"] == 0

    await drain()
    original = await call_row(first.headers["x-sentrara-call-id"])
    hit = await call_row(second.headers["x-sentrara-call-id"])
    assert hit.cache_hit is True
    assert (hit.tokens_in, hit.tokens_out, float(hit.cost_usd)) == (0, 0, 0.0)

    saved = await rows(
        "SELECT mechanism, basis, tokens, cost_usd FROM telemetry.savings_events "
        "WHERE call_id = :c",
        c=hit.call_id,
    )
    assert [(m, b) for m, b, _, _ in saved] == [("cache", "measured")]
    assert saved[0][2] == original.tokens_in + original.tokens_out
    assert saved[0][3] == original.cost_usd

    # The hit used none of the customer's allowance.
    usage = (await client.get(f"/api/v1/applications/{app_id}/customers?q=cust_1")).json()
    assert usage["items"][0]["allowance"]["used"] == original.tokens_in + original.tokens_out


async def test_the_cache_is_never_shared_across_applications(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    first = await live_key(client, await live_app(client, "One", cache_enabled=True))
    second = await live_key(client, await live_app(client, "Two", cache_enabled=True))
    assert (await ask(client, first)).headers["x-sentrara-cache"] == "miss"
    assert (await ask(client, second)).headers["x-sentrara-cache"] == "miss"
    assert (await ask(client, first)).headers["x-sentrara-cache"] == "hit"


async def test_a_prompt_with_personal_data_is_never_cached(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    key = await live_key(client, await live_app(client, cache_enabled=True))
    messages = [{"role": "user", "content": "my phone is 98765 43210, what is my EMI"}]
    assert (await ask(client, key, messages)).headers["x-sentrara-cache"] == "bypass"
    assert (await ask(client, key, messages)).headers["x-sentrara-cache"] == "bypass"
    assert await answer_keys() == []


async def test_a_blocked_answer_is_never_cached(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, monkeypatch: Any
) -> None:
    """Live keys send no steering headers, so the mock is told to leak here."""
    await owner(client)
    app_id = await live_app(client, cache_enabled=True)
    key = await live_key(client, app_id)
    await policy(
        client,
        app_id,
        [{"id": "no-id-out", "action": "block", "when": RESPONSE_AADHAAR}],
    )
    leaky = httpx.AsyncClient(
        transport=httpx.MockTransport(mock._answer),
        headers={"x-mock-sensitive": "aadhaar"},
    )
    monkeypatch.setattr(provider_client, "_singleton", leaky)

    for _ in range(2):
        response = await ask(client, key)
        assert response.headers["x-sentrara-cache"] == "miss"
        assert response.json()["choices"][0]["finish_reason"] == "content_filter"
    assert await answer_keys() == []


async def test_switching_the_cache_off_stops_it(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client, cache_enabled=True)
    key = await live_key(client, app_id)
    await ask(client, key)
    await client.patch(f"/api/v1/applications/{app_id}", json={"cache_enabled": False})
    response = await ask(client, key)
    assert "x-sentrara-cache" not in response.headers
    await drain()
    assert (await call_row(response.headers["x-sentrara-call-id"])).cache_hit is False


# --------------------------------------------------------------------------
# optimisations and usage by reason
# --------------------------------------------------------------------------

CONVERSATION = [
    {"role": "system", "content": "You are the lending assistant. Answer briefly."},
    # Natural sentences: a word repeated forty times reads as an attack to the
    # injection model, which would flag the call and keep it out of the cache.
    {
        "role": "user",
        "content": "Could you explain the charges on my last loan statement please? " * 6,
    },
    {
        "role": "assistant",
        "content": "The statement lists the EMI, the interest and any late fee for the month. " * 6,
    },
    {
        "role": "user",
        "content": "And how is the interest on my personal loan worked out each month? " * 6,
    },
    {
        "role": "assistant",
        "content": "Interest is charged on the outstanding principal at the agreed yearly rate. "
        * 6,
    },
    {"role": "user", "content": "is my loan due"},
]
PASSAGE = "Foreclosure charges are 2% of the outstanding principal after 12 months."


async def test_trimming_keeps_the_system_prompt_and_records_measured_savings(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: Any
) -> None:
    sent: list[dict[str, Any]] = []

    async def capture(request: httpx.Request) -> httpx.Response:
        from app.core import jsonio

        # The key check on connect is a bodiless GET; only the calls are kept.
        if request.method == "POST":
            sent.append(jsonio.loads(request.content))
        return await mock._answer(request)

    monkeypatch.setattr(
        provider_client, "_singleton", httpx.AsyncClient(transport=httpx.MockTransport(capture))
    )
    await owner(client)
    app_id = await live_app(client, history_token_budget=120)
    key = await live_key(client, app_id)
    response = await ask(client, key, [dict(m) for m in CONVERSATION])
    assert response.status_code == 200

    forwarded = sent[0]["messages"]
    assert forwarded[0] == CONVERSATION[0]
    assert forwarded[-1] == CONVERSATION[-1]
    assert len(forwarded) < len(CONVERSATION)
    assert sent[0]["max_tokens"] == 600
    assert sent[0]["reasoning_effort"] == "low"

    await drain()
    call_id = response.headers["x-sentrara-call-id"]
    saved = {
        m: (b, t)
        for m, b, t in await rows(
            "SELECT mechanism, basis, tokens FROM telemetry.savings_events WHERE call_id = :c",
            c=call_id,
        )
    }
    assert saved["history_trim"][0] == "measured"
    assert saved["history_trim"][1] > 0
    assert saved["answer_ceiling"] == ("applied", 0)
    assert saved["reasoning_effort"] == ("applied", 0)


async def test_switched_off_optimisations_leave_the_request_alone(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: Any
) -> None:
    sent: list[dict[str, Any]] = []

    async def capture(request: httpx.Request) -> httpx.Response:
        from app.core import jsonio

        # The key check on connect is a bodiless GET; only the calls are kept.
        if request.method == "POST":
            sent.append(jsonio.loads(request.content))
        return await mock._answer(request)

    monkeypatch.setattr(
        provider_client, "_singleton", httpx.AsyncClient(transport=httpx.MockTransport(capture))
    )
    await owner(client)
    app_id = await live_app(
        client,
        history_token_budget=120,
        trim_history=False,
        cap_answer_length=False,
        default_reasoning_effort=False,
    )
    key = await live_key(client, app_id)
    await ask(client, key, [dict(m) for m in CONVERSATION])
    assert sent[0]["messages"] == CONVERSATION
    assert "max_tokens" not in sent[0]
    assert "reasoning_effort" not in sent[0]
    await drain()
    assert await rows("SELECT 1 FROM telemetry.savings_events") == []


async def test_usage_by_reason_sums_to_the_providers_prompt_tokens(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client, trim_history=False)
    key = await live_key(client, app_id)
    messages = [
        CONVERSATION[0],
        {"role": "user", "content": f"Context: {PASSAGE}\nQuestion one?"},
        {"role": "assistant", "content": "An answer."},
        {"role": "user", "content": f"Again: {PASSAGE}\nwhat is my EMI"},
    ]
    response = await ask(
        client,
        key,
        messages,
        extra={"sentrara": {"context": [{"id": "fees", "text": PASSAGE}]}},
        **{"x-mock-reasoning-tokens": "0"},
    )
    assert response.status_code == 200
    await drain()
    row = await call_row(response.headers["x-sentrara-call-id"])
    parts = row.usage_by_reason
    assert parts["system"] + parts["history"] + parts["latest"] + parts["documents"] == (
        row.tokens_in
    )
    assert parts["output"] + parts["reasoning"] == row.tokens_out
    assert parts["documents"] > 0
    assert parts["system"] > 0

    saved = await rows(
        "SELECT basis, tokens FROM telemetry.savings_events "
        "WHERE call_id = :c AND mechanism = 'duplicate_documents'",
        c=row.call_id,
    )
    assert saved
    assert saved[0][0] == "measured"
    assert saved[0][1] > 0


# --------------------------------------------------------------------------
# the usage API
# --------------------------------------------------------------------------

FORBIDDEN_WORDS = ("sav", "risk", "polic", "detector", "cache", "finding", "signal", "cost")


def keys_of(value: Any) -> set[str]:
    if isinstance(value, dict):
        return set(value) | {k for v in value.values() for k in keys_of(v)}
    if isinstance(value, list):
        return {k for v in value for k in keys_of(v)}
    return set()


async def test_the_usage_api_shows_allowance_and_reasons_and_never_savings(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client, cache_enabled=True, default_monthly_allowance_tokens=1_000)
    key = await live_key(client, app_id)
    await ask(client, key, [dict(m) for m in CONVERSATION])
    await ask(client, key, [dict(m) for m in CONVERSATION])
    await drain()

    response = await client.get(
        "/v1/customers/cust_1/usage", headers={"authorization": f"Bearer {key}"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["limit"] == 1_000
    assert body["left"] == 1_000 - body["used"]
    assert body["by_reason_estimated"] is True
    assert sum(r["tokens"] for r in body["by_reason"]) == body["used"]
    tips = {r["reason"]: r["tip"] for r in body["by_reason"]}
    assert tips["history"] == "Start a new chat when you change topic"
    assert tips["output"] == "Ask for a short answer"
    assert tips["documents"] is None
    assert tips["reasoning"] is None
    leaked = [k for k in keys_of(body) if any(w in k.lower() for w in FORBIDDEN_WORDS)]
    assert leaked == []
    assert not any(w in response.text.lower() for w in ("saving", "risk", "detector"))


async def test_the_usage_api_needs_a_key_and_sees_only_its_own_application(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    mine = await live_key(client, await live_app(client, "Mine"))
    other = await live_key(client, await live_app(client, "Other"))
    await ask(client, mine)
    await drain()

    assert (await client.get("/v1/customers/cust_1/usage")).status_code == 401
    seen = await client.get(
        "/v1/customers/cust_1/usage", headers={"authorization": f"Bearer {other}"}
    )
    assert seen.status_code == 200
    assert seen.json()["used"] == 0
    assert await rows("SELECT 1 FROM identity.end_users") == [(1,)]


# --------------------------------------------------------------------------
# the company's savings
# --------------------------------------------------------------------------


async def test_savings_totals_match_the_events_and_keep_bases_apart(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(
        client, cache_enabled=True, history_token_budget=120, default_monthly_allowance_tokens=900
    )
    key = await live_key(client, app_id)
    for _ in range(3):
        await ask(client, key, [dict(m) for m in CONVERSATION])
    await ask(client, key)
    await ask(client, key)
    # Test traffic is not counted.
    test_key = (await mint(client, app_id, mode="test"))["api_key"]
    await ask(client, test_key)
    await drain()

    expected = {
        basis: (int(tokens), float(cost), events)
        for basis, tokens, cost, events in await rows(
            "SELECT basis, sum(tokens), sum(cost_usd), count(*) FROM telemetry.savings_events "
            "WHERE NOT is_test GROUP BY basis"
        )
    }
    body = (await client.get("/api/v1/savings?days=7")).json()
    assert body["measured"]["tokens"] == expected["measured"][0] > 0
    assert body["measured"]["cost_usd"] == pytest.approx(expected["measured"][1])
    assert body["applied"] == expected["applied"][2]
    assert body["estimated"]["tokens"] == expected.get("estimated", (0, 0.0, 0))[0]
    assert {r["basis"] for r in body["by_mechanism"]} <= {"measured", "estimated", "applied"}
    assert body["by_application"][0]["application_id"] == app_id

    panel = (await client.get(f"/api/v1/applications/{app_id}/savings?days=7")).json()
    assert panel["measured"] == body["measured"]
    assert panel["cache_hits"] == 3
    assert panel["cache_hit_rate"] == pytest.approx(3 / panel["answered"])


async def test_customers_near_and_at_their_allowance_are_counted(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    # On the demo model, whose answers a live key can steer to a set length.
    app_id = await application(client, "Demo bot")
    demo = await client.put(f"/api/v1/applications/{app_id}/provider", json={"provider": "demo"})
    assert demo.status_code == 200, demo.text
    patched = await client.patch(
        f"/api/v1/applications/{app_id}", json={"default_monthly_allowance_tokens": 20}
    )
    assert patched.status_code == 200
    key = await live_key(client, app_id)
    await ask(client, key, customer="small")  # 14 tokens of 20: above 80%? no, 70%
    # Its prompt fits, so the answer cap is lowered to the floor (64) rather than
    # refused, and a long answer takes the customer past the limit by less than it.
    long = await client.post(
        "/v1/chat/completions",
        headers={
            "authorization": f"Bearer {key}",
            "x-sentrara-user": "full",
            "x-mock-reply": " ".join(["word"] * 40),
        },
        json={"model": MODEL, "messages": [{"role": "user", "content": "is my loan due"}]},
    )
    assert long.status_code == 200
    await drain()
    assert (await ask(client, key, customer="full")).status_code == 429
    panel = (await client.get(f"/api/v1/applications/{app_id}/savings")).json()
    assert panel["customers"] == {"near_limit": 0, "at_limit": 1}


async def test_savings_and_assignment_respect_tenancy(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    await owner(client, organization="Lender A", username="owner-a")
    app_a = await live_app(client, cache_enabled=True)
    key_a = await live_key(client, app_a)
    await ask(client, key_a)
    await ask(client, key_a)
    await drain()
    members_a = (await client.get("/api/v1/members")).json()

    async with new_browser() as b_http:
        await owner(b_http, organization="Lender B", username="owner-b")
        app_b = await live_app(b_http)
        key_b = await live_key(b_http, app_b)

        assert (await b_http.get(f"/api/v1/applications/{app_a}/savings")).status_code == 404
        assert (await b_http.get(f"/api/v1/savings?application_id={app_a}")).status_code == 404
        theirs = (await b_http.get("/api/v1/savings")).json()
        assert theirs["measured"]["tokens"] == 0
        assert theirs["by_application"] == []

        target = members_a[0]["id"]
        assert (await b_http.get(f"/api/v1/members/{target}/applications")).status_code == 404
        put = await b_http.put(
            f"/api/v1/members/{target}/applications", json={"application_ids": [app_b]}
        )
        assert put.status_code == 404

        usage = await b_http.get(
            "/v1/customers/cust_1/usage", headers={"authorization": f"Bearer {key_b}"}
        )
        assert usage.json()["used"] == 0
