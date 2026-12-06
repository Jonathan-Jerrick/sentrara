"""Text at rest in Redis, the allowance on a cache hit, the last two unrecorded
refusals, and the demo model."""

from __future__ import annotations

import base64
from typing import Any

import httpx
import pytest
from redis.asyncio import Redis

from app.core.config import get_settings
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.modules.gateway import idempotency
from app.providers import client as provider_client
from tests.integration.conftest import application, drain, mint, owner, requires_db
from tests.integration.test_refusals_and_savings import (
    answer_keys,
    ask,
    assert_refused,
    call_row,
    live_app,
    live_key,
)

pytestmark = [requires_db, pytest.mark.asyncio]

# Distinctive, and free of anything the detectors would call personal data,
# which the cache refuses to store.
ANSWER = "The late fee of 735 rupees is waived when the instalment clears within nine working days."
FRAGMENT = "735 rupees is waived"


@pytest.fixture
def no_network(monkeypatch: Any) -> None:
    """Any call that leaves the process fails the test."""

    def refuse(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"outbound call to {request.url}")

    monkeypatch.setattr(
        provider_client, "_singleton", httpx.AsyncClient(transport=httpx.MockTransport(refuse))
    )


async def demo_app(http: httpx.AsyncClient, name: str = "Demo traffic", **settings: Any) -> str:
    app_id = await application(http, name)
    chosen = await http.put(f"/api/v1/applications/{app_id}/provider", json={"provider": "demo"})
    assert chosen.status_code == 200, chosen.text
    assert chosen.json()["demo"] is True
    assert chosen.json()["key_hint"] == ""
    if settings:
        patched = await http.patch(f"/api/v1/applications/{app_id}", json=settings)
        assert patched.status_code == 200, patched.text
    return app_id


async def every_redis_value() -> bytes:
    """Every value in every logical database the app uses, as raw bytes."""
    settings = get_settings()
    found: list[bytes] = []
    for db in sorted(
        {
            settings.redis_db_cache,
            settings.redis_db_ratelimit,
            settings.redis_db_stream,
            settings.redis_db_idempotency,
        }
    ):
        redis = Redis.from_url(settings.redis_url, db=db, decode_responses=False)
        try:
            async for key in redis.scan_iter(count=500):
                kind = (await redis.type(key)).decode()
                found.append(key)
                if kind == "string":
                    found.append(await redis.get(key) or b"")
                elif kind == "hash":
                    for field, value in (await redis.hgetall(key)).items():
                        found += [field, value]
                elif kind == "stream":
                    for _, fields in await redis.xrange(key):
                        for field, value in fields.items():
                            found += [field, value]
                elif kind == "list":
                    found += await redis.lrange(key, 0, -1)
                elif kind == "set":
                    found += list(await redis.smembers(key))
                elif kind == "zset":
                    found += await redis.zrange(key, 0, -1)
                else:
                    pytest.fail(f"unchecked Redis type {kind} at {key!r}")
        finally:
            await redis.aclose()
    return b"\n".join(found)


async def flip_one_byte(purpose: Purpose, key: str) -> None:
    redis = redis_client(purpose)
    stored = await redis.get(key)
    assert stored
    assert stored.startswith("v1.")
    raw = bytearray(base64.b64decode(stored[3:]))
    raw[len(raw) // 2] ^= 0x01
    await redis.set(key, "v1." + base64.b64encode(bytes(raw)).decode())


async def send(http: httpx.AsyncClient, key: str, headers: dict[str, str]) -> httpx.Response:
    return await ask(http, key, None, "cust_1", None, **headers)


# --------------------------------------------------------------------------
# 1. no message text at rest in Redis
# --------------------------------------------------------------------------


async def test_no_answer_text_is_readable_anywhere_in_redis(
    client: httpx.AsyncClient, clean_db: None, no_network: None
) -> None:
    await owner(client)
    key = await live_key(client, await demo_app(client, cache_enabled=True))
    steer = {"x-mock-reply": ANSWER}

    first = await send(client, key, {**steer, "idempotency-key": "retry-1"})
    hit = await send(client, key, steer)
    replay = await send(client, key, {**steer, "idempotency-key": "retry-1"})
    assert first.headers["x-sentrara-cache"] == "miss"
    assert hit.headers["x-sentrara-cache"] == "hit"
    assert replay.headers["x-sentrara-replayed"] == "true"
    for response in (first, hit, replay):
        assert response.json()["choices"][0]["message"]["content"] == ANSWER

    # Before and after the worker, so the record stream is covered too.
    for _ in range(2):
        stored = await every_redis_value()
        assert ANSWER.encode() not in stored
        assert FRAGMENT.encode() not in stored
        await drain()


async def test_a_tampered_cached_answer_is_a_clean_miss(
    client: httpx.AsyncClient, clean_db: None, no_network: None
) -> None:
    await owner(client)
    key = await live_key(client, await demo_app(client, cache_enabled=True))
    assert (await ask(client, key)).headers["x-sentrara-cache"] == "miss"
    [cached] = await answer_keys()
    await flip_one_byte(Purpose.CACHE, cached)

    again = await ask(client, key)
    assert again.status_code == 200
    assert again.headers["x-sentrara-cache"] == "miss"
    # Answered by the provider again and stored afresh.
    assert again.json()["usage"]["total_tokens"] > 0
    assert (await ask(client, key)).headers["x-sentrara-cache"] == "hit"


async def test_a_cached_answer_copied_to_another_application_does_not_open(
    client: httpx.AsyncClient, clean_db: None, no_network: None
) -> None:
    await owner(client)
    one = await live_key(client, await demo_app(client, "One", cache_enabled=True))
    two = await live_key(client, await demo_app(client, "Two", cache_enabled=True))
    await ask(client, one)
    [theirs] = await answer_keys()
    await ask(client, two)
    [mine] = [k for k in await answer_keys() if k != theirs]

    cache = redis_client(Purpose.CACHE)
    await cache.set(mine, await cache.get(theirs) or "")
    assert (await ask(client, two)).headers["x-sentrara-cache"] == "miss"


async def test_a_tampered_idempotency_entry_is_not_replayed(
    client: httpx.AsyncClient, clean_db: None, no_network: None
) -> None:
    await owner(client)
    app_id = await demo_app(client)
    key = await live_key(client, app_id)
    await send(client, key, {"idempotency-key": "retry-2"})
    stored = idempotency._key(app_id, "cust_1", "retry-2")
    await flip_one_byte(Purpose.IDEMPOTENCY, stored)

    again = await send(client, key, {"idempotency-key": "retry-2"})
    assert again.status_code == 200
    assert "x-sentrara-replayed" not in again.headers
    # Discarded, then stored afresh from the new answer.
    assert (await send(client, key, {"idempotency-key": "retry-2"})).headers[
        "x-sentrara-replayed"
    ] == "true"


# --------------------------------------------------------------------------
# 2. the allowance a cache hit reports
# --------------------------------------------------------------------------


def left(response: httpx.Response) -> int:
    return int(response.headers["x-sentrara-allowance-left"])


def spent(response: httpx.Response) -> int:
    return int(response.json()["usage"]["total_tokens"])


async def test_a_hit_reports_what_is_left_before_and_after_the_worker(
    client: httpx.AsyncClient, clean_db: None, no_network: None
) -> None:
    """A hit 60 ms after the miss, before the worker has written the miss's
    usage, must not report the full allowance."""
    await owner(client)
    key = await live_key(
        client, await demo_app(client, cache_enabled=True, default_monthly_allowance_tokens=50_000)
    )

    miss = await ask(client, key)
    assert left(miss) == 50_000 - spent(miss)
    hit = await ask(client, key)
    assert hit.headers["x-sentrara-cache"] == "hit"
    assert left(hit) == left(miss)

    # A different question, still before the worker: counts from the same place.
    other = await ask(client, key, [{"role": "user", "content": "how do I close my loan"}])
    assert left(other) == left(miss) - spent(other)

    await drain()
    after = await ask(client, key)
    assert after.headers["x-sentrara-cache"] == "hit"
    assert left(after) == left(other)
    # Nothing is left pending once the worker has written it.
    async for held in redis_client(Purpose.RATELIMIT).scan_iter(match="pending:*"):
        assert await redis_client(Purpose.RATELIMIT).hlen(held) == 0  # type: ignore[misc]


# --------------------------------------------------------------------------
# 3. the last two refusals that were never recorded
# --------------------------------------------------------------------------


async def test_a_model_that_is_not_allowed_is_a_recorded_refusal(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    app_id = await live_app(client, allowed_models=["groq/openai/gpt-oss-20b"])
    key = await live_key(client, app_id)
    response = await ask(client, key, extra={"model": "groq/llama-3.1-8b-instant"})
    assert "is not enabled for this application" in response.json()["error"]["message"]
    row = await assert_refused(response, 400, "model_not_allowed")
    assert row.model == "llama-3.1-8b-instant"


async def test_an_application_with_no_provider_is_a_recorded_refusal(
    client: httpx.AsyncClient, clean_db: None, no_network: None
) -> None:
    await owner(client)
    key = await live_key(client, await application(client))
    response = await ask(client, key)
    assert "No groq key is connected" in response.json()["error"]["message"]
    await assert_refused(response, 400, "no_provider_configured")


async def test_the_demo_model_is_only_for_applications_that_chose_it(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await owner(client)
    key = await live_key(client, await live_app(client))
    response = await ask(client, key, extra={"model": "demo/openai/gpt-oss-20b"})
    await assert_refused(response, 400, "no_provider_configured")


# --------------------------------------------------------------------------
# 5. the demo model
# --------------------------------------------------------------------------


async def test_a_live_key_on_the_demo_model_counts_like_real_traffic(
    client: httpx.AsyncClient, clean_db: None, no_network: None
) -> None:
    await owner(client)
    app_id = await demo_app(client, default_monthly_allowance_tokens=10_000)
    key = await live_key(client, app_id)

    # Code written for Groq runs unchanged.
    answered = await ask(client, key)
    assert answered.status_code == 200, answered.text
    assert answered.json()["choices"][0]["message"]["content"]
    await drain()

    row = await call_row(answered.headers["x-sentrara-call-id"])
    assert (row.provider, row.is_test) == ("demo", False)
    assert row.tokens_in > 0
    assert float(row.cost_usd) > 0

    calls = (await client.get(f"/api/v1/applications/{app_id}/calls")).json()
    assert calls["total"] == 1
    assert calls["items"][0]["demo"] is True
    only_demo = await client.get(f"/api/v1/applications/{app_id}/calls?traffic=demo")
    only_real = await client.get(f"/api/v1/applications/{app_id}/calls?traffic=real")
    assert (only_demo.json()["total"], only_real.json()["total"]) == (1, 0)
    assert (await client.get(f"/api/v1/applications/{app_id}/calls?traffic=x")).status_code == 422

    metrics = (await client.get(f"/api/v1/applications/{app_id}/metrics")).json()
    assert (metrics["calls"], metrics["demo_calls"]) == (1, 1)
    assert metrics["cost_usd"] > 0
    real = (await client.get(f"/api/v1/applications/{app_id}/metrics?traffic=real")).json()
    assert (real["calls"], real["cost_usd"]) == (0, 0)

    usage = await client.get(
        "/v1/customers/cust_1/usage", headers={"authorization": f"Bearer {key}"}
    )
    assert usage.json()["used"] == row.tokens_in + row.tokens_out

    models = await client.get("/v1/models", headers={"authorization": f"Bearer {key}"})
    assert models.status_code == 200
    assert all(m["id"].startswith("demo/") for m in models.json()["data"])


async def test_a_test_key_on_the_demo_model_still_does_not_count(
    client: httpx.AsyncClient, clean_db: None, no_network: None
) -> None:
    await owner(client)
    app_id = await demo_app(client)
    test_key = str((await mint(client, app_id, mode="test"))["api_key"])
    assert (await ask(client, test_key)).status_code == 200
    await drain()
    metrics = (await client.get(f"/api/v1/applications/{app_id}/metrics")).json()
    assert (metrics["calls"], metrics["demo_calls"]) == (0, 0)


async def test_every_other_provider_still_needs_a_key(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    app_id = await application(client)
    response = await client.put(
        f"/api/v1/applications/{app_id}/provider", json={"provider": "groq"}
    )
    assert response.status_code == 400
    assert response.json()["error"]["param"] == "api_key"
    options = (await client.get(f"/api/v1/applications/{app_id}/provider")).json()["providers"]
    assert {o["id"]: o["needs_key"] for o in options}["demo"] is False
    assert all(o["needs_key"] for o in options if o["id"] != "demo")


async def test_the_demo_lists_exactly_the_models_it_will_answer(
    client: httpx.AsyncClient, clean_db: None, no_network: None
) -> None:
    await owner(client)
    app_id = await demo_app(client, allowed_models=["groq/openai/gpt-oss-20b"])
    key = await live_key(client, app_id)
    listed = await client.get("/v1/models", headers={"authorization": f"Bearer {key}"})
    assert [m["id"] for m in listed.json()["data"]] == ["groq/openai/gpt-oss-20b"]
    assert (await ask(client, key)).status_code == 200
    refused = await ask(client, key, extra={"model": "demo/openai/gpt-oss-120b"})
    assert refused.json()["error"]["code"] == "model_not_allowed"
