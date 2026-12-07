"""The chat endpoint's less-travelled refusals and fallbacks, end to end through
the in-process gateway: malformed bodies, models nobody can serve, the model
list, the answer cache when it is tampered with, stale or unreachable, a
rejected stream to a real provider, and an empty answer the provider billed.

The provider is an httpx MockTransport whose answers each test sets."""

from __future__ import annotations

import json
import uuid
from typing import Any

import httpx
import pytest
from redis.asyncio import Redis

from app.db import redis as redis_module
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.modules.gateway import real_calls
from app.providers import client as provider_client
from tests.integration.conftest import application, drain, mint, owner, policy, requires_db
from tests.integration.test_redis_and_demo import demo_app
from tests.integration.test_refusals_and_savings import (
    CONVERSATION,
    MODEL,
    ask,
    call_row,
    live_app,
    live_key,
    rows,
)

pytestmark = [requires_db]

FLAG_EVERY_ANSWER = [
    {
        "id": "review-answers",
        "action": "flag",
        "when": {"type": "metric", "metric": "risk_score", "op": "gte", "value": 0},
    }
]


class Upstream:
    """A provider whose model list and answers the test chooses."""

    def __init__(self) -> None:
        self.models: list[str] | None = ["openai/gpt-oss-20b"]
        self.content = "Your EMI is due on the fifth."
        self.usage: dict[str, int] = {"prompt_tokens": 5, "completion_tokens": 7}
        self.calls = 0
        # Every call refused as a bad key, as after the key was revoked upstream.
        self.reject = False

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            if self.reject:
                return httpx.Response(401, json={"error": {"message": "Invalid API Key"}})
            if self.models is None:
                return httpx.Response(500, json={"error": {"message": "listing is down"}})
            return httpx.Response(200, json={"data": [{"id": m} for m in self.models]})
        self.calls += 1
        if self.reject:
            return httpx.Response(401, json={"error": {"message": "Invalid API Key"}})
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-x",
                "object": "chat.completion",
                "model": "openai/gpt-oss-20b",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": self.content},
                        "finish_reason": "stop",
                    }
                ],
                "usage": self.usage,
            },
        )


@pytest.fixture
def upstream(monkeypatch: pytest.MonkeyPatch) -> Upstream:
    chosen = Upstream()
    monkeypatch.setattr(
        provider_client,
        "_singleton",
        httpx.AsyncClient(transport=httpx.MockTransport(chosen.handle)),
    )
    return chosen


def post(http: httpx.AsyncClient, key: str, body: bytes | dict[str, Any]) -> Any:
    headers = {"authorization": f"Bearer {key}", "x-sentrara-user": "cust_1"}
    if isinstance(body, bytes):
        headers["content-type"] = "application/json"
        return http.post("/v1/chat/completions", headers=headers, content=body)
    return http.post("/v1/chat/completions", headers=headers, json=body)


def said(text: str = "is my loan due") -> list[dict[str, str]]:
    return [{"role": "user", "content": text}]


async def live(client: httpx.AsyncClient, **settings: Any) -> tuple[str, str]:
    await owner(client)
    app_id = await live_app(client, **settings)
    return app_id, await live_key(client, app_id)


# --------------------------------------------------------------------------
# the request
# --------------------------------------------------------------------------


async def test_a_body_that_is_json_but_not_an_object_is_refused(
    client: httpx.AsyncClient, clean_db: None, upstream: Upstream
) -> None:
    _, key = await live(client)
    refused = await post(client, key, b'["messages"]')
    assert refused.status_code == 400
    assert "JSON object" in refused.json()["error"]["message"]
    assert upstream.calls == 0


@pytest.mark.parametrize(
    ("extra", "why"),
    [
        ({"sentrara": "context please"}, "must be an object"),
        ({"sentrara": {"context": "one long document"}}, "at most 50 documents"),
        ({"sentrara": {"context": [{"text": "d"}] * 51}}, "at most 50 documents"),
    ],
)
async def test_grounding_documents_in_the_wrong_shape_are_refused(
    client: httpx.AsyncClient, clean_db: None, upstream: Upstream, extra: dict[str, Any], why: str
) -> None:
    _, key = await live(client)
    refused = await post(client, key, {"model": MODEL, "messages": said(), **extra})
    assert refused.status_code == 400
    assert why in refused.json()["error"]["message"]
    assert refused.json()["error"]["param"].startswith("sentrara")
    assert upstream.calls == 0


@pytest.mark.parametrize(
    ("change", "param"),
    [
        ({"model": MODEL + "\x00"}, "model"),
        ({"model": MODEL + "\x07"}, "model"),
        ({"user": "customer\x00one"}, "user"),
        ({"sentrara": {"context": [{"id": "doc\x1f", "text": "d"}]}}, "sentrara.context"),
        ({"sentrara": {"context": [{"id": "doc\x00", "text": "d"}]}}, "sentrara.context"),
    ],
)
async def test_text_the_ledger_cannot_store_is_refused_before_anything_is_recorded(
    client: httpx.AsyncClient,
    clean_db: None,
    upstream: Upstream,
    change: dict[str, Any],
    param: str,
) -> None:
    """Found by the fuzzer: a NUL in the model name was answered, and the worker
    then failed to write that record, and every later one, forever."""
    _, key = await live(client)
    # Escaped as \\u0000, the way a client's JSON carries it; no customer header,
    # which would stand in for `user`.
    refused = await client.post(
        "/v1/chat/completions",
        headers={"authorization": f"Bearer {key}", "content-type": "application/json"},
        content=json.dumps({"model": MODEL, "messages": said(), **change}).encode(),
    )
    assert refused.status_code == 400
    assert refused.json()["error"]["param"] == param
    assert upstream.calls == 0
    assert await drain() == []


async def test_a_session_header_with_a_control_character_is_refused(
    client: httpx.AsyncClient, clean_db: None, upstream: Upstream
) -> None:
    _, key = await live(client)
    refused = await client.post(
        "/v1/chat/completions",
        json={"model": MODEL, "messages": said()},
        headers={"Authorization": f"Bearer {key}", "x-sentrara-session": "s\x7f1"},
    )
    assert refused.status_code == 400
    assert refused.json()["error"]["param"] == "x-sentrara-session"
    assert upstream.calls == 0


async def test_the_demo_model_still_needs_a_model_name(
    client: httpx.AsyncClient, clean_db: None, upstream: Upstream
) -> None:
    await owner(client)
    key = await live_key(client, await demo_app(client))
    refused = await post(client, key, {"model": "demo/", "messages": said()})
    assert refused.status_code == 400
    assert refused.json()["error"]["param"] == "model"


async def test_a_connected_provider_that_cannot_list_is_named_not_the_one_in_the_model(
    client: httpx.AsyncClient, clean_db: None, upstream: Upstream
) -> None:
    app_id, key = await live(client)
    # Nothing cached and nothing listed: the request cannot be re-routed.
    await redis_client(Purpose.CACHE).delete(f"models:{app_id}:groq")
    upstream.models = None
    refused = await post(client, key, {"model": "openai/gpt-oss-20b", "messages": said()})
    assert refused.status_code == 503
    error = refused.json()["error"]
    assert error["code"] == "upstream_unavailable"
    assert error["message"].startswith("Groq, the provider connected to this application")
    assert "openai" not in error["message"]
    assert upstream.calls == 0
    (record,) = await drain()
    assert record["outcome"] == "refused"
    assert record["error_code"] == "upstream_unavailable"
    assert record["provider"] == "groq"
    assert record["model"] == "openai/gpt-oss-20b"


async def test_a_revoked_provider_key_is_reported_as_that_key_when_routing(
    client: httpx.AsyncClient, clean_db: None, upstream: Upstream
) -> None:
    app_id, key = await live(client)
    await redis_client(Purpose.CACHE).delete(f"models:{app_id}:groq")
    upstream.reject = True
    refused = await post(client, key, {"model": "openai/gpt-oss-20b", "messages": said()})
    assert refused.status_code == 502
    error = refused.json()["error"]
    assert error["code"] == "provider_key_refused"
    assert error["message"] == (
        "The Groq key connected to this application was refused. "
        "An Admin can update it in the application's settings."
    )
    assert upstream.calls == 0
    (record,) = await drain()
    assert record["outcome"] == "refused"
    assert record["error_code"] == "provider_key_refused"
    assert record["provider"] == "groq"
    # As the client sent it, like every answered call, not as parsed for routing.
    assert record["model"] == "openai/gpt-oss-20b"


async def test_a_revoked_provider_key_is_named_even_with_a_model_allowlist(
    client: httpx.AsyncClient, clean_db: None, upstream: Upstream
) -> None:
    app_id, key = await live(client, allowed_models=["groq/openai/gpt-oss-20b"])
    await redis_client(Purpose.CACHE).delete(f"models:{app_id}:groq")
    upstream.reject = True
    refused = await post(client, key, {"model": "openai/gpt-oss-20b", "messages": said()})
    assert refused.status_code == 502
    assert refused.json()["error"]["code"] == "provider_key_refused"
    (record,) = await drain()
    assert record["error_code"] == "provider_key_refused"


async def test_a_provider_key_revoked_after_the_list_was_cached_is_reported_as_that_key(
    client: httpx.AsyncClient, clean_db: None, upstream: Upstream
) -> None:
    _, key = await live(client)
    answered = await post(client, key, {"model": "openai/gpt-oss-20b", "messages": said()})
    assert answered.status_code == 200, answered.text
    upstream.reject = True
    rejected = await post(client, key, {"model": "openai/gpt-oss-20b", "messages": said("and now")})
    assert rejected.status_code == 502
    assert rejected.json()["error"]["code"] == "provider_key_refused"
    assert "Groq key" in rejected.json()["error"]["message"]
    await drain()
    assert (await call_row(rejected.headers["x-sentrara-call-id"])).status == "error"


async def test_a_model_the_connected_provider_does_not_serve_still_names_the_missing_key(
    client: httpx.AsyncClient, clean_db: None, upstream: Upstream
) -> None:
    _, key = await live(client)
    refused = await post(client, key, {"model": "openai/gpt-4o", "messages": said()})
    assert refused.status_code == 400
    assert refused.json()["error"]["code"] == "no_provider_configured"
    (record,) = await drain()
    assert record["model"] == "openai/gpt-4o"


# --------------------------------------------------------------------------
# the model list
# --------------------------------------------------------------------------


async def test_the_model_list_needs_a_connected_provider_and_one_that_answers(
    client: httpx.AsyncClient, clean_db: None, upstream: Upstream
) -> None:
    await owner(client)
    bare = await application(client, "Bare")
    bare_key = (await mint(client, bare))["api_key"]
    unconnected = await client.get("/v1/models", headers={"authorization": f"Bearer {bare_key}"})
    assert unconnected.status_code >= 400
    assert unconnected.json()["error"]["code"] == "no_provider_configured"

    app_id = await live_app(client)
    key = await live_key(client, app_id)
    upstream.models = None
    failed = await client.get("/v1/models", headers={"authorization": f"Bearer {key}"})
    assert failed.status_code == 502
    upstream.models = ["openai/gpt-oss-20b", "llama-3.1-8b-instant"]
    listed = await client.get("/v1/models", headers={"authorization": f"Bearer {key}"})
    assert [m["id"] for m in listed.json()["data"]] == [
        "groq/llama-3.1-8b-instant",
        "groq/openai/gpt-oss-20b",
    ]


async def test_the_demo_model_lists_what_the_application_allows(
    client: httpx.AsyncClient, clean_db: None, upstream: Upstream
) -> None:
    await owner(client)
    key = await live_key(client, await demo_app(client))
    listed = (await client.get("/v1/models", headers={"authorization": f"Bearer {key}"})).json()
    assert listed["data"]
    assert all(m["id"].startswith("demo/") and m["owned_by"] == "demo" for m in listed["data"])


# --------------------------------------------------------------------------
# the answer cache
# --------------------------------------------------------------------------


async def answer_keys() -> list[str]:
    return [key async for key in redis_client(Purpose.CACHE).scan_iter(match="answer:*")]


async def test_a_tampered_cached_answer_is_a_miss_and_is_removed(
    client: httpx.AsyncClient, clean_db: None, upstream: Upstream
) -> None:
    _, key = await live(client, cache_enabled=True)
    assert (await ask(client, key)).headers["x-sentrara-cache"] == "miss"
    (stored,) = await answer_keys()
    await redis_client(Purpose.CACHE).set(stored, "v1.not-a-sealed-value")

    again = await ask(client, key)
    assert again.status_code == 200
    assert again.headers["x-sentrara-cache"] == "miss"
    assert upstream.calls == 2
    # Stored afresh from the new answer, sealed again.
    (replaced,) = await answer_keys()
    assert await redis_client(Purpose.CACHE).get(replaced) != "v1.not-a-sealed-value"


async def test_a_cached_answer_a_new_policy_would_flag_is_not_served(
    client: httpx.AsyncClient, clean_db: None, upstream: Upstream
) -> None:
    app_id, key = await live(client, cache_enabled=True)
    assert (await ask(client, key)).headers["x-sentrara-cache"] == "miss"
    assert len(await answer_keys()) == 1
    await policy(client, app_id, FLAG_EVERY_ANSWER)

    again = await ask(client, key)
    assert again.status_code == 200
    assert again.headers["x-sentrara-cache"] != "hit"
    assert upstream.calls == 2
    records = await drain()
    assert records[-1]["outcome"] == "flagged"


async def test_an_unreachable_cache_forwards_every_call(
    client: httpx.AsyncClient,
    clean_db: None,
    upstream: Upstream,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _, key = await live(client, cache_enabled=True)
    redis_module._clients[Purpose.CACHE] = Redis.from_url(
        "redis://127.0.0.1:1/0", socket_connect_timeout=0.2, socket_timeout=0.2
    )
    try:
        first = await ask(client, key)
        second = await ask(client, key)
    finally:
        redis_module._clients.pop(Purpose.CACHE, None)
    assert (first.status_code, second.status_code) == (200, 200)
    assert second.headers["x-sentrara-cache"] == "miss"
    assert upstream.calls == 2
    messages = {r.getMessage() for r in caplog.records}
    assert "answer cache unavailable, call forwarded" in messages
    assert "answer cache unavailable, answer not stored" in messages
    assert await answer_keys() == []


# --------------------------------------------------------------------------
# what the provider sends back
# --------------------------------------------------------------------------


async def test_a_billed_answer_with_no_text_is_recorded_as_an_empty_response(
    client: httpx.AsyncClient, clean_db: None, upstream: Upstream
) -> None:
    _, key = await live(client)
    upstream.content = "   "
    answered = await ask(client, key)
    assert answered.status_code == 200
    (record,) = await drain()
    assert record["signals"]["findings"]["quality.empty_response"] == {"response": 1}
    assert float(record["risk_score"]) > 0


async def test_a_trim_on_a_call_the_provider_reports_no_prompt_tokens_for_is_estimated(
    client: httpx.AsyncClient, clean_db: None, upstream: Upstream
) -> None:
    _, key = await live(client, history_token_budget=120)
    upstream.usage = {"prompt_tokens": 0, "completion_tokens": 3}
    answered = await ask(client, key, [dict(m) for m in CONVERSATION])
    assert answered.status_code == 200
    await drain()
    saved = await rows(
        "SELECT basis, tokens FROM telemetry.savings_events "
        "WHERE call_id = :c AND mechanism = 'history_trim'",
        c=uuid.UUID(answered.headers["x-sentrara-call-id"]),
    )
    ((basis, tokens),) = saved
    assert basis == "estimated"
    assert tokens > 0


async def test_a_stream_the_provider_rejects_is_refused_and_leaves_no_call_in_flight(
    client: httpx.AsyncClient, clean_db: None, upstream: Upstream
) -> None:
    _, key = await live(client)
    upstream.reject = True
    rejected = await ask(client, key, extra={"stream": True})
    assert rejected.status_code == 502
    assert rejected.json()["error"]["code"] == "provider_key_refused"
    call_id = rejected.headers["x-sentrara-call-id"]
    assert await redis_client(Purpose.STREAM).zscore(real_calls.IN_FLIGHT, call_id) is None
    await drain()
    assert (await call_row(call_id)).status == "error"
