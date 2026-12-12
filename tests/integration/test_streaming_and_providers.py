"""Streamed enforcement, fail closed on a dead record stream, models, and test keys."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from redis.asyncio import Redis

from app.core import jsonio
from app.db import redis as redis_module
from app.db.redis import Purpose
from app.modules.ledger import emit
from app.providers import client as provider_client
from app.providers.mock import SENSITIVE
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

MODEL = "groq/openai/gpt-oss-20b"
AADHAAR = SENSITIVE["aadhaar"]


async def ready(http: httpx.AsyncClient) -> tuple[str, str]:
    await owner(http)
    app_id = await application(http)
    return app_id, (await mint(http, app_id, mode="test"))["api_key"]


def stream_text(body: str) -> tuple[str, list[dict[str, Any]]]:
    frames = [f for f in body.split("\n\n") if f.startswith("data: ") and f != "data: [DONE]"]
    chunks = [jsonio.loads(f[6:]) for f in frames]
    text = "".join((c["choices"] or [{}])[0].get("delta", {}).get("content") or "" for c in chunks)
    return text, chunks


async def stream(http: httpx.AsyncClient, key: str, **headers: str) -> httpx.Response:
    return await http.post(
        "/v1/chat/completions",
        headers={"authorization": f"Bearer {key}", "x-sentrara-user": "cust_1", **headers},
        json={
            "model": MODEL,
            "stream": True,
            "messages": [{"role": "user", "content": "what do you hold about me"}],
        },
    )


RESPONSE_AADHAAR = {"type": "signal", "signal": "pii.aadhaar", "where": "response"}


# --------------------------------------------------------------------------
# streams
# --------------------------------------------------------------------------


async def test_a_streamed_block_ends_with_content_filter_and_the_message(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    app_id, key = await ready(client)
    await policy(
        client,
        app_id,
        [
            {
                "id": "block-id-out",
                "action": "block",
                "when": RESPONSE_AADHAAR,
                "customer_message": "This answer contained an identity number, so we withheld it.",
            }
        ],
    )
    response = await stream(client, key, **{"x-mock-sensitive": "aadhaar"})
    text, chunks = stream_text(response.text)

    assert response.status_code == 200
    assert chunks[-1]["choices"][0]["finish_reason"] == "content_filter"
    assert text.endswith("This answer contained an identity number, so we withheld it.")
    assert AADHAAR not in response.text
    assert response.text.rstrip().endswith("data: [DONE]")

    (record,) = await drain()
    assert record["outcome"] == "blocked"
    # Read to the end after the block, so the call is still billed by its usage.
    assert record["tokens_out"] > 0


async def test_a_streamed_redaction_replaces_the_value_and_keeps_the_rest(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    app_id, key = await ready(client)
    await policy(
        client, app_id, [{"id": "redact-id-out", "action": "redact", "when": RESPONSE_AADHAAR}]
    )

    response = await stream(client, key, **{"x-mock-sensitive": "aadhaar"})
    text, chunks = stream_text(response.text)

    assert "[AADHAAR]" in text
    assert AADHAAR not in response.text
    assert text.startswith("This is a mock answer about")
    finish = [c for c in chunks if c["choices"]][-1]
    assert finish["choices"][0]["finish_reason"] == "stop"
    (record,) = await drain()
    assert record["outcome"] == "redacted"
    assert record["redactions"] == 1


async def test_a_clean_stream_arrives_whole(client: httpx.AsyncClient, clean_db: None) -> None:
    _, key = await ready(client)
    response = await stream(
        client, key, **{"x-mock-reply": "Your EMI is due on the fifth. Thank you."}
    )
    text, _ = stream_text(response.text)
    assert text == "Your EMI is due on the fifth. Thank you."
    assert response.headers["x-sentrara-outcome"] == "allowed"


# --------------------------------------------------------------------------
# fail closed
# --------------------------------------------------------------------------


@pytest.fixture
def redis_down() -> Iterator[None]:
    """The record stream's client pointed at a port nothing listens on."""
    real = redis_module._clients.get(Purpose.STREAM)
    redis_module._clients[Purpose.STREAM] = Redis.from_url(
        "redis://127.0.0.1:1", socket_connect_timeout=0.2, socket_timeout=0.2
    )
    emit.breaker.reset()
    yield
    if real is not None:
        redis_module._clients[Purpose.STREAM] = real
    else:
        redis_module._clients.pop(Purpose.STREAM, None)
    emit.breaker.reset()


async def test_with_the_record_stream_down_nothing_reaches_the_provider(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: Any
) -> None:
    await owner(client)
    app_id = await application(client)
    seen: list[httpx.Request] = []

    def accept(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"data": []})

    monkeypatch.setattr(
        provider_client, "_singleton", httpx.AsyncClient(transport=httpx.MockTransport(accept))
    )
    await connect(client, app_id)
    live = (await mint(client, app_id))["api_key"]
    seen.clear()

    real = redis_module._clients.get(Purpose.STREAM)
    redis_module._clients[Purpose.STREAM] = Redis.from_url(
        "redis://127.0.0.1:1", socket_connect_timeout=0.2, socket_timeout=0.2
    )
    emit.breaker.reset()
    try:
        response = await client.post(
            "/v1/chat/completions",
            headers={"authorization": f"Bearer {live}"},
            json={"model": MODEL, "messages": [{"role": "user", "content": "hi"}]},
        )
        assert response.status_code == 503
        assert response.json()["error"]["code"] == "recording_unavailable"
        assert seen == [], "a call that cannot be recorded must not reach the provider"

        readiness = await client.get("/ready")
        assert readiness.status_code == 503
        assert readiness.json()["checks"]["redis_stream"]["ok"] is False
    finally:
        if real is not None:
            redis_module._clients[Purpose.STREAM] = real
        emit.breaker.reset()


# --------------------------------------------------------------------------
# test keys and models
# --------------------------------------------------------------------------


async def test_test_keys_never_reach_a_real_provider(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None, monkeypatch: Any
) -> None:
    await owner(client)
    app_id = await application(client)
    await connect(client, app_id)  # a real key is configured, and must still not be used
    test_key = (await mint(client, app_id, mode="test"))["api_key"]

    def tripwire(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"a test key reached {request.url}")

    monkeypatch.setattr(
        provider_client, "_singleton", httpx.AsyncClient(transport=httpx.MockTransport(tripwire))
    )
    plain = await client.post(
        "/v1/chat/completions",
        headers={"authorization": f"Bearer {test_key}", "x-sentrara-user": "cust_1"},
        json={"model": MODEL, "messages": [{"role": "user", "content": "hi"}]},
    )
    streamed = await stream(client, test_key)
    listed = await client.get("/v1/models", headers={"authorization": f"Bearer {test_key}"})

    assert plain.status_code == streamed.status_code == listed.status_code == 200
    records = await drain()
    assert {r["provider"] for r in records} == {"mock"}
    assert all(r["is_test"] for r in records)
    assert all(r["cost_usd"] is None for r in records)


async def test_a_test_key_works_with_no_provider_key_at_all(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    _, key = await ready(client)
    assert (await stream(client, key)).status_code == 200


async def test_v1_models_lists_only_what_the_application_allows(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    await owner(client)
    app_id = await application(client)
    await connect(client, app_id)
    live = (await mint(client, app_id))["api_key"]
    test = (await mint(client, app_id, mode="test"))["api_key"]

    listed = (await client.get("/v1/models", headers={"authorization": f"Bearer {live}"})).json()
    assert [m["id"] for m in listed["data"]] == ["groq/openai/gpt-oss-20b"]

    await client.patch(
        f"/api/v1/applications/{app_id}", json={"allowed_models": ["groq/openai/gpt-oss-120b"]}
    )
    test_listed = (
        await client.get("/v1/models", headers={"authorization": f"Bearer {test}"})
    ).json()
    assert [m["id"] for m in test_listed["data"]] == ["groq/openai/gpt-oss-120b"]

    refused = await client.post(
        "/v1/chat/completions",
        headers={"authorization": f"Bearer {test}"},
        json={"model": MODEL, "messages": [{"role": "user", "content": "hi"}]},
    )
    assert refused.status_code == 400
    assert refused.json()["error"]["code"] == "model_not_allowed"


# --------------------------------------------------------------------------
# what the provider receives
# --------------------------------------------------------------------------


async def ask_plain(http: httpx.AsyncClient, key: str, content: str, **body: Any) -> httpx.Response:
    return await http.post(
        "/v1/chat/completions",
        headers={"authorization": f"Bearer {key}", "x-sentrara-user": "cust_1"},
        json={"model": MODEL, "messages": [{"role": "user", "content": content}], **body},
    )


async def test_an_exception_rule_lets_a_loan_account_number_through(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    """The mock echoes the start of the question, which shows what the provider got."""
    app_id, key = await ready(client)
    await policy(
        client,
        app_id,
        [
            {
                "id": "redact-id-in-request",
                "action": "redact",
                "when": {"type": "signal", "signal": "pii.aadhaar", "where": "prompt"},
                "unless": {"near_words": ["loan account", "LAN"], "within_chars": 20},
                "customer_message": "We removed your Aadhaar number before sending.",
            }
        ],
    )

    excused = await ask_plain(client, key, f"loan account {AADHAAR} is overdue")
    removed = await ask_plain(client, key, f"my aadhaar is {AADHAAR} please")

    assert AADHAAR in excused.json()["choices"][0]["message"]["content"]
    assert excused.headers["x-sentrara-redactions"] == "0"
    answer = removed.json()["choices"][0]["message"]["content"]
    assert "[AADHAAR]" in answer
    assert AADHAAR not in answer
    assert removed.headers["x-sentrara-outcome"] == "redacted"
    assert removed.headers["x-sentrara-redactions"] == "1"
    assert "Aadhaar" in removed.headers["x-sentrara-message"]


async def test_passages_an_app_puts_in_its_messages_reach_the_provider(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: Any
) -> None:
    """`sentrara.context` is for checking only and never forwarded, so an app
    that wants the model to read its passages puts them in its messages too; the
    usage split then counts them as documents."""
    passage = "Late fee: 2% of the overdue EMI a month, at least 500 rupees."
    bodies: list[dict[str, Any]] = []

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "openai/gpt-oss-20b"}]})
        bodies.append(jsonio.loads(request.content))
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-1",
                "object": "chat.completion",
                "model": "openai/gpt-oss-20b",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "It is 2% a month."},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 60, "completion_tokens": 6},
            },
        )

    monkeypatch.setattr(
        provider_client, "_singleton", httpx.AsyncClient(transport=httpx.MockTransport(answer))
    )
    await owner(client)
    app_id = await application(client)
    await connect(client, app_id)
    live = (await mint(client, app_id))["api_key"]
    response = await client.post(
        "/v1/chat/completions",
        headers={"authorization": f"Bearer {live}", "x-sentrara-user": "cust_1"},
        json={
            "model": MODEL,
            "messages": [
                {"role": "system", "content": f"Answer from these passages.\n\n[Fees]\n{passage}"},
                {"role": "user", "content": "what is the late fee"},
            ],
            "sentrara": {"context": [{"id": "fees#1", "text": passage}]},
        },
    )
    assert response.status_code == 200, response.text
    (forwarded,) = bodies
    assert "sentrara" not in forwarded
    assert passage in forwarded["messages"][0]["content"]
    records = await drain()
    call = next(r for r in records if r.get("call_id") == response.headers["x-sentrara-call-id"])
    assert call["signals"]["context"]["ids"] == ["fees#1"]
    assert call["usage_by_reason"]["documents"] > 0


async def test_grounding_documents_never_reach_the_provider_or_the_ledger(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    _, key = await ready(client)
    response = await ask_plain(
        client,
        key,
        "what is the late fee",
        sentrara={"context": [{"id": "fees-v3", "text": "Late fee: 2% a month."}]},
    )
    assert response.status_code == 200
    record, grounding = await drain()
    assert record["signals"]["context"]["ids"] == ["fees-v3"]
    # The groundedness check follows the call on the stream, scores only.
    assert (grounding["type"], grounding["call_id"]) == ("grounding", record["call_id"])
    for sent in (record, grounding):
        assert "Late fee" not in jsonio.dumps(sent).decode()
