"""A call sent again with the same Idempotency-Key is one call: answered once,
recorded once and charged once, whether it was streamed or whole."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import httpx
import pytest
from redis.asyncio import Redis

from app.core import jsonio
from app.modules.gateway import idempotency
from tests.integration.conftest import drain, owner, requires_db
from tests.integration.test_redis_and_demo import demo_app, no_network
from tests.integration.test_refusals_and_savings import live_key

pytestmark = [requires_db, pytest.mark.asyncio]
_ = no_network  # a fixture, used by name

QUESTION = {
    "model": "openai/gpt-oss-20b",
    "messages": [{"role": "user", "content": "when is my EMI due"}],
}


async def ask(http: httpx.AsyncClient, key: str, retry_key: str, **headers: str) -> httpx.Response:
    return await http.post(
        "/v1/chat/completions",
        headers={
            "authorization": f"Bearer {key}",
            "x-sentrara-user": "cust_retry",
            "idempotency-key": retry_key,
            **headers,
        },
        json={**QUESTION, "stream": True},
    )


def streamed_text(response: httpx.Response) -> str:
    text: list[str] = []
    for line in response.text.splitlines():
        if line.startswith("data:") and line[5:].strip() != "[DONE]":
            chunk: dict[str, Any] = jsonio.loads(line[5:])
            for choice in chunk.get("choices") or []:
                text.append((choice.get("delta") or {}).get("content") or "")
    return "".join(text)


async def test_a_retried_stream_is_replayed_and_recorded_once(
    client: httpx.AsyncClient, clean_db: None, no_network: None
) -> None:
    await owner(client)
    key = await live_key(client, await demo_app(client))
    first = await ask(client, key, "msg-1", **{"x-mock-reply": "Your EMI is due on the 5th."})
    assert first.status_code == 200
    again = await ask(client, key, "msg-1")

    assert again.status_code == 200
    assert again.headers["x-sentrara-replayed"] == "true"
    assert again.headers["x-sentrara-call-id"] == first.headers["x-sentrara-call-id"]
    answer = again.json()["choices"][0]
    assert answer["message"]["content"] == streamed_text(first) == "Your EMI is due on the 5th."
    assert answer["finish_reason"] == "stop"
    assert len(await drain()) == 1


async def test_a_retry_while_the_call_is_answered_is_told_to_wait(
    client: httpx.AsyncClient, clean_db: None, no_network: None
) -> None:
    await owner(client)
    app_id = await demo_app(client)
    key = await live_key(client, app_id)
    first = await ask(client, key, "msg-2")
    assert first.status_code == 200
    stored = await idempotency.lookup(uuid.UUID(app_id), "cust_retry", "msg-2")
    assert stored is not None
    # Another attempt of the same request, mid-answer.
    held = await idempotency.claim(
        uuid.UUID(app_id),
        "cust_retry",
        "msg-3",
        fingerprint=stored.fingerprint,
        call_id=uuid.uuid4(),
    )
    assert held is not None

    waiting = await ask(client, key, "msg-3")
    assert waiting.status_code == 409
    assert waiting.headers["retry-after"] == "2"
    assert waiting.json()["error"]["code"] == "idempotency_key_in_progress"

    await idempotency.release(held)
    served = await ask(client, key, "msg-3")
    assert served.status_code == 200
    assert "x-sentrara-replayed" not in served.headers


async def test_a_call_the_provider_failed_frees_its_key(
    client: httpx.AsyncClient, clean_db: None, no_network: None
) -> None:
    await owner(client)
    key = await live_key(client, await demo_app(client))
    failed = await ask(client, key, "msg-4", **{"x-mock-error": "500"})
    assert failed.status_code >= 500

    again = await ask(client, key, "msg-4")
    assert again.status_code == 200
    assert "x-sentrara-replayed" not in again.headers
    assert again.headers["x-sentrara-call-id"] != failed.headers["x-sentrara-call-id"]


async def test_two_attempts_sent_together_are_one_call(
    client: httpx.AsyncClient, clean_db: None, no_network: None
) -> None:
    await owner(client)
    key = await live_key(client, await demo_app(client))
    slow = {"x-mock-latency-ms": "300"}
    answers = await asyncio.gather(
        ask(client, key, "msg-5", **slow), ask(client, key, "msg-5", **slow)
    )

    assert sorted(a.status_code for a in answers) == [200, 409]
    waited = next(a for a in answers if a.status_code == 409)
    assert waited.json()["error"]["code"] == "idempotency_key_in_progress"
    answered = [r for r in await drain() if r["status"] == "ok"]
    assert len(answered) == 1


async def test_with_redis_down_a_call_goes_ahead_as_new(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dead = Redis(host="127.0.0.1", port=1, socket_connect_timeout=0.2, socket_timeout=0.2)
    monkeypatch.setattr(idempotency, "client", lambda _purpose: dead)
    monkeypatch.setattr("app.db.redis.client", lambda _purpose: dead)
    held = await idempotency.claim(
        uuid.uuid4(), "cust_retry", "msg-6", fingerprint="f", call_id=uuid.uuid4()
    )
    assert held is not None
    assert held.token == ""
    await idempotency.release(held)
    held_for_real = idempotency.Claim("idem:x", "token")
    await idempotency.release(held_for_real)
