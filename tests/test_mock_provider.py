"""The mock provider test keys use: deterministic, steerable, never on the network."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from app.core import jsonio
from app.modules.detect.patterns import find_spans
from app.providers import mock

URL = f"{mock.MOCK.base_url}/chat/completions"


def ask(content: str = "what is my EMI", **extra: Any) -> dict[str, Any]:
    return {
        "model": "openai/gpt-oss-20b",
        "messages": [{"role": "user", "content": content}],
        **extra,
    }


async def post(body: dict[str, Any], **headers: str) -> httpx.Response:
    return await mock.client().post(URL, json=body, headers=headers)


async def test_the_same_request_gets_the_same_answer() -> None:
    first = (await post(ask())).json()
    second = (await post(ask())).json()
    assert first["choices"] == second["choices"]
    assert first["id"] == second["id"]
    assert "what is my EMI" in first["choices"][0]["message"]["content"]


async def test_max_tokens_is_honoured() -> None:
    body = (await post(ask(max_tokens=3))).json()
    assert body["usage"]["completion_tokens"] == 3
    assert body["choices"][0]["finish_reason"] == "length"


async def test_it_streams_openai_shaped_chunks_with_usage() -> None:
    body = ask(stream=True, stream_options={"include_usage": True})
    async with mock.client().stream("POST", URL, json=body) as response:
        lines = [line async for line in response.aiter_lines() if line]
    assert lines[-1] == "data: [DONE]"
    chunks = [jsonio.loads(line[6:]) for line in lines[:-1]]
    assert chunks[0]["choices"][0]["delta"]["role"] == "assistant"
    assert chunks[-1]["usage"]["completion_tokens"] > 0
    text = "".join((c["choices"] or [{}])[0].get("delta", {}).get("content") or "" for c in chunks)
    assert text.startswith("This is a mock answer")


@pytest.mark.parametrize("kind", sorted(mock.SENSITIVE))
async def test_it_can_be_told_to_say_something_sensitive(kind: str) -> None:
    text = (await post(ask(), **{"x-mock-sensitive": kind})).json()["choices"][0]["message"][
        "content"
    ]
    assert mock.SENSITIVE[kind] in text
    assert find_spans(text), "the detectors must recognise the test value"


async def test_it_can_fail_or_time_out_on_request() -> None:
    assert (await post(ask(), **{"x-mock-error": "429"})).status_code == 429
    with pytest.raises(httpx.ReadTimeout):
        await post(ask(), **{"x-mock-error": "timeout"})


async def test_an_exact_reply_and_reasoning_tokens_can_be_asked_for() -> None:
    body = (
        await post(ask(), **{"x-mock-reply": "fixed words here", "x-mock-reasoning-tokens": "7"})
    ).json()
    assert body["choices"][0]["message"]["content"] == "fixed words here"
    assert body["usage"]["completion_tokens_details"]["reasoning_tokens"] == 7
    assert body["usage"]["completion_tokens"] == 3 + 7


def test_only_steering_headers_are_passed_through() -> None:
    assert mock.steering(
        {"x-mock-reply": "a", "authorization": "Bearer x", "X-Mock-Error": "500"}
    ) == {
        "x-mock-reply": "a",
        "X-Mock-Error": "500",
    }
