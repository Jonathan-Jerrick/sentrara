"""Gateway pieces that decide on their own inputs: the stream guard's holding and
releasing, the prompt optimisations, the provider client's error handling and
stream capture, request admission, and the key lookup's refusals.

Where a piece needs Redis to be down, it is given a client for a port nothing
listens on; the provider is an httpx MockTransport, as everywhere else."""

from __future__ import annotations

import logging
import uuid
from collections.abc import AsyncGenerator, AsyncIterator, Iterator
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from redis.asyncio import Redis
from starlette.requests import Request

from app.core import jsonio
from app.core.errors import (
    PayloadTooLarge,
    UpstreamError,
    UpstreamTimeout,
    UpstreamUnavailable,
)
from app.db import redis as redis_module
from app.db.redis import Purpose
from app.modules.detect.base import Span
from app.modules.gateway import admission, deps, idempotency, optimise, pipeline, real_calls
from app.modules.gateway import upstream as upstream_module
from app.modules.gateway.guard import OVERLAP, StreamGuard, WindowVerdict, _cut
from app.providers.registry import PROVIDERS

GROQ = PROVIDERS["groq"]


def frame(content: str | None = None, finish: str | None = None, **delta: Any) -> bytes:
    if content is not None:
        delta["content"] = content
    chunk = {
        "id": "c1",
        "object": "chat.completion.chunk",
        "created": 1,
        "model": "m",
        "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
    }
    return b"data: " + jsonio.dumps(chunk) + b"\n\n"


async def frames(*items: bytes) -> AsyncGenerator[bytes, None]:
    for item in items:
        yield item


def allow(text: str) -> WindowVerdict:
    return WindowVerdict()


def contents(out: list[bytes]) -> list[Any]:
    found = []
    for item in out:
        line = item.decode().strip()
        if line.startswith("data:") and line != "data: [DONE]":
            try:
                chunk = jsonio.loads(line[5:])
            except jsonio.JSONDecodeError:
                found.append(line)
                continue
            choices = chunk.get("choices") or []
            found.append(choices[0]["delta"].get("content") if choices else "usage")
        else:
            found.append(line)
    return found


# --------------------------------------------------------------------------
# the stream guard
# --------------------------------------------------------------------------


def test_a_cut_with_nothing_before_it_is_at_the_start() -> None:
    assert _cut("anything at all", 0) == 0
    assert _cut("nospaceshere", 12) == 0


async def test_a_full_window_releases_all_but_the_overlap() -> None:
    words = "word " * 60
    guard = StreamGuard(frames(frame(words)), window=100, judge=allow)
    out = [chunk async for chunk in guard.run()]
    (released,) = contents(out)
    assert words.startswith(released)
    assert len(words) - len(released) <= OVERLAP + len("word ")


async def test_frames_that_are_not_text_pass_through_untouched() -> None:
    usage = b'data: {"choices": [], "usage": {"prompt_tokens": 3}}\n\n'
    comment = b": keep-alive\n\n"
    broken = b"data: {not json\n\n"
    guard = StreamGuard(frames(comment, broken, usage), window=200, judge=allow)
    out = [chunk async for chunk in guard.run()]
    assert out == [comment, broken, usage]


async def test_after_a_block_nothing_more_is_sent_not_even_the_end_marker() -> None:
    def block(text: str) -> WindowVerdict:
        return WindowVerdict(block=True)

    source = frames(
        frame("This sentence is long enough to be judged now. "),
        frame("More text that must never be seen. "),
        frame(finish="stop"),
        b"data: [DONE]\n\n",
    )
    guard = StreamGuard(source, window=500, judge=block)
    out = [chunk async for chunk in guard.run()]
    assert guard.blocked
    assert guard.message == "This answer can't be shown."
    assert contents(out) == ["This answer can't be shown.", "data: [DONE]"]
    assert b"never be seen" not in b"".join(out)


async def test_a_match_at_the_start_of_the_window_holds_everything_back() -> None:
    """A redaction straddling the cut moves the cut to the match's start; at 0
    nothing can go yet."""
    text = "ABCDEFGHIJ" * 10

    def straddle(held: str) -> WindowVerdict:
        return WindowVerdict(redact=[Span("secret.token", 0, len(held))])

    guard = StreamGuard(frames(), window=50, judge=straddle)
    guard._held = text
    assert guard._release(final=False) == []
    assert guard._held == text


async def test_a_release_that_is_all_redacted_away_sends_nothing() -> None:
    def remove_all(held: str) -> WindowVerdict:
        return WindowVerdict(redact=[Span("pii.email", 0, 3)])

    guard = StreamGuard(frames(), window=50, judge=remove_all)
    guard._held = "abc"
    # The placeholder replaces the text, so something is still released.
    assert contents(guard._release(final=True)) != []
    guard._held = ""
    assert guard._release(final=True) == []


# --------------------------------------------------------------------------
# optimisations and usage by reason
# --------------------------------------------------------------------------


def test_message_text_is_read_from_parts_and_nothing_else() -> None:
    messages: list[dict[str, Any]] = [
        {"role": "user", "content": [{"type": "text", "text": "ab"}, "stray", {"text": "cd"}]},
        {"role": "user", "content": None},
    ]
    assert optimise.message_chars(messages) == len("ab\ncd")


def test_with_only_system_messages_the_last_counts_as_the_latest() -> None:
    messages = [{"role": "system", "content": "aa"}, {"role": "developer", "content": "bbb"}]
    assert optimise.reason_chars(messages, []) == {
        "system": 5,
        "history": 0,
        "latest": 0,
        "documents": 0,
    }


def test_tokens_with_no_characters_to_weigh_go_to_the_latest_message() -> None:
    assert optimise.apportion(7, {"system": 0, "latest": 0}) == {"system": 0, "latest": 7}
    assert optimise.apportion(7, {"a": 0, "b": 0}) == {"a": 7, "b": 0}
    assert optimise.apportion(0, {"a": 3}) == {"a": 0}


def test_no_budget_means_no_trimming() -> None:
    messages = [{"role": "user", "content": "x" * 400}, {"role": "user", "content": "now"}]
    assert optimise.trim_history(messages, 0) == 0
    assert len(messages) == 2


def test_a_repeated_passage_inside_message_parts_is_sent_once() -> None:
    passage = "The repayment schedule is fixed at twelve monthly instalments."
    messages: list[dict[str, Any]] = [
        {"role": "user", "content": [{"type": "text", "text": f"{passage} and {passage}"}]},
        {"role": "user", "content": [{"type": "image_url"}, {"type": "text", "text": passage}]},
    ]
    removed = optimise.dedupe_passages(messages, [passage, "short"])
    assert removed == 2 * len(passage)
    assert messages[0]["content"][0]["text"] == f"{passage} and "
    assert messages[1]["content"][1]["text"] == ""


# --------------------------------------------------------------------------
# flattening and redacting the conversation
# --------------------------------------------------------------------------


def test_flattening_reads_text_parts_and_skips_empty_text() -> None:
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": ""},
        {"role": "user", "content": [{"type": "text", "text": "card 4111"}, {"type": "image"}]},
    ]
    flat = pipeline.flattened(messages)
    assert flat.text == "card 4111"
    assert [(s.message, s.part) for s in flat.segments] == [(1, 0)]


def test_a_conversation_with_no_customer_message_has_no_focus_or_earlier_turns() -> None:
    messages = [{"role": "assistant", "content": "hello"}]
    flat = pipeline.flattened(messages)
    assert pipeline.newest_customer_message(messages, flat) is None
    assert pipeline.earlier_turns(flat, None) == ()
    empty = [{"role": "user", "content": ""}]
    assert pipeline.newest_customer_message(empty, pipeline.flattened(empty)) is None


def test_a_match_inside_a_message_part_is_redacted_in_that_part() -> None:
    messages: list[dict[str, Any]] = [
        {"role": "user", "content": [{"type": "text", "text": "mail me at a@b.co"}]}
    ]
    flat = pipeline.flattened(messages)
    start = flat.text.index("a@b.co")
    count = pipeline.redact_messages(messages, flat, [Span("pii.email", start, start + 6)])
    assert count == 1
    assert "a@b.co" not in messages[0]["content"][0]["text"]
    assert messages[0]["content"][0]["text"].startswith("mail me at ")


# --------------------------------------------------------------------------
# the provider client
# --------------------------------------------------------------------------


def test_transport_failures_map_to_the_gateways_own_errors() -> None:
    assert isinstance(upstream_module._translate(httpx.ReadTimeout("slow")), UpstreamTimeout)
    assert isinstance(upstream_module._translate(httpx.ConnectError("down")), UpstreamUnavailable)
    other = upstream_module._translate(ValueError("odd"))
    assert type(other) is UpstreamError


def provider(handler: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_a_provider_that_cannot_be_reached_is_a_bad_gateway_capture() -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route to host")

    capture = upstream_module.Capture()
    with pytest.raises(UpstreamUnavailable):
        await upstream_module.complete(GROQ, "k", {}, capture, http=provider(fail))
    assert capture.status_code == 502


async def drain_stream(http: httpx.AsyncClient, capture: Any) -> list[bytes]:
    stream = upstream_module.stream(GROQ, "k", {"stream": True}, capture, http=http)
    return [chunk async for chunk in stream]


async def test_a_streamed_rejection_that_is_not_json_keeps_its_text() -> None:
    def reject(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="upstream is overloaded", headers={"retry-after": "x"})

    capture = upstream_module.Capture()
    with pytest.raises(UpstreamError) as raised:
        await drain_stream(provider(reject), capture)
    assert str(raised.value) == "upstream is overloaded"
    assert raised.value.retry_after_s is None
    assert capture.error_body == {"error": {"message": "upstream is overloaded"}}
    assert capture.upstream_ms is not None


async def test_a_malformed_frame_is_passed_on_and_the_rest_still_captured() -> None:
    body = b"".join(
        [
            b"data: {broken\n\n",
            b'data: {"choices":[{"delta":{"content":"hi","tool_calls":[{"index":1,'
            b'"id":"t1","function":{"name":"lookup","arguments":"{\\"a\\""}}]}}]}\n\n',
            b'data: {"choices":[{"delta":{"tool_calls":[{"index":1,'
            b'"function":{"arguments":":1}"}}]},"finish_reason":"tool_calls"}]}\n\n',
            b"event: ping\n\n",
            b"data: [DONE]\n\n",
        ]
    )

    def answer(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=body, headers={"content-type": "text/event-stream"})

    capture = upstream_module.Capture()
    out = await drain_stream(provider(answer), capture)
    assert out[0] == b"data: {broken\n\n"
    assert capture.text == "hi"
    assert capture.finish_reason == "tool_calls"
    assert capture.tool_calls[0]["id"] is None
    assert capture.tool_calls[1]["id"] == "t1"
    assert capture.tool_calls[1]["function"] == {"name": "lookup", "arguments": '{"a":1}'}


async def test_a_stream_cut_off_midway_is_an_unavailable_provider() -> None:
    class Dropped(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b'data: {"choices":[{"delta":{"content":"par"}}]}\n\n'
            raise httpx.RemoteProtocolError("peer closed connection")

    def answer(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=Dropped())

    capture = upstream_module.Capture()
    with pytest.raises(UpstreamError):
        await drain_stream(provider(answer), capture)
    assert capture.text == "par"


# --------------------------------------------------------------------------
# admission and Redis-backed limits with Redis down
# --------------------------------------------------------------------------


@pytest.fixture
def redis_down() -> Iterator[None]:
    """Every purpose's client points at a port nothing listens on."""
    saved = dict(redis_module._clients)
    for purpose in Purpose:
        redis_module._clients[purpose] = Redis.from_url(
            "redis://127.0.0.1:1/0", socket_connect_timeout=0.2, socket_timeout=0.2
        )
    yield
    redis_module._clients.clear()
    redis_module._clients.update(saved)


async def test_large_request_slots_let_calls_through_when_redis_is_down(
    redis_down: None, caplog: pytest.LogCaptureFixture
) -> None:
    key, call = uuid.uuid4(), uuid.uuid4()
    with caplog.at_level(logging.WARNING):
        await admission.take_large(key, call, limit=1)
        await admission.take_large(key, uuid.uuid4(), limit=1)
        await admission.give_back_large(key, call)
    messages = [r.getMessage() for r in caplog.records]
    assert messages.count("large-request limiter unavailable, request allowed through") == 2
    assert "could not free a large-request slot; it ages out on its own" in messages


async def test_the_idempotency_store_down_treats_every_call_as_new(
    redis_down: None, caplog: pytest.LogCaptureFixture
) -> None:
    app_id = uuid.uuid4()
    with caplog.at_level(logging.WARNING):
        await idempotency.remember(
            app_id, "cust", "retry-1", fingerprint="f" * 64, call_id="c", outcome="allowed", body={}
        )
        assert await idempotency.lookup(app_id, "cust", "retry-1") is None
    messages = [r.getMessage() for r in caplog.records]
    assert "could not store an idempotency entry" in messages
    assert "idempotency store unavailable, treating the call as new" in messages


async def test_a_lost_real_call_mark_never_fails_the_call(
    redis_down: None, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        await real_calls.begin(uuid.uuid4())
        await real_calls.end(uuid.uuid4())
    messages = [r.getMessage() for r in caplog.records]
    assert "could not mark a real call in flight" in messages
    assert "could not clear a real call" in messages


async def test_the_key_rate_limit_is_open_when_redis_is_down(
    redis_down: None, caplog: pytest.LogCaptureFixture
) -> None:
    caller = deps.Caller(
        organization=SimpleNamespace(),  # type: ignore[arg-type]
        application=SimpleNamespace(id=uuid.uuid4()),  # type: ignore[arg-type]
        key_id=uuid.uuid4(),
        rate_limit_rpm=1,
    )
    with caplog.at_level(logging.WARNING):
        await deps.enforce_rate_limit(caller)
        await deps.enforce_rate_limit(caller)
    assert [r.getMessage() for r in caplog.records] == [
        "rate limiter unavailable, request allowed through"
    ] * 2


def streamed(chunks: list[bytes]) -> Request:
    """A request with no declared length, its body arriving in pieces."""
    pending = list(chunks)

    async def receive() -> dict[str, Any]:
        body = pending.pop(0) if pending else b""
        return {"type": "http.request", "body": body, "more_body": bool(pending)}

    return Request({"type": "http", "method": "POST", "headers": []}, receive)


async def test_a_body_without_a_length_is_refused_as_soon_as_it_passes_the_limit() -> None:
    with pytest.raises(PayloadTooLarge):
        await admission.read_body(streamed([b"x" * 6, b"x" * 6, b"never read"]), 10)
    assert await admission.read_body(streamed([b"abc", b"def"]), 10) == b"abcdef"


# --------------------------------------------------------------------------
# the key lookup's refusals
# --------------------------------------------------------------------------


def test_an_address_that_is_not_an_ip_is_never_on_an_allowlist() -> None:
    assert not deps.ip_allowed("unknown", ["10.0.0.0/8"])
    assert deps.ip_allowed("10.1.2.3", ["10.0.0.0/8"])
    assert deps.ip_allowed("anything", [])
