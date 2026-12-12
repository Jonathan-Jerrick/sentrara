"""The stream guard: hold back, scan, release, redact or end with content_filter."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from typing import Any

from app.core import jsonio
from app.modules.detect.patterns import find_spans
from app.modules.gateway.guard import StreamGuard, WindowVerdict

AADHAAR = "4987 1234 5679"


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


async def upstream(*pieces: str) -> AsyncGenerator[bytes, None]:
    yield frame("", role="assistant")
    for piece in pieces:
        yield frame(piece)
    yield frame(finish="stop")
    yield b"data: [DONE]\n\n"


def redact_aadhaar(text: str) -> WindowVerdict:
    return WindowVerdict(redact=[s for s in find_spans(text) if s.kind == "pii.aadhaar"])


def block_aadhaar(text: str) -> WindowVerdict:
    hit = any(s.kind == "pii.aadhaar" for s in find_spans(text))
    return WindowVerdict(block=hit, message="This answer contained an identity number.")


async def run(guard: StreamGuard) -> tuple[str, list[dict[str, Any]], list[bytes]]:
    out = [chunk async for chunk in guard.run()]
    chunks = [jsonio.loads(c[6:]) for c in out if c.startswith(b"data: {")]
    text = "".join((c["choices"] or [{}])[0].get("delta", {}).get("content") or "" for c in chunks)
    return text, chunks, out


def pieces(text: str, size: int = 7) -> list[str]:
    return [text[i : i + size] for i in range(0, len(text), size)]


async def test_clean_text_passes_through_whole_and_in_order() -> None:
    answer = "Your EMI is due on the fifth. " * 12
    guard = StreamGuard(upstream(*pieces(answer)), window=200, judge=redact_aadhaar)
    text, chunks, out = await run(guard)
    assert text == answer
    assert chunks[-1]["choices"][0]["finish_reason"] == "stop"
    assert out[-1] == b"data: [DONE]\n\n"


async def test_a_match_split_across_chunks_is_redacted_whole() -> None:
    answer = f"Sure. The number on file is {AADHAAR} and nothing else is stored."
    # Split mid-number, so no single chunk carries the whole thing.
    guard = StreamGuard(upstream(*pieces(answer, 5)), window=20, judge=redact_aadhaar)
    text, _, _ = await run(guard)
    assert AADHAAR not in text
    assert "[AADHAAR]" in text
    assert "1234" not in text
    assert guard.redactions == 1


async def test_a_block_ends_the_stream_with_content_filter_and_the_message() -> None:
    lead = "Here is what I found for you today. " * 8
    answer = lead + f"Your Aadhaar is {AADHAAR}. More text that must never arrive."
    guard = StreamGuard(upstream(*pieces(answer)), window=80, judge=block_aadhaar)
    text, chunks, out = await run(guard)

    assert guard.blocked
    last = chunks[-1]["choices"][0]
    assert last["finish_reason"] == "content_filter"
    assert last["delta"]["content"] == "This answer contained an identity number."
    # What went out before the block stays; nothing of the number or after it.
    assert text.startswith("Here is what I found")
    assert AADHAAR not in text
    assert "must never arrive" not in text
    assert out[-1] == b"data: [DONE]\n\n"
    assert out.count(b"data: [DONE]\n\n") == 1


async def test_the_role_delta_goes_out_before_any_text_is_held() -> None:
    guard = StreamGuard(upstream("hello"), window=200, judge=redact_aadhaar)
    first = await guard.run().__anext__()
    assert jsonio.loads(first[6:])["choices"][0]["delta"] == {"role": "assistant"}


async def test_a_finished_sentence_goes_out_before_the_window_fills() -> None:
    """The first text should not wait for 200 characters when a sentence ends first."""
    released: list[str] = []

    async def slow() -> AsyncGenerator[bytes, None]:
        yield frame("", role="assistant")
        yield frame("Your loan is approved today. ")
        released.append("after-first-sentence")
        yield frame("The rest follows.")
        yield frame(finish="stop")
        yield b"data: [DONE]\n\n"

    guard = StreamGuard(slow(), window=200, judge=redact_aadhaar)
    stream = guard.run()
    await stream.__anext__()  # role
    second = await stream.__anext__()
    assert jsonio.loads(second[6:])["choices"][0]["delta"]["content"] == (
        "Your loan is approved today. "
    )
    assert released == []
