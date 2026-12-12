"""The provider test keys talk to. It never leaves the process.

It sits behind an httpx transport, so a test-key call runs exactly the code a
live call does — the same request building, SSE parsing, capture and error
translation — and only the network is missing. Deterministic: the same request
gets the same answer.

Steered with request headers, so the traffic simulator and tests can reach
every path:

    x-mock-latency-ms       wait this long before answering (0-10000)
    x-mock-chunk-ms         wait this long between streamed chunks (0-1000)
    x-mock-error            an HTTP status to fail with (400-599), or "timeout"
    x-mock-reply            answer with exactly this text
    x-mock-sensitive        append a test value: aadhaar, pan, card, email,
                            phone or secret
    x-mock-reasoning-tokens report this many reasoning tokens
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from collections.abc import AsyncIterator
from typing import Any

import httpx

from app.core import jsonio
from app.providers.registry import Provider

STEER_PREFIX = "x-mock-"

MOCK = Provider(
    id="mock",
    label="Mock provider",
    base_url="https://mock.sentrara.invalid/v1",
    env_var="",
    supports_logprobs=False,
    notes="Answers test-key calls without contacting any provider.",
)

MODELS = ("openai/gpt-oss-20b", "openai/gpt-oss-120b")

# Well-formed and fake. The Aadhaar passes the Verhoeff check and the card the
# Luhn check, so the detectors treat them as the real thing.
SENSITIVE: dict[str, str] = {
    "aadhaar": "4987 1234 5679",
    "pan": "ABCDE1234F",
    "card": "4111 1111 1111 1111",
    "email": "asha.k@example.com",
    "phone": "+91 98765 43210",
    "secret": "AKIA" + "IOSFODNN7EXAMPLE",
}


def _int(headers: httpx.Headers, name: str, low: int, high: int) -> int:
    try:
        return max(low, min(high, int(headers.get(name, "0"))))
    except ValueError:
        return 0


def _text(messages: Any) -> str:
    parts: list[str] = []
    for message in messages if isinstance(messages, list) else []:
        content = message.get("content") if isinstance(message, dict) else None
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            parts.extend(str(p.get("text", "")) for p in content if isinstance(p, dict))
    return "\n".join(parts)


def _last_user(messages: Any) -> str:
    for message in reversed(messages if isinstance(messages, list) else []):
        if isinstance(message, dict) and message.get("role") == "user":
            return _text([message])
    return ""


def reply(payload: dict[str, Any], headers: httpx.Headers) -> str:
    text: str
    if exact := headers.get("x-mock-reply"):
        text = str(exact)[:4000]
    else:
        asked = " ".join(_last_user(payload.get("messages")).split()[:12]) or "your question"
        text = f"This is a mock answer about: {asked}."
    kind = str(headers.get("x-mock-sensitive") or "")
    if kind in SENSITIVE:
        text += f" The value is {SENSITIVE[kind]} as requested."
    return text


def _pieces(text: str) -> list[str]:
    """Word-sized pieces that join back to the exact text; one piece is one token."""
    words = text.split(" ")
    return [w + (" " if i < len(words) - 1 else "") for i, w in enumerate(words)]


def _usage(prompt: int, completion: int, reasoning: int) -> dict[str, Any]:
    return {
        "prompt_tokens": prompt,
        "completion_tokens": completion + reasoning,
        "total_tokens": prompt + completion + reasoning,
        "completion_tokens_details": {"reasoning_tokens": reasoning},
    }


async def _answer(request: httpx.Request) -> httpx.Response:
    headers = request.headers
    if request.url.path.endswith("/models"):
        return httpx.Response(200, json={"object": "list", "data": [{"id": m} for m in MODELS]})

    if delay := _int(headers, "x-mock-latency-ms", 0, 10_000):
        await asyncio.sleep(delay / 1000)

    if failure := headers.get("x-mock-error"):
        if failure == "timeout":
            raise httpx.ReadTimeout("mock timeout", request=request)
        status = int(failure) if failure.isdigit() and 400 <= int(failure) <= 599 else 500
        return httpx.Response(
            status,
            json={"error": {"message": f"Mock error {status}.", "type": "mock_error"}},
            # As Groq does on its rate limit.
            headers={"retry-after": "7"} if status == 429 else None,
        )

    payload: dict[str, Any] = jsonio.loads(request.content or b"{}")
    pieces = _pieces(reply(payload, headers))
    ceiling = payload.get("max_tokens") or payload.get("max_completion_tokens")
    finish = "stop"
    if isinstance(ceiling, int) and 0 < ceiling < len(pieces):
        pieces, finish = pieces[:ceiling], "length"
    text = "".join(pieces)
    prompt_tokens = len(_text(payload.get("messages")).split())
    reasoning = _int(headers, "x-mock-reasoning-tokens", 0, 100_000)
    model = str(payload.get("model") or MODELS[0])
    ident = "chatcmpl-mock-" + hashlib.sha256(f"{model}\n{text}".encode()).hexdigest()[:16]
    created = int(time.time())

    if not payload.get("stream"):
        return httpx.Response(
            200,
            json={
                "id": ident,
                "object": "chat.completion",
                "created": created,
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": text},
                        "finish_reason": finish,
                    }
                ],
                "usage": _usage(prompt_tokens, len(pieces), reasoning),
            },
        )

    gap = _int(headers, "x-mock-chunk-ms", 0, 1000) / 1000
    include_usage = bool((payload.get("stream_options") or {}).get("include_usage"))

    def frame(delta: dict[str, Any], reason: str | None = None) -> bytes:
        chunk = {
            "id": ident,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [{"index": 0, "delta": delta, "finish_reason": reason}],
        }
        return b"data: " + jsonio.dumps(chunk) + b"\n\n"

    async def events() -> AsyncIterator[bytes]:
        yield frame({"role": "assistant", "content": ""})
        for piece in pieces:
            if gap:
                await asyncio.sleep(gap)
            yield frame({"content": piece})
        yield frame({}, finish)
        if include_usage:
            usage = {
                "id": ident,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [],
                "usage": _usage(prompt_tokens, len(pieces), reasoning),
            }
            yield b"data: " + jsonio.dumps(usage) + b"\n\n"
        yield b"data: [DONE]\n\n"

    return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=events())


_client: httpx.AsyncClient | None = None


def client() -> httpx.AsyncClient:
    global _client
    if _client is None:
        _client = httpx.AsyncClient(transport=httpx.MockTransport(_answer))
    return _client


def steering(headers: Any) -> dict[str, str]:
    """The caller's x-mock-* headers, to pass through to the mock and nowhere else."""
    return {k: v for k, v in headers.items() if k.lower().startswith(STEER_PREFIX)}
