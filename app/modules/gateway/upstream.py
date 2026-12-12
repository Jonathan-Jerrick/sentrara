"""Forwarding to the customer's own provider and watching it go past. The response
goes back unchanged unless a policy acts; capture never costs the caller an answer."""

from __future__ import annotations

import time
from collections.abc import AsyncGenerator
from dataclasses import dataclass, field
from typing import Any

import httpx

from app.core import jsonio
from app.core.errors import ProviderKeyRefused, UpstreamError, UpstreamTimeout, UpstreamUnavailable
from app.core.logging import get_logger
from app.providers.client import auth_headers, client
from app.providers.registry import Provider

logger = get_logger(__name__)


@dataclass
class Capture:
    """What the gateway learned by watching one call go past."""

    text: str = ""
    tokens_in: int = 0
    tokens_out: int = 0
    tokens_reasoning: int = 0
    finish_reason: str | None = None
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    ttft_ms: float | None = None
    upstream_ms: float = 0.0
    status_code: int = 200
    error_body: dict[str, Any] | None = None

    def note_usage(self, usage: dict[str, Any] | None) -> None:
        if not usage:
            return
        self.tokens_in = int(usage.get("prompt_tokens") or self.tokens_in)
        self.tokens_out = int(usage.get("completion_tokens") or self.tokens_out)
        details = usage.get("completion_tokens_details") or {}
        self.tokens_reasoning = int(details.get("reasoning_tokens") or self.tokens_reasoning)


def _translate(exc: Exception) -> UpstreamError:
    if isinstance(exc, httpx.TimeoutException):
        return UpstreamTimeout("The provider did not respond in time.")
    if isinstance(exc, httpx.ConnectError | httpx.NetworkError):
        return UpstreamUnavailable("Could not reach the provider.", retry_after_s=5)
    return UpstreamError("The provider returned an unexpected error.")


def _retry_after(response: httpx.Response) -> float | None:
    """The provider's own Retry-After in seconds, passed through on its 429."""
    try:
        value = float(response.headers.get("retry-after") or "")
    except ValueError:
        return None
    return value if value > 0 else None


def _headers(api_key: str, extra: dict[str, str] | None) -> dict[str, str]:
    return {**auth_headers(api_key), **(extra or {})}


async def complete(
    provider: Provider,
    api_key: str,
    payload: dict[str, Any],
    capture: Capture,
    *,
    http: httpx.AsyncClient | None = None,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Non-streaming. Returns the provider's JSON body unchanged."""
    url = f"{provider.base_url}/chat/completions"
    started = time.perf_counter()
    try:
        response = await (http or client()).post(
            url, json=payload, headers=_headers(api_key, extra_headers)
        )
    except Exception as exc:
        capture.status_code = 502
        raise _translate(exc) from exc

    capture.upstream_ms = (time.perf_counter() - started) * 1000
    capture.status_code = response.status_code

    body: dict[str, Any] = response.json() if response.content else {}

    if response.status_code == 401:
        capture.error_body = body
        raise ProviderKeyRefused(provider.id, provider.label)
    if response.status_code >= 400:
        capture.error_body = body
        # The provider's own message is the useful one. Passing it through in
        # its own envelope is what lets an SDK's error handling still work.
        raise UpstreamError(
            str((body.get("error") or {}).get("message") or "The provider rejected the request."),
            upstream_status=response.status_code,
            retry_after_s=_retry_after(response),
        )

    choice = (body.get("choices") or [{}])[0]
    message = choice.get("message") or {}
    capture.text = message.get("content") or ""
    capture.tool_calls = message.get("tool_calls") or []
    capture.finish_reason = choice.get("finish_reason")
    capture.note_usage(body.get("usage"))
    capture.ttft_ms = capture.upstream_ms
    return body


async def stream(
    provider: Provider,
    api_key: str,
    payload: dict[str, Any],
    capture: Capture,
    *,
    http: httpx.AsyncClient | None = None,
    extra_headers: dict[str, str] | None = None,
) -> AsyncGenerator[bytes, None]:
    """Streaming. Yields the provider's SSE frames while capturing them."""
    url = f"{provider.base_url}/chat/completions"
    started = time.perf_counter()

    try:
        async with (http or client()).stream(
            "POST", url, json=payload, headers=_headers(api_key, extra_headers)
        ) as response:
            capture.status_code = response.status_code

            if response.status_code >= 400:
                raw = await response.aread()
                try:
                    capture.error_body = jsonio.loads(raw)
                except jsonio.JSONDecodeError:
                    capture.error_body = {"error": {"message": raw.decode(errors="replace")[:500]}}
                if response.status_code == 401:
                    raise ProviderKeyRefused(provider.id, provider.label)
                raise UpstreamError(
                    str(
                        (capture.error_body.get("error") or {}).get("message")
                        or "The provider rejected the request."
                    ),
                    upstream_status=response.status_code,
                    retry_after_s=_retry_after(response),
                )

            async for line in response.aiter_lines():
                # The blank separator is dropped and re-added once below: two
                # read as an empty event, and the OpenAI SDK then yields nothing.
                if not line:
                    continue

                if capture.ttft_ms is None and line.startswith("data:"):
                    capture.ttft_ms = (time.perf_counter() - started) * 1000

                yield f"{line}\n\n".encode()

                try:
                    _absorb(line, capture)
                except Exception:  # noqa: BLE001 - capture is best effort for a frame of any shape
                    # Capture is best-effort. A malformed frame must not end
                    # a stream the caller is depending on.
                    continue

    except UpstreamError:
        raise
    except Exception as exc:
        raise _translate(exc) from exc
    finally:
        capture.upstream_ms = (time.perf_counter() - started) * 1000


def _absorb(line: str, capture: Capture) -> None:
    if not line.startswith("data:"):
        return
    data = line[5:].strip()
    if not data or data == "[DONE]":
        return

    chunk = jsonio.loads(data)
    capture.note_usage(chunk.get("usage"))

    for choice in chunk.get("choices") or []:
        delta = choice.get("delta") or {}
        if content := delta.get("content"):
            capture.text += content
        if reason := choice.get("finish_reason"):
            capture.finish_reason = reason
        for call in delta.get("tool_calls") or []:
            _merge_tool_call(call, capture.tool_calls)


def _merge_tool_call(call: dict[str, Any], into: list[dict[str, Any]]) -> None:
    """Tool-call arguments arrive as a JSON string split across chunks."""
    index = int(call.get("index") or 0)
    while len(into) <= index:
        into.append({"id": None, "type": "function", "function": {"name": None, "arguments": ""}})
    target = into[index]
    target["id"] = call.get("id") or target["id"]
    function = call.get("function") or {}
    if name := function.get("name"):
        target["function"]["name"] = name
    target["function"]["arguments"] += function.get("arguments") or ""
