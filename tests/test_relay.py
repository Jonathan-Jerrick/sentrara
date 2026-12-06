"""The relay, against the ASGI behaviour that motivated it.

`StreamingResponse` never lets the body generator observe a client disconnect:
it raises at the `send`, leaving the generator suspended. These tests drive the
response the way uvicorn does, including the ASGI spec version it actually
advertises, rather than trusting that a `finally` will run.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncGenerator, MutableMapping
from typing import Any

import pytest
from starlette.responses import StreamingResponse

from app.modules.gateway.relay import Relay


async def chunks(count: int, *, gap: float = 0.005) -> AsyncGenerator[bytes, None]:
    for i in range(count):
        await asyncio.sleep(gap)
        yield f"data: {i}\n\n".encode()


async def drive(response: StreamingResponse, *, disconnect_after: float | None) -> int:
    """Stand in for uvicorn. spec_version 2.3 is what uvicorn 0.42 sends."""
    delivered = 0

    async def send(message: MutableMapping[str, Any]) -> None:
        nonlocal delivered
        if message["type"] == "http.response.body" and message.get("body"):
            delivered += 1

    async def receive() -> MutableMapping[str, Any]:
        await asyncio.sleep(disconnect_after if disconnect_after is not None else 3600)
        return {"type": "http.disconnect"}

    scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "headers": []}
    await response(scope, receive, send)
    return delivered


async def test_records_after_a_clean_stream() -> None:
    done = asyncio.Event()

    async def finish() -> None:
        done.set()

    relay = Relay(chunks(5), finish)
    await relay.start()
    delivered = await drive(
        StreamingResponse(relay.body(), media_type="text/event-stream"), disconnect_after=None
    )

    assert delivered == 5
    await asyncio.wait_for(done.wait(), timeout=2)


async def test_records_when_the_client_hangs_up_mid_stream() -> None:
    """The case the old implementation lost. A disconnected call still cost the
    customer tokens, so it is the one that must not go unrecorded."""
    recorded = asyncio.Event()

    async def finish() -> None:
        recorded.set()

    relay = Relay(chunks(400), finish)
    await relay.start()
    delivered = await drive(
        StreamingResponse(relay.body(), media_type="text/event-stream"), disconnect_after=0.1
    )

    assert 0 < delivered < 400, "the point of the test is a partial delivery"
    await asyncio.wait_for(recorded.wait(), timeout=3)


async def test_upstream_is_closed_before_the_record_is_built() -> None:
    """`upstream_ms` is stamped by the upstream generator's own `finally`.

    Building the record first is how the gateway ends up reporting the
    provider's entire latency as its own overhead.
    """
    order: list[str] = []
    done = asyncio.Event()

    async def source() -> AsyncGenerator[bytes, None]:
        try:
            for i in range(400):
                await asyncio.sleep(0.005)
                yield f"data: {i}\n\n".encode()
        finally:
            order.append("upstream-closed")

    async def finish() -> None:
        order.append("record")
        done.set()

    relay = Relay(source(), finish)
    await relay.start()
    await drive(
        StreamingResponse(relay.body(), media_type="text/event-stream"), disconnect_after=0.1
    )
    await asyncio.wait_for(done.wait(), timeout=3)

    assert order == ["upstream-closed", "record"]


async def test_a_failure_before_the_first_byte_is_raisable() -> None:
    """Once the response head is sent the status is spent, so an upstream
    rejection has to surface while there is still a status to put it in."""
    recorded = asyncio.Event()

    async def source() -> AsyncGenerator[bytes, None]:
        raise RuntimeError("provider said no")
        yield b""  # pragma: no cover - unreachable, defines the generator

    async def finish() -> None:
        recorded.set()

    relay = Relay(source(), finish)
    with pytest.raises(RuntimeError, match="provider said no"):
        await relay.start()

    # Recorded before the error reaches the caller: a failed call is never a
    # missing one.
    assert recorded.is_set()


async def test_a_failure_mid_stream_ends_the_body_without_hanging() -> None:
    done = asyncio.Event()

    async def source() -> AsyncGenerator[bytes, None]:
        yield b"data: one\n\n"
        await asyncio.sleep(0.01)
        raise RuntimeError("connection reset")

    async def finish() -> None:
        done.set()

    relay = Relay(source(), finish)
    await relay.start()
    delivered = await asyncio.wait_for(
        drive(
            StreamingResponse(relay.body(), media_type="text/event-stream"), disconnect_after=None
        ),
        timeout=3,
    )

    assert delivered == 1
    await asyncio.wait_for(done.wait(), timeout=2)


async def test_a_slow_reader_is_not_cut_off() -> None:
    """Backpressure must throttle the read, not abandon it."""
    done = asyncio.Event()

    async def finish() -> None:
        done.set()

    relay = Relay(chunks(80, gap=0.0), finish)
    await relay.start()

    delivered = 0
    started = time.perf_counter()
    async for _ in relay.body():
        delivered += 1
        await asyncio.sleep(0.002)

    assert delivered == 80
    assert time.perf_counter() - started < 5, "the abandonment timeout must not have fired"
    await asyncio.wait_for(done.wait(), timeout=2)


@pytest.mark.parametrize(("complete", "read_all"), [(True, True), (False, False)])
async def test_a_call_that_can_be_retried_is_read_to_the_end_after_the_client_leaves(
    complete: bool, read_all: bool
) -> None:
    read = 0
    recorded = asyncio.Event()

    async def counted() -> AsyncGenerator[bytes, None]:
        nonlocal read
        async for chunk in chunks(200, gap=0.001):
            read += 1
            yield chunk

    async def finish() -> None:
        recorded.set()

    relay = Relay(counted(), finish, complete=complete)
    await relay.start()
    delivered = await drive(
        StreamingResponse(relay.body(), media_type="text/event-stream"), disconnect_after=0.02
    )

    await asyncio.wait_for(recorded.wait(), timeout=3)
    assert delivered < 200
    assert (read == 200) is read_all
