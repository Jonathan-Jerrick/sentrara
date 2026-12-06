"""No unrecorded call reaches a provider."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from app.modules.ledger import emit

MODEL = "groq/openai/gpt-oss-20b"


class DeadRedis:
    async def ping(self) -> bool:
        raise ConnectionError("refused")

    async def xadd(self, *args: Any, **kwargs: Any) -> str:
        raise ConnectionError("refused")


class LiveRedis:
    def __init__(self) -> None:
        self.pings = 0

    async def ping(self) -> bool:
        self.pings += 1
        return True

    # An empty stream that no worker has read yet.
    async def exists(self, *names: str) -> int:
        return 0

    async def xrange(self, *args: Any, **kwargs: Any) -> list[Any]:
        return []

    async def xlen(self, name: str) -> int:
        return 0


@pytest.fixture(autouse=True)
def fresh_breaker() -> Iterator[None]:
    emit.breaker.reset()
    emit.backlog_gate.reset()
    yield
    emit.breaker.reset()
    emit.backlog_gate.reset()


async def test_a_backlog_that_cannot_be_counted_refuses(monkeypatch: Any) -> None:
    """Redis answers a ping but not the count: the gateway does not guess."""

    class Partial(LiveRedis):
        async def exists(self, *names: str) -> int:
            raise ConnectionError("refused")

    monkeypatch.setattr(emit, "client", lambda purpose: Partial())
    assert await emit.ready() is False


async def test_an_unreachable_stream_is_not_ready(monkeypatch: Any) -> None:
    monkeypatch.setattr(emit, "client", lambda purpose: DeadRedis())
    assert await emit.ready() is False


async def test_a_failed_emit_trips_the_breaker_without_another_ping(monkeypatch: Any) -> None:
    monkeypatch.setattr(emit, "client", lambda purpose: DeadRedis())
    assert await emit.emit({"call_id": "x"}) is False

    live = LiveRedis()
    monkeypatch.setattr(emit, "client", lambda purpose: live)
    assert await emit.ready() is False
    assert live.pings == 0, "an open breaker answers without asking Redis"


async def test_every_call_asks_again(monkeypatch: Any) -> None:
    """A cached "yes" let one unrecorded call through in the second after Redis
    went away, so a healthy stream is pinged on every call."""
    live = LiveRedis()
    monkeypatch.setattr(emit, "client", lambda purpose: live)
    assert all([await emit.ready() for _ in range(5)])
    assert live.pings == 5

    monkeypatch.setattr(emit, "client", lambda purpose: DeadRedis())
    assert await emit.ready() is False


async def test_the_gateway_refuses_before_calling_the_provider(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any], monkeypatch: Any
) -> None:
    async def down() -> bool:
        return False

    monkeypatch.setattr("app.modules.ledger.emit.ready", down)
    mock_upstream["handler"] = lambda request: httpx.Response(200, json={})

    response = await client.post(
        "/v1/chat/completions",
        json={"model": MODEL, "messages": [{"role": "user", "content": "hi"}]},
    )

    assert response.status_code == 503
    assert response.json()["error"]["code"] == "recording_unavailable"
    assert mock_upstream["requests"] == []
    # Not recordable, but still named, so the log line can be found.
    assert response.headers["x-sentrara-outcome"] == "refused"
    assert response.headers["x-sentrara-call-id"]


class SlowRedis(LiveRedis):
    """Reachable, but too slow to take a record inside the hand-off limit."""

    async def xadd(self, *args: Any, **kwargs: Any) -> str:
        import asyncio

        await asyncio.sleep(1)
        return "0-1"


async def test_one_late_hand_off_costs_its_own_call_only(monkeypatch: Any) -> None:
    """Under CPU load one publish can miss its 50 ms. That record is lost and
    its call refused; the breaker stays shut, so the next call is served."""
    monkeypatch.setattr(emit, "client", lambda purpose: SlowRedis())
    assert await emit.emit({"call_id": "a"}) is False
    assert await emit.emit({"call_id": "b"}) is False
    assert await emit.ready() is True


async def test_three_late_hand_offs_in_a_row_open_the_breaker(monkeypatch: Any) -> None:
    monkeypatch.setattr(emit, "client", lambda purpose: SlowRedis())
    for call in ("a", "b", "c"):
        assert await emit.emit({"call_id": call}) is False
    assert await emit.ready() is False


async def test_a_landed_hand_off_resets_the_count(monkeypatch: Any) -> None:
    class Fine(SlowRedis):
        async def xadd(self, *args: Any, **kwargs: Any) -> str:
            return "0-1"

    monkeypatch.setattr(emit, "client", lambda purpose: SlowRedis())
    await emit.emit({"call_id": "a"})
    await emit.emit({"call_id": "b"})
    monkeypatch.setattr(emit, "client", lambda purpose: Fine())
    assert await emit.emit({"call_id": "c"}) is True
    monkeypatch.setattr(emit, "client", lambda purpose: SlowRedis())
    await emit.emit({"call_id": "d"})
    assert await emit.ready() is True


async def test_a_connection_error_opens_the_breaker_at_once(monkeypatch: Any) -> None:
    monkeypatch.setattr(emit, "client", lambda purpose: DeadRedis())
    assert await emit.emit({"call_id": "a"}) is False
    monkeypatch.setattr(emit, "client", lambda purpose: LiveRedis())
    assert await emit.ready() is False


async def test_an_answer_whose_record_did_not_land_is_refused_and_the_next_is_served(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any], monkeypatch: Any
) -> None:
    from tests.test_gateway import completion

    outcomes = iter([False, True])

    async def flaky(record: dict[str, Any]) -> bool:
        return next(outcomes)

    monkeypatch.setattr("app.modules.gateway.pipeline.emit", flaky)
    mock_upstream["handler"] = lambda request: completion()
    body = {"model": MODEL, "messages": [{"role": "user", "content": "hi"}]}

    lost = await client.post("/v1/chat/completions", json=body)
    assert lost.status_code == 503
    assert lost.json()["error"]["code"] == "recording_unavailable"
    assert lost.headers["x-sentrara-call-id"]
    served = await client.post("/v1/chat/completions", json=body)
    assert served.status_code == 200


async def test_a_hand_off_waiting_through_a_pause_of_this_process_lands() -> None:
    """The reply arrives in 5 ms, but the loop is blocked for 120 ms (a garbage
    collection, the CPU taken): Redis held the record, so it is not cancelled."""

    async def quick() -> str:
        await asyncio.sleep(0.005)
        return "0-1"

    asyncio.get_running_loop().call_soon(time.sleep, 0.12)
    assert await emit.bounded(quick(), 0.05) == "0-1"


async def test_a_slow_redis_is_still_refused_at_the_deadline() -> None:
    async def slow() -> str:
        await asyncio.sleep(1)
        return "0-1"

    started = time.monotonic()
    with pytest.raises(TimeoutError):
        await emit.bounded(slow(), 0.05)
    # A loaded machine can wake late, which `bounded` takes for a pause and waits
    # out, but never past its longest wait: well short of the second Redis takes.
    assert time.monotonic() - started < emit._LONGEST_S + 0.1


async def test_hand_offs_timing_out_together_count_once(monkeypatch: Any) -> None:
    """Three waits caught by one pause are one event; the breaker stays shut."""
    monkeypatch.setattr(emit, "client", lambda purpose: SlowRedis())
    results = await asyncio.gather(*(emit.emit({"call_id": c}) for c in "abc"))
    assert results == [False, False, False]
    assert emit.breaker.timeouts == 1
    assert await emit.ready() is True


async def test_a_hand_off_over_its_objective_is_served_once_redis_confirms(
    monkeypatch: Any,
) -> None:
    """80 ms is past the 50 ms objective, but Redis holds the record: served."""

    class Sluggish(SlowRedis):
        async def xadd(self, *args: Any, **kwargs: Any) -> str:
            await asyncio.sleep(0.08)
            return "0-1"

    monkeypatch.setattr(emit, "client", lambda purpose: Sluggish())
    assert await emit.emit({"call_id": "a"}) is True
    assert emit.breaker.timeouts == 0


def test_the_request_transaction_commits_before_the_response_is_sent() -> None:
    """FastAPI runs a yield dependency's exit after the response unless the scope
    is "function"; with the default, a 200 could go out for a write that then
    failed to commit."""
    from typing import get_args

    from app.deps import SessionDep

    (depends,) = get_args(SessionDep)[1:]
    assert depends.scope == "function"
