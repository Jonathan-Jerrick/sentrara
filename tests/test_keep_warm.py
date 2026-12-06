"""The keep-warm tick: only when idle, only on a free pool, and out of the way of calls."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterator
from typing import Any

import pytest

from app.ml import runtime
from app.modules.detect import pipeline


@pytest.fixture
def models(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    ran: list[str] = []
    monkeypatch.setattr(runtime, "status", lambda: {"loaded": ["injection", "toxicity", "topic"]})

    def run(key: str, text: str = "warm") -> bool:
        ran.append(key)
        return True

    monkeypatch.setattr(runtime, "run_once", run)
    saved = (pipeline._activity.last, pipeline._activity.warmed)
    pipeline._activity.last = time.monotonic() - 2 * pipeline.IDLE_S
    yield ran
    pipeline._activity.last, pipeline._activity.warmed = saved


async def test_an_idle_gateway_runs_each_model_once(models: list[str]) -> None:
    assert await pipeline.keep_warm_tick() == 3
    assert models == ["injection", "toxicity", "topic"]


async def test_it_never_runs_after_a_recent_call(models: list[str]) -> None:
    pipeline._activity.last = time.monotonic()
    assert await pipeline.keep_warm_tick() == 0
    assert models == []


async def test_it_never_takes_a_thread_while_a_call_holds_one(models: list[str]) -> None:
    gate = pipeline._gate(asyncio.get_running_loop())
    call = object()
    assert await gate.acquire(call, within=0)
    try:
        assert await pipeline.keep_warm_tick() == 0
        assert models == []
    finally:
        gate.release(call)


async def test_it_stops_as_soon_as_a_call_arrives(
    models: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def run(key: str, text: str = "warm") -> Any:
        models.append(key)
        pipeline._activity.last = time.monotonic()  # a call starts mid-pass
        return True

    monkeypatch.setattr(runtime, "run_once", run)
    assert await pipeline.keep_warm_tick() == 1
    assert models == ["injection"]
