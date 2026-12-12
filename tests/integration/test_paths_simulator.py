"""How the traffic simulator reads each answer the gateway gives it, when it
holds back, and how its loop survives a refused application or a failed step.
Answers are built by hand; Redis is the real one, since holding reads it."""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from app.core import jsonio
from app.db import grants
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.modules.gateway import real_calls
from app.simulator import runner, state
from app.simulator.config import SimulatorSettings
from app.simulator.runner import Simulator
from tests.integration.conftest import ROLE, requires_db

pytestmark = [requires_db]


@pytest.fixture(autouse=True)
def as_the_simulator(clean_db: None) -> Iterator[None]:
    token = ROLE.set(grants.SIMULATOR)
    yield
    ROLE.reset(token)


class Gateway:
    """Takes the disputes the simulator files; nothing else is sent here."""

    def __init__(self) -> None:
        self.sent: list[httpx.Request] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.sent.append(request)
        return httpx.Response(201, json={})


def simulator(gateway: Gateway | None = None, **overrides: Any) -> Simulator:
    chosen: dict[str, Any] = {
        "gateway_url": "http://gateway",
        "real_quiet_s": 0.0,
        "turn_gap_s": (0.0, 0.0),
        **overrides,
    }
    settings = SimulatorSettings(**chosen)
    handler = (gateway or Gateway()).handle
    return Simulator(settings, transport=httpx.MockTransport(handler))


def answer(status: int, code: str | None = None, **headers: str) -> httpx.Response:
    body = {"error": {"code": code}} if code else None
    return httpx.Response(status, json=body, headers=headers)


async def after(sim: Simulator, response: httpx.Response) -> str | None:
    async with sim._client() as http:
        return await sim._after(http, sim.people[0], response)


async def test_a_blocked_turn_is_sometimes_disputed_by_its_customer() -> None:
    gateway = Gateway()
    sim = simulator(gateway, dispute_share=1.0)
    sim.key = "sentrara_live_sim"
    blocked = answer(403, "policy_blocked", **{"x-sentrara-call-id": "c-1"})
    assert await after(sim, blocked) == "blocked"
    (filed,) = gateway.sent
    assert filed.url.path == "/v1/calls/c-1/disputes"
    assert jsonio.loads(filed.content)["user"] == sim.people[0].customer_id

    never = simulator(dispute_share=0.0)
    assert await after(never, blocked) == "blocked"


async def test_each_refusal_ends_the_conversation_its_own_way() -> None:
    sim = simulator()
    assert await after(sim, answer(200)) is None
    assert await after(sim, answer(403, "customer_suspended")) == "suspended"

    resting = sim.people[0].customer_id
    assert await after(sim, answer(429, "allowance_exhausted", **{"retry-after": "120"})) == (
        "out of allowance"
    )
    assert sim.exhausted[resting] >= time.time() + 100
    assert sim._next().customer_id != resting

    assert await after(sim, answer(503, "upstream_unavailable")) == "backed off"
    assert sim.backoff_until >= time.time() + 29
    assert sim.last_error == "503 upstream_unavailable"

    sim.key = "sentrara_live_sim"
    assert await after(sim, answer(401, "invalid_api_key")) == "error"
    assert sim.key is None
    assert await after(sim, httpx.Response(500, text="not json")) == "error"
    assert sim.last_error == "500 unknown"
    assert sim.failures == 3


def test_a_retry_after_that_is_not_a_number_falls_back_to_the_default() -> None:
    assert runner._retry_after(answer(429, **{"retry-after": "soon"}), 30.0) == 30.0
    assert runner._retry_after(answer(429, **{"retry-after": "0"}), 30.0) == 1.0


async def test_it_holds_while_backing_off_at_its_cap_or_behind_a_real_call() -> None:
    sim = simulator(daily_cap=2)
    sim.application_id = uuid.uuid4()
    sim.backoff_until = time.time() + 60
    assert (await sim.why_hold() or "").startswith("backing off for")
    sim.backoff_until = 0
    sim.conversations_today = 2
    assert await sim.why_hold() == "daily cap reached"
    sim.conversations_today = 0

    call = uuid.uuid4()
    await real_calls.begin(call)
    assert await sim.why_hold() == "real calls in flight"
    await real_calls.end(call)

    quiet = simulator(real_quiet_s=600.0)
    assert await quiet.why_hold() == "a real call just ran"
    await redis_client(Purpose.STREAM).delete(real_calls.LAST)
    assert await quiet.why_hold() is None


async def test_without_an_application_it_is_never_on_the_demo_model() -> None:
    assert await simulator().still_on_demo() is False


async def test_a_status_it_cannot_publish_is_only_logged(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def unreachable(status: dict[str, Any]) -> None:
        raise ConnectionError("redis went away")

    monkeypatch.setattr(state, "publish", unreachable)
    sim = simulator()
    await sim.publish("paused", "by an admin")
    assert sim.state == "paused"
    assert "could not publish the simulator's status" in [r.getMessage() for r in caplog.records]


class Stop(Exception):
    """Ends `run` from inside its sleep, once the test has seen enough."""


async def test_the_loop_reports_a_refused_application_and_survives_a_failed_step(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sim = simulator()
    sim.key = "sentrara_live_sim"
    outcomes: list[Exception] = [
        runner.Refused("Demo traffic is not on the demo model"),
        KeyError("x"),
    ]
    slept: list[float] = []

    async def step() -> str | None:
        raise outcomes.pop(0)

    async def sleep(simulator_: Simulator, seconds: float) -> None:
        slept.append(seconds)
        if len(slept) == 2:
            raise Stop

    monkeypatch.setattr(sim, "step", step)
    monkeypatch.setattr(runner, "_sleep_publishing", sleep)
    with pytest.raises(Stop):
        await sim.run()

    assert slept[0] == 300
    assert sim.key is None
    assert sim.last_error == "KeyError"
    assert sim.failures == 1
    published = await state.read()
    assert published is not None
    assert published["state"] == "failing"
    assert published["reason"] == "Stopped: Demo traffic is not on the demo model."


async def test_sleeping_keeps_the_status_fresh(monkeypatch: pytest.MonkeyPatch) -> None:
    sim = simulator()
    await redis_client(Purpose.STREAM).delete(state.STATUS)
    naps: list[float] = []
    real_sleep = asyncio.sleep

    async def nap(seconds: float) -> None:
        naps.append(seconds)
        await real_sleep(0)

    monkeypatch.setattr(asyncio, "sleep", nap)
    await runner._sleep_publishing(sim, 0.01)
    assert naps
    assert all(n <= 15.0 for n in naps)
    assert await state.read() is not None
