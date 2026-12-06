"""The traffic simulator against the real gateway, Postgres and Redis: which
application it will drive, pausing and resuming, backing off, holding for real
calls, and keeping its synthetic traffic out of training and of real metrics."""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from app.db import grants
from app.db.models import ApiKey, AuditEvent, Role
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.db.session import session_scope
from app.modules.gateway import real_calls
from app.simulator import runner, state, texts
from app.simulator.config import SimulatorSettings
from app.simulator.runner import KEY_NAME, KEYS_PER_DAY, Simulator
from app.simulator.runner import Refused as SimulatorRefused
from tests.integration.conftest import ROLE, application, as_role, connect, drain, requires_db
from tests.integration.conftest import owner as sign_up_owner
from tests.integration.test_customer_safety import person
from tests.integration.test_privacy import chat, needs_training, samples, training_on
from tests.integration.test_refusals_and_savings import live_app, live_key

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]


@pytest.fixture(autouse=True)
def as_the_simulator(clean_db: None) -> Iterator[None]:
    """What the simulator reads and writes itself runs as its own role; its calls
    reach the gateway, which runs as the gateway's."""
    token = ROLE.set(grants.SIMULATOR)
    yield
    ROLE.reset(token)


async def demo_app(client: httpx.AsyncClient, name: str = "Demo traffic") -> str:
    app_id = await application(client, name)
    connected = await client.put(
        f"/api/v1/applications/{app_id}/provider", json={"provider": "demo"}
    )
    assert connected.status_code == 200, connected.text
    return app_id


def simulator(app: Any, me: dict[str, Any], **overrides: Any) -> Simulator:
    chosen: dict[str, Any] = {
        "organization": me["organization"]["slug"],
        "application": "Demo traffic",
        "gateway_url": "http://gateway",
        "turn_gap_s": (0.0, 0.0),
        "real_quiet_s": 0.0,
        **overrides,
    }
    settings = SimulatorSettings(**chosen)
    return Simulator(settings, transport=httpx.ASGITransport(app=as_role(app, grants.GATEWAY)))


async def test_it_refuses_an_application_not_on_the_demo_model(
    app: Any, client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    me = await sign_up_owner(client)
    real = await application(client, "Customer Support Bot")
    await connect(client, real)
    with pytest.raises(SimulatorRefused, match="not on the Demo model"):
        await simulator(app, me, application="Customer Support Bot").prepare()
    with pytest.raises(SimulatorRefused, match="no application"):
        await simulator(app, me, application="Nothing here").prepare()
    async with session_scope() as db:
        assert (await db.execute(select(ApiKey).where(ApiKey.name == KEY_NAME))).first() is None

    # And it stops when its own application is moved to a real provider.
    await demo_app(client)
    running = simulator(app, me)
    await running.prepare()
    assert await running.still_on_demo()
    demo_id = running.application_id
    await client.put(f"/api/v1/applications/{demo_id}/provider", json={"provider": "groq",
                     "api_key": "gsk_" + "a" * 52})  # fmt: skip
    with pytest.raises(SimulatorRefused, match="no longer on the Demo model"):
        await running.step()


async def test_a_conversation_goes_through_the_gateway_on_the_demo_model(
    app: Any, client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    await demo_app(client)
    running = simulator(app, me, consent_share=0.0)
    await running.prepare()
    first_key = running.key
    persona = running.people[0]
    talk = texts.Conversation(
        kind="ordinary",
        turns=[texts.Turn("Is my EMI for this month received?", "Yes, it was received.")] * 3,
        stream=True,
    )
    assert await running.converse(persona, talk) == "finished"
    records = await drain()
    assert len(records) == 3
    assert {r["provider"] for r in records} == {"demo"}
    assert {r["customer_id"] for r in records} == {persona.customer_id}

    # A restart mints a new key and revokes the old one; both are audited.
    await running.prepare()
    assert running.key != first_key
    async with session_scope() as db:
        keys = (await db.execute(select(ApiKey).where(ApiKey.name == KEY_NAME))).scalars().all()
        actions = [a for a in (await db.execute(select(AuditEvent.action))).scalars()]
    assert sorted(k.revoked_at is None for k in keys) == [False, True]
    assert actions.count("simulator.key_minted") == 2


async def _forget_days() -> None:
    redis = redis_client(Purpose.STREAM)
    async for name in redis.scan_iter(match="simulator:day:*"):
        await redis.delete(name)


async def test_a_crash_loop_mints_at_most_five_keys_a_day_then_reads_failing(
    app: Any, client: httpx.AsyncClient, clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    me = await sign_up_owner(client)
    await demo_app(client)
    for _ in range(KEYS_PER_DAY):
        await simulator(app, me).prepare()
    restarted = simulator(app, me)
    with pytest.raises(SimulatorRefused, match="minted 5 keys today"):
        await restarted.prepare()
    async with session_scope() as db:
        actions = list((await db.execute(select(AuditEvent.action))).scalars())
        keys = (await db.execute(select(ApiKey).where(ApiKey.name == KEY_NAME))).scalars().all()
    assert actions.count("simulator.key_minted") == KEYS_PER_DAY
    assert len(keys) == KEYS_PER_DAY

    async def stop(*_: Any) -> None:
        raise asyncio.CancelledError

    # Its loop shows the reason on Help and status and sends nothing.
    monkeypatch.setattr(runner, "_sleep_publishing", stop)
    with pytest.raises(asyncio.CancelledError):
        await restarted.run()
    shown = await state.read()
    assert shown is not None
    assert shown["state"] == "failing"
    assert str(shown["reason"]).startswith("Stopped: it has minted 5 keys today")


async def test_the_daily_cap_is_counted_in_redis_so_a_restart_keeps_it(
    app: Any, client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    await demo_app(client)
    await _forget_days()
    try:
        first = simulator(app, me, daily_cap=1, consent_share=0.0)
        await first.prepare()
        assert await first.step() is not None
        assert (first.conversations_today, first.calls_today > 0) == (1, True)
        # A restart: a new process reads the day's counts back.
        again = simulator(app, me, daily_cap=1)
        await again._roll_day()
        assert again.conversations_today == 1
        assert again.calls_today == first.calls_today
        assert await again.why_hold() == "daily cap reached"
    finally:
        await _forget_days()


async def test_an_admin_pauses_and_resumes_it_and_no_other_company_can(
    app: Any, client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await sign_up_owner(client)
    await demo_app(client)
    running = simulator(app, me)
    await running.prepare()
    await running.publish("running")
    try:
        ROLE.set(None)  # the test's own setup, as the superuser
        admin = await person(me["organization"]["id"], new_browser, Role.ADMIN, "admin-s")
        developer = await person(me["organization"]["id"], new_browser, Role.DEVELOPER, "dev-s")
        ROLE.set(grants.SIMULATOR)
        assert (await developer.post("/api/v1/status/simulator/pause")).status_code == 403
        assert (await admin.post("/api/v1/status/simulator/pause")).status_code == 200
        assert await running.why_hold() == "paused by admin-s"
        seen = (await developer.get("/api/v1/status")).json()["simulator"]
        assert seen["state"] == "running"
        assert seen["paused_by"]["by"] == "admin-s"
        assert (await admin.post("/api/v1/status/simulator/resume")).status_code == 200
        assert await running.why_hold() is None
        events = (await client.get("/api/v1/audit?action=simulator.")).json()["items"]
        assert {e["action"] for e in events} >= {"simulator.paused", "simulator.resumed"}

        async with new_browser() as other:
            await sign_up_owner(other, organization="Other Lender", username="owner-b")
            assert (await other.get("/api/v1/status")).json()["simulator"] is None
            assert (await other.post("/api/v1/status/simulator/pause")).status_code == 404
    finally:
        await state.resume()


async def test_it_backs_off_on_503_and_rate_limits_and_rests_only_a_spent_customer(
    app: Any, client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    await demo_app(client)
    answers: list[httpx.Response] = []

    def gateway(request: httpx.Request) -> httpx.Response:
        return answers.pop(0)

    running = simulator(app, me)
    await running.prepare()
    running.transport = httpx.MockTransport(gateway)
    persona = running.people[0]
    talk = texts.Conversation(
        kind="ordinary", turns=[texts.Turn("When is my EMI due?", "On the 5th.")]
    )

    def refusal(status: int, code: str, after: str) -> httpx.Response:
        return httpx.Response(
            status, json={"error": {"code": code}}, headers={"retry-after": after}
        )

    answers.append(refusal(429, "allowance_exhausted", "86400"))
    assert await running.converse(persona, talk) == "out of allowance"
    assert running.exhausted[persona.customer_id] > time.time() + 80_000
    assert running.backoff_until == 0.0
    assert await running.why_hold() is None

    answers.append(refusal(503, "recording_unavailable", "7"))
    assert await running.converse(persona, talk) == "backed off"
    assert 6 <= running.backoff_until - time.time() <= 7.5
    assert (await running.why_hold() or "").startswith("backing off")

    running.backoff_until = 0.0
    answers.append(refusal(429, "rate_limited", "3"))
    assert await running.converse(persona, talk) == "backed off"
    assert running.last_error == "429 rate_limited"


async def test_it_holds_while_a_real_provider_is_answering(
    app: Any, client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    await demo_app(client)
    running = simulator(app, me, real_quiet_s=30.0)
    await running.prepare()
    call = uuid.uuid4()
    await real_calls.begin(call)
    assert await running.why_hold() == "real calls in flight"
    await real_calls.end(call)
    assert await running.why_hold() == "a real call just ran"
    running.settings.real_quiet_s = 0.0
    assert await running.why_hold() is None


async def test_demo_model_calls_never_enter_the_training_store(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await needs_training()
    me = await sign_up_owner(client)
    await training_on(client)
    real_key = await live_key(client, await live_app(client))
    demo_key = await live_key(client, await demo_app(client))
    message = "What is my EMI?"
    for key, customer in ((real_key, "real-1"), (demo_key, "sim-1")):
        assert (await chat(client, key, message, customer, consent=True)).status_code == 200
    await drain()
    ROLE.set(None)  # the test reads the training store; the simulator may not
    stored = await samples(me["organization"]["id"])
    # The real customer's turn is kept, as a control; the demo one is not.
    assert len(stored) == 1


async def test_the_export_leaves_out_samples_on_demo_calls_unless_asked(clean_db: None) -> None:
    from app import seed
    from app.training import bundle

    await needs_training()
    ROLE.set(None)  # the seed runs as the owner role
    await seed.demo(traffic=False)
    async with session_scope() as db:
        default = await bundle.gather(db, since=_long_ago())
        everything = await bundle.gather(db, since=_long_ago(), include_demo=True)
    # The seed's samples sit on calls the demo model answered.
    assert default["samples"] == []
    assert default["manifest"]["demo_left_out"] == 6
    assert len(everything["samples"]) == 6
    assert everything["manifest"]["demo_included"]


def _long_ago() -> Any:
    from datetime import UTC, datetime

    return datetime(2020, 1, 1, tzinfo=UTC)


async def test_the_real_demo_switch_applies_to_disputes_and_overturns(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    from tests.integration.test_refusals_and_savings import ask

    await sign_up_owner(client)
    real_key = await live_key(client, await live_app(client, "Support Bot"))
    demo_key = await live_key(client, await demo_app(client))
    filed = []
    for key, who in ((real_key, "real-1"), (demo_key, "sim-1")):
        answered = await ask(client, key, customer=who)
        assert answered.status_code == 200
        filed.append((key, who, answered.headers["x-sentrara-call-id"]))
    await drain()
    for key, who, call_id in filed:
        disputed = await client.post(
            f"/v1/calls/{call_id}/disputes",
            json={"reason": "answer_wrong", "user": who},
            headers={"authorization": f"Bearer {key}"},
        )
        assert disputed.status_code == 201, disputed.text

    def disputes(board: dict[str, Any]) -> int:
        return int(board["quality"]["disputes"]["value"])

    counts = {
        traffic: disputes(
            (await client.get(f"/api/v1/dashboard?range=24h&traffic={traffic}")).json()
        )
        for traffic in ("all", "real", "demo")
    }
    assert counts == {"all": 2, "real": 1, "demo": 1}
    review = {
        traffic: (await client.get(f"/api/v1/review/metrics?traffic={traffic}")).json()["disputes"]
        for traffic in ("all", "real", "demo")
    }
    assert review == {"all": 2, "real": 1, "demo": 1}
