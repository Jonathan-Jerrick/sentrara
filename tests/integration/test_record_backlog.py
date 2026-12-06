"""The record stream: nothing the worker has not written is ever trimmed, a
stopped worker loses nothing, and a backlog at its limit refuses new calls."""

from __future__ import annotations

import asyncio
import time

import httpx
import pytest
import time_machine
from sqlalchemy import func, select

from app.core.config import get_settings
from app.db.models import CallRecord
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.db.session import session_scope
from app.modules.alerts import service as alerts
from app.modules.ledger import emit
from app.modules.status import watchdog
from app.worker.sequencer import Sequencer
from tests.integration.conftest import owner as sign_up_owner
from tests.integration.conftest import requires_db
from tests.integration.test_refusals_and_savings import ask, live_app, live_key

pytestmark = [requires_db, pytest.mark.asyncio]


async def recorded() -> int:
    async with session_scope() as db:
        return int((await db.execute(select(func.count()).select_from(CallRecord))).scalar_one())


async def queued() -> int:
    return int(await redis_client(Purpose.STREAM).xlen(emit.STREAM))


async def worker_existed() -> None:
    """A worker ran once, so the consumer group is there; it is down now."""
    await redis_client(Purpose.STREAM).xgroup_create(
        emit.STREAM, emit.CONSUMER_GROUP, id="0", mkstream=True
    )


async def test_a_stopped_worker_loses_nothing_and_only_written_records_are_trimmed(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await sign_up_owner(client)
    key = await live_key(client, await live_app(client))
    await worker_existed()
    for n in range(5):
        assert (await ask(client, key, customer=f"c{n}")).status_code == 200

    waiting = await emit.backlog()
    assert waiting.waiting == 5
    assert waiting.oldest_age_s is not None
    assert await emit.trim() == 0
    assert await queued() == 5
    assert await recorded() == 0

    worker = Sequencer()
    await worker.start()
    try:
        for _ in range(100):
            if await recorded() == 5 and (await emit.backlog()).waiting == 0:
                break
            await asyncio.sleep(0.1)
    finally:
        await worker.stop()
    assert await recorded() == 5
    assert (await emit.backlog()).waiting == 0
    # Written and acknowledged: now, and only now, they may go.
    assert await emit.trim() == 5
    assert await queued() == 0


async def test_a_backlog_at_its_limit_refuses_new_calls_and_drops_none(
    client: httpx.AsyncClient,
    clean_db: None,
    mock_provider: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await sign_up_owner(client)
    key = await live_key(client, await live_app(client))
    monkeypatch.setattr(get_settings(), "record_backlog_limit", 3)
    monkeypatch.setattr(emit, "_BACKLOG_TTL_S", 0.0)
    for n in range(3):
        assert (await ask(client, key, customer=f"c{n}")).status_code == 200
    refused = await ask(client, key, customer="c3")
    assert refused.status_code == 503
    assert refused.json()["error"]["code"] == "recording_unavailable"
    assert await queued() == 3


async def test_a_record_waiting_three_minutes_raises_the_built_in_alert(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await sign_up_owner(client)
    await worker_existed()
    # Redis stamps stream ids with its own clock, and the age is read against it.
    redis = redis_client(Purpose.STREAM)
    seconds, _ = await redis.time()
    four_minutes_ago = int(seconds) * 1000 - 240_000
    await redis.xadd(emit.STREAM, {"json": "{}"}, id=f"{four_minutes_ago}-0")
    # The worker does not judge its own backlog any more; the gateway's watch does.
    await alerts.run_once()
    assert not (await client.get("/api/v1/incidents")).json()
    await watchdog.Watchdog().tick()
    titles = {i["title"]: i["severity"] for i in (await client.get("/api/v1/incidents")).json()}
    assert titles.get("Records waiting over three minutes to be written") == "critical"


async def test_a_gateway_clock_ahead_of_redis_does_not_make_a_new_record_look_stale(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await sign_up_owner(client)
    key = await live_key(client, await live_app(client))
    await worker_existed()
    assert (await ask(client, key, customer="c-skew")).status_code == 200
    # Redis stamped the entry; the gateway's clock is a day ahead of it.
    with time_machine.travel(time.time() + 86_400, tick=True):
        waiting = await emit.backlog()
        emit.backlog_gate.reset()
        assert not await emit.backlog_gate.over_limit()
        assert (await ask(client, key, customer="c-skew-2")).status_code == 200
    assert waiting.waiting == 1
    assert waiting.oldest_age_s is not None
    assert waiting.oldest_age_s < 60
