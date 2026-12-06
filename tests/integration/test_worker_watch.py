"""The gateway watches the worker, with a real worker process stopped: the public
status turns unavailable after the stale window, the gateway opens "Worker not
running", calls are refused once a record has waited past the age limit, a
customer's third block proposes a suspension (and suspends under automatic),
and after the restart nothing is lost and the counts agree. Small settings keep
it to seconds."""

from __future__ import annotations

import asyncio
import os
import signal
import sys
import time
import uuid
from pathlib import Path

import httpx
import pytest
import time_machine
from sqlalchemy import func, select

from app.core.config import get_settings
from app.db.models import CallRecord, Incident
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.db.session import session_scope
from app.modules.ledger import emit
from app.modules.status import watchdog
from app.worker.sequencer import SHARED_HEARTBEAT
from tests.integration.conftest import owner, policy, requires_db
from tests.integration.test_customer_safety import PHONE, said
from tests.integration.test_refusals_and_savings import ask, live_app, live_key
from tests.integration.test_suspension import BLOCK_PHONE, STARTER_SUSPEND, counts_agree, proposals

pytestmark = [requires_db, pytest.mark.asyncio]

ROOT = Path(__file__).resolve().parents[2]
STALE_S = 2.0
ALERT_S = 3.0
MAX_AGE_S = 6.0


_ON_CLOCK = (
    "import runpy, time, time_machine; "
    "time_machine.travel(time.time() + {offset}, tick=True).start(); "
    "runpy.run_module('app.worker.main', run_name='__main__')"
)


async def start_worker() -> asyncio.subprocess.Process:
    # Under --clock the worker keeps the test's clock, as it would share a host's.
    escape = time_machine.escape_hatch
    offset = time.time() - escape.time.time() if escape.is_travelling() else 0.0
    command = (
        [sys.executable, "-c", _ON_CLOCK.format(offset=offset)]
        if abs(offset) > 1
        else [sys.executable, "-m", "app.worker.main"]
    )
    process = await asyncio.create_subprocess_exec(
        *command,
        cwd=ROOT,
        env=os.environ.copy(),
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    for _ in range(200):
        beat = await redis_client(Purpose.STREAM).get(SHARED_HEARTBEAT)
        if beat is not None and time.time() - float(beat) < 1.0:
            return process
        await asyncio.sleep(0.1)
    process.kill()
    raise AssertionError("the worker never wrote a heartbeat")


async def stop_worker(process: asyncio.subprocess.Process) -> None:
    if process.returncode is None:
        process.send_signal(signal.SIGTERM)
        await asyncio.wait_for(process.wait(), timeout=20)


async def written() -> int:
    async with session_scope() as db:
        return int((await db.execute(select(func.count()).select_from(CallRecord))).scalar_one())


async def open_incidents() -> dict[str, str]:
    async with session_scope() as db:
        rows = await db.execute(select(Incident.title, Incident.status))
        return {title: status for title, status in rows.tuples()}


async def test_a_stopped_worker_is_noticed_refused_past_its_age_and_loses_nothing(
    client: httpx.AsyncClient,
    clean_db: None,
    mock_provider: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = get_settings()
    monkeypatch.setattr(settings, "worker_stale_s", STALE_S)
    monkeypatch.setattr(settings, "record_backlog_alert_s", ALERT_S)
    monkeypatch.setattr(settings, "record_backlog_max_age_s", MAX_AGE_S)
    monkeypatch.setattr(emit, "_BACKLOG_TTL_S", 0.0)

    await owner(client)
    asks_a_person = await live_app(client, "Asks a person")
    automatic = await live_app(client, "Automatic")
    key_person = await live_key(client, asks_a_person)
    key_auto = await live_key(client, automatic)
    await policy(client, asks_a_person, [BLOCK_PHONE, STARTER_SUSPEND])
    await policy(client, automatic, [BLOCK_PHONE, {**STARTER_SUSPEND, "confirm": False}])

    worker = await start_worker()
    try:
        assert (await ask(client, key_person, said("What is my EMI?"), "w0")).status_code == 200
        for _ in range(100):
            if await written() == 1:
                break
            await asyncio.sleep(0.1)
        assert await written() == 1
        assert (await client.get("/status")).status_code == 200
        watch = watchdog.Watchdog()
        assert (await watch.tick()) is not None
        assert "Worker not running" not in await open_incidents()

        await stop_worker(worker)
        # Inside the stale window the worker still counts as up.
        assert (await client.get("/status")).status_code == 200
        await asyncio.sleep(STALE_S + 0.5)
        down = await client.get("/status")
        assert down.status_code == 503
        assert down.json() == {"status": "unavailable"}
        await watch.tick()
        assert (await open_incidents()).get("Worker not running") == "open"

        # Blocks during the outage, counted by the gateway alone.
        first_unwritten = time.monotonic()
        sent = 1
        for _ in range(3):
            assert (await ask(client, key_person, said(PHONE), "w1")).status_code == 403
            assert (await ask(client, key_auto, said(PHONE), "w2")).status_code == 403
            sent += 2
        (proposal,) = await proposals("w1")
        assert proposal.status == "open"
        assert proposal.proposal is not None
        assert len(proposal.proposal["calls"]) == 3
        suspended = await ask(client, key_auto, said("hello"), "w2")
        assert suspended.json()["error"]["code"] == "customer_suspended"
        sent += 1
        assert await written() == 1

        # Past the age limit, measured from the oldest unwritten record.
        await asyncio.sleep(max(0.0, MAX_AGE_S + 0.5 - (time.monotonic() - first_unwritten)))
        refused = await ask(client, key_person, said("What is my EMI?"), "w3")
        assert refused.status_code == 503
        assert refused.json()["error"]["code"] == "recording_unavailable"
        await watch.tick()
        assert (await open_incidents()).get("Records waiting over three minutes to be written") == (
            "open"
        )

        worker = await start_worker()
        for _ in range(200):
            if await written() == sent and (await emit.backlog()).waiting == 0:
                break
            await asyncio.sleep(0.1)
    finally:
        await stop_worker(worker)
    # Every call that was answered or blocked is in the ledger; the refused one
    # was never handed over, so there is nothing of it to lose.
    assert await written() == sent
    assert await counts_agree(asks_a_person, "w1") == (3, 3)
    assert await counts_agree(automatic, "w2") == (3, 3)
    await watch.tick()
    incidents = await open_incidents()
    assert incidents["Worker not running"] == "resolved"
    assert incidents["Records waiting over three minutes to be written"] == "resolved"
    assert (await client.get("/status")).status_code == 200


async def test_only_one_gateway_process_holds_the_watch() -> None:
    first, second = watchdog.Watchdog(), watchdog.Watchdog()
    redis = redis_client(Purpose.RATELIMIT)
    await redis.delete(watchdog.LOCK)
    try:
        assert await first._hold()
        assert not await second._hold()
        # The holder renews; the other waits until it stops renewing.
        assert await first._hold()
        await redis.delete(watchdog.LOCK)
        assert await second._hold()
    finally:
        await redis.delete(watchdog.LOCK)
        assert uuid.UUID(first.token) != uuid.UUID(second.token)
