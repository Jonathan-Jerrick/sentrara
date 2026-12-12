"""The worker process's own loops, driven in-process against real Postgres and Redis:
start-up and a signalled shutdown, the periodic rounds and their locks, retention,
partition upkeep, and the sequencer's dead-letter and reclaim paths.

The only thing faked is a collaborator's failure where the test is about the loop
surviving it; everything the loops write is read back from the database or Redis.
"""

from __future__ import annotations

import asyncio
import logging
import os
import signal
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from sqlalchemy import func, select

from app.core import jsonio
from app.db import grants
from app.db.models import AuditEvent, ChainCheck, WebhookDelivery
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.db.session import session_scope
from app.modules.ledger import emit, partitions
from app.modules.ledger.emit import CONSUMER_GROUP, STREAM
from app.modules.privacy import retention
from app.modules.webhooks import service as webhooks
from app.worker import main as worker
from app.worker import sequencer as sequencer_module
from app.worker.sequencer import DEAD_LETTER, SHARED_HEARTBEAT, Sequencer, heartbeat_key
from tests.integration.conftest import ROLE, application, owner, requires_db
from tests.integration.test_operations import Receiver, endpoint, receiver  # noqa: F401
from tests.integration.test_worker_recovery import queued, record_for, recorded

pytestmark = [requires_db, pytest.mark.asyncio]

STOP = signal.SIGUSR2


@pytest.fixture
def as_worker() -> Iterator[None]:
    """What the worker container connects as, so a missing grant fails here."""
    token = ROLE.set(grants.WORKER)
    yield
    ROLE.reset(token)


@pytest.fixture
async def no_dead_letters() -> AsyncIterator[None]:
    # The suite's cleanup leaves this stream alone; these tests write to it.
    await redis_client(Purpose.STREAM).delete(DEAD_LETTER)
    yield
    await redis_client(Purpose.STREAM).delete(DEAD_LETTER)


@pytest.fixture
def root_logging() -> Iterator[None]:
    """`run()` installs the JSON handler on the root logger; later tests keep theirs."""
    root = logging.getLogger()
    handlers, level = list(root.handlers), root.level
    yield
    root.handlers = handlers
    root.setLevel(level)


async def eventually(check: Callable[[], Awaitable[bool]], seconds: float = 10.0) -> bool:
    """Polls a condition the loop under test is expected to reach on its own."""
    deadline = asyncio.get_running_loop().time() + seconds
    while asyncio.get_running_loop().time() < deadline:
        if await check():
            return True
        await asyncio.sleep(0.05)
    return False


async def stopped(task: asyncio.Task[Any]) -> None:
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def an_application(http: httpx.AsyncClient) -> tuple[str, str]:
    me = await owner(http)
    return me["organization"]["id"], await application(http, "Worker")


async def unchained() -> int:
    async with session_scope() as db:
        return int(
            (
                await db.execute(
                    select(func.count()).select_from(AuditEvent).where(AuditEvent.seq.is_(None))
                )
            ).scalar_one()
        )


async def months() -> set[str]:
    async with session_scope() as db:
        return {p.name for p in await retention.partitions(db)}


def ahead_names(now: datetime) -> set[str]:
    return {f"call_records_{begin:%Y_%m}" for begin, _ in partitions._months(now.date(), 4)}


# --------------------------------------------------------------------------
# periodic rounds
# --------------------------------------------------------------------------


async def test_a_failing_round_is_logged_and_the_next_round_still_runs(
    clean_db: None, caplog: pytest.LogCaptureFixture
) -> None:
    rounds: list[int] = []

    async def work() -> None:
        rounds.append(len(rounds))
        if len(rounds) == 1:
            raise RuntimeError("first round fails")

    task = asyncio.create_task(worker.periodic("flaky", 0, work))
    with caplog.at_level(logging.ERROR, logger=worker.__name__):

        async def three() -> bool:
            return len(rounds) >= 3

        assert await eventually(three)
        await stopped(task)
    failures = [r for r in caplog.records if r.getMessage() == "periodic work failed"]
    assert [getattr(r, "loop", None) for r in failures] == ["flaky"]


async def test_a_locked_round_runs_only_on_the_worker_holding_the_lock(clean_db: None) -> None:
    lock = f"test-lock:{uuid.uuid4().hex}"
    redis = redis_client(Purpose.RATELIMIT)
    # Another worker took this round.
    await redis.set(lock, "1", ex=60)
    ran: list[str] = []

    async def work() -> None:
        ran.append("ran")

    task = asyncio.create_task(worker.periodic("locked", 0, work, lock=lock))
    for _ in range(20):
        await asyncio.sleep(0)
    assert ran == []

    await redis.delete(lock)

    async def once() -> bool:
        return bool(ran)

    assert await eventually(once)
    await stopped(task)
    # Taken for the round, with an expiry so a dead worker cannot hold it forever.
    assert ran == ["ran"]
    assert 0 < await redis.ttl(lock) <= 1


# --------------------------------------------------------------------------
# retention and partitions
# --------------------------------------------------------------------------


class Clock:
    """Stands in for the loop's sleeps: the first is the start-up delay, the
    second is the day between runs, at which the test stops the loop."""

    def __init__(self) -> None:
        self.slept: list[float] = []

    async def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        if len(self.slept) > 1:
            raise asyncio.CancelledError
        await asyncio.sleep(0)


def fake_clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(
        worker,
        "asyncio",
        SimpleNamespace(sleep=clock.sleep, CancelledError=asyncio.CancelledError),
    )
    return clock


async def test_retention_runs_once_under_its_lock_and_keeps_partitions_ahead(
    clean_db: None,
    as_worker: None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    clock = fake_clock(monkeypatch)
    with (
        caplog.at_level(logging.INFO, logger=worker.__name__),
        pytest.raises(asyncio.CancelledError),
    ):
        await worker.retention_loop()

    assert clock.slept == [60, worker.RETENTION_EVERY_S]
    ran = [r for r in caplog.records if r.getMessage() == "retention ran"]
    assert len(ran) == 1
    assert set(getattr(ran[0], "result", {})) == {
        "training_samples",
        "reports_expired",
        "partitions_dropped",
    }
    ttl = await redis_client(Purpose.RATELIMIT).ttl(worker._RETENTION_LOCK)
    assert 3500 < ttl <= 3600
    assert ahead_names(datetime.now(UTC)) <= await months()


async def test_retention_held_by_another_worker_still_keeps_partitions(
    clean_db: None,
    as_worker: None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    await redis_client(Purpose.RATELIMIT).set(worker._RETENTION_LOCK, "1", ex=60)
    fake_clock(monkeypatch)
    with (
        caplog.at_level(logging.INFO, logger=worker.__name__),
        pytest.raises(asyncio.CancelledError),
    ):
        await worker.retention_loop()
    assert not [r for r in caplog.records if r.getMessage() == "retention ran"]
    assert ahead_names(datetime.now(UTC)) <= await months()


async def test_a_failed_retention_is_logged_and_waits_for_the_next_day(
    clean_db: None,
    as_worker: None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def broken(session: Any) -> dict[str, Any]:
        raise RuntimeError("database went away")

    monkeypatch.setattr(retention, "run", broken)
    clock = fake_clock(monkeypatch)
    with (
        caplog.at_level(logging.ERROR, logger=worker.__name__),
        pytest.raises(asyncio.CancelledError),
    ):
        await worker.retention_loop()
    assert clock.slept == [60, worker.RETENTION_EVERY_S]
    assert [r.getMessage() for r in caplog.records] == ["retention failed"]


async def test_partition_upkeep_that_fails_is_logged_not_raised(
    clean_db: None, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    async def broken(session: Any) -> dict[str, list[str]]:
        raise RuntimeError("no such function")

    monkeypatch.setattr(partitions, "ensure_ahead", broken)
    with caplog.at_level(logging.ERROR, logger=worker.__name__):
        await worker.keep_partitions()
    assert [r.getMessage() for r in caplog.records] == ["partition maintenance failed"]


# --------------------------------------------------------------------------
# the whole process: start every loop, stop on a signal
# --------------------------------------------------------------------------


async def test_the_worker_starts_every_loop_and_stops_cleanly_on_a_signal(
    client: httpx.AsyncClient,
    clean_db: None,
    root_logging: None,
    receiver: Receiver,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One real run of `run()`: the audit events signing up wrote are chained,
    a due webhook is delivered, the chains are checked, the heartbeat is
    written, and a signal ends it with the sequencer stopped.

    Docker sends SIGTERM; a test process cannot take that from pytest, so the
    same handler is installed for SIGUSR2 instead and that is what is sent."""
    organization, _ = await an_application(client)
    await endpoint(client, receiver.url, "incident.opened")
    async with session_scope() as db:
        queued_event = await webhooks.enqueue(
            db,
            organization_id=uuid.UUID(organization),
            kind="incident.opened",
            data={"kind": "system"},
        )
    assert queued_event is not None
    assert await unchained() > 0
    await redis_client(Purpose.STREAM).delete(SHARED_HEARTBEAT)

    monkeypatch.setattr(worker, "signal", SimpleNamespace(SIGINT=signal.SIGUSR1, SIGTERM=STOP))
    previous = {s: signal.getsignal(s) for s in (signal.SIGUSR1, STOP)}
    token = ROLE.set(grants.WORKER)
    task = asyncio.create_task(worker.run())
    try:

        async def settled() -> bool:
            async with session_scope() as db:
                delivered = (
                    await db.execute(
                        select(func.count())
                        .select_from(WebhookDelivery)
                        .where(WebhookDelivery.state == "delivered")
                    )
                ).scalar_one()
                checks = (
                    await db.execute(select(func.count()).select_from(ChainCheck))
                ).scalar_one()
            beat = await redis_client(Purpose.STREAM).get(SHARED_HEARTBEAT)
            return bool(delivered and checks and beat) and await unchained() == 0

        assert await eventually(settled, 20)
        os.kill(os.getpid(), STOP)
        await asyncio.wait_for(task, 15)
    finally:
        ROLE.reset(token)
        if not task.done():
            await stopped(task)
        for number, handler in previous.items():
            signal.signal(number, handler)

    assert receiver.seen, "the webhook loop never delivered"
    assert ahead_names(datetime.now(UTC)) <= await months()
    async with session_scope() as db:
        kinds = set(
            (
                await db.execute(
                    select(ChainCheck.chain).where(
                        ChainCheck.organization_id == uuid.UUID(organization)
                    )
                )
            ).scalars()
        )
    assert kinds == {"ledger", "audit"}


# --------------------------------------------------------------------------
# the sequencer's failure paths
# --------------------------------------------------------------------------


async def dead_letters() -> list[dict[str, str]]:
    return [fields for _, fields in await redis_client(Purpose.STREAM).xrange(DEAD_LETTER)]


async def pending_count() -> int:
    info = await redis_client(Purpose.STREAM).xpending(STREAM, CONSUMER_GROUP)
    return int(info["pending"])


async def test_an_undecodable_entry_is_dead_lettered_and_acknowledged(
    client: httpx.AsyncClient, clean_db: None, no_dead_letters: None, as_worker: None
) -> None:
    scope = await an_application(client)
    good = record_for(scope)
    sequencer = Sequencer()
    await sequencer._ensure_group()
    redis = redis_client(Purpose.STREAM)
    await redis.xadd(STREAM, {"json": "{not json"})
    await queued(good)
    delivered = await redis.xreadgroup(CONSUMER_GROUP, "test", {STREAM: ">"}, count=10)
    entries = delivered[0][1]

    await sequencer._handle(entries)

    assert await recorded(good["call_id"]) == 1
    assert await dead_letters() == [{"json": "{not json", "reason": "undecodable"}]
    assert await pending_count() == 0


async def test_a_batch_that_cannot_be_written_is_dead_lettered_and_others_still_land(
    client: httpx.AsyncClient, clean_db: None, no_dead_letters: None, as_worker: None
) -> None:
    """One organisation's broken batch is its own: the other organisation's
    records in the same read are written."""
    scope = await an_application(client)
    good = record_for(scope)
    broken = {**record_for((str(uuid.uuid4()), str(uuid.uuid4()))), "created_at": "yesterday"}

    await Sequencer()._write([broken, good])

    assert await recorded(good["call_id"]) == 1
    assert await recorded(broken["call_id"]) == 0
    (buried,) = await dead_letters()
    assert buried["reason"] == "write_failed"
    assert jsonio.loads(buried["json"])["call_id"] == broken["call_id"]


async def test_a_record_that_cannot_even_be_dead_lettered_is_logged(
    clean_db: None, no_dead_letters: None, caplog: pytest.LogCaptureFixture
) -> None:
    # The dead-letter key holding the wrong type makes XADD fail for real.
    await redis_client(Purpose.STREAM).set(DEAD_LETTER, "not a stream")
    with caplog.at_level(logging.ERROR, logger=sequencer_module.__name__):
        await Sequencer()._bury("{}", reason="undecodable")
    (logged,) = caplog.records
    assert logged.getMessage() == "could not dead-letter a record"
    assert getattr(logged, "reason", None) == "undecodable"


async def test_records_a_dead_consumer_left_unacknowledged_are_reclaimed_by_the_loop(
    client: httpx.AsyncClient,
    clean_db: None,
    as_worker: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A worker killed mid-batch leaves its entries delivered but never acknowledged;
    the running loop takes them over on its periodic reclaim pass."""
    monkeypatch.setattr(sequencer_module, "_IDLE_RECLAIM_MS", 0)
    monkeypatch.setattr(sequencer_module, "_BLOCK_MS", 1)
    scope = await an_application(client)
    abandoned = record_for(scope)
    redis = redis_client(Purpose.STREAM)
    await Sequencer()._ensure_group()
    await queued(abandoned)
    taken = await redis.xreadgroup(CONSUMER_GROUP, "seq-dead", {STREAM: ">"}, count=10)
    assert len(taken[0][1]) == 1

    sequencer = Sequencer()
    await sequencer.start()
    try:

        async def landed() -> bool:
            return await recorded(abandoned["call_id"]) == 1

        assert await eventually(landed, 15)
    finally:
        await sequencer.stop()
    assert await pending_count() == 0
    assert await redis.ttl(heartbeat_key()) > 0


async def test_a_failing_pass_backs_off_and_the_loop_carries_on(
    client: httpx.AsyncClient,
    clean_db: None,
    as_worker: None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    scope = await an_application(client)
    real = emit.trim
    failures: list[int] = []

    async def trim_once_broken() -> None:
        if not failures:
            failures.append(1)
            raise ConnectionResetError("redis dropped the socket")
        await real()

    monkeypatch.setattr(sequencer_module, "trim", trim_once_broken)
    monkeypatch.setattr(sequencer_module, "_BLOCK_MS", 1)
    sequencer = Sequencer()
    with caplog.at_level(logging.ERROR, logger=sequencer_module.__name__):
        await sequencer.start()
        try:

            async def failed_once() -> bool:
                return bool(failures)

            assert await eventually(failed_once, 15)
            record = record_for(scope)
            await queued(record)

            async def landed() -> bool:
                return await recorded(record["call_id"]) == 1

            assert await eventually(landed, 15)
        finally:
            await sequencer.stop()
    assert "sequencer batch failed" in [r.getMessage() for r in caplog.records]


async def test_a_redis_error_other_than_a_lost_group_fails_starting(clean_db: None) -> None:
    redis = redis_client(Purpose.STREAM)
    # A stream key of the wrong type: XGROUP CREATE answers WRONGTYPE, not BUSYGROUP.
    await redis.set(STREAM, "not a stream")
    with pytest.raises(Exception, match="WRONGTYPE"):
        await Sequencer().start()


async def test_stopping_a_sequencer_that_never_started_is_harmless(clean_db: None) -> None:
    sequencer = Sequencer()
    await sequencer.stop()
    await sequencer.wait()
    assert sequencer._task is None


async def test_the_loop_outlives_a_redis_error_that_is_not_a_lost_group(
    client: httpx.AsyncClient, clean_db: None, as_worker: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sequencer_module, "_BLOCK_MS", 1)
    scope = await an_application(client)
    redis = redis_client(Purpose.STREAM)
    sequencer = Sequencer()
    await sequencer.start()
    try:
        # What Redis answers when an operator overwrites the key; OOM is another.
        await redis.delete(STREAM)
        await redis.set(STREAM, "not a stream")
        await asyncio.sleep(0.2)
        await redis.delete(STREAM)
        await sequencer._ensure_group()
        record = record_for(scope)
        await queued(record)

        async def landed() -> bool:
            return await recorded(record["call_id"]) == 1

        assert await eventually(landed, 8)
    finally:
        await sequencer.stop()


async def test_the_heartbeat_reaches_the_shared_status_key_with_a_day_to_live(
    clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sequencer_module, "_BLOCK_MS", 1)
    redis = redis_client(Purpose.STREAM)
    await redis.delete(SHARED_HEARTBEAT)
    sequencer = Sequencer()
    await sequencer.start()
    try:

        async def beating() -> bool:
            return await redis.get(SHARED_HEARTBEAT) is not None

        assert await eventually(beating)
    finally:
        await sequencer.stop()
    assert 0 < await redis.ttl(SHARED_HEARTBEAT) <= sequencer_module.SHARED_HEARTBEAT_TTL_S
    assert float(await redis.get(heartbeat_key()) or 0) > 0
