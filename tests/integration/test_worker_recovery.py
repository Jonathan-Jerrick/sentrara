"""The drain loop surviving things that happen to Redis underneath it.

The worker is the only thing that turns a queued call into a ledger row, and it
reports itself healthy on a heartbeat it writes before it does any work. That
combination means a loop which is running but achieving nothing looks exactly
like a loop which is keeping up — so the failure modes that leave it spinning
are the ones worth a test.

The consumer group is the specific hazard. It is created once at startup, and
it can vanish under a running worker: Redis restarted without its append-only
file, a failover to an empty replica, or somebody flushing the database. Every
read after that fails identically, forever, and nothing is recorded.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from sqlalchemy import text

from app.core import jsonio
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.db.session import session_scope
from app.modules.ledger.emit import CONSUMER_GROUP, STREAM
from app.worker.sequencer import Sequencer
from tests.integration.conftest import application, owner, requires_db

pytestmark = [requires_db, pytest.mark.asyncio]


async def an_application(http: httpx.AsyncClient) -> tuple[str, str]:
    me = await owner(http)
    return me["organization"]["id"], await application(http, "Worker")


def record_for(scope: tuple[str, str]) -> dict[str, Any]:
    return {
        "call_id": str(uuid.uuid4()),
        "organization_id": scope[0],
        "application_id": scope[1],
        "created_at": datetime.now(UTC).isoformat(),
        "provider": "groq",
        "model": "openai/gpt-oss-20b",
        "status": "ok",
        "tokens_in": 1,
        "tokens_out": 1,
        "cost_usd": "0.0001",
        "latency_ms": 10.0,
        "prompt_sha256": "a" * 64,
        "risk_score": 0.0,
        "outcome": "allowed",
        "detectors": {
            "prompt": {"patterns": {"tier": 0, "version": "1", "ms": 0.1, "signals": {}}}
        },
    }


async def queued(record: dict[str, Any]) -> None:
    await redis_client(Purpose.STREAM).xadd(STREAM, {"json": jsonio.dumps(record).decode()})


async def recorded(call_id: str) -> int:
    async with session_scope() as db:
        return int(
            (
                await db.execute(
                    text("SELECT count(*) FROM ledger.call_records WHERE call_id = :c"),
                    {"c": uuid.UUID(call_id)},
                )
            ).scalar_one()
        )


async def drained_within(call_id: str, seconds: float = 6.0) -> bool:
    """Poll rather than sleep a fixed time: the loop blocks for up to 2 s."""
    deadline = asyncio.get_running_loop().time() + seconds
    while asyncio.get_running_loop().time() < deadline:
        if await recorded(call_id):
            return True
        await asyncio.sleep(0.25)
    return False


async def test_the_worker_drains_what_the_gateway_queues(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """The baseline, so the recovery test below cannot pass by doing nothing."""
    scope = await an_application(client)
    sequencer = Sequencer()
    await sequencer.start()
    try:
        record = record_for(scope)
        await queued(record)
        assert await drained_within(record["call_id"])
    finally:
        await sequencer.stop()


async def test_the_worker_recovers_when_the_consumer_group_disappears(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """Losing the stream must not end recording permanently.

    Without recreating the group the loop spins on NOGROUP once a second
    forever, logging a traceback each time and recording nothing — while the
    heartbeat it writes at the top of the loop keeps the container healthy.
    That is the worst shape a failure can take here: silent, permanent, and
    invisible to the thing meant to detect it.
    """
    scope = await an_application(client)
    sequencer = Sequencer()
    await sequencer.start()
    try:
        # Exactly what a Redis restart without persistence leaves behind.
        await redis_client(Purpose.STREAM).delete(STREAM)
        await asyncio.sleep(1.5)

        record = record_for(scope)
        await queued(record)

        assert await drained_within(record["call_id"]), (
            "the worker never recovered from a missing consumer group"
        )
    finally:
        await sequencer.stop()


async def test_the_group_can_be_created_twice_without_failing(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """Two workers start against one Redis; the loser must not crash.

    BUSYGROUP is the normal outcome of a race, not an error.
    """
    first, second = Sequencer(), Sequencer()
    await first.start()
    try:
        await second.start()
        await second.stop()
    finally:
        await first.stop()

    groups = await redis_client(Purpose.STREAM).xinfo_groups(STREAM)
    assert [g["name"] for g in groups] == [CONSUMER_GROUP]
