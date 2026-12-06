"""The worker process.

Runs in its own container rather than inside the gateway, so a slow batch or a
crash while writing to Postgres cannot touch a request that is in flight. It
scales separately too: the gateway scales with traffic, this scales with how far
behind the stream is.

The consumer group means several of these can run at once without duplicating
work, and the advisory lock in the ledger keeps an organisation's chain correct
when two of them happen to hold records for the same organisation.
"""

from __future__ import annotations

import asyncio
import contextlib
import signal
from collections.abc import Awaitable, Callable
from typing import Any

from app.core.config import get_settings
from app.core.logging import configure, get_logger
from app.db import redis as redis_module
from app.db import session as session_module
from app.db.redis import Purpose, client
from app.db.session import session_scope
from app.modules.alerts import service as alerts
from app.modules.audit import chain as audit_chain
from app.modules.exports import jobs as export_jobs
from app.modules.ledger import partitions
from app.modules.privacy import retention
from app.modules.status import checks as chain_checks
from app.modules.webhooks import delivery
from app.worker.sequencer import Sequencer

logger = get_logger(__name__)


async def run() -> None:
    settings = get_settings()
    configure(settings.log_level)

    sequencer = Sequencer()
    await sequencer.start()
    await keep_partitions()
    loops = [
        asyncio.create_task(retention_loop(), name="retention"),
        asyncio.create_task(periodic("audit-chain", 2, audit_chain.chain_all), name="audit"),
        asyncio.create_task(periodic("webhooks", 2, delivery.run_once), name="webhooks"),
        asyncio.create_task(
            periodic("alerts", ALERTS_EVERY_S, alerts.run_once, lock=_ALERTS_LOCK), name="alerts"
        ),
        asyncio.create_task(periodic("exports", 5, export_jobs.run_once), name="exports"),
        asyncio.create_task(
            periodic("chain-checks", CHECKS_EVERY_S, chain_checks.run_once, lock=_CHECKS_LOCK),
            name="chain-checks",
        ),
    ]

    stopping = asyncio.Event()
    loop = asyncio.get_running_loop()
    for received in (signal.SIGINT, signal.SIGTERM):
        # Docker sends SIGTERM on `stop`. Draining the current batch before
        # exiting is the difference between a clean shutdown and a handful of
        # records redelivered to whoever starts next.
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(received, stopping.set)

    logger.info("worker ready", extra={"env": settings.env})
    try:
        await stopping.wait()
    finally:
        logger.info("worker stopping")
        for task in loops:
            task.cancel()
        for task in loops:
            with contextlib.suppress(asyncio.CancelledError):
                await task
        await sequencer.stop()
        await redis_module.dispose()
        await session_module.dispose()


RETENTION_EVERY_S = 24 * 60 * 60
_RETENTION_LOCK = "retention:lock"
ALERTS_EVERY_S = 60
CHECKS_EVERY_S = 3600
_CHECKS_LOCK = "chain-checks:lock"
_ALERTS_LOCK = "alerts:lock"


async def keep_partitions() -> None:
    """Three months of call-record partitions ahead, and a loud log line if any
    row has landed in DEFAULT (the built-in alert says so on the website too)."""
    try:
        async with session_scope() as session:
            await partitions.ensure_ahead(session)
            await partitions.default_rows(session)
    except Exception:
        logger.exception("partition maintenance failed")


async def periodic(
    name: str,
    every_s: float,
    work: Callable[[], Awaitable[Any]],
    *,
    lock: str | None = None,
) -> None:
    """Run `work` every `every_s` seconds. With a lock, only one worker runs it
    each round."""
    while True:
        try:
            if lock is None or await client(Purpose.RATELIMIT).set(
                lock, "1", nx=True, ex=max(1, int(every_s) - 5)
            ):
                await work()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("periodic work failed", extra={"loop": name})
        await asyncio.sleep(every_s)


async def retention_loop() -> None:
    """Once a minute after start, then daily. Only one worker runs it at a time."""
    await asyncio.sleep(60)
    while True:
        try:
            if await client(Purpose.RATELIMIT).set(_RETENTION_LOCK, "1", nx=True, ex=3600):
                async with session_scope() as session:
                    done = await retention.run(session)
                logger.info("retention ran", extra={"result": done})
            await keep_partitions()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("retention failed")
        await asyncio.sleep(RETENTION_EVERY_S)


def main() -> None:
    asyncio.run(run())


if __name__ == "__main__":
    main()
