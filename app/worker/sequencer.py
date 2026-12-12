"""The worker that drains the record stream into the ledger.

This is the half of recording that was on the request path in an earlier design
and should never have been. It reads the stream, assigns each organisation's
next sequence number, links the hash chain, and writes to Postgres in batches.

Three properties make it safe to run behind a live gateway.

Ordering is per organisation rather than global, so two never contend.
Within one organisation, records are chained in the order the stream delivered them,
which is the order they completed.

Delivery is at least once and the effect is exactly once. A consumer group
redelivers after a crash mid-batch instead of losing the batch, and the write is
idempotent on `call_id`, so a redelivered record does nothing rather than adding
a second chain link.

A failing batch cannot stall the queue. Entries are acknowledged once the write
has been attempted, and anything that could not be persisted is copied to a
dead-letter stream first. A poison message that blocked the consumer would stop
recording for every organisation at once, and dropping it silently would lose the
evidence of what went wrong.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import time
import uuid
from typing import Any

from redis.exceptions import ResponseError

from app.core import jsonio
from app.core.logging import get_logger
from app.db.redis import Purpose, client
from app.db.session import session_scope
from app.modules.customers.service import record_usage, release
from app.modules.detect.runs import record_runs
from app.modules.grounding.service import is_grounding, record_grounding
from app.modules.ledger.emit import CONSUMER_GROUP, STREAM, trim
from app.modules.ledger.writer import append_batch
from app.modules.privacy.sampler import is_sample
from app.modules.privacy.service import record_samples
from app.modules.review import held
from app.modules.review.service import record_flags
from app.modules.savings.service import record_savings
from app.modules.webhooks import service as webhooks

logger = get_logger(__name__)

# Where records go when they cannot be persisted. Kept rather than dropped, so
# "which calls went unrecorded, and why" is answerable afterwards.
DEAD_LETTER = "records:dead"

_BATCH = 100
_BLOCK_MS = 2000
# Refreshed on every pass of the loop. The container's health check reads it, so
# a worker whose loop has wedged reports unhealthy instead of reporting nothing,
# which is the difference between noticing that recording stopped and finding
# out from a customer.
HEARTBEAT_TTL_S = 30
# How long a delivered-but-unacknowledged entry may sit with a dead consumer
# before another one reclaims it. A worker killed mid-batch would otherwise
# leave those records queued forever.
_IDLE_RECLAIM_MS = 60_000


SHARED_HEARTBEAT = "worker:heartbeat"
# Kept a day rather than seconds, so a stopped worker reads as stopped this long
# ago, not as never seen: the gateway's watchdog judges it by age.
SHARED_HEARTBEAT_TTL_S = 86_400


def heartbeat_key() -> str:
    """Keyed on the hostname, which inside a container is its own id.

    The health check runs in the same container, so it computes the same key
    without needing the worker to tell it anything.
    """
    return f"worker:alive:{socket.gethostname()}"


class Sequencer:
    def __init__(self) -> None:
        self._task: asyncio.Task[None] | None = None
        self._stopping = asyncio.Event()
        self._consumer = f"seq-{uuid.uuid4().hex[:12]}"

    async def start(self) -> None:
        await self._ensure_group()
        self._task = asyncio.create_task(self._run(), name="sequencer")
        logger.info("sequencer started", extra={"consumer": self._consumer})

    async def _ensure_group(self) -> None:
        """Create the consumer group, tolerating one that already exists.

        Called at startup and again whenever the group turns out to be gone.
        A group can disappear under a running worker — Redis restarted without
        its append-only file, a failover to an empty replica, or an operator
        flushing the database — and without recreating it every subsequent read
        fails with NOGROUP forever. Recording would stop for good while the
        process kept reporting itself alive.
        """
        redis = client(Purpose.STREAM)
        try:
            await redis.xgroup_create(STREAM, CONSUMER_GROUP, id="0", mkstream=True)
        except ResponseError as exc:
            # BUSYGROUP simply means another process created it first.
            if "BUSYGROUP" not in str(exc):
                raise

    async def stop(self) -> None:
        self._stopping.set()
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task

    async def wait(self) -> None:
        if self._task is not None:
            await self._task

    async def _run(self) -> None:
        redis = client(Purpose.STREAM)
        since_reclaim = 0

        while not self._stopping.is_set():
            try:
                await redis.set(heartbeat_key(), str(time.time()), ex=HEARTBEAT_TTL_S)
                # One key any container can read, for the status page.
                await redis.set(SHARED_HEARTBEAT, str(time.time()), ex=SHARED_HEARTBEAT_TTL_S)
                batches = await redis.xreadgroup(
                    CONSUMER_GROUP,
                    self._consumer,
                    {STREAM: ">"},
                    count=_BATCH,
                    block=_BLOCK_MS,
                )
                for _stream, entries in batches or []:
                    await self._handle(entries)

                # Periodically take over anything a dead worker left delivered
                # but unacknowledged.
                since_reclaim += 1
                if since_reclaim >= 15:
                    since_reclaim = 0
                    await self._reclaim()
                    # Only what has been acknowledged; the gateway does not cap the
                    # stream's length, so this is what keeps Redis from filling.
                    await trim()
            except asyncio.CancelledError:
                raise
            except ResponseError as exc:
                if "NOGROUP" in str(exc):
                    # The stream or the group is gone underneath us. Every read
                    # from here on fails identically, so retrying unchanged is an
                    # infinite loop that records nothing — recreate and carry on.
                    logger.warning("consumer group disappeared; recreating it")
                    await self._ensure_group()
                    await asyncio.sleep(0.5)
                else:
                    # Out of memory, a key of the wrong type: back off like any other failure.
                    logger.exception("sequencer batch failed")
                    await asyncio.sleep(1.0)
            except Exception:
                # The consumer must outlive any single failure, including the
                # database being briefly unreachable. Back off and retry rather
                # than exiting and silently ending all recording.
                logger.exception("sequencer batch failed")
                await asyncio.sleep(1.0)

    async def _reclaim(self) -> None:
        redis = client(Purpose.STREAM)
        claimed = await redis.xautoclaim(
            STREAM, CONSUMER_GROUP, self._consumer, min_idle_time=_IDLE_RECLAIM_MS, count=_BATCH
        )
        entries = claimed[1] if len(claimed) > 1 else []
        if entries:
            logger.warning("reclaimed abandoned records", extra={"count": len(entries)})
            await self._handle(entries)

    async def _handle(self, entries: list[tuple[str, dict[str, str]]]) -> None:
        records: list[dict[str, Any]] = []
        ids: list[str] = []
        undecodable: list[str] = []

        for entry_id, fields in entries:
            ids.append(entry_id)
            try:
                records.append(jsonio.loads(fields["json"]))
            except Exception:
                undecodable.append(fields.get("json", ""))
                logger.exception("undecodable record", extra={"entry": entry_id})

        for raw in undecodable:
            await self._bury(raw, reason="undecodable")

        if records:
            await self._write(records)

        if ids:
            await client(Purpose.STREAM).xack(STREAM, CONSUMER_GROUP, *ids)

    async def _write(self, records: list[dict[str, Any]]) -> None:
        """One transaction per organisation, so one organisation's failure is its own."""
        by_org: dict[str, list[dict[str, Any]]] = {}
        for record in records:
            by_org.setdefault(str(record["organization_id"]), []).append(record)

        for organization_id, batch in by_org.items():
            calls = [r for r in batch if not is_grounding(r) and not is_sample(r)]
            checks = [r for r in batch if is_grounding(r)]
            samples = [r for r in batch if is_sample(r)]
            try:
                async with session_scope() as session:
                    accepted = await append_batch(session, uuid.UUID(organization_id), calls)
                    # Same transaction as the record. Derived telemetry that
                    # commits without its record, or a record whose telemetry
                    # was lost, are both states nothing would ever reconcile.
                    runs = await record_runs(session, calls, accepted=accepted)
                    await record_usage(session, calls, accepted=accepted)
                    await record_savings(session, calls, accepted=accepted)
                    # After the calls in the same batch, which they follow on
                    # the stream; a result never arrives before its call.
                    await record_grounding(session, checks)
                    await record_flags(session, calls, accepted=accepted, checks=checks)
                    # Ciphertext only; checked against consent and training at write time.
                    await record_samples(session, samples)
                    # Signed events for the company's backend, sent by the delivery loop.
                    await webhooks.from_records(session, calls, accepted=accepted)
                    logger.debug(
                        "recorded",
                        extra={
                            "organization_id": organization_id,
                            "records": len(accepted),
                            "detector_runs": runs,
                        },
                    )
            except Exception:
                logger.exception(
                    "failed to persist batch", extra={"organization_id": organization_id}
                )
                for record in batch:
                    await self._bury(jsonio.dumps(record).decode(), reason="write_failed")
            else:
                # Disputes the customer filed before the call was written.
                await held.attach(calls, accepted=accepted)
            # After the commit, never before, or for a moment the call would
            # count in neither place. A buried batch is released too: the
            # written usage is the truth, and it never got there.
            await release(calls)

    async def _bury(self, raw: str, *, reason: str) -> None:
        """Move a record that cannot be persisted onto the dead-letter stream."""
        try:
            await client(Purpose.STREAM).xadd(
                DEAD_LETTER, {"json": raw, "reason": reason}, maxlen=10_000, approximate=True
            )
        except Exception:
            # Nothing further can be done. Logged so the loss is at least visible.
            logger.exception("could not dead-letter a record", extra={"reason": reason})
