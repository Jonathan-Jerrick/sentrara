"""Handing a finished call to the recorder.

This is the only part of recording that touches the request path, and it is
bounded on purpose. Publishing to a stream is one round trip; the chaining,
sequencing and Postgres write happen in the worker, where they cannot cost a
caller their answer.

The publish is capped by a timeout, and the gateway refuses to forward any call
it cannot record: `ready()` is asked before the provider is, on every call, and
answers from a breaker, or else from a ping with a hard time limit.

A publish that times out costs its own call, which the gateway then refuses,
and nothing else. A slow moment under CPU load is not an outage, and opening
the breaker on one turned a single late publish into five seconds of refusing
everyone. The breaker opens when Redis is actually unreachable: a failed ping,
a connection error, or three publishes in a row that did not land.

The 50 ms is Redis's time, not this process's. Measured at eight callers on two
CPUs, every late hand-off coincided with the whole process pausing (a garbage
collection, or the CPU taken by others) while Redis answered XADD in 8 us: the
reply sat unread, then `wait_for`'s timer, due in the same loop turn, cancelled
a record Redis already held. And with the machine contended, Redis itself
answered in 50-90 ms for moments. So 50 ms is the objective, not the limit: a
hand-off past it is logged as late and the answer still goes out, because Redis
has confirmed the record. The limit is 250 ms of waiting this process spent
awake (a wait that wakes late was paused, and gets more time, up to 500 ms in
all). Only a hand-off Redis has not confirmed by then refuses its call. No answer
is ever handed over without its record; a slow moment costs latency, not a
paid answer.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Awaitable
from dataclasses import dataclass
from typing import Any

from app.core import jsonio
from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.redis import UNAVAILABLE, Purpose, client

logger = get_logger(__name__)

STREAM = "records"
CONSUMER_GROUP = "sequencer"

# Once open, refuse for this long before asking again.
_TRIP_S = 5.0
# A ping that answers at all within this proves Redis is up. At 100 ms, two
# minutes of CPU contention (PING p99 104 ms, Redis itself slow on two shared
# CPUs) opened the breaker and refused every caller for five seconds.
_PING_TIMEOUT_S = 0.25
# Timed-out publishes in a row that open the breaker.
_TIMEOUTS_TO_TRIP = 3
# A wait that wakes this much past its deadline was paused, not kept waiting.
_PAUSED_S = 0.005
# A hand-off Redis has not confirmed after this much awake waiting refuses its call.
_HAND_OFF_LIMIT_S = 0.25
# However long this process pauses, no answer waits longer than this for its record.
_LONGEST_S = 0.5


class _Breaker:
    def __init__(self) -> None:
        self.open_until = 0.0
        self.timeouts = 0
        self.last_timeout = 0.0

    def trip(self) -> None:
        if time.monotonic() >= self.open_until:
            logger.error("recording breaker opened; refusing calls", extra={"seconds": _TRIP_S})
        self.open_until = time.monotonic() + _TRIP_S
        self.timeouts = 0

    def timed_out(self, started: float) -> None:
        """Hand-offs that were waiting at the same time and timed out together
        are one pause of this process, counted once; ones that started after the
        last timeout are each a failure of their own."""
        if started >= self.last_timeout:
            self.timeouts += 1
        self.last_timeout = max(self.last_timeout, time.monotonic())
        if self.timeouts >= _TIMEOUTS_TO_TRIP:
            self.trip()

    def landed(self) -> None:
        self.timeouts = 0

    def reset(self) -> None:
        self.open_until = 0.0
        self.timeouts = 0
        self.last_timeout = 0.0


breaker = _Breaker()


async def bounded[T](work: Awaitable[T], limit_s: float, longest_s: float = _LONGEST_S) -> T:
    """`work`'s result within `limit_s` seconds of waiting that this process
    actually spent awake; raises TimeoutError otherwise, having cancelled it."""
    loop = asyncio.get_running_loop()
    task = asyncio.ensure_future(work)
    started = loop.time()
    deadline = started + limit_s
    while True:
        remaining = deadline - loop.time()
        if remaining > 0:
            await asyncio.wait({task}, timeout=remaining)
        if task.done():
            return task.result()
        now = loop.time()
        if now - deadline > _PAUSED_S and now - started < longest_s:
            deadline = min(now + limit_s, started + longest_s)
            continue
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        raise TimeoutError


async def ready() -> bool:
    """Whether the record stream can take a record right now.

    Asked on every call. Trusting an earlier answer for even a second let a
    call through, unrecorded, in the moment after Redis went away; a local
    PING costs well under a millisecond.
    """
    if time.monotonic() < breaker.open_until:
        return False
    try:
        await bounded(client(Purpose.STREAM).ping(), _PING_TIMEOUT_S)
    except UNAVAILABLE:
        logger.error("record stream unreachable; refusing calls")
        breaker.trip()
        return False
    # Redis is up but the worker is behind: refuse rather than fill Redis, which
    # would refuse every write. No queued record is ever dropped to make room.
    try:
        return not await backlog_gate.over_limit()
    except Exception:
        logger.exception("record backlog could not be counted; refusing calls")
        return False


# How long the gateway trusts a backlog count. Counting is three round trips, so
# not on every call; the cap is far from Redis's limit, so half a second over is safe.
_BACKLOG_TTL_S = 0.5


@dataclass(frozen=True, slots=True)
class Backlog:
    """Records the worker has not yet acknowledged: never delivered, plus
    delivered and still being written. Acknowledged entries are history."""

    waiting: int
    oldest_id: str | None
    oldest_age_s: float | None
    # Everything before this id is acknowledged and safe to trim.
    trim_before: str | None


def _parse(entry_id: str) -> tuple[int, int]:
    ms, _, seq = entry_id.partition("-")
    return int(ms), int(seq or 0)


def _after(entry_id: str) -> str:
    ms, seq = _parse(entry_id)
    return f"{ms}-{seq + 1}"


async def backlog() -> Backlog:
    redis = client(Purpose.STREAM)
    groups: list[dict[str, Any]] = (
        await redis.xinfo_groups(STREAM) if await redis.exists(STREAM) else []
    )
    group = next((g for g in groups if _name(g.get("name")) == CONSUMER_GROUP), None)
    if group is None:
        # No worker has ever read: every entry is waiting, and nothing may go.
        first = await redis.xrange(STREAM, count=1)
        waiting = int(await redis.xlen(STREAM)) if first else 0
        oldest = _name(first[0][0]) if first else None
        return Backlog(waiting, oldest, await _age(redis, oldest), None)
    last = _name(group.get("last-delivered-id")) or "0-0"
    pending = int(group.get("pending") or 0)
    lag = group.get("lag")
    candidates: list[str] = []
    if pending:
        summary: Any = await redis.xpending(STREAM, CONSUMER_GROUP)
        if summary and summary.get("min"):
            candidates.append(_name(summary["min"]))
    undelivered = await redis.xrange(STREAM, min=f"({last}", count=1)
    if undelivered:
        candidates.append(_name(undelivered[0][0]))
    if lag is None:
        # Redis cannot always say (after a deletion); count, bounded by the cap.
        cap = get_settings().record_backlog_limit + 1
        lag = len(await redis.xrange(STREAM, min=f"({last}", count=cap)) if undelivered else 0
    oldest = min(candidates, key=_parse) if candidates else None
    return Backlog(pending + int(lag), oldest, await _age(redis, oldest), oldest or _after(last))


def _name(value: Any) -> str:
    return value.decode() if isinstance(value, bytes) else str(value or "")


async def _age(redis: Any, entry_id: str | None) -> float | None:
    """Against Redis's own clock, which stamped the id: the gateway's may differ."""
    if not entry_id:
        return None
    seconds, microseconds = await redis.time()
    now = int(seconds) + int(microseconds) / 1_000_000
    return max(0.0, now - _parse(entry_id)[0] / 1000)


async def trim() -> int:
    """Drop acknowledged entries only. Run by the worker; returns entries removed."""
    before = (await backlog()).trim_before
    if before is None:
        return 0
    return int(await client(Purpose.STREAM).xtrim(STREAM, minid=before, approximate=False))


class _BacklogGate:
    """The gateway's view of the backlog, refreshed at most every half second:
    full by count, or by the age of the oldest record."""

    def __init__(self) -> None:
        self.checked = 0.0
        self.full = False

    async def over_limit(self) -> bool:
        if time.monotonic() - self.checked < _BACKLOG_TTL_S:
            return self.full
        self.checked = time.monotonic()
        settings = get_settings()
        found = await bounded(backlog(), _PING_TIMEOUT_S)
        age = found.oldest_age_s or 0.0
        full = found.waiting >= settings.record_backlog_limit
        stale = age >= settings.record_backlog_max_age_s
        if (full or stale) and not self.full:
            logger.error(
                "record backlog at its limit; refusing calls",
                extra={"waiting": found.waiting, "oldest_age_s": round(age, 1)},
            )
        self.full = full or stale
        return self.full

    def reset(self) -> None:
        self.checked = 0.0
        self.full = False


backlog_gate = _BacklogGate()


async def emit(record: dict[str, Any]) -> bool:
    """Queue one record. Returns whether it made it. Never raises."""
    objective = get_settings().record_enqueue_timeout_ms / 1000
    started = time.monotonic()
    try:
        await bounded(
            # No MAXLEN: a length cap deletes the oldest entries whether the worker
            # has written them or not. The worker trims what it has acknowledged.
            client(Purpose.STREAM).xadd(STREAM, {"json": jsonio.dumps(record).decode()}),
            _HAND_OFF_LIMIT_S,
        )
        took = time.monotonic() - started
        if took > objective:
            logger.warning(
                "record hand-off over its objective, recorded and served",
                extra={"call_id": record.get("call_id"), "ms": round(took * 1000, 1)},
            )
        breaker.landed()
        return True
    except TimeoutError:
        breaker.timed_out(started)
        logger.error(
            "record dropped, the stream did not accept it in time",
            extra={
                "call_id": record.get("call_id"),
                "timeout_ms": _HAND_OFF_LIMIT_S * 1000,
                "in_a_row": breaker.timeouts,
            },
        )
        return False
    except Exception:
        breaker.trip()
        logger.exception("record dropped", extra={"call_id": record.get("call_id")})
        return False
