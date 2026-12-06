"""Calls on their way to a real provider, for the traffic simulator to stay out of
their way. A sorted set of call ids by start time rather than a counter: a gateway
that dies mid-call leaves an entry that ages out, where a counter would stay up and
pause the simulator for good. Never fails a call: a lost mark only means the
simulator does not notice one real call."""

from __future__ import annotations

import time
import uuid

from app.core.logging import get_logger
from app.db.redis import UNAVAILABLE, Purpose, client
from app.modules.ledger.emit import bounded

logger = get_logger(__name__)

IN_FLIGHT = "gateway:real_calls"
LAST = "gateway:last_real_call"
# Longer than any call is allowed to take, so a stale entry cannot linger.
STALE_S = 180
_LIMIT_S = 0.05


async def begin(call_id: uuid.UUID) -> None:
    now = time.time()
    try:
        redis = client(Purpose.STREAM)
        await bounded(redis.zadd(IN_FLIGHT, {str(call_id): now}), _LIMIT_S)
        await bounded(redis.set(LAST, str(now), ex=3600), _LIMIT_S)
    except UNAVAILABLE:
        logger.warning("could not mark a real call in flight", extra={"call_id": str(call_id)})


async def end(call_id: uuid.UUID) -> None:
    try:
        await bounded(client(Purpose.STREAM).zrem(IN_FLIGHT, str(call_id)), _LIMIT_S)
    except UNAVAILABLE:
        logger.warning("could not clear a real call", extra={"call_id": str(call_id)})


async def in_flight() -> tuple[int, float | None]:
    """Real calls now in flight, and when the last one started (epoch seconds)."""
    redis = client(Purpose.STREAM)
    await redis.zremrangebyscore(IN_FLIGHT, "-inf", time.time() - STALE_S)
    count = int(await redis.zcard(IN_FLIGHT))
    last = await redis.get(LAST)
    return count, float(last) if last else None
