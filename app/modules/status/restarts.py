"""Whether a gateway process ended without shutting down: killed at its memory
limit, or crashed. Each process beats into a Redis sorted set while it runs,
scored by its last beat, and removes itself when it stops cleanly; an entry
whose beats stopped is a process that died, counted as an unexpected restart.
The watchdog reads it, and Help and status shows it."""

from __future__ import annotations

import os
import time
import uuid

from app.db.redis import Purpose, client

PROCESSES = "gateway:processes"
RESTARTS = "gateway:restarts"
# Three missed beats at the watchdog's 15 s: a process this quiet is gone.
STALE_S = 45.0
# How far back a restart counts for the alert, and how long one is kept.
RECENT_S = 15 * 60
KEPT_S = 24 * 3600

# This process, for its whole life.
TOKEN = f"{os.getpid()}-{uuid.uuid4().hex[:12]}"
STARTED = time.time()


async def beat() -> None:
    await client(Purpose.RATELIMIT).zadd(PROCESSES, {TOKEN: time.time()})


async def leave() -> None:
    """A clean shutdown: this process is not a restart."""
    await client(Purpose.RATELIMIT).zrem(PROCESSES, TOKEN)


async def sweep() -> int:
    """Move processes that stopped beating to the restart log. Returns how many."""
    redis = client(Purpose.RATELIMIT)
    now = time.time()
    found = 0
    for token, at in await redis.zrangebyscore(PROCESSES, "-inf", now - STALE_S, withscores=True):
        # Whoever removes it logs it, so two watchers never count one twice.
        if await redis.zrem(PROCESSES, token):
            await redis.zadd(RESTARTS, {token: float(at)})
            found += 1
    await redis.zremrangebyscore(RESTARTS, "-inf", now - KEPT_S)
    return found


async def recent(within_s: float = RECENT_S) -> int:
    return int(await client(Purpose.RATELIMIT).zcount(RESTARTS, time.time() - within_s, "+inf"))


async def last() -> float | None:
    """When the most recent unexpected restart happened (its last beat), if any today."""
    newest = await client(Purpose.RATELIMIT).zrange(RESTARTS, -1, -1, withscores=True)
    return float(newest[0][1]) if newest else None
