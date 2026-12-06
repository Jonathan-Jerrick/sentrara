"""Redis, split by what the data is for.

One instance, five logical databases. The split is for namespace isolation, not
eviction: `maxmemory-policy` is a property of the whole instance, so choosing
different eviction per database is not something Redis offers. What the split
does buy is that clearing the cache cannot touch the record stream, and that a
key collision between two unrelated features is impossible.

The instance runs `noeviction` on purpose. An evicted entry on the record stream
is a call that happened and went unrecorded, which is the single thing this
product must not do. Everything that is genuinely disposable, rate-limit windows
and idempotency entries, carries its own TTL and expires rather than relying on
eviction to reclaim it.

Every caller treats Redis as optional except the stream. A rate limiter or an
idempotency store that is unreachable degrades instead of taking authentication
with it, so a cache outage never becomes a full outage.
"""

from __future__ import annotations

from collections.abc import Awaitable
from enum import IntEnum
from typing import Any, cast

from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)

# What Redis being unavailable looks like to a caller: its own errors, a dropped
# socket or a deadline of ours. Anything else is a bug, and is not swallowed.
UNAVAILABLE = (RedisError, OSError, TimeoutError)


class Purpose(IntEnum):
    """Which logical database a caller wants, named by why rather than by number."""

    CACHE = 0
    RATELIMIT = 1
    STREAM = 2
    IDEMPOTENCY = 3
    # Scores of text already checked, keyed by an HMAC of the text.
    SEGMENTS = 4


_clients: dict[Purpose, Redis] = {}


def client(purpose: Purpose) -> Redis:
    """One pooled client per purpose, reused for the life of the process."""
    existing = _clients.get(purpose)
    if existing is not None:
        return existing

    settings = get_settings()
    database = {
        Purpose.CACHE: settings.redis_db_cache,
        Purpose.RATELIMIT: settings.redis_db_ratelimit,
        Purpose.STREAM: settings.redis_db_stream,
        Purpose.IDEMPOTENCY: settings.redis_db_idempotency,
        Purpose.SEGMENTS: settings.redis_db_segments,
    }[purpose]

    # Annotated because `from_url` is untyped upstream, so without this the
    # whole client is Any and every call through it stops being checked.
    created: Redis = Redis.from_url(
        settings.redis_url,
        db=database,
        decode_responses=True,
        socket_connect_timeout=2,
        socket_timeout=5,
        health_check_interval=30,
    )
    _clients[purpose] = created
    return created


async def run_script(purpose: Purpose, script: str, keys: list[str], args: list[Any]) -> Any:
    """A Lua script, atomically. Typed here once: redis-py types `eval` as
    returning either the result or an awaitable of it."""
    pending = client(purpose).eval(script, len(keys), *keys, *(str(a) for a in args))
    return await cast(Awaitable[Any], pending)


async def healthy(purpose: Purpose) -> bool:
    try:
        return bool(await client(purpose).ping())
    except UNAVAILABLE:
        return False


async def dispose() -> None:
    # Detached first: a task still finishing can open a client while these close.
    closing = list(_clients.values())
    _clients.clear()
    for connection in closing:
        await connection.aclose()
