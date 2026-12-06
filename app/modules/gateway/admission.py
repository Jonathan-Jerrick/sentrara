"""What a chat request may cost before anything else looks at it: its body is
capped and read no further than the cap, and each key has only a few large
requests in flight at once. Three concurrent 1.2 MB requests from one key once
took the gateway down for every company."""

from __future__ import annotations

import time
import uuid

from fastapi import Request

from app.core.errors import PayloadTooLarge, RateLimited
from app.core.logging import get_logger
from app.db.redis import UNAVAILABLE, Purpose, client, run_script

logger = get_logger(__name__)


async def read_body(request: Request, limit: int) -> bytes:
    """The body, refused (413) once it passes `limit`: by its declared length
    before a byte is read, else as soon as the bytes read pass it."""
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > limit:
        raise PayloadTooLarge(f"Request body exceeds {limit} bytes.")
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise PayloadTooLarge(f"Request body exceeds {limit} bytes.")
        chunks.append(chunk)
    return b"".join(chunks)


# A sorted set per key of the large calls in flight, scored by when each must
# have finished: a gateway that dies mid-call leaves an entry that ages out,
# where a counter would stay up and refuse that key for good.
_TAKE = """
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
if redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[2]) then
  local oldest = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')
  return {0, oldest[2] or ARGV[1]}
end
redis.call('ZADD', KEYS[1], ARGV[3], ARGV[4])
redis.call('EXPIRE', KEYS[1], ARGV[5])
return {1, ARGV[3]}
"""
# Longer than any call may take (the upstream timeout is 120 s).
STALE_S = 300
# Retry-after for a refused large request: they usually finish within seconds.
_RETRY_AFTER_S = 5


def _key(key_id: uuid.UUID) -> str:
    return f"large:{key_id}"


async def take_large(key_id: uuid.UUID, call_id: uuid.UUID, limit: int) -> None:
    """Hold one of the key's large-request slots for this call, or refuse (429).
    Redis unavailable lets it through: the record stream check refuses then."""
    now = time.time()
    try:
        granted, _ = await run_script(
            Purpose.RATELIMIT,
            _TAKE,
            [_key(key_id)],
            [now, limit, now + STALE_S, call_id, STALE_S],
        )
    except UNAVAILABLE:
        logger.warning("large-request limiter unavailable, request allowed through")
        return
    if not int(granted):
        raise RateLimited(
            f"This key already has {limit} large requests in flight. Try again shortly.",
            retry_after_s=_RETRY_AFTER_S,
        )


async def give_back_large(key_id: uuid.UUID, call_id: uuid.UUID) -> None:
    try:
        await client(Purpose.RATELIMIT).zrem(_key(key_id), str(call_id))
    except UNAVAILABLE:
        logger.warning("could not free a large-request slot; it ages out on its own")
