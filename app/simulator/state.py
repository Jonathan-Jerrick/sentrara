"""What the simulator is doing, and whether an Admin paused it. Shared through
Redis by the simulator and the API; no message text, ever."""

from __future__ import annotations

from typing import Any

from app.core import jsonio
from app.db.redis import Purpose, client

STATUS = "simulator:status"
PAUSE = "simulator:pause"
# The status expires unless refreshed, so a stopped simulator reads as off.
STATUS_TTL_S = 90
# Conversations and calls per India day, so a restart does not reset the cap.
_DAY_TTL_S = 3 * 86_400


def _day(day: str) -> str:
    return f"simulator:day:{day}"


async def today(day: str) -> tuple[int, int]:
    """Conversations and calls counted so far on this India day."""
    async with client(Purpose.STREAM).pipeline(transaction=False) as redis:
        redis.hmget(_day(day), ["conversations", "calls"])
        ((conversations, calls),) = await redis.execute()
    return int(conversations or 0), int(calls or 0)


async def count(day: str, field: str) -> int:
    """Add one conversation or call to the day; returns the day's new total."""
    async with client(Purpose.STREAM).pipeline(transaction=True) as redis:
        redis.hincrby(_day(day), field, 1)
        redis.expire(_day(day), _DAY_TTL_S)
        total, _ = await redis.execute()
    return int(total)


async def publish(status: dict[str, Any]) -> None:
    await client(Purpose.STREAM).set(STATUS, jsonio.dumps(status), ex=STATUS_TTL_S)


async def read() -> dict[str, Any] | None:
    raw = await client(Purpose.STREAM).get(STATUS)
    return dict(jsonio.loads(raw)) if raw else None


async def pause(by: str, at: str) -> None:
    # No expiry: a pause holds across restarts until someone resumes it.
    await client(Purpose.STREAM).set(PAUSE, jsonio.dumps({"by": by, "at": at}))


async def resume() -> None:
    await client(Purpose.STREAM).delete(PAUSE)


async def paused() -> dict[str, Any] | None:
    raw = await client(Purpose.STREAM).get(PAUSE)
    return dict(jsonio.loads(raw)) if raw else None
