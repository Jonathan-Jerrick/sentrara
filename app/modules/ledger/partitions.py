"""Monthly partitions of the call records, kept ahead of time.

The baseline created twelve months and a catch-all DEFAULT partition. Rows past
the last month land in DEFAULT, which retention never drops, and a month cannot
be created afterwards while DEFAULT holds rows in its range. So the worker keeps
the current month and at least three after it created, at start-up and daily,
and the built-in alert fires if DEFAULT ever holds a row.
"""

from __future__ import annotations

from datetime import UTC, date, datetime

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.modules.privacy.retention import partitions

logger = get_logger(__name__)

AHEAD = 3


def _months(first: date, count: int) -> list[tuple[date, date]]:
    out = []
    start = first.replace(day=1)
    for _ in range(count):
        end = date(start.year + (start.month == 12), start.month % 12 + 1, 1)
        out.append((start, end))
        start = end
    return out


async def ensure_ahead(
    session: AsyncSession, now: datetime | None = None, ahead: int = AHEAD
) -> dict[str, list[str]]:
    """Create any missing month from this one to AHEAD months on. A month that
    cannot be created (DEFAULT holds rows in it) is reported, not raised."""
    now = now or datetime.now(UTC)
    have = {p.name for p in await partitions(session)}
    created: list[str] = []
    failed: list[str] = []
    for begin, _ in _months(now.date(), ahead + 1):
        name = f"call_records_{begin:%Y_%m}"
        if name in have:
            continue
        try:
            async with session.begin_nested():
                # The worker runs no DDL itself; the owner role's function does.
                await session.execute(text("SELECT ledger.create_month(:d)"), {"d": begin})
            created.append(name)
        except DBAPIError:
            failed.append(name)
            logger.error("could not create a call-record partition", extra={"partition": name})
    if created:
        logger.info("created call-record partitions", extra={"partitions": created})
    return {"created": created, "failed": failed}


async def default_rows(session: AsyncSession) -> int:
    count = (
        await session.execute(text("SELECT count(*) FROM ledger.call_records_default"))
    ).scalar_one()
    if count:
        logger.error("call records in the DEFAULT partition", extra={"rows": int(count)})
    return int(count)
