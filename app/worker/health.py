"""The worker's health check.

Exits zero while the drain loop is refreshing its heartbeat. A worker whose loop
has wedged, or that has lost Redis, stops refreshing and the key expires, so the
container reports unhealthy rather than sitting there looking fine while nothing
is being recorded.
"""

from __future__ import annotations

import asyncio
import sys

from app.db.redis import UNAVAILABLE, Purpose, client
from app.worker.sequencer import heartbeat_key


async def _alive() -> bool:
    try:
        return await client(Purpose.STREAM).get(heartbeat_key()) is not None
    except UNAVAILABLE:
        return False


def main() -> None:
    sys.exit(0 if asyncio.run(_alive()) else 1)


if __name__ == "__main__":
    main()
