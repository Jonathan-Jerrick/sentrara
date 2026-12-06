"""The simulator container's health check: healthy while it keeps publishing its
status, whatever that status says (paused and refused are states, not crashes)."""

from __future__ import annotations

import asyncio
import sys

from app.db.redis import UNAVAILABLE
from app.simulator import state


async def _alive() -> bool:
    try:
        return await state.read() is not None
    except UNAVAILABLE:
        return False


def main() -> None:
    sys.exit(0 if asyncio.run(_alive()) else 1)


if __name__ == "__main__":
    main()
