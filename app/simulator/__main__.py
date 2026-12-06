"""`python -m app.simulator`: run the traffic simulator until stopped."""

from __future__ import annotations

import asyncio

from app.core.config import get_settings
from app.core.logging import configure, get_logger
from app.simulator import config
from app.simulator.runner import Simulator

logger = get_logger(__name__)


async def main() -> None:
    configure(get_settings().log_level)
    simulator = Simulator(config.get())
    logger.info("simulator starting")
    await simulator.run()


if __name__ == "__main__":
    asyncio.run(main())
