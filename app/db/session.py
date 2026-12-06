"""The database engine and the request-scoped session.

One transaction per request, committed at the end or rolled back on any
exception, so no handler can half-write.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from functools import lru_cache
from typing import Any

import asyncpg
from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import get_settings
from app.core.errors import ConfigurationError, DatabaseUnavailable

# Raised while connecting when Postgres is down, restarting or full; a wrong
# password or database name is a misconfiguration and stays an error.
_UNREACHABLE = (
    OSError,
    asyncpg.PostgresConnectionError,
    asyncpg.CannotConnectNowError,
    asyncpg.TooManyConnectionsError,
)


def create(url: str) -> AsyncEngine:
    connect_args: dict[str, Any] = {}
    if "+asyncpg" in url:
        # No prepared-statement cache: a statement prepared on one backend
        # connection is missing on the next behind a transaction-mode pooler.
        connect_args["statement_cache_size"] = 0
        connect_args["prepared_statement_cache_size"] = 0
    settings = get_settings()
    built = create_async_engine(
        url,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        pool_pre_ping=True,
        pool_recycle=280,
        connect_args=connect_args,
    )

    @event.listens_for(built.sync_engine, "do_connect")
    def _connect(dialect: Any, _record: Any, cargs: Any, cparams: Any) -> Any:
        try:
            return dialect.connect(*cargs, **cparams)
        except _UNREACHABLE as exc:
            raise DatabaseUnavailable() from exc

    return built


@lru_cache
def engine() -> AsyncEngine:
    url = get_settings().database_url
    if not url:
        raise ConfigurationError("DATABASE_URL is not set.")
    return create(url)


@lru_cache
def sessionmaker() -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine(), expire_on_commit=False, autoflush=False)


@asynccontextmanager
async def session_scope() -> AsyncIterator[AsyncSession]:
    async with sessionmaker()() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


async def get_session() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency."""
    async with session_scope() as session:
        yield session


async def dispose() -> None:
    await engine().dispose()
