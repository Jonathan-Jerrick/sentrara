"""Failure in mid-call, against real Postgres and Redis: each dependency is made
to fail at its real boundary (a Redis or Postgres that answers nothing, a
provider that times out) and the call fails closed as the PRD says. A stopped
worker is `test_record_backlog.py`'s and `test_worker_watch.py`'s."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.config import get_settings
from app.db import grants
from app.db import session as db_session
from app.db.models import CallRecord, RecordingRefusal
from app.db.redis import client as redis_client
from app.db.session import session_scope
from app.modules.ledger import emit
from app.providers import client as provider_client
from app.providers import mock
from tests.integration.conftest import as_role, drain, owner, requires_db
from tests.integration.test_refusals_and_savings import live_app, live_key

pytestmark = [requires_db, pytest.mark.asyncio]


def _dead_redis() -> Redis:
    # Port 1: nothing listens, so every command fails at once.
    return Redis(host="127.0.0.1", port=1, socket_connect_timeout=0.2, socket_timeout=0.2)


def _provider(
    monkeypatch: pytest.MonkeyPatch, on_call: Callable[[], None] | None = None
) -> list[str]:
    """The mock provider's answers, counting the calls that reached it."""
    reached: list[str] = []

    async def answer(request: httpx.Request) -> httpx.Response:
        reached.append(request.url.path)
        if on_call is not None:
            on_call()
        return await mock._answer(request)

    monkeypatch.setattr(
        provider_client, "_singleton", httpx.AsyncClient(transport=httpx.MockTransport(answer))
    )
    return reached


async def _ask(http: httpx.AsyncClient, key: str) -> httpx.Response:
    return await http.post(
        "/v1/chat/completions",
        headers={"authorization": f"Bearer {key}", "x-sentrara-user": "cust-f"},
        json={"model": "groq/openai/gpt-oss-20b", "messages": [{"role": "user", "content": "hi"}]},
    )


async def _connected(http: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch) -> tuple[str, str]:
    """An application on a (mocked) real provider: the key check passes."""
    _provider(monkeypatch)
    await owner(http)
    app_id = await live_app(http)
    return app_id, await live_key(http, app_id)


async def _count(model: Any) -> int:
    async with session_scope() as db:
        return int(await db.scalar(select(func.count()).select_from(model)) or 0)


async def test_redis_down_before_the_call_refuses_it_and_the_provider_is_never_called(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, key = await _connected(client, monkeypatch)
    reached = _provider(monkeypatch)
    monkeypatch.setattr(emit, "client", lambda _purpose: _dead_redis())

    refused = await _ask(client, key)
    assert refused.status_code == 503
    assert refused.json()["error"]["code"] == "recording_unavailable"
    assert refused.headers["retry-after"]
    assert refused.headers["x-sentrara-call-id"]
    assert reached == []
    # The one refusal that cannot be a ledger row is counted in Postgres instead.
    assert await _count(RecordingRefusal) == 1
    await drain()
    assert await _count(CallRecord) == 0


async def test_redis_lost_during_the_provider_call_withholds_the_answer(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, key = await _connected(client, monkeypatch)
    healthy = redis_client

    def redis_dies() -> None:
        monkeypatch.setattr(emit, "client", lambda _purpose: _dead_redis())

    reached = _provider(monkeypatch, on_call=redis_dies)
    withheld = await _ask(client, key)
    assert reached == ["/openai/v1/chat/completions"] or len(reached) == 1
    assert withheld.status_code == 503
    assert withheld.json()["error"]["code"] == "recording_unavailable"
    assert "choices" not in withheld.json()

    # Redis back: the next call is served and recorded.
    monkeypatch.setattr(emit, "client", healthy)
    emit.breaker.reset()
    _provider(monkeypatch)
    served = await _ask(client, key)
    assert served.status_code == 200, served.text
    await drain()
    assert await _count(CallRecord) == 1


async def test_postgres_down_is_a_503_on_both_surfaces_and_the_provider_is_never_called(
    app: Any, client: httpx.AsyncClient, clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, key = await _connected(client, monkeypatch)
    reached = _provider(monkeypatch)
    dead = db_session.create("postgresql+asyncpg://nobody:nothing@127.0.0.1:1/none")
    maker = async_sessionmaker(dead, expire_on_commit=False, autoflush=False)
    monkeypatch.setattr(db_session, "engine", lambda: dead)
    monkeypatch.setattr(db_session, "sessionmaker", lambda: maker)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=as_role(app, grants.GATEWAY), raise_app_exceptions=False),
        base_url="http://sentrara",
    ) as caller:
        refused = await _ask(caller, key)
        console = await client.get("/api/v1/auth/me")
        ready = await caller.get("/ready")
        public = await caller.get("/status")
    assert refused.status_code == 503
    assert refused.headers["retry-after"] == "5"
    assert refused.json()["error"]["code"] == "database_unavailable"
    assert reached == []
    assert console.status_code == 503
    assert console.headers["retry-after"] == "5"
    assert console.json()["error"]["code"] == "DATABASE_UNAVAILABLE"
    assert ready.status_code == 503
    # The public word stays its own answer, not the API's error.
    assert public.status_code == 503
    assert public.json() == {"status": "unavailable"}
    await dead.dispose()


async def test_a_provider_that_times_out_is_a_504_with_its_call_recorded(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, key = await _connected(client, monkeypatch)

    async def times_out(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("the provider did not answer", request=request)

    monkeypatch.setattr(
        provider_client, "_singleton", httpx.AsyncClient(transport=httpx.MockTransport(times_out))
    )
    failed = await _ask(client, key)
    assert failed.status_code == 504
    assert failed.json()["error"]["code"] == "upstream_timeout"
    call_id = failed.headers["x-sentrara-call-id"]
    await drain()
    async with session_scope() as db:
        record = (
            await db.execute(select(CallRecord).where(CallRecord.call_id == call_id))
        ).scalar_one()
    assert record.status == "error"
    assert (record.tokens_in, record.tokens_out) == (0, 0)


async def test_no_free_database_connection_is_a_503(
    client: httpx.AsyncClient, clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    await owner(client)
    url = get_settings().database_url
    tight = create_async_engine(url, pool_size=1, max_overflow=0, pool_timeout=0.2)
    monkeypatch.setattr(db_session, "engine", lambda: tight)
    monkeypatch.setattr(
        db_session, "sessionmaker", lambda: async_sessionmaker(tight, expire_on_commit=False)
    )
    async with tight.connect():
        busy = await client.get("/api/v1/auth/me")
    assert busy.status_code == 503
    assert busy.headers["retry-after"] == "5"
    assert busy.json()["error"]["code"] == "DATABASE_UNAVAILABLE"
    await tight.dispose()


async def test_a_connection_lost_mid_statement_is_a_503(
    app: Any, client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)

    async def lost() -> Any:
        raise DBAPIError("SELECT 1", None, ConnectionResetError(), connection_invalidated=True)
        yield  # pragma: no cover - a generator, as the real dependency is

    app.dependency_overrides[db_session.get_session] = lost
    try:
        gone = await client.get("/api/v1/auth/me")
    finally:
        app.dependency_overrides.pop(db_session.get_session)
    assert gone.status_code == 503
    assert gone.json()["error"]["code"] == "DATABASE_UNAVAILABLE"
