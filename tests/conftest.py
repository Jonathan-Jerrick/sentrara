"""Fixtures.

No Postgres here. Everything below either exercises pure logic or exercises the
gateway against a mocked provider, so the suite runs from a clean clone with
nothing started. The pieces that genuinely need a database, the chain append and
the partitioned writes, are verified against a live instance instead, since a
mock of Postgres would only prove the mock works.
"""

from __future__ import annotations

import gc
import logging
import os
import subprocess
import time
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from datetime import datetime
from typing import Any

os.environ.setdefault("ENV", "development")
# Read before `.env`, which on a developer's machine may hold a real provider key:
# no test reaches a real provider, the seed's included.
os.environ["DEV_PROVIDER_KEY_GROQ"] = ""

import httpx
import pytest
import pytest_asyncio
import time_machine

from app.db.models import Application, Organization, Policy
from app.db.redis import dispose as redis_dispose
from app.db.session import dispose as session_dispose
from app.db.session import get_session
from app.main import create_app
from app.modules.gateway.deps import Caller, get_caller
from app.providers import client as provider_client

# What a test installs as `mock_upstream["handler"]`.
type Handler = Callable[[httpx.Request], httpx.Response]


class FakeResult:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def scalar_one_or_none(self) -> Any:
        return self._rows[0] if self._rows else None

    def scalars(self) -> FakeResult:
        return self

    def all(self) -> list[Any]:
        return self._rows

    def first(self) -> Any:
        return self._rows[0] if self._rows else None


class FakeSession:
    """Answers only the reads the gateway performs on the request path."""

    def __init__(
        self, policies: list[Policy] | None = None, connections: list[Any] | None = None
    ) -> None:
        # `policies or []` would substitute a fresh list for an empty one and
        # break the alias tests rely on to add a policy after the app is built.
        self.policies: list[Policy] = [] if policies is None else policies
        self.connections: list[Any] = [] if connections is None else connections

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> FakeResult:
        """Dispatches on the entity only — the WHERE clause is not evaluated.

        So this fake cannot show that a query filters correctly by tenant or
        by provider. Anything asserting on a filter has to run against a real
        database, where the filter is what the test is actually exercising.
        """
        entity = statement.column_descriptions[0]["entity"]
        if entity is Policy:
            return FakeResult(list(self.policies))
        return FakeResult(list(self.connections))

    async def commit(self) -> None:
        """The gateway hands its connection back before slow work; nothing to do here."""

    async def flush(self) -> None:
        return None

    async def refresh(self, obj: Any) -> None:
        return None


@pytest_asyncio.fixture(autouse=True)
async def _release_pools() -> AsyncIterator[None]:
    """Close any database or Redis connection a test opened on its own event
    loop. Left open, the next test's loop is the one that garbage-collects it,
    and asyncpg's cancel coroutine is created on a loop that is already gone."""
    yield
    await session_dispose()
    await redis_dispose()


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--clock",
        metavar="ISO-TIME",
        help="Start every test's clock at this moment (it keeps ticking), "
        "e.g. 2026-12-31T23:59:30+05:30.",
    )
    parser.addoption(
        "--clock-container",
        metavar="NAME",
        help="A Postgres container under libfaketime that follows --clock (infra/clock/run.sh).",
    )


@pytest.fixture(autouse=True)
def _root_logging() -> Iterator[None]:
    """An app's startup configures the root logger for the process; each test
    gets back the root it started with, so none depends on which ran before."""
    root = logging.getLogger()
    access = logging.getLogger("uvicorn.access")
    saved = (list(root.handlers), root.level, access.disabled)
    yield
    root.handlers, root.level, access.disabled = saved


@pytest.fixture(autouse=True)
def _clock(request: pytest.FixtureRequest) -> Iterator[None]:
    """Python's clock, and Postgres's too when it runs under libfaketime: the app
    stamps rows with the database's clock and reads them back with its own."""
    start = request.config.getoption("--clock")
    if not start:
        yield
        return
    # Whole seconds, the same for both clocks, so they agree to the tick.
    offset = round(datetime.fromisoformat(start).timestamp() - time.time())
    if container := request.config.getoption("--clock-container"):
        # Written inside the container (a file shared from the Mac can reach it
        # late) and replaced whole, since Postgres reads it on every clock call.
        subprocess.run(
            ["docker", "exec", container, "sh", "-c",
             f"echo {offset:+d} > /tmp/faketime.next && mv /tmp/faketime.next /tmp/faketime"],
            check=True,
        )  # fmt: skip
    with time_machine.travel(time.time() + offset, tick=True):
        # time-machine starts ticking at the first read, not at the travel.
        time.time()
        yield


@pytest.fixture(scope="session", autouse=True)
def _detector_runs_finish() -> Iterator[None]:
    """ONNX Runtime aborts the interpreter if one of its sessions is still running
    on a pool thread at exit, or is torn down after its threads: every pool that
    runs a model finishes, then the sessions go while the interpreter is whole."""
    yield
    from app.ml import runtime
    from app.modules.detect import pipeline
    from app.modules.grounding import check
    from app.modules.privacy import sampler

    for executor in (pipeline._executor, check._executor, sampler._executor):
        executor.shutdown(wait=True)
    runtime.reset()
    gc.collect()


@pytest.fixture
def organization() -> Organization:
    return Organization(id=uuid.uuid4(), name="Acme Lending", slug="acme-lending")


@pytest.fixture
def application(organization: Organization) -> Application:
    return Application(
        id=uuid.uuid4(),
        organization_id=organization.id,
        name="Support Bot",
        slug="support-bot",
        monthly_budget_usd=0,
        allowed_models=[],
        customer_rpm_limit=0,
        stream_window_chars=200,
        default_monthly_allowance_tokens=0,
        history_token_budget=4_000,
        max_answer_tokens=600,
        cache_enabled=False,
        trim_history=True,
        dedupe_documents=True,
        cap_answer_length=True,
        default_reasoning_effort=True,
    )


@pytest.fixture
def policies() -> list[Policy]:
    """Mutated by tests that need a policy in play."""
    return []


@pytest.fixture
def records() -> list[dict[str, Any]]:
    """Everything the gateway handed to the recorder during a test."""
    return []


@pytest.fixture
def app(
    organization: Organization,
    application: Application,
    policies: list[Policy],
    records: list[dict[str, Any]],
    monkeypatch: Any,
) -> Iterator[Any]:
    async def capture(record: dict[str, Any]) -> bool:
        records.append(record)
        return True

    # Patched on `pipeline`, which is where the governed loop lives and where
    # both surfaces reach these. Patching the HTTP adapter instead would leave
    # the chat surface writing to a real Redis during tests.
    monkeypatch.setattr("app.modules.gateway.pipeline.emit", capture)
    # No Redis here, so the record stream is declared ready; the refusal when it
    # is not has tests of its own.
    monkeypatch.setattr("app.modules.ledger.emit.ready", _ready)
    # The pipeline decrypts a stored provider key. Nothing here is testing
    # AES-GCM, so the unseal is replaced with the value it would have produced.
    monkeypatch.setattr(
        "app.modules.gateway.pipeline.unseal", lambda sealed, key: "gsk_test_key_not_real"
    )

    built = create_app()
    session = FakeSession(policies, connections=[_connection(application)])

    async def fake_session() -> AsyncIterator[FakeSession]:
        yield session

    def fake_caller() -> Caller:
        return Caller(organization=organization, application=application, key_id=uuid.uuid4())

    built.dependency_overrides[get_session] = fake_session
    built.dependency_overrides[get_caller] = fake_caller
    yield built
    built.dependency_overrides.clear()


async def _ready() -> bool:
    return True


def _connection(application: Application) -> Any:
    from app.db.models import ProviderConnection

    return ProviderConnection(
        id=uuid.uuid4(),
        organization_id=application.organization_id,
        application_id=application.id,
        provider="groq",
        ciphertext="x",
        nonce="y",
        key_hint="gsk…real",
    )


@pytest.fixture
def client(app: Any) -> httpx.AsyncClient:
    # The lifespan is deliberately not run. Nothing under test needs it.
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway")


@pytest.fixture
def mock_upstream(monkeypatch: Any) -> Iterator[dict[str, Any]]:
    """Replace the provider with a handler a test can program.

    Patched at the pooled-client level rather than at `upstream.stream`, so the
    real SSE re-framing, error translation and capture logic all still run.
    """
    state: dict[str, Any] = {"handler": None, "requests": []}

    async def dispatch(request: httpx.Request) -> httpx.Response:
        state["requests"].append(request)
        handler: Handler | None = state["handler"]
        assert handler is not None, "set mock_upstream['handler'] first"
        return handler(request)

    monkeypatch.setattr(
        provider_client,
        "_singleton",
        httpx.AsyncClient(transport=httpx.MockTransport(dispatch)),
    )
    yield state
    monkeypatch.setattr(provider_client, "_singleton", None)


def sse(*events: str) -> httpx.Response:
    async def body() -> AsyncIterator[bytes]:
        for event in events:
            yield f"data: {event}\n\n".encode()
        yield b"data: [DONE]\n\n"

    return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body())
