"""Fixtures for the tests that need a real database.

These run against real Postgres and Redis and are skipped when there is none:

    DATABASE_URL=postgresql+asyncpg://sentrara:sentrara@127.0.0.1:5432/sentrara \\
    REDIS_URL=redis://127.0.0.1:6379 python -m pytest tests/integration

They empty the database they run against, so running them against the local
dev stack removes anything seeded there.

The provider is still mocked: a test that depends on someone else's uptime and
a live credential fails for reasons unrelated to this code.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import time
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from contextvars import ContextVar
from typing import Any

os.environ.setdefault("ENV", "development")

import httpx
import orjson
import pyotp
import pytest
import pytest_asyncio
import time_machine
from sqlalchemy import event, pool, select, text, update
from sqlalchemy.ext.asyncio import create_async_engine

from app.core import csrf
from app.core.config import get_settings
from app.core.crypto import Sealed, seal, unseal
from app.core.passwords import hash_password
from app.db import grants
from app.db import session as session_module
from app.db.models import Member, Policy, Role
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.db.redis import dispose as redis_dispose
from app.db.session import dispose, session_scope
from app.main import create_app
from app.modules.customers.service import record_usage, release
from app.modules.detect import pipeline
from app.modules.detect.runs import record_runs
from app.modules.gateway import real_calls, relay
from app.modules.grounding import check as grounding
from app.modules.grounding.service import is_grounding, record_grounding
from app.modules.identity.permissions import needs_totp
from app.modules.ledger import emit
from app.modules.ledger.emit import STREAM
from app.modules.ledger.writer import append_batch
from app.modules.privacy import sampler
from app.modules.privacy.service import record_samples
from app.modules.review import held
from app.modules.review.service import record_flags
from app.modules.savings.service import record_savings
from app.modules.webhooks import service as webhooks
from app.providers import client as provider_client
from app.providers import mock

# Random per run, so no test credential sits in the repository.
PASSWORD = secrets.token_urlsafe(18)


def _database_url() -> str | None:
    return os.environ.get("DATABASE_URL")


requires_db = pytest.mark.skipif(
    not _database_url(),
    reason="needs a real Postgres; run inside compose with DATABASE_URL set",
)


# The suite connects as the superuser, so it can empty tables and set up rows
# directly. What the code under test does runs as the role that runs it in
# production: requests as the gateway's, `drain` as the worker's. A grant the
# map in app/db/grants.py forgot fails the test that needed it.
ROLE: ContextVar[str | None] = ContextVar("database_role", default=None)
_switching: list[bool] = []


def _switch_roles() -> None:
    if _switching:
        return
    _switching.append(True)

    @event.listens_for(session_module.engine().sync_engine, "checkout")
    def checkout(dbapi_connection: Any, record: Any, proxy: Any) -> None:
        role = ROLE.get()
        cursor = dbapi_connection.cursor()
        cursor.execute(f"SET ROLE {role}" if role else "RESET ROLE")
        cursor.close()


async def _prepare_roles(url: str) -> None:
    engine = create_async_engine(url, poolclass=pool.NullPool)
    async with engine.begin() as connection:
        await connection.run_sync(grants.ensure_roles)
        await connection.run_sync(grants.apply)
    await engine.dispose()


@pytest.fixture
def fresh_minute() -> Iterator[None]:
    """The limiters count per calendar minute, so a burst that straddles one
    never trips them. The test's clock starts at the top of the next minute."""
    with time_machine.travel((time.time() // 60 + 1) * 60, tick=True):
        yield


@pytest.fixture(scope="session", autouse=True)
def database_roles() -> None:
    url = _database_url()
    if url:
        asyncio.run(_prepare_roles(get_settings().database_url))
        _switch_roles()


def as_role(app: Any, role: str) -> Any:
    async def wrapped(scope: Any, receive: Any, send: Any) -> None:
        token = ROLE.set(role)
        try:
            await app(scope, receive, send)
        finally:
            ROLE.reset(token)

    return wrapped


async def _empty() -> None:
    async with session_scope() as db:
        # The organisation cascades to everything with a foreign key to it.
        # The ledger and telemetry deliberately have none, so they are named.
        await db.execute(text("TRUNCATE identity.organizations CASCADE"))
        await db.execute(text("TRUNCATE ledger.call_records"))
        await db.execute(text("TRUNCATE privacy.training_runs CASCADE"))
        await db.execute(text("TRUNCATE privacy.training_exports CASCADE"))
        await db.execute(
            text(
                "TRUNCATE telemetry.detector_runs, "
                "telemetry.savings_events, telemetry.grounding_checks"
            )
        )
    # The sign-in limiter counts per address and every test comes from the
    # same one, so without this the suite has an order dependence in it.
    await redis_client(Purpose.RATELIMIT).flushdb()
    await redis_client(Purpose.IDEMPOTENCY).flushdb()
    # The cache database is shared with nothing, but only answers are removed.
    cache = redis_client(Purpose.CACHE)
    async for key in cache.scan_iter(match="answer:*"):
        await cache.delete(key)
    # The record stream, and the real-provider calls the simulator stays quiet after.
    await redis_client(Purpose.STREAM).delete(STREAM, real_calls.IN_FLIGHT, real_calls.LAST)
    emit.breaker.reset()
    emit.backlog_gate.reset()


async def _detectors_idle() -> None:
    """A run the call stopped waiting for keeps its pool thread until it ends;
    the pool is shared, so the next test would start with those threads busy."""
    gate = pipeline._gate(asyncio.get_running_loop())
    for _ in range(600):  # at most 30 s
        if gate.free >= pipeline.WORKERS:
            return
        await asyncio.sleep(0.05)


@pytest_asyncio.fixture
async def clean_db() -> AsyncIterator[None]:
    await _empty()
    yield
    await _detectors_idle()
    await _empty()
    # Both pools hold connections bound to the loop that opened them, and
    # pytest-asyncio gives each test its own loop.
    await dispose()
    await redis_dispose()


def _mock(handler: Callable[[httpx.Request], httpx.Response], monkeypatch: Any) -> None:
    monkeypatch.setattr(
        provider_client, "_singleton", httpx.AsyncClient(transport=httpx.MockTransport(handler))
    )


@pytest.fixture
def provider_accepts(monkeypatch: Any) -> None:
    """A provider that accepts every key and answers every call."""

    def ok(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "openai/gpt-oss-20b"}]})
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-1",
                "object": "chat.completion",
                "model": "openai/gpt-oss-20b",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "hello"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 5, "completion_tokens": 1},
            },
        )

    _mock(ok, monkeypatch)


@pytest.fixture
def mock_provider(monkeypatch: Any) -> None:
    """Live keys reach the mock provider instead of Groq."""
    monkeypatch.setattr(provider_client, "_singleton", mock.client())


@pytest.fixture
def provider_rejects(monkeypatch: Any) -> None:
    _mock(
        lambda request: httpx.Response(401, json={"error": {"message": "Invalid API Key"}}),
        monkeypatch,
    )


@pytest.fixture
def provider_unreachable(monkeypatch: Any) -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route to host")

    _mock(fail, monkeypatch)


def browser(app: Any, ip: str = "127.0.0.1") -> httpx.AsyncClient:
    """A client that behaves like the console: it echoes the CSRF cookie back
    in the header on every write, exactly as `lib/api.ts` does. `ip` is the
    address the app sees it calling from."""
    holder: dict[str, httpx.AsyncClient] = {}

    async def add_token(request: httpx.Request) -> None:
        token = holder["client"].cookies.get(csrf.COOKIE)
        if token and request.method not in ("GET", "HEAD", "OPTIONS"):
            request.headers[csrf.HEADER] = token

    http = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=as_role(app, grants.GATEWAY), client=(ip, 50000)),
        base_url="http://sentrara",
        event_hooks={"request": [add_token]},
    )
    holder["client"] = http
    return http


@pytest.fixture
def app() -> Any:
    return create_app()


@pytest_asyncio.fixture
async def client(app: Any) -> AsyncIterator[httpx.AsyncClient]:
    async with browser(app) as http:
        await http.get("/api/v1/auth/me")
        yield http


@pytest.fixture
def new_browser(app: Any) -> Callable[..., httpx.AsyncClient]:
    """Another person's browser, with its own cookies, optionally elsewhere."""
    return lambda ip="127.0.0.1": browser(app, ip)


# ---------------------------------------------------------------------------
# people
# ---------------------------------------------------------------------------


def code(secret: str) -> str:
    return pyotp.TOTP(secret).now()


async def signup(
    http: httpx.AsyncClient, *, organization: str = "Acme Lending", username: str = "owner-a"
) -> httpx.Response:
    await http.get("/api/v1/auth/me")
    return await http.post(
        "/api/v1/auth/signup",
        json={"organization_name": organization, "username": username, "password": PASSWORD},
    )


async def enrol(http: httpx.AsyncClient) -> str:
    setup = await http.post("/api/v1/auth/totp/setup")
    assert setup.status_code == 200, setup.text
    secret: str = setup.json()["secret"]
    verified = await http.post("/api/v1/auth/totp/verify", json={"code": code(secret)})
    assert verified.status_code == 200, verified.text
    return secret


async def owner(
    http: httpx.AsyncClient, *, organization: str = "Acme Lending", username: str = "owner-a"
) -> dict[str, Any]:
    """A signed-up, enrolled Owner. Returns `/me` plus the TOTP secret."""
    created = await signup(http, organization=organization, username=username)
    assert created.status_code == 201, created.text
    secret = await enrol(http)
    me: dict[str, Any] = (await http.get("/api/v1/auth/me")).json()
    me["secret"] = secret
    return me


async def add_member(organization_id: str, role: Role, username: str) -> str | None:
    """Insert a member directly, enrolled if the role requires it. Returns the secret."""
    secret = pyotp.random_base32() if needs_totp(role.value) else None
    sealed = seal(secret, get_settings().credential_key) if secret else None
    async with session_scope() as db:
        db.add(
            Member(
                organization_id=uuid.UUID(organization_id),
                username=username,
                password_hash=hash_password(PASSWORD),
                role=role.value,
                totp_enabled=secret is not None,
                totp_secret_ciphertext=sealed.ciphertext if sealed else None,
                totp_secret_nonce=sealed.nonce if sealed else None,
            )
        )
    return secret


async def assign(http: httpx.AsyncClient, username: str, *application_ids: str) -> None:
    """Assign a member to applications, as the signed-in Owner or Admin."""
    members = (await http.get("/api/v1/members")).json()
    member_id = next(m["id"] for m in members if m["username"] == username)
    response = await http.put(
        f"/api/v1/members/{member_id}/applications",
        json={"application_ids": list(application_ids)},
    )
    assert response.status_code == 200, response.text


async def stored_secret(username: str) -> str | None:
    """The two-factor secret a member enrolled with, for signing them in."""
    async with session_scope() as db:
        member = (await db.execute(select(Member).where(Member.username == username))).scalar_one()
    if not member.totp_secret_ciphertext or not member.totp_secret_nonce:
        return None
    sealed = Sealed(member.totp_secret_ciphertext, member.totp_secret_nonce)
    return unseal(sealed, get_settings().credential_key)


async def sign_in(
    http: httpx.AsyncClient, username: str, secret: str | None, totp_code: str | None = None
) -> httpx.Response:
    """Sign in, forgetting the last code used so a second sign-in inside one
    30-second step is not refused as a replay."""
    async with session_scope() as db:
        await db.execute(
            update(Member).where(Member.username == username).values(totp_last_step=None)
        )
    await http.get("/api/v1/auth/me")
    body: dict[str, Any] = {"username": username, "password": PASSWORD}
    if secret:
        body["code"] = totp_code or code(secret)
    return await http.post("/api/v1/auth/login", json=body)


async def application(http: httpx.AsyncClient, name: str = "Support Bot") -> str:
    created = await http.post("/api/v1/applications", json={"name": name})
    assert created.status_code == 201, created.text
    return str(created.json()["id"])


async def connect(http: httpx.AsyncClient, application_id: str) -> None:
    connected = await http.put(
        f"/api/v1/applications/{application_id}/provider",
        json={"provider": "groq", "api_key": key()},
    )
    assert connected.status_code == 200, connected.text


async def mint(http: httpx.AsyncClient, application_id: str, **body: Any) -> dict[str, Any]:
    minted = await http.post(f"/api/v1/applications/{application_id}/keys", json=body)
    assert minted.status_code == 201, minted.text
    result: dict[str, Any] = minted.json()
    return result


def key(tag: str = "") -> str:
    """A provider-key-shaped string, unique per call."""
    return f"gsk_{tag}{uuid.uuid4().hex}{uuid.uuid4().hex[:8]}"


async def drain() -> list[dict[str, Any]]:
    """Do what the worker does with everything queued, and return the records.

    Waits for streamed calls first: a stream is recorded after its last byte
    has gone, so straight after the response the record may not exist yet.
    """
    await relay.drain()
    await grounding.drain()
    await sampler.drain()
    token = ROLE.set(grants.WORKER)
    try:
        return await _drain()
    finally:
        ROLE.reset(token)


async def _drain() -> list[dict[str, Any]]:
    stream = redis_client(Purpose.STREAM)
    entries = await stream.xrange(STREAM)
    records = [orjson.loads(fields["json"]) for _, fields in entries]
    by_org: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        by_org.setdefault(record["organization_id"], []).append(record)
    for organization_id, batch in by_org.items():
        calls = [r for r in batch if not is_grounding(r) and not sampler.is_sample(r)]
        async with session_scope() as db:
            accepted = await append_batch(db, uuid.UUID(organization_id), calls)
            await record_runs(db, calls, accepted=accepted)
            await record_usage(db, calls, accepted=accepted)
            await record_savings(db, calls, accepted=accepted)
            checks = [record for record in batch if is_grounding(record)]
            await record_grounding(db, checks)
            await record_flags(db, calls, accepted=accepted, checks=checks)
            await record_samples(db, [r for r in batch if sampler.is_sample(r)])
            await webhooks.from_records(db, calls, accepted=accepted)
        await held.attach(calls, accepted=accepted)
        await release(calls)
    if entries:
        await stream.xdel(STREAM, *[entry_id for entry_id, _ in entries])
    return records


async def policy(http: httpx.AsyncClient, application_id: str, rules: list[dict[str, Any]]) -> None:
    """An enforcing policy. Approval needs a second Admin or Owner, which the
    lifecycle tests exercise; elsewhere the approval is written directly."""
    created = await http.post(
        "/api/v1/policies",
        json={
            "name": f"p-{uuid.uuid4().hex[:8]}",
            "display_name": "Test policy",
            "mode": "shadow",
            "application_id": application_id,
            "definition": {"rules": rules},
        },
    )
    assert created.status_code == 201, created.text
    async with session_scope() as db:
        await db.execute(
            update(Policy)
            .where(Policy.id == uuid.UUID(created.json()["id"]))
            .values(mode="enforce", enforced_version=1, enforced_definition={"rules": rules})
        )
