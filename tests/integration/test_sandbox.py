"""The sandbox: real detectors and rules on sample text, and nothing kept."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import Any, cast

import httpx
import pytest
from sqlalchemy import text

from app.db.models import Role
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.db.session import session_scope
from app.modules.governance import sandbox
from tests.integration.conftest import add_member, application, owner, requires_db, sign_in

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]
MARKER = "QZXV-sandbox-7731-marker"
REDACT_EMAIL = {
    "rules": [
        {
            "id": "hide-email",
            "action": "redact",
            "when": {"type": "signal", "signal": "pii.email", "where": "prompt"},
            "customer_message": "We removed an email address.",
        }
    ]
}
BLOCK_ALL = {"rules": [{"id": "stop", "action": "block", "when": {"type": "always"}}]}


async def _policy(
    http: httpx.AsyncClient, name: str, definition: dict[str, Any], **body: Any
) -> str:
    created = await http.post(
        "/api/v1/policies",
        json={"name": name, "display_name": name, "definition": definition, **body},
    )
    assert created.status_code == 201, created.text
    return str(created.json()["id"])


async def _tables_containing(needle: str) -> list[str]:
    async with session_scope() as db:
        tables = (
            await db.execute(
                text(
                    "SELECT table_schema || '.' || table_name FROM information_schema.tables "
                    "WHERE table_schema IN ('identity','governance','ledger','telemetry','audit','privacy',"
                    "'operations') "
                    "AND table_type = 'BASE TABLE'"
                )
            )
        ).scalars()
        found = []
        for table in list(tables):
            hits = (
                await db.execute(
                    text(f"SELECT count(*) FROM {table} t WHERE t::text LIKE :needle"),
                    {"needle": f"%{needle}%"},
                )
            ).scalar_one()
            if hits:
                found.append(table)
        return found


async def _redis_containing(needle: str) -> list[str]:
    found = []
    for purpose in Purpose:
        redis = redis_client(purpose)
        async for key in redis.scan_iter():
            kind = await redis.type(key)
            kind = kind.decode() if isinstance(kind, bytes) else kind
            if kind == "string":
                value: Any = await redis.get(key)
            elif kind == "hash":
                value = await cast("Awaitable[Any]", redis.hgetall(key))
            elif kind == "list":
                value = await cast("Awaitable[Any]", redis.lrange(key, 0, -1))
            elif kind == "set":
                value = await cast("Awaitable[Any]", redis.smembers(key))
            elif kind == "zset":
                value = await redis.zrange(key, 0, -1)
            elif kind == "stream":
                value = await redis.xrange(key)
            else:
                value = None
            if needle in f"{key!r}{value!r}":
                found.append(f"{purpose.name}:{key!r}")
    return found


async def test_the_sandbox_keeps_no_trace_of_the_text(
    client: httpx.AsyncClient,
    clean_db: None,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    await owner(client)
    app_id = await application(client)
    policy_id = await _policy(client, "hide-email", REDACT_EMAIL, application_id=app_id)
    caplog.set_level(logging.DEBUG)

    sample = f"Mail me at {MARKER}@example.com about my loan, {MARKER}."
    response = await client.post(
        "/api/v1/sandbox", json={"application_id": app_id, "text": sample, "policy_id": policy_id}
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["outcome"] == "redacted"
    assert body["customer_message"] == "We removed an email address."
    assert f"{MARKER}@example.com" not in body["forwarded_text"]
    assert {d["detector"] for d in body["detectors"]} >= {"patterns"}
    assert body["verdicts"][0]["policy"] == "hide-email"

    assert await _tables_containing(MARKER) == []
    assert await _redis_containing(MARKER) == []
    assert all(MARKER not in record.getMessage() for record in caplog.records)
    assert all(MARKER not in str(record.__dict__) for record in caplog.records)
    out, err = capsys.readouterr()
    assert MARKER not in out
    assert MARKER not in err

    # Not a call, so nothing is counted or billed.
    async with session_scope() as db:
        calls = (await db.execute(text("SELECT count(*) FROM ledger.call_records"))).scalar_one()
        runs = (await db.execute(text("SELECT count(*) FROM telemetry.detector_runs"))).scalar_one()
    assert (calls, runs) == (0, 0)


async def test_any_revision_can_be_tried_including_a_draft(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await owner(client)
    app_id = await application(client)
    policy_id = await _policy(client, "guard", BLOCK_ALL, mode="draft")
    edited = await client.patch(
        f"/api/v1/policies/{policy_id}", json={"version": 1, "definition": REDACT_EMAIL}
    )
    assert edited.status_code == 200, edited.text

    # A draft is not active, so "all active policies" does not include it.
    active = await client.post("/api/v1/sandbox", json={"application_id": app_id, "text": "hello"})
    assert active.status_code == 200, active.text
    assert active.json()["outcome"] == "allowed"
    assert active.json()["verdicts"] == []

    # In shadow it runs, and says what it would have done.
    moved = await client.post(f"/api/v1/policies/{policy_id}/state", json={"to": "shadow"})
    assert moved.status_code == 200, moved.text
    shadow = await client.post("/api/v1/sandbox", json={"application_id": app_id, "text": "hello"})
    assert shadow.status_code == 200, shadow.text
    assert shadow.json()["outcome"] == "allowed"
    assert shadow.json()["verdicts"][0]["mode"] == "shadow"

    first = await client.post(
        "/api/v1/sandbox",
        json={"application_id": app_id, "text": "hello", "policy_id": policy_id, "version": 1},
    )
    assert first.status_code == 200, first.text
    assert first.json()["outcome"] == "blocked"
    assert first.json()["forwarded_text"] is None
    assert first.json()["customer_message"]

    latest = await client.post(
        "/api/v1/sandbox",
        json={"application_id": app_id, "text": "hello", "policy_id": policy_id},
    )
    assert latest.status_code == 200, latest.text
    assert latest.json()["outcome"] == "allowed"
    assert latest.json()["verdicts"][0]["version"] == 2


async def test_the_sandbox_is_rate_limited_per_member(
    fresh_minute: None, client: httpx.AsyncClient, clean_db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox, "PER_MINUTE", 2)
    await owner(client)
    app_id = await application(client)
    sent = [
        (
            await client.post("/api/v1/sandbox", json={"application_id": app_id, "text": "hi"})
        ).status_code
        for _ in range(3)
    ]
    assert sent == [200, 200, 429]


@pytest.mark.parametrize(
    ("role", "allowed"),
    [
        (Role.ADMIN, True),
        (Role.SECURITY_ANALYST, True),
        (Role.DEVELOPER, False),
        (Role.PRIVACY_OFFICER, False),
        (Role.VIEWER, False),
    ],
    ids=lambda v: getattr(v, "value", str(v)),
)
async def test_only_policy_writers_use_the_sandbox(
    role: Role, allowed: bool, client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await owner(client)
    app_id = await application(client)
    secret = await add_member(me["organization"]["id"], role, "someone")
    async with new_browser() as http:
        assert (await sign_in(http, "someone", secret)).status_code == 200
        response = await http.post("/api/v1/sandbox", json={"application_id": app_id, "text": "hi"})
    assert response.status_code == (200 if allowed else 403)
