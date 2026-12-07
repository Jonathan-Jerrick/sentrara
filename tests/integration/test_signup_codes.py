"""One-time signup codes minted by the operator command, and the demo seed that
runs once on an empty production database."""

from __future__ import annotations

import asyncio
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select, text, update

from app import ops, seed
from app.core.config import get_settings
from app.db import grants
from app.db.models import SignupCode
from app.db.session import dispose, engine, session_scope, sessionmaker
from tests.integration.conftest import PASSWORD, ROLE, requires_db

pytestmark = requires_db

# Made per run: the suite needs some value, never a fixed one.
SIGNUP_VALUE = secrets.token_hex(16)


async def _mint(count: int, minutes: int = 60) -> list[str]:
    token = ROLE.set(grants.OPS)
    try:
        codes, _ = await ops.mint_signup_codes(count, minutes)
    finally:
        ROLE.reset(token)
    return codes


async def _signup(client: httpx.AsyncClient, code: str, name: str) -> httpx.Response:
    await client.get("/api/v1/auth/me")
    return await client.post(
        "/api/v1/auth/signup",
        json={
            "organization_name": f"Org {name}",
            "username": name,
            "password": PASSWORD,
            "signup_secret": code,
        },
    )


@pytest.fixture
def invite_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "signup_secret", SIGNUP_VALUE)


@pytest.mark.asyncio
async def test_a_code_signs_up_one_organisation_and_never_a_second(
    client: httpx.AsyncClient, new_browser: Any, clean_db: None, invite_only: None
) -> None:
    first, second = await _mint(2)
    assert first.startswith("sgn_")
    assert first != second
    assert (await _signup(client, first, "code-one")).status_code == 201
    async with new_browser("198.51.100.21") as other:
        again = await _signup(other, first, "code-two")
        assert again.status_code == 401
        assert (await _signup(other, second, "code-three")).status_code == 201
    async with new_browser("198.51.100.22") as third:
        assert (await _signup(third, SIGNUP_VALUE, "code-four")).status_code == 201
        assert (await _signup(third, "sgn_made-up", "code-five")).status_code == 401
        assert (await _signup(third, "", "code-six")).status_code == 401


@pytest.mark.asyncio
async def test_an_expired_code_is_refused(
    client: httpx.AsyncClient, clean_db: None, invite_only: None
) -> None:
    (code,) = await _mint(1, minutes=1)
    async with session_scope() as db:
        await db.execute(
            update(SignupCode).values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
    assert (await _signup(client, code, "late-one")).status_code == 401


@pytest.mark.asyncio
async def test_a_refused_signup_leaves_the_code_unspent(
    client: httpx.AsyncClient, new_browser: Any, clean_db: None, invite_only: None
) -> None:
    (code,) = await _mint(1)
    assert (await _signup(client, SIGNUP_VALUE, "taken-name")).status_code == 201
    async with new_browser("198.51.100.23") as other:
        assert (await _signup(other, code, "taken-name")).status_code == 409
        assert (await _signup(other, code, "free-name")).status_code == 201


def test_the_command_prints_only_the_codes_and_keeps_its_bounds(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    async def minted(count: int, minutes: int) -> tuple[list[str], datetime]:
        return [f"sgn_{i}" for i in range(count)], datetime.now(UTC) + timedelta(minutes=minutes)

    monkeypatch.setattr(ops, "mint_signup_codes", minted)
    assert ops.main(["mint-signup-codes", "--count", "3", "--minutes", "30"]) == 0
    assert capsys.readouterr().out.split() == ["sgn_0", "sgn_1", "sgn_2"]
    for bad in (["--count", "21"], ["--count", "0"], ["--minutes", "61"]):
        with pytest.raises(SystemExit) as refused:
            ops.main(["mint-signup-codes", *bad])
        assert refused.value.code == 2


@pytest.mark.asyncio
async def test_minting_clears_spent_and_expired_codes(clean_db: None) -> None:
    await _mint(2)
    async with session_scope() as db:
        await db.execute(
            update(SignupCode).values(expires_at=datetime.now(UTC) - timedelta(minutes=1))
        )
    await _mint(1)
    async with session_scope() as db:
        left = (await db.execute(SignupCode.__table__.select())).all()
    assert len(left) == 1


@requires_db
def test_outside_development_the_seed_checks_and_seeds_in_one_event_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The emptiness check and the seed share one engine; asyncpg refuses a
    # connection opened in one event loop and used in another.
    async def queries() -> dict[str, str]:
        async with session_scope() as db:
            await db.execute(select(1))
        await dispose()
        return {"LENDER_SENTRARA_KEY": "k", "CHECK_PRIVACY": "p", "CHECK_SECURITY": "s"}

    monkeypatch.setattr(get_settings(), "env", "production")
    monkeypatch.setattr(seed, "demo", queries)

    async def emptied() -> None:
        async with session_scope() as db:
            await db.execute(text("TRUNCATE identity.organizations CASCADE"))
        await dispose()

    engine.cache_clear()
    sessionmaker.cache_clear()
    try:
        # Its own event loop, like the seed's; the engine is fresh again after.
        asyncio.run(emptied())
        engine.cache_clear()
        sessionmaker.cache_clear()
        assert seed.main(["seed", "demo", "--empty-database"]) == 0
    finally:
        engine.cache_clear()
        sessionmaker.cache_clear()


def test_outside_development_the_seed_runs_only_on_an_empty_database_when_asked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ran: list[bool] = []

    async def fake_demo() -> dict[str, str]:
        ran.append(True)
        return {"LENDER_SENTRARA_KEY": "k", "CHECK_PRIVACY": "p", "CHECK_SECURITY": "s"}

    async def none() -> int:
        return 0

    async def some() -> int:
        return 1

    monkeypatch.setattr(get_settings(), "env", "production")
    monkeypatch.setattr(seed, "demo", fake_demo)
    monkeypatch.setattr(seed, "_organizations", some)
    assert seed.main(["seed", "demo"]) == 1
    assert seed.main(["seed", "demo", "--empty-database"]) == 1
    assert "already has organisations" in capsys.readouterr().err
    monkeypatch.setattr(seed, "_organizations", none)
    assert seed.main(["seed", "demo", "--empty-database"]) == 0
    assert ran == [True]
