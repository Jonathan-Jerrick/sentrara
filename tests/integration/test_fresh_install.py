"""A fresh install, done the way compose does it, on empty databases: the db-init
service provisions as the superuser, migrations log in as `sentrara_owner` (and
`lender_owner`), then a request logs in as `sentrara_gateway` (and `lender_app`)
and the worker's steps as `sentrara_worker`. The suite's own database is long
migrated, so only an empty one shows what the owner role can and cannot create.

Needs Docker, the stack's Postgres and Demo Lender's image (LENDER_IMAGE). The
role passwords are read from compose's own configuration and never printed.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import pool, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.db import session as session_module
from app.db.session import session_scope
from app.main import create_app
from app.modules.audit import chain as audit_chain
from app.modules.grounding.service import is_grounding
from app.modules.ledger import partitions
from infra.lender_checks import IMAGE, NETWORK, LenderApp, inside
from tests.integration.conftest import application, browser, drain, mint, owner, requires_db

pytestmark = [
    requires_db,
    pytest.mark.skipif(shutil.which("docker") is None, reason="needs Docker for db-init"),
]

HERE = Path(__file__).resolve().parents[2]
_NAME = re.compile(r"^[a-z0-9_]+$")


def _compose(*args: str, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "compose", *args],
        cwd=HERE,
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )


def _passwords() -> dict[str, str]:
    """The role passwords db-init sets, exactly as compose resolves them."""
    resolved = _compose("config", "--format", "json")
    assert resolved.returncode == 0, "docker compose config failed"
    environment: dict[str, str] = json.loads(resolved.stdout)["services"]["db-init"]["environment"]
    return environment


def _url(role: str, password: str, database: str) -> str:
    base = make_url(os.environ["DATABASE_URL"])
    return base.set(username=role, password=password, database=database).render_as_string(
        hide_password=False
    )


async def _superuser(sql: str, database: str | None = None) -> Any:
    url = make_url(os.environ["DATABASE_URL"])
    if database:
        url = url.set(database=database)
    engine = create_async_engine(url, poolclass=pool.NullPool, isolation_level="AUTOCOMMIT")
    try:
        async with engine.connect() as connection:
            result = await connection.execute(text(sql))
            return result.scalar() if result.returns_rows else None
    finally:
        await engine.dispose()


@pytest.fixture(scope="module")
def fresh() -> Iterator[dict[str, str]]:
    """Two empty databases, provisioned by the real db-init container."""
    suffix = secrets.token_hex(4)
    names = {"sentrara": f"sentrara_fresh_{suffix}", "lender": f"lender_fresh_{suffix}"}
    assert all(_NAME.match(n) for n in names.values())
    try:
        # The Postgres image makes POSTGRES_DB itself; Demo Lender's is provisioning's to make.
        asyncio.run(_superuser(f'CREATE DATABASE "{names["sentrara"]}"'))
        provisioned = _compose(
            "run", "--rm", "--no-deps", "-T",
            "-e", f"PGDATABASE={names['sentrara']}", "-e", f"LENDER_DATABASE={names['lender']}",
            "db-init",
        )  # fmt: skip
        assert provisioned.returncode == 0, provisioned.stderr[-2000:]
        yield {**names, **_passwords()}
    finally:
        for name in names.values():
            asyncio.run(_superuser(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))


def _migrate(cwd: Path, **env: str) -> None:
    done = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=cwd,
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-3000:]


def _migrate_lender(url: str) -> None:
    """Demo Lender's migrations, from its image, on the stack's network."""
    done = subprocess.run(
        ["docker", "run", "--rm", "--network", NETWORK, "-e", "LENDER_DATABASE_URL", IMAGE,
         "alembic", "upgrade", "head"],
        env={**os.environ, "LENDER_DATABASE_URL": inside(url)},
        capture_output=True, text=True, timeout=300, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr[-3000:]


@asynccontextmanager
async def logged_in_as(url: str) -> AsyncIterator[None]:
    """Every session the app opens, from a pool that logs in as this role. The
    suite's usual pool switches roles with SET ROLE; this one never has to."""
    engine = create_async_engine(url, poolclass=pool.NullPool)
    maker = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    saved = session_module.engine, session_module.sessionmaker
    session_module.engine = lambda: engine  # type: ignore[assignment]
    session_module.sessionmaker = lambda: maker  # type: ignore[assignment]
    try:
        yield
    finally:
        session_module.engine, session_module.sessionmaker = saved
        await engine.dispose()


@pytest.mark.asyncio
async def test_sentrara_installs_on_an_empty_database(
    fresh: dict[str, str], clean_db: None
) -> None:
    database = fresh["sentrara"]
    _migrate(
        HERE,
        DATABASE_URL=_url("sentrara_owner", fresh["SENTRARA_OWNER_DB_PASSWORD"], database),
        PROCESS="migrate",
    )
    assert (
        await _superuser(
            "SELECT pg_get_userbyid(c.relowner) FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'migrations' AND c.relname = 'alembic_version'",
            database,
        )
        == "sentrara_owner"
    )

    gateway = _url("sentrara_gateway", fresh["SENTRARA_GATEWAY_DB_PASSWORD"], database)
    async with logged_in_as(gateway), browser(create_app()) as http:
        me = await owner(http)
        app_id = await application(http)
        key = str((await mint(http, app_id, mode="test"))["api_key"])
        answered = await http.post(
            "/v1/chat/completions",
            headers={"authorization": f"Bearer {key}", "x-sentrara-user": "cust-1"},
            json={
                "model": "openai/gpt-oss-20b",
                "messages": [{"role": "user", "content": "When is my EMI due?"}],
                "sentrara": {"context": [{"id": "emi", "text": "EMIs are due on the 5th."}]},
            },
        )
        assert answered.status_code == 200, answered.text

    async with logged_in_as(
        _url("sentrara_worker", fresh["SENTRARA_WORKER_DB_PASSWORD"], database)
    ):
        async with session_scope() as session:
            months = await partitions.ensure_ahead(session)
        assert months["failed"] == []
        records = await drain()
        # The call itself; its groundedness check is a record of its own.
        assert [r["outcome"] for r in records if not is_grounding(r)] == ["allowed"]
        assert await audit_chain.chain_all() >= 1

    organization = me["organization"]["id"]
    assert (
        await _superuser(
            f"SELECT count(*) FROM ledger.call_records WHERE organization_id = '{organization}'",
            database,
        )
        == 1
    )
    assert (
        await _superuser(
            f"SELECT count(*) FROM audit.events WHERE organization_id = '{organization}' "
            "AND seq IS NULL",
            database,
        )
        == 0
    )


@pytest.mark.asyncio
async def test_demo_lender_installs_on_an_empty_database(
    fresh: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    database = fresh["lender"]
    _migrate_lender(_url("lender_owner", fresh["LENDER_OWNER_DB_PASSWORD"], database))
    monkeypatch.setenv(
        "LENDER_CHECK_DATABASE_URL", _url("lender_app", fresh["LENDER_APP_DB_PASSWORD"], database)
    )
    unused = "sentrara_test_unused"
    async with LenderApp(unused, unused, gateway="http://127.0.0.1:9") as lender:
        visitor = lender.browser()
        try:
            borrower = await visitor.start()
            conversation = await visitor.call("GET", "/api/conversation")
            assert conversation.status_code == 200, conversation.text
        finally:
            await visitor.close()
    assert await _superuser("SELECT count(*) FROM borrowers", database) == 1
    assert borrower.startswith("cust-demo-")
    assert (
        await _superuser(
            "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE relname = 'borrowers'", database
        )
        == "lender_owner"
    )
