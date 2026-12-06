"""The baseline on an empty database provisioned by the real db-init, then the
demo seed, then `alembic check`: the schema the migration makes is the one the
models describe, and it holds a full organisation's data, every seeded call in
its own month's partition."""

from __future__ import annotations

import asyncio
import os
import secrets
import subprocess
import sys
from collections.abc import Iterator

import pytest

from tests.integration.test_fresh_install import (
    _NAME,
    HERE,
    _compose,
    _passwords,
    _superuser,
    _url,
    pytestmark,  # noqa: F401
)

CORE = ("identity.organizations", "identity.members", "ledger.call_records", "audit.events")


@pytest.fixture(scope="module")
def seeded() -> Iterator[tuple[str, str]]:
    database = f"sentrara_baseline_{secrets.token_hex(4)}"
    assert _NAME.match(database)
    try:
        asyncio.run(_superuser(f'CREATE DATABASE "{database}"'))
        provisioned = _compose(
            "run", "--rm", "--no-deps", "-T",
            "-e", f"PGDATABASE={database}", "-e", f"LENDER_DATABASE={database}_lender",
            "db-init",
        )  # fmt: skip
        assert provisioned.returncode == 0, provisioned.stderr[-2000:]
        url = _url("sentrara_owner", _passwords()["SENTRARA_OWNER_DB_PASSWORD"], database)
        _alembic(url, "upgrade", "head")
        # The seed prints sign-in details; they are discarded, never shown.
        filled = subprocess.run(
            [sys.executable, "-m", "app.seed", "demo"],
            cwd=HERE,
            env={**os.environ, "ENV": "development", "SEED_DATABASE_URL": url,
                 "DEV_PROVIDER_KEY_GROQ": ""},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=600,
            check=False,
        )  # fmt: skip
        assert filled.returncode == 0, filled.stderr[-2000:]
        yield database, url
    finally:
        for name in (database, f"{database}_lender"):
            asyncio.run(_superuser(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))


def _alembic(url: str, *args: str) -> None:
    done = subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=HERE,
        env={**os.environ, "DATABASE_URL": url, "PROCESS": "migrate"},
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert done.returncode == 0, f"alembic {' '.join(args)}: {done.stderr[-3000:]}"


async def _counts(database: str) -> dict[str, int]:
    return {
        table: int(await _superuser(f"SELECT count(*) FROM {table}", database)) for table in CORE
    }


def test_the_seeded_baseline_matches_the_models(seeded: tuple[str, str]) -> None:
    database, url = seeded
    counts = asyncio.run(_counts(database))
    assert all(counts.values()), counts
    # The baseline makes this month onwards; the seed's history reaches back further.
    unplaced = asyncio.run(_superuser("SELECT count(*) FROM ledger.call_records_default", database))
    assert unplaced == 0
    _alembic(url, "check")
