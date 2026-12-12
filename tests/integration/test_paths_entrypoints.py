"""The command-line entry points, called as their `__main__` would call them:
the container health checks, the operator's owner recovery and the training
loop's export and record-run, each against the real database and Redis.

Each command runs its own event loop with `asyncio.run`, as it does in its
container, so it runs on a thread here and the pools it leaves behind (bound to
its finished loop) are let go before the next test uses them."""

from __future__ import annotations

import asyncio
import contextlib
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from app import ops
from app.core import jsonio
from app.core.config import get_settings
from app.db import redis as redis_module
from app.db.models import AuditEvent, Incident, Organization, TrainingExport, TrainingRun
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.db.redis import dispose as redis_dispose
from app.db.session import dispose as session_dispose
from app.db.session import session_scope
from app.simulator import health as simulator_health
from app.simulator import state as simulator_state
from app.training import __main__ as training
from app.training import bundle
from app.worker import health as worker_health
from app.worker import main as worker_main
from app.worker.sequencer import heartbeat_key
from tests.integration.conftest import owner, requires_db

pytestmark = [requires_db]


def in_own_loop(command: Callable[[], Any]) -> Any:
    """Runs a command that starts its own event loop, then drops the clients it
    opened on that loop, which is closed by the time it returns."""
    try:
        return command()
    finally:
        with contextlib.suppress(Exception):
            asyncio.run(session_dispose())
        redis_module._clients.clear()


async def fresh_pools() -> None:
    await session_dispose()
    await redis_dispose()


def exit_code(main: Callable[[], None]) -> int | str | None:
    with pytest.raises(SystemExit) as stopped:
        main()
    return stopped.value.code


# --------------------------------------------------------------------------
# health checks
# --------------------------------------------------------------------------


async def test_the_worker_health_check_follows_its_heartbeat(clean_db: None) -> None:
    redis = redis_client(Purpose.STREAM)
    await redis.set(heartbeat_key(), "1", ex=30)
    await fresh_pools()
    assert await asyncio.to_thread(in_own_loop, lambda: exit_code(worker_health.main)) == 0

    await redis_client(Purpose.STREAM).delete(heartbeat_key())
    await fresh_pools()
    assert await asyncio.to_thread(in_own_loop, lambda: exit_code(worker_health.main)) == 1


async def test_the_simulator_health_check_follows_its_published_status(clean_db: None) -> None:
    await simulator_state.publish({"state": "paused"})
    await fresh_pools()
    assert await asyncio.to_thread(in_own_loop, lambda: exit_code(simulator_health.main)) == 0

    await redis_client(Purpose.STREAM).delete(simulator_state.STATUS)
    await fresh_pools()
    assert await asyncio.to_thread(in_own_loop, lambda: exit_code(simulator_health.main)) == 1


@pytest.fixture
def redis_unreachable(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    # Nothing listens on port 1; the clients are rebuilt from the setting.
    redis_module._clients.clear()
    monkeypatch.setattr(get_settings(), "redis_url", "redis://127.0.0.1:1/0")
    yield
    redis_module._clients.clear()


def test_both_health_checks_fail_when_redis_is_unreachable(redis_unreachable: None) -> None:
    assert in_own_loop(lambda: exit_code(worker_health.main)) == 1
    assert in_own_loop(lambda: exit_code(simulator_health.main)) == 1


def test_the_worker_entry_point_runs_the_worker_to_completion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ran: list[bool] = []

    async def run() -> None:
        ran.append(True)

    monkeypatch.setattr(worker_main, "run", run)
    worker_main.main()
    assert ran == [True]


# --------------------------------------------------------------------------
# the operator's owner recovery
# --------------------------------------------------------------------------


async def slug_of(organization_id: str) -> str:
    async with session_scope() as db:
        found = await db.get(Organization, uuid.UUID(organization_id))
    assert found is not None
    return found.slug


async def test_recover_owner_prints_a_one_time_link_and_leaves_an_audited_incident(
    client: httpx.AsyncClient, clean_db: None, capsys: pytest.CaptureFixture[str]
) -> None:
    me = await owner(client)
    slug = await slug_of(me["organization"]["id"])
    argv = [
        "recover-owner",
        "--organization",
        slug,
        "--username",
        "owner-a",
        "--reason",
        "identity checked on a call",
        "--reference",
        "T-42",
    ]
    await fresh_pools()
    assert await asyncio.to_thread(in_own_loop, lambda: ops.main(argv)) == 0

    printed = capsys.readouterr().out.splitlines()
    assert printed[0] == "Sessions ended and two-factor reset for owner-a."
    assert printed[-1].startswith(f"{get_settings().public_url.rstrip('/')}/reset#")
    async with session_scope() as db:
        (event,) = (
            await db.execute(
                select(AuditEvent).where(AuditEvent.action == "operator.owner_recovered")
            )
        ).scalars()
        (incident,) = (await db.execute(select(Incident))).scalars()
    assert event.after is not None
    assert event.after["reference"] == "T-42"
    assert incident.title == ops.INCIDENT_TITLE
    # The old session is gone with the old second factor.
    assert (await client.get("/api/v1/auth/me")).status_code == 401


async def test_recover_owner_refuses_on_stderr_with_exit_code_two(
    clean_db: None, capsys: pytest.CaptureFixture[str]
) -> None:
    argv = ["recover-owner", "--organization", "missing", "--username", "x"]
    argv += ["--reason", "checked", "--reference", "T-1"]
    await fresh_pools()
    assert await asyncio.to_thread(in_own_loop, lambda: ops.main(argv)) == 2
    assert capsys.readouterr().err.startswith("refused: No organisation")


def test_recover_owner_insists_on_every_argument(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        ops.main(["recover-owner", "--organization", "acme"])
    assert stopped.value.code == 2
    assert "--username" in capsys.readouterr().err


# --------------------------------------------------------------------------
# the training loop's commands
# --------------------------------------------------------------------------


async def test_export_writes_a_private_bundle_and_record_run_stores_the_result(
    clean_db: None, tmp_path: Path, capsys: pytest.CaptureFixture[str], client: httpx.AsyncClient
) -> None:
    me = await owner(client)
    out = tmp_path / "bundle.cpb"
    since = (datetime.now(UTC) - timedelta(days=1)).date().isoformat()
    await fresh_pools()
    exported = await asyncio.to_thread(
        in_own_loop, lambda: training.main(["export", "--since", since, "--out", str(out)])
    )
    assert exported == 0
    report = jsonio.loads(capsys.readouterr().out)
    assert out.stat().st_mode & 0o777 == 0o600
    assert report["sha256"] == bundle.digest(out.read_bytes())
    assert report["bundle"] == str(out)

    organization = me["organization"]["id"]
    elsewhere = str(uuid.uuid4())
    result = tmp_path / "run.json"
    result.write_bytes(
        jsonio.dumps(
            {
                "bundle_sha256": report["sha256"],
                "samples": 0,
                "by_organization": {organization: 0, elsewhere: 3},
                "metrics": {"f1": 0.9},
            }
        )
    )
    recorded = await asyncio.to_thread(
        in_own_loop, lambda: training.main(["record-run", "--result", str(result)])
    )
    assert recorded == 0
    run_id = jsonio.loads(capsys.readouterr().out)["run_id"]
    async with session_scope() as db:
        run = await db.get(TrainingRun, uuid.UUID(run_id))
        assert run is not None
        assert run.metrics == {"f1": 0.9}
        assert (await db.execute(select(TrainingExport))).scalar_one().samples == 0
    # An organisation this server does not hold gets no row of its own.
    overview = (await client.get("/api/v1/privacy")).json()
    assert [r["samples_from_you"] for r in overview["runs"]] == [0]


async def test_record_run_refuses_a_bundle_this_server_never_exported(
    clean_db: None, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    result = tmp_path / "run.json"
    result.write_bytes(jsonio.dumps({"bundle_sha256": "0" * 64, "samples": 1}))
    await fresh_pools()
    refused = await asyncio.to_thread(
        in_own_loop, lambda: training.main(["record-run", "--result", str(result)])
    )
    assert refused == 1
    assert capsys.readouterr().err == "refused: this bundle was not exported from this server\n"
    async with session_scope() as db:
        assert (await db.execute(select(TrainingRun))).first() is None
