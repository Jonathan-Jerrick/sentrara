"""The account lock against Postgres, on its boundaries: a lock ending this very
moment, a window or hour exactly full, the incident's threshold and what it
records, a sign-in while locked, and what success and a password reset clear.

The clock is frozen so "exactly an hour" is exactly an hour; every timestamp
the code compares is written by the test, never by the database's own clock."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import pytest_asyncio
import time_machine
from sqlalchemy import select
from starlette.requests import Request

from app.core.config import Settings, get_settings
from app.core.passwords import hash_password
from app.db.models import AccountLock, AuditEvent, Incident, Member, Organization, Role
from app.db.session import session_scope
from app.modules.identity import lockout
from tests.integration import conftest as integration

pytestmark = [integration.requires_db, pytest.mark.asyncio]

# The integration suite's own fixtures: an emptied database, and the roles.
clean_db = integration.clean_db
database_roles = integration.database_roles

NOW = datetime(2026, 9, 10, 12, 0, tzinfo=UTC)
IP = "198.51.100.40"


async def add_member(username: str) -> Member:
    async with session_scope() as db:
        organization = Organization(name="Acme", slug=f"acme-{uuid.uuid4().hex[:8]}")
        db.add(organization)
        await db.flush()
        row = Member(
            organization_id=organization.id,
            username=username,
            password_hash=hash_password(integration.PASSWORD),
            role=Role.OWNER.value,
        )
        db.add(row)
        await db.flush()
        member_id, organization_id = row.id, organization.id
    # Detached, with only what the lockout reads.
    return Member(id=member_id, organization_id=organization_id, username=username)


@pytest_asyncio.fixture
async def member(clean_db: None) -> Member:
    return await add_member("owner-a")


@pytest.fixture
def frozen() -> Any:
    with time_machine.travel(NOW, tick=False) as traveller:
        yield traveller


async def put(member: Member, **fields: Any) -> None:
    state: dict[str, Any] = {
        "window_started_at": NOW,
        "hour_started_at": NOW,
        "failures": 0,
        "hour_failures": 0,
        **fields,
    }
    async with session_scope() as db:
        row = await db.get(AccountLock, member.id)
        if row is None:
            row = AccountLock(member_id=member.id, organization_id=member.organization_id)
            db.add(row)
        for name, value in state.items():
            setattr(row, name, value)


async def read(member: Member) -> AccountLock | None:
    async with session_scope() as db:
        return await db.get(AccountLock, member.id)


async def fail(member: Member, settings: Settings, ip: str = IP) -> None:
    async with session_scope() as db:
        await lockout.failed(db, member, ip, settings)


async def incidents(member: Member) -> list[Incident]:
    async with session_scope() as db:
        found = await db.execute(
            select(Incident).where(Incident.organization_id == member.organization_id)
        )
        return list(found.scalars().all())


def settings(**update: Any) -> Settings:
    return get_settings().model_copy(update=update)


async def test_a_lock_ending_this_moment_has_ended(member: Member, frozen: Any) -> None:
    await put(member, locked_until=NOW)
    async with session_scope() as db:
        assert await lockout.locked(db, member) is False
    await put(member, locked_until=NOW + timedelta(microseconds=1))
    async with session_scope() as db:
        assert await lockout.locked(db, member) is True


async def test_a_failure_as_the_lock_ends_counts_toward_the_next(
    member: Member, frozen: Any
) -> None:
    await put(member, locked_until=NOW, failures=0)
    await fail(member, settings())
    row = await read(member)
    assert row is not None
    assert row.failures == 1


async def test_the_failure_window_starts_again_only_once_it_has_passed(
    member: Member, frozen: Any
) -> None:
    window = timedelta(seconds=get_settings().account_failure_window_s)
    await put(member, window_started_at=NOW - window, failures=2)
    await fail(member, settings())
    row = await read(member)
    assert row is not None
    assert (row.failures, row.window_started_at) == (3, NOW - window)

    await put(member, window_started_at=NOW - window - timedelta(seconds=1), failures=5)
    await fail(member, settings())
    row = await read(member)
    assert row is not None
    assert (row.failures, row.window_started_at) == (1, NOW)


async def test_the_hour_starts_again_only_once_it_has_passed(member: Member, frozen: Any) -> None:
    await put(member, hour_started_at=NOW - timedelta(hours=1), hour_failures=5)
    await fail(member, settings())
    row = await read(member)
    assert row is not None
    assert row.hour_failures == 6

    await put(member, hour_started_at=NOW - timedelta(hours=1, seconds=1), hour_failures=5)
    await fail(member, settings())
    row = await read(member)
    assert row is not None
    assert (row.hour_failures, row.hour_started_at) == (1, NOW)


async def test_the_incident_opens_past_the_limit_and_tells_the_whole_story(
    member: Member, frozen: Any
) -> None:
    quiet = settings(account_incident_failures=3, account_max_failures=100)
    await put(member)
    for _ in range(3):
        await fail(member, quiet)
    assert await incidents(member) == []
    await fail(member, quiet)
    (incident,) = await incidents(member)
    assert (incident.kind, incident.title, incident.severity) == (
        "security",
        lockout.INCIDENT_TITLE,
        "warning",
    )
    assert incident.detail == {
        "affected": {
            "categories": ["member_accounts"],
            "customers": 0,
            "calls": 0,
            "started_at": NOW.isoformat(),
            "detected_at": NOW.isoformat(),
        },
        "member": "owner-a",
        "failures_in_hour": 4,
        "last_address": IP,
    }
    row = await read(member)
    assert row is not None
    assert row.incident_at == NOW


async def test_an_incident_an_hour_old_no_longer_holds_back_the_next(
    member: Member, frozen: Any
) -> None:
    await put(member, incident_at=NOW - timedelta(hours=1), hour_failures=10)
    await fail(member, settings(account_incident_failures=3, account_max_failures=100))
    assert len(await incidents(member)) == 1


async def test_a_lock_a_day_after_the_last_starts_again_and_is_audited(
    member: Member, frozen: Any
) -> None:
    config = settings()
    await put(
        member,
        failures=config.account_max_failures - 1,
        level=2,
        last_locked_at=NOW - timedelta(days=1),
    )
    await fail(member, config)
    row = await read(member)
    assert row is not None
    until = NOW + timedelta(seconds=config.account_lock_s)
    assert (row.level, row.locked_until, row.last_locked_at, row.failures) == (1, until, NOW, 0)
    async with session_scope() as db:
        (event,) = (await db.execute(select(AuditEvent))).scalars().all()
    assert (event.member_id, event.action, event.target_type, event.target_id, event.ip) == (
        member.id,
        "member.account_locked",
        "member",
        str(member.id),
        IP,
    )
    assert event.after == {"locked_until": until.isoformat(), "level": 1}


async def test_a_sign_in_while_locked_counts_for_the_hour_from_its_address(
    member: Member, frozen: Any
) -> None:
    address = "2001:db8:" + "f" * 70
    request = Request({"type": "http", "headers": [], "client": (address, 50000)})
    await put(member, hour_failures=3)
    await lockout.attempted_while_locked(member, request, settings(account_incident_failures=3))
    (incident,) = await incidents(member)
    assert incident.detail["last_address"] == address[:64]
    assert incident.detail["failures_in_hour"] == 4


async def test_success_clears_the_count_and_keeps_the_level(member: Member) -> None:
    await put(member, failures=4, level=2)
    async with session_scope() as db:
        await lockout.succeeded(db, member)
    row = await read(member)
    assert row is not None
    assert (row.failures, row.level) == (0, 2)

    stranger = await add_member("owner-b")
    async with session_scope() as db:
        await lockout.succeeded(db, stranger)
    assert await read(stranger) is None


async def test_a_password_reset_clears_only_that_members_lock(member: Member) -> None:
    other = await add_member("owner-b")
    await put(member, failures=4)
    await put(other, failures=4)
    async with session_scope() as db:
        await lockout.clear(db, member)
    assert await read(member) is None
    assert await read(other) is not None
