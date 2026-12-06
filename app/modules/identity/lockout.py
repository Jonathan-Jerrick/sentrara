"""Failed sign-ins counted per account, across every address.

The per-address lock in `auth` stops one host guessing one password, but a
guesser with many addresses gets fresh tries on each. This counts every failure
on the account wherever it came from: past the limit inside the window the
account locks, each repeat twice as long up to a ceiling, and past the hourly
line a security incident opens in the organisation so its Owner sees it.

A lock answers exactly as a wrong password does, so it never confirms that the
username exists. The cost is deliberate: a guesser can lock the real member out
for a while, which is why the lock is bounded and the Owner is told.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi import Request
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.logging import get_logger
from app.db.models import AccountLock, Member
from app.db.session import session_scope
from app.deps import client_ip
from app.modules.alerts.incidents import open_incident
from app.modules.audit.events import record

logger = get_logger(__name__)

INCIDENT_TITLE = "Repeated failed sign-ins on one account"
# A lock a day after the last one starts again at the shortest.
_LEVEL_RESET = timedelta(days=1)
_HOUR = timedelta(hours=1)


async def locked(session: AsyncSession, member: Member) -> bool:
    row = await session.get(AccountLock, member.id)
    return row is not None and row.locked_until is not None and row.locked_until > datetime.now(UTC)


async def _row(session: AsyncSession, member: Member) -> AccountLock:
    """The account's row, locked for this transaction, created if missing."""
    await session.execute(
        pg_insert(AccountLock)
        .values(member_id=member.id, organization_id=member.organization_id)
        .on_conflict_do_nothing(index_elements=[AccountLock.member_id])
    )
    return (
        await session.execute(
            select(AccountLock).where(AccountLock.member_id == member.id).with_for_update()
        )
    ).scalar_one()


async def _hourly(
    session: AsyncSession, row: AccountLock, member: Member, ip: str, settings: Settings
) -> None:
    now = datetime.now(UTC)
    if now - row.hour_started_at > _HOUR:
        row.hour_started_at, row.hour_failures = now, 0
    row.hour_failures += 1
    recent = row.incident_at is not None and now - row.incident_at < _HOUR
    if row.hour_failures > settings.account_incident_failures and not recent:
        try:
            # In a savepoint: an incident that cannot be opened must not take the
            # count and the lock down with it.
            async with session.begin_nested():
                await _incident(session, row, member, ip, now)
        except Exception:
            logger.exception(
                "could not open the sign-in incident", extra={"member": str(member.id)}
            )
        else:
            row.incident_at = now


async def _incident(
    session: AsyncSession, row: AccountLock, member: Member, ip: str, now: datetime
) -> None:
    await open_incident(
        session,
        organization_id=member.organization_id,
        kind="security",
        title=INCIDENT_TITLE,
        severity="warning",
        detail={
            "affected": {
                "categories": ["member_accounts"],
                "customers": 0,
                "calls": 0,
                "started_at": row.hour_started_at.isoformat(),
                "detected_at": now.isoformat(),
            },
            "member": member.username,
            "failures_in_hour": row.hour_failures,
            "last_address": ip,
        },
    )


async def failed(session: AsyncSession, member: Member, ip: str, settings: Settings) -> None:
    """One more failure, in the caller's own transaction (the request's rolls back)."""
    now = datetime.now(UTC)
    row = await _row(session, member)
    await _hourly(session, row, member, ip, settings)
    if row.locked_until is not None and row.locked_until > now:
        # Checked again under the row lock: a failure that raced the one which
        # locked the account counts for the hour, never toward the next lock.
        return
    if now - row.window_started_at > timedelta(seconds=settings.account_failure_window_s):
        row.window_started_at, row.failures = now, 0
    row.failures += 1
    if row.failures < settings.account_max_failures:
        return
    recent = row.last_locked_at is not None and now - row.last_locked_at < _LEVEL_RESET
    row.level = row.level + 1 if recent else 1
    seconds = min(settings.account_lock_s * 2 ** (row.level - 1), settings.account_lock_max_s)
    row.locked_until = now + timedelta(seconds=seconds)
    row.last_locked_at = now
    row.window_started_at, row.failures = now, 0
    record(
        session,
        organization_id=member.organization_id,
        member_id=member.id,
        action="member.account_locked",
        target_type="member",
        target_id=member.id,
        after={"locked_until": row.locked_until.isoformat(), "level": row.level},
        ip=ip,
    )


async def attempted_while_locked(member: Member, request: Request, settings: Settings) -> None:
    async with session_scope() as own:
        row = await _row(own, member)
        await _hourly(own, row, member, client_ip(request)[:64], settings)


async def succeeded(session: AsyncSession, member: Member) -> None:
    """A good sign-in clears the count; a lock in force never gets this far. The
    level stays, so a lock soon after this one is still twice as long."""
    row = await session.get(AccountLock, member.id)
    if row is not None:
        row.failures = 0


async def clear(session: AsyncSession, member: Member) -> None:
    """Removed with a password reset, which the real member asked for."""
    await session.execute(delete(AccountLock).where(AccountLock.member_id == member.id))
