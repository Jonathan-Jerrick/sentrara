"""The daily retention job, run by the worker: training text past the organisation's
training retention, access reports nobody fetched, and monthly partitions of call
records whose newest row is past every organisation's retention in them."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.db.models import ChainTrim
from app.modules.privacy import keys

logger = get_logger(__name__)

# Partition names come from the catalogue, never from input; checked all the same.
_PARTITION = re.compile(r"^call_records_[a-z0-9_]+$")
_LOWER = re.compile(r"FROM \('([^']+)'\)")
_UPPER = re.compile(r"TO \('([^']+)'\)")
# Rows tied to a call by its id, removed with the partition that held the call.
_FOLLOWERS = (
    "telemetry.detector_runs",
    "telemetry.savings_events",
    "telemetry.grounding_checks",
    "governance.review_items",
    "governance.disputes",
)


async def purge_training(session: AsyncSession) -> int:
    """Samples older than their organisation's training retention (0 keeps them)."""
    result = await session.execute(
        text("""
            DELETE FROM privacy.training_samples s
            USING identity.organizations o
            WHERE s.organization_id = o.id AND o.training_retention_days > 0
              AND s.created_at < now() - make_interval(days => o.training_retention_days)
        """)
    )
    return keys.affected(result)


async def expire_reports(session: AsyncSession) -> int:
    result = await session.execute(
        text("""
            UPDATE privacy.data_requests
            SET status = 'expired', report_ciphertext = NULL, report_key = NULL,
                completed_at = now()
            WHERE status = 'ready' AND report_expires_at < now()
        """)
    )
    return keys.affected(result)


@dataclass(slots=True)
class Partition:
    name: str
    lower: datetime
    upper: datetime


async def partitions(session: AsyncSession) -> list[Partition]:
    """Monthly partitions of the ledger, oldest first; the default is never one."""
    rows = (
        await session.execute(
            text("""
                SELECT c.relname, pg_get_expr(c.relpartbound, c.oid)
                FROM pg_inherits i
                JOIN pg_class c ON c.oid = i.inhrelid
                JOIN pg_class p ON p.oid = i.inhparent
                JOIN pg_namespace n ON n.oid = p.relnamespace
                WHERE n.nspname = 'ledger' AND p.relname = 'call_records'
            """)
        )
    ).all()
    found: list[Partition] = []
    for name, bound in rows:
        lower = _LOWER.search(str(bound or ""))
        upper = _UPPER.search(str(bound or ""))
        if lower is None or upper is None or not _PARTITION.match(name):
            continue
        found.append(
            Partition(
                name,
                datetime.fromisoformat(lower.group(1)).astimezone(UTC),
                datetime.fromisoformat(upper.group(1)).astimezone(UTC),
            )
        )
    return sorted(found, key=lambda p: p.upper)


async def drop_expired_partitions(session: AsyncSession, now: datetime | None = None) -> list[str]:
    """Oldest first, stopping at the first partition any organisation still needs,
    so no chain is left with a hole. Each organisation's cut is recorded so the
    chain verifies from where it now starts."""
    now = now or datetime.now(UTC)
    retention = {
        org: days
        for org, days in (
            await session.execute(text("SELECT id, retention_days FROM identity.organizations"))
        ).tuples()
    }
    dropped: list[str] = []
    for partition in await partitions(session):
        if partition.upper > now:
            break
        # Through the parent: the worker may read the ledger, not each month by name.
        bounds = {"lower": partition.lower, "upper": partition.upper}
        newest = (
            await session.execute(
                text(
                    "SELECT organization_id, max(created_at), max(seq), count(*) "
                    "FROM ledger.call_records WHERE created_at >= :lower AND created_at < :upper "
                    "GROUP BY organization_id"
                ),
                bounds,
            )
        ).all()
        if not newest:
            continue
        keep = any(
            (days := retention.get(org)) is not None
            and (days == 0 or last >= now - timedelta(days=days))
            for org, last, _, _ in newest
        )
        if keep:
            break
        for org, _, last_seq, count in newest:
            await _trim(session, org, int(last_seq), int(count), bounds)
        for follower in _FOLLOWERS:
            # Table names from the fixed tuple above, never from input.
            # nosemgrep: python.sqlalchemy.security.sqlalchemy-execute-raw-query,python.lang.security.audit.formatted-sql-query.formatted-sql-query
            await session.execute(
                text(
                    f"DELETE FROM {follower} WHERE call_id IN (SELECT call_id FROM "
                    "ledger.call_records WHERE created_at >= :lower AND created_at < :upper)"
                ),
                bounds,
            )
        # The owner role's function drops it, after checking retention again itself.
        await session.execute(text("SELECT ledger.drop_month(:name)"), {"name": partition.name})
        dropped.append(partition.name)
        logger.info("dropped an expired partition", extra={"partition": partition.name})
    return dropped


async def _trim(
    session: AsyncSession,
    organization_id: uuid.UUID,
    last_seq: int,
    count: int,
    bounds: dict[str, datetime],
) -> None:
    if organization_id not in await _organizations(session):
        return
    last_hash = (
        await session.execute(
            text(
                "SELECT row_hash FROM ledger.call_records WHERE organization_id = :org "
                "AND seq = :seq AND created_at >= :lower AND created_at < :upper"
            ),
            {"org": organization_id, "seq": last_seq, **bounds},
        )
    ).scalar_one()
    session.add(
        ChainTrim(
            id=uuid.uuid4(),
            organization_id=organization_id,
            trimmed_at=datetime.now(UTC),
            before_seq=last_seq + 1,
            prev_hash=last_hash,
            records=count,
        )
    )
    await session.flush()


async def _organizations(session: AsyncSession) -> set[uuid.UUID]:
    return {
        row[0] for row in (await session.execute(text("SELECT id FROM identity.organizations")))
    }


async def run(session: AsyncSession) -> dict[str, Any]:
    return {
        "training_samples": await purge_training(session),
        "reports_expired": await expire_reports(session),
        "partitions_dropped": await drop_expired_partitions(session),
    }
