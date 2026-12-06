"""What a history condition counts, kept by the gateway at decision time.

A history condition ("3 blocks in 24 hours") cannot count from the ledger: the
worker writes it, so with the worker down every block would look like the
first. Each block (or flag) a history condition counts is added to a Redis
sorted set the moment the gateway decides it, per customer, policy and outcome:
member the call id, score the time. The ledger stays the record of truth:

- Lifts and dismissed proposals restart a count through `end_users.history_since`,
  which both counts start from; the Redis entries before it are trimmed too.
- Overturns are read from the review queue on every count with entries in it,
  so a missed removal cannot keep an overturned block counted.
- `COMPLETE_SINCE` says from when Redis holds every counted decision. Before it
  (a fresh deploy, a flushed Redis) the ledger answers for that stretch, and
  whenever Redis cannot answer at all, the ledger answers for all of it.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.db.models import Application, CallRecord, Policy, ReviewItem
from app.db.redis import UNAVAILABLE, Purpose, client
from app.modules.governance import engine as governance
from app.modules.governance.rules import history_key

logger = get_logger(__name__)

COMPLETE_SINCE = "hist:complete_since"
# Outcomes a decision can be counted in; refusals have no policy behind them.
COUNTED = ("blocked", "flagged")


def key(end_user_id: Any, policy_id: Any, outcome: str, is_test: bool) -> str:
    # The internal end-user id: erasure deletes `hist:{end_user_id}:*`.
    return f"hist:{end_user_id}:{policy_id}:{outcome}:{'test' if is_test else 'live'}"


def conditions(policies: list[Policy]) -> dict[str, set[tuple[str, int]]]:
    """Each policy's history conditions as (outcome, hours), by policy id."""
    wanted: dict[str, set[tuple[str, int]]] = {}
    for policy in policies:
        for run in governance.runs(policy):
            for rule in run.definition.get("rules") or []:
                when = rule.get("when") or {}
                if when.get("type") == "history":
                    wanted.setdefault(str(policy.id), set()).add(
                        (str(when.get("outcome") or "blocked"), int(when["within_hours"]))
                    )
    return wanted


@dataclass(slots=True)
class History:
    """Counts for the engine, by policy id; and the calls behind each count."""

    counts: dict[str, dict[str, float]] = field(default_factory=dict)
    calls: dict[str, dict[str, list[str]]] = field(default_factory=dict)

    def add(self, policy_id: str, outcome: str, hours: int, calls: list[str]) -> None:
        name = history_key(outcome, hours)
        self.counts.setdefault(policy_id, {})[name] = float(len(calls))
        self.calls.setdefault(policy_id, {})[name] = calls


class _Gaps:
    """A noted decision Redis did not take. The next answer Redis gives moves
    `COMPLETE_SINCE` to then, so the ledger answers for the gap."""

    def __init__(self) -> None:
        self.missed = False


_gaps = _Gaps()


async def _complete_since(now: float) -> float:
    redis = client(Purpose.RATELIMIT)
    if _gaps.missed:
        await redis.set(COMPLETE_SINCE, str(now))
        _gaps.missed = False
        return now
    await redis.set(COMPLETE_SINCE, str(now), nx=True)
    raw = await redis.get(COMPLETE_SINCE)
    return float(raw) if raw is not None else now


async def note(payload: dict[str, Any], policies: list[Policy]) -> None:
    """After a record is queued: the decision, for every acting policy behind it
    whose history condition counts that outcome. Never raises."""
    signals = payload.get("signals") or {}
    outcome = payload.get("outcome")
    end_user_id = payload.get("end_user_id")
    if (
        outcome not in COUNTED
        or not end_user_id
        or signals.get("advisory_only")
        or signals.get("capacity_only")
    ):
        return
    wanted = conditions(policies)
    deciders = [str(p) for p in signals.get("deciders") or [] if str(p) in wanted]
    targets = [
        (pid, max(hours for counted, hours in wanted[pid] if counted == outcome))
        for pid in deciders
        if any(counted == outcome for counted, _ in wanted[pid])
    ]
    if not targets:
        return
    at = datetime.fromisoformat(str(payload["created_at"])).timestamp()
    try:
        await _complete_since(time.time())
        async with client(Purpose.RATELIMIT).pipeline(transaction=False) as redis:
            for policy_id, hours in targets:
                name = key(end_user_id, policy_id, outcome, bool(payload.get("is_test")))
                redis.zadd(name, {str(payload["call_id"]): at})
                redis.zremrangebyscore(name, "-inf", at - hours * 3600)
                # The longest window this policy counts; an idle customer's key goes.
                redis.expire(name, hours * 3600 + 60)
            await redis.execute()
    except UNAVAILABLE:
        _gaps.missed = True
        logger.warning("could not note a counted decision; the ledger covers it")


async def _ledger(
    session: AsyncSession,
    application: Application,
    *,
    customer: str,
    policy_id: str,
    outcome: str,
    is_test: bool,
    start: datetime,
    end: datetime | None,
) -> list[str]:
    where = [
        CallRecord.organization_id == application.organization_id,
        CallRecord.application_id == application.id,
        CallRecord.customer_id == customer,
        CallRecord.created_at > start,
        CallRecord.is_test.is_(is_test),
        CallRecord.outcome == outcome,
        ~select(ReviewItem.id)
        .where(
            ReviewItem.organization_id == application.organization_id,
            ReviewItem.call_id == CallRecord.call_id,
            ReviewItem.status == "overturned",
        )
        .exists(),
    ]
    if end is not None:
        where.append(CallRecord.created_at <= end)
    if outcome != "refused":
        where.append(~CallRecord.signals.has_key("advisory_only"))
        where.append(~CallRecord.signals.has_key("capacity_only"))
        # A refusal has no policy behind it, so it cannot be attributed.
        where.append(
            or_(
                CallRecord.signals["deciders"].contains([policy_id]),
                and_(
                    CallRecord.policy_id == uuid.UUID(policy_id),
                    CallRecord.policy_mode == governance.MODE_ENFORCE,
                ),
            )
        )
    rows = await session.execute(select(CallRecord.call_id).where(*where))
    return [str(call_id) for call_id in rows.scalars()]


async def _overturned(
    session: AsyncSession, organization_id: uuid.UUID, call_ids: list[str]
) -> set[str]:
    if not call_ids:
        return set()
    rows = await session.execute(
        select(ReviewItem.call_id).where(
            ReviewItem.organization_id == organization_id,
            ReviewItem.call_id.in_([uuid.UUID(c) for c in call_ids]),
            ReviewItem.status == "overturned",
        )
    )
    return {str(call_id) for call_id in rows.scalars()}


async def count(
    session: AsyncSession,
    application: Application,
    policies: list[Policy],
    *,
    customer: str | None,
    end_user_id: uuid.UUID | None,
    is_test: bool,
    since: dict[str, str] | None = None,
) -> History:
    """Each policy's own counts for its history conditions, and the calls
    counted. A call counts for a policy if that policy's acting revision decided
    it, it was not overturned, and it came after the customer's last lift or
    dismissed proposal for that policy (`since`, by policy id)."""
    found = History()
    if customer is None:
        return found
    wanted = conditions(policies)
    if not wanted:
        return found
    now = time.time()
    try:
        complete: float | None = await _complete_since(now)
    except UNAVAILABLE:
        complete = None
    for policy_id, pairs in wanted.items():
        restarted = (since or {}).get(policy_id)
        for outcome, hours in sorted(pairs):
            start = now - hours * 3600
            if restarted:
                start = max(start, datetime.fromisoformat(restarted).timestamp())
            begin = datetime.fromtimestamp(start, UTC)
            calls: list[str] = []
            if complete is None or outcome not in COUNTED or end_user_id is None:
                calls = await _ledger(
                    session, application, customer=customer, policy_id=policy_id,
                    outcome=outcome, is_test=is_test, start=begin, end=None,
                )  # fmt: skip
                found.add(policy_id, outcome, hours, calls)
                continue
            if start < complete:
                calls = await _ledger(
                    session, application, customer=customer, policy_id=policy_id,
                    outcome=outcome, is_test=is_test, start=begin,
                    end=datetime.fromtimestamp(complete, UTC),
                )  # fmt: skip
            try:
                members = await client(Purpose.RATELIMIT).zrangebyscore(
                    key(end_user_id, policy_id, outcome, is_test),
                    f"({max(start, complete)}",
                    "+inf",
                )
            except UNAVAILABLE:
                logger.warning("counted decisions unavailable; counting from the ledger")
                calls = await _ledger(
                    session, application, customer=customer, policy_id=policy_id,
                    outcome=outcome, is_test=is_test, start=begin, end=None,
                )  # fmt: skip
                found.add(policy_id, outcome, hours, calls)
                continue
            noted = [m.decode() if isinstance(m, bytes) else str(m) for m in members]
            gone = await _overturned(session, application.organization_id, noted)
            calls += [c for c in noted if c not in gone and c not in calls]
            found.add(policy_id, outcome, hours, calls)
    return found


async def forget(end_user_id: uuid.UUID, policy_ids: set[str], call_id: uuid.UUID) -> None:
    """An overturned decision stops counting. The overturn itself is what
    every count reads, so a failure here changes nothing but memory."""
    try:
        redis = client(Purpose.RATELIMIT)
        for policy_id in policy_ids:
            for outcome in COUNTED:
                for is_test in (False, True):
                    await redis.zrem(key(end_user_id, policy_id, outcome, is_test), str(call_id))
    except UNAVAILABLE:
        logger.warning("could not drop an overturned decision from the count")


async def restart(end_user_id: uuid.UUID, policy_id: str, at: datetime) -> None:
    """A lift or dismissed proposal: what came before no longer counts. The
    count already starts from `history_since`; this frees the memory."""
    try:
        redis = client(Purpose.RATELIMIT)
        for outcome in COUNTED:
            for is_test in (False, True):
                await redis.zremrangebyscore(
                    key(end_user_id, policy_id, outcome, is_test), "-inf", at.timestamp()
                )
    except UNAVAILABLE:
        logger.warning("could not trim a restarted count")
