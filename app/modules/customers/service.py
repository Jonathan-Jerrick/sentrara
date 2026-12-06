"""The company's customers, known only by the id its app sends: created on first
sight, with allowances per IST month, pending usage in Redis, and suspensions."""

from __future__ import annotations

import hashlib
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta, timezone
from decimal import Decimal
from typing import Any

from sqlalchemy import and_, func, insert, literal, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import AllowanceExhausted, CustomerSuspended, PolicyBlocked, RateLimited
from app.core.logging import get_logger
from app.db.models import (
    AllowanceTopUp,
    Application,
    CallRecord,
    CustomerUsage,
    EndUser,
    Policy,
    PolicyRevision,
)
from app.db.redis import UNAVAILABLE, Purpose, client, run_script
from app.db.session import session_scope
from app.modules.audit.events import record

logger = get_logger(__name__)

# India has no daylight saving, so a fixed offset is exact and needs no tz database.
IST = timezone(timedelta(hours=5, minutes=30), "IST")
# Allowances at or above this share used carry a warning.
WARN_AT = 0.8
# The parts of the prompt counted per customer. Output and reasoning already
# have their own columns.
REASON_COLUMNS = ("system", "history", "latest", "documents")


def month_of(at: datetime) -> date:
    return at.astimezone(IST).date().replace(day=1)


def seconds_until(day: date) -> float:
    """From now to midnight IST at the start of `day`: when an allowance resets."""
    reset = datetime(day.year, day.month, day.day, tzinfo=IST)
    return max(1.0, (reset - datetime.now(UTC)).total_seconds())


def next_month(month: date) -> date:
    return date(month.year + (month.month == 12), month.month % 12 + 1, 1)


async def resolve(application: Application, external_id: str, *, consent: bool) -> EndUser:
    """The customer row for this id, created on first sight, in its own transaction so
    a customer whose first call is refused still exists."""
    now = datetime.now(UTC)
    statement = (
        pg_insert(EndUser)
        .values(
            id=uuid.uuid4(),
            organization_id=application.organization_id,
            application_id=application.id,
            external_id=external_id,
            consent_training=consent,
            first_seen_at=now,
            last_seen_at=now,
        )
        .on_conflict_do_update(
            index_elements=[EndUser.application_id, EndUser.external_id],
            # A withdrawal through a data request outlasts any later header.
            set_={
                "last_seen_at": now,
                "consent_training": and_(
                    literal(consent), EndUser.__table__.c.consent_withdrawn_at.is_(None)
                ),
            },
        )
        .returning(EndUser)
        .execution_options(populate_existing=True)
    )
    async with session_scope() as own:
        customer: EndUser = (await own.scalars(statement)).one()
    return customer


async def suspend_by_policy(
    customer: EndUser, *, hours: int, policy_id: str | None, policy_name: str | None
) -> datetime:
    """A policy's `suspend` action: the same suspension a person can set, in
    its own transaction so it holds when the call that caused it is refused.
    Never shortens one already in place."""
    until = datetime.now(UTC) + timedelta(hours=hours)
    async with session_scope() as own:
        row = await own.get(EndUser, customer.id)
        if row is None:
            return until
        before = row.suspended_until
        if before is not None and before >= until:
            return before
        row.suspended_until = until
        row.suspension_reason = f"Policy: {policy_name or 'unnamed'}"[:200]
        row.suspended_by_policy_id = uuid.UUID(policy_id) if policy_id else None
        row.suspended_by_member_id = None
        record(
            own,
            organization_id=row.organization_id,
            member_id=None,
            action="customer.suspended",
            target_type="end_user",
            target_id=row.id,
            before={"suspended_until": before.isoformat() if before else None},
            after={"suspended_until": until.isoformat(), "by_policy": policy_id, "hours": hours},
        )
    return until


def restart_history(customer: EndUser, policy_id: str, at: datetime) -> None:
    """A policy's history count for this customer starts again from `at`."""
    customer.history_since = {**(customer.history_since or {}), policy_id: at.isoformat()}


def lift(customer: EndUser) -> dict[str, Any]:
    """Clear a suspension. One a policy set also restarts that policy's history
    count, so the blocks before the lift cannot suspend the customer again."""
    before = {
        "suspended_until": customer.suspended_until.isoformat()
        if customer.suspended_until
        else None,
        "by_policy": str(customer.suspended_by_policy_id)
        if customer.suspended_by_policy_id
        else None,
    }
    if customer.suspended_by_policy_id is not None:
        restart_history(customer, str(customer.suspended_by_policy_id), datetime.now(UTC))
    customer.suspended_until = None
    customer.suspension_reason = None
    customer.suspended_by_policy_id = None
    customer.suspended_by_member_id = None
    return before


def suspended_until(customer: EndUser) -> datetime | None:
    until = customer.suspended_until
    return until if until is not None and until > datetime.now(UTC) else None


@dataclass(slots=True)
class Allowance:
    """This month's position. `limit` is None when there is no allowance."""

    limit: int | None
    top_up: int
    used: int
    resets_on: date

    @property
    def total(self) -> int | None:
        return None if self.limit is None else self.limit + self.top_up

    @property
    def left(self) -> int | None:
        return None if self.total is None else max(0, self.total - self.used)

    @property
    def exhausted(self) -> bool:
        return self.left is not None and self.left <= 0

    @property
    def warning(self) -> bool:
        return self.total is not None and self.total > 0 and self.used >= WARN_AT * self.total

    def as_json(self) -> dict[str, Any]:
        return {
            "limit": self.limit,
            "top_up": self.top_up,
            "used": self.used,
            "left": self.left,
            "resets_on": self.resets_on.isoformat(),
            "warning": self.warning,
        }


def base_allowance(application: Application, customer: EndUser) -> int | None:
    """The override if set, else the application's default. Zero means none."""
    limit = (
        customer.allowance_override
        if customer.allowance_override is not None
        else application.default_monthly_allowance_tokens
    )
    return limit or None


async def top_ups(session: AsyncSession, customer: EndUser, month: date) -> int:
    return int(
        (
            await session.execute(
                select(func.coalesce(func.sum(AllowanceTopUp.tokens), 0)).where(
                    AllowanceTopUp.organization_id == customer.organization_id,
                    AllowanceTopUp.end_user_id == customer.id,
                    AllowanceTopUp.month == month,
                )
            )
        ).scalar_one()
    )


async def usage(
    session: AsyncSession, customer: EndUser, month: date, *, is_test: bool
) -> CustomerUsage | None:
    return await session.get(CustomerUsage, (customer.id, month, is_test))


async def allowance(
    session: AsyncSession, application: Application, customer: EndUser, *, is_test: bool
) -> Allowance:
    month = month_of(datetime.now(UTC))
    # Pending first, then written: a call the worker handles between the two
    # reads is counted twice for that instant, never zero.
    held = await pending(customer.id, month, is_test=is_test)
    row = await usage(session, customer, month, is_test=is_test)
    written = int(row.tokens_in + row.tokens_out) if row else 0
    return Allowance(
        limit=base_allowance(application, customer),
        top_up=await top_ups(session, customer, month),
        used=written + held,
        resets_on=next_month(month),
    )


# ---------------------------------------------------------------------------
# pending usage: recorded, not yet written by the worker
# ---------------------------------------------------------------------------

# Outlasts any normal worker backlog; an entry a crashed worker never cleared
# over-counts the customer for at most this long.
_PENDING_TTL_S = 3600


def _counts(payload: dict[str, Any]) -> bool:
    """Whether a record adds to its customer's usage. One rule for the
    gateway's pending count and the worker's written one."""
    return bool(payload.get("end_user_id")) and payload.get("status") not in ("blocked", "refused")


def _pending_key(end_user_id: Any, month: date, is_test: bool) -> str:
    return f"pending:{end_user_id}:{month:%Y-%m}:{'test' if is_test else 'live'}"


def _pending_key_of(payload: dict[str, Any]) -> str:
    at = payload["created_at"]
    at = datetime.fromisoformat(at) if isinstance(at, str) else at
    return _pending_key(payload["end_user_id"], month_of(at), bool(payload.get("is_test")))


def _tokens(payload: dict[str, Any]) -> int:
    return int(payload.get("tokens_in") or 0) + int(payload.get("tokens_out") or 0)


def _member(payload: dict[str, Any]) -> str:
    # The call id makes holding the same call twice count it once; the tokens
    # travel in the member so one sorted set holds both the amount and the age.
    return f"{payload['call_id']}:{_tokens(payload)}"


async def hold(payload: dict[str, Any], reservation: Reservation | None = None) -> None:
    """Count a just-recorded call until the worker writes it, in the same step
    that drops its reservation, so it is never counted twice or not at all."""
    counted = _counts(payload) and _tokens(payload) > 0
    if not counted and reservation is None:
        return
    now = time.time()
    try:
        async with client(Purpose.RATELIMIT).pipeline(transaction=True) as redis:
            if reservation is not None:
                redis.zrem(reservation.key, reservation.member)
            if counted:
                key = _pending_key_of(payload)
                redis.zadd(key, {_member(payload): now})
                redis.zremrangebyscore(key, "-inf", now - _PENDING_TTL_S)
                # Only tidies an idle customer's key away; each entry's own age is
                # what bounds it.
                redis.expire(key, _PENDING_TTL_S)
            await redis.execute()
        if reservation is not None:
            reservation.settled = True
    except UNAVAILABLE:
        logger.warning("pending usage unavailable; allowance trails the worker")


# ---------------------------------------------------------------------------
# reservations: what a call may still use, taken before it is forwarded
# ---------------------------------------------------------------------------

# Atomic, so parallel calls cannot each see room the others are about to use:
# drops aged pending entries and expired reservations, adds up written usage
# (passed in), pending and reserved, refuses a prompt that does not fit, and
# reserves the prompt plus as much of the answer cap as fits, never less than the
# floor: an answer cut to a handful of tokens helps nobody, so a customer's last
# call may run past the limit by at most the floor.
_RESERVE = """
local now = tonumber(ARGV[1])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - tonumber(ARGV[2]))
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now)
local used = tonumber(ARGV[3])
for _, member in ipairs(redis.call('ZRANGE', KEYS[1], 0, -1)) do
  used = used + tonumber(string.match(member, ':(%d+)$'))
end
for _, member in ipairs(redis.call('ZRANGE', KEYS[2], 0, -1)) do
  used = used + tonumber(string.match(member, ':(%d+)$'))
end
local left = tonumber(ARGV[4]) - used
local prompt = tonumber(ARGV[5])
local cap = tonumber(ARGV[6])
local floor = math.min(cap, tonumber(ARGV[7]))
if left < prompt then
  return {0, 0, left}
end
local granted = math.max(math.min(cap, left - prompt), floor)
redis.call('ZADD', KEYS[2], now + tonumber(ARGV[8]), ARGV[9] .. ':' .. (prompt + granted))
redis.call('EXPIRE', KEYS[2], tonumber(ARGV[8]))
return {1, granted, left}
"""


@dataclass(slots=True)
class Reservation:
    """Tokens set aside for one call until it is recorded or fails."""

    key: str
    member: str
    # The answer cap the reservation covers; lower than asked when it was lowered.
    cap: int
    lowered: bool
    settled: bool = False


def _reservation_key(end_user_id: Any, month: date, is_test: bool) -> str:
    return f"resv:{end_user_id}:{month:%Y-%m}:{'test' if is_test else 'live'}"


async def reserve(
    session: AsyncSession,
    application: Application,
    customer: EndUser,
    *,
    is_test: bool,
    call_id: uuid.UUID,
    prompt_tokens: int,
    answer_cap: int,
    floor: int,
    ttl_s: int,
) -> Reservation | None:
    """Set aside the prompt's estimate and the answer cap against what is left
    this month, or refuse (429 `allowance_exhausted`). None when the customer
    has no allowance. Redis unavailable lets the call through on the earlier
    check alone, as the pending count does."""
    month = month_of(datetime.now(UTC))
    limit = base_allowance(application, customer)
    if limit is None:
        return None
    row = await usage(session, customer, month, is_test=is_test)
    written = int(row.tokens_in + row.tokens_out) if row else 0
    total = limit + await top_ups(session, customer, month)
    key = _reservation_key(customer.id, month, is_test)
    try:
        granted, cap, _ = await run_script(
            Purpose.RATELIMIT,
            _RESERVE,
            [_pending_key(customer.id, month, is_test), key],
            [
                time.time(),
                _PENDING_TTL_S,
                written,
                total,
                prompt_tokens,
                answer_cap,
                floor,
                ttl_s,
                call_id,
            ],
        )
    except UNAVAILABLE:
        logger.warning("allowance reservation unavailable; call checked on usage alone")
        return None
    resets_on = next_month(month)
    if not int(granted):
        raise AllowanceExhausted(resets_on.isoformat(), retry_after_s=seconds_until(resets_on))
    cap = int(cap)
    return Reservation(
        key=key,
        member=f"{call_id}:{prompt_tokens + cap}",
        cap=cap,
        lowered=cap < answer_cap,
    )


async def release_reservation(reservation: Reservation | None) -> None:
    """A call that ended without a record to settle it: its tokens go back."""
    if reservation is None or reservation.settled:
        return
    try:
        await client(Purpose.RATELIMIT).zrem(reservation.key, reservation.member)
        reservation.settled = True
    except UNAVAILABLE:
        logger.warning("could not release a reservation; it expires on its own")


async def release(payloads: list[dict[str, Any]]) -> None:
    """Stop holding calls the worker has dealt with, written or not."""
    held: dict[str, list[str]] = {}
    for payload in payloads:
        try:
            if _counts(payload) and _tokens(payload) > 0:
                held.setdefault(_pending_key_of(payload), []).append(_member(payload))
        except (KeyError, TypeError, ValueError):
            continue
    if not held:
        return
    try:
        redis = client(Purpose.RATELIMIT)
        for key, members in held.items():
            await redis.zrem(key, *members)
    except UNAVAILABLE:
        logger.warning("could not release pending usage; it ages out on its own")


async def pending(end_user_id: uuid.UUID, month: date, *, is_test: bool) -> int:
    key = _pending_key(end_user_id, month, is_test)
    try:
        async with client(Purpose.RATELIMIT).pipeline(transaction=True) as redis:
            redis.zremrangebyscore(key, "-inf", time.time() - _PENDING_TTL_S)
            redis.zrange(key, 0, -1)
            _, members = await redis.execute()
    except UNAVAILABLE:
        return 0
    return sum(int(str(member).rsplit(":", 1)[1]) for member in members)


async def check_rate(application: Application, external_id: str) -> None:
    """A fixed window per customer. Fails open like the per-key limiter; the
    record-stream check ahead of it already refuses calls when Redis is down."""
    limit = application.customer_rpm_limit
    if limit <= 0:
        return
    window = int(time.time() // 60)
    who = hashlib.sha256(external_id.encode()).hexdigest()[:24]
    key = f"crl:{application.id}:{who}:{window}"
    try:
        redis = client(Purpose.RATELIMIT)
        used = await redis.incr(key)
        if used == 1:
            await redis.expire(key, 90)
    except UNAVAILABLE:
        logger.warning("customer rate limiter unavailable, request allowed through")
        return
    if used > limit:
        raise RateLimited(
            "Too many requests. Please wait a moment and try again.",
            retry_after_s=60 - (time.time() % 60),
        )


async def record_usage(
    session: AsyncSession, payloads: list[dict[str, Any]], *, accepted: set[uuid.UUID]
) -> int:
    """Add the accepted records' tokens to their customers' monthly rows.

    Inside a savepoint, like detector telemetry: usage can be rebuilt from the
    ledger, so failing here must not cost the ledger the records themselves.
    """
    totals: dict[tuple[uuid.UUID, date, bool], dict[str, Any]] = {}
    for payload in payloads:
        try:
            # Blocked and refused calls stopped before the provider: nothing was used.
            if uuid.UUID(str(payload["call_id"])) not in accepted or not _counts(payload):
                continue
            at = payload["created_at"]
            at = datetime.fromisoformat(at) if isinstance(at, str) else at
            key = (
                uuid.UUID(str(payload["end_user_id"])),
                month_of(at),
                bool(payload.get("is_test")),
            )
            entry = totals.setdefault(
                key,
                {
                    "organization_id": uuid.UUID(str(payload["organization_id"])),
                    "application_id": uuid.UUID(str(payload["application_id"])),
                    "tokens_in": 0,
                    "tokens_out": 0,
                    "tokens_reasoning": 0,
                    "tokens_system": 0,
                    "tokens_history": 0,
                    "tokens_latest": 0,
                    "tokens_documents": 0,
                    "calls": 0,
                    "cost_usd": Decimal(0),
                },
            )
            entry["tokens_in"] += int(payload.get("tokens_in") or 0)
            entry["tokens_out"] += int(payload.get("tokens_out") or 0)
            entry["tokens_reasoning"] += int(payload.get("tokens_reasoning") or 0)
            by_reason = payload.get("usage_by_reason") or {}
            for reason in REASON_COLUMNS:
                entry[f"tokens_{reason}"] += int(by_reason.get(reason) or 0)
            entry["calls"] += 1
            entry["cost_usd"] += Decimal(str(payload.get("cost_usd") or 0))
        except Exception:
            logger.exception("could not derive usage", extra={"call_id": payload.get("call_id")})

    if not totals:
        return 0
    try:
        async with session.begin_nested():
            for (end_user_id, month, is_test), entry in totals.items():
                statement = pg_insert(CustomerUsage).values(
                    end_user_id=end_user_id, month=month, is_test=is_test, **entry
                )
                excluded = statement.excluded
                await session.execute(
                    statement.on_conflict_do_update(
                        index_elements=[
                            CustomerUsage.end_user_id,
                            CustomerUsage.month,
                            CustomerUsage.is_test,
                        ],
                        set_={
                            "tokens_in": CustomerUsage.tokens_in + excluded.tokens_in,
                            "tokens_out": CustomerUsage.tokens_out + excluded.tokens_out,
                            "tokens_reasoning": CustomerUsage.tokens_reasoning
                            + excluded.tokens_reasoning,
                            **{
                                f"tokens_{reason}": getattr(CustomerUsage, f"tokens_{reason}")
                                + getattr(excluded, f"tokens_{reason}")
                                for reason in REASON_COLUMNS
                            },
                            "calls": CustomerUsage.calls + excluded.calls,
                            "cost_usd": CustomerUsage.cost_usd + excluded.cost_usd,
                            "updated_at": func.now(),
                        },
                    )
                )
    except Exception:
        logger.exception("could not write usage", extra={"rows": len(totals)})
        return 0
    return len(totals)


async def grant_top_up(
    session: AsyncSession,
    customer: EndUser,
    *,
    tokens: int,
    reason: str,
    granted_by: uuid.UUID,
) -> None:
    await session.execute(
        insert(AllowanceTopUp).values(
            organization_id=customer.organization_id,
            application_id=customer.application_id,
            end_user_id=customer.id,
            month=month_of(datetime.now(UTC)),
            tokens=tokens,
            reason=reason,
            granted_by=granted_by,
        )
    )


# What a refused customer was told, for the refusals that carry a message of their own.
REFUSAL_MESSAGES = {
    "allowance_exhausted": AllowanceExhausted("").message.split(" It resets")[0],
}


async def rule_messages(
    session: AsyncSession, organization_id: uuid.UUID, calls: Sequence[CallRecord]
) -> tuple[dict[uuid.UUID, str], dict[tuple[uuid.UUID, int, str], str]]:
    """The deciding policies' display names, and each rule's customer message by
    (policy, version, rule)."""
    policy_ids = {c.policy_id for c in calls if c.policy_id}
    if not policy_ids:
        return {}, {}
    names = {
        pid: name
        for pid, name in (
            await session.execute(
                select(Policy.id, Policy.display_name).where(
                    Policy.organization_id == organization_id, Policy.id.in_(policy_ids)
                )
            )
        ).tuples()
    }
    messages: dict[tuple[uuid.UUID, int, str], str] = {}
    for revision in (
        await session.execute(
            select(PolicyRevision).where(
                PolicyRevision.organization_id == organization_id,
                PolicyRevision.policy_id.in_(policy_ids),
            )
        )
    ).scalars():
        for rule in revision.definition.get("rules") or []:
            if rule.get("customer_message"):
                messages[(revision.policy_id, revision.version, str(rule.get("id")))] = rule[
                    "customer_message"
                ]
    return names, messages


def shown_message(call: CallRecord, messages: dict[tuple[uuid.UUID, int, str], str]) -> str | None:
    """The message the customer saw on this call, if any."""
    if call.status == "refused":
        until = ((call.signals or {}).get("suspension") or {}).get("until")
        if call.error_code == "customer_suspended" and until:
            return CustomerSuspended(datetime.fromisoformat(until)).message
        return REFUSAL_MESSAGES.get(call.error_code or "")
    if call.policy_mode != "enforce" or call.outcome == "allowed" or not call.policy_id:
        return None
    decided = (call.signals or {}).get("decided_by") or {}
    version = int(decided.get("version") or 0)
    for rule in decided.get("rules") or []:
        if (key := (call.policy_id, version, str(rule))) in messages:
            return messages[key]
    return PolicyBlocked(None).message if call.outcome == "blocked" else None
