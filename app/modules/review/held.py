"""Disputes for calls the worker has not written yet. A customer pressing "This was
a mistake" the moment a block arrives is the common case, and the record is still
on the stream, so the gateway remembers whose each recorded call is for ten
minutes. A dispute in that window is held in Redis and filed by the worker in the
same transaction that writes the call; one whose call never arrives expires."""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.core import jsonio
from app.core.logging import get_logger
from app.db.models import CallRecord, Dispute
from app.db.redis import UNAVAILABLE, Purpose, client
from app.db.session import session_scope
from app.providers.registry import DEMO

logger = get_logger(__name__)

# How long after its call a dispute is accepted before the record is written.
RECENT_S = 600
# How long a held dispute waits for its call: the worker may be down a while.
HOLD_S = 24 * 3600
# How long a claimed dispute still reads as open, while its filing commits.
FILING_S = 60


def _owner(application_id: Any, customer: str) -> str:
    # The customer id hashed: this key outlives nothing, but holds no id either.
    return f"{application_id}:{hashlib.sha256(customer.encode()).hexdigest()}"


def _call_key(call_id: Any) -> str:
    return f"call:owner:{call_id}"


def _held_key(call_id: Any) -> str:
    return f"dispute:held:{call_id}"


def _filing_key(call_id: Any) -> str:
    return f"dispute:filing:{call_id}"


async def remember(payload: dict[str, Any]) -> None:
    """After a record is queued: whose call it is, for ten minutes. Never raises."""
    customer = payload.get("customer_id")
    if not customer:
        return
    try:
        await client(Purpose.RATELIMIT).set(
            _call_key(payload["call_id"]),
            _owner(payload["application_id"], str(customer)),
            ex=RECENT_S,
        )
    except UNAVAILABLE:
        logger.warning("could not remember a call's owner; an early dispute waits for it")


async def owns(call_id: uuid.UUID, application_id: uuid.UUID, customer: str) -> bool:
    """Whether this customer of this application made this recent call."""
    try:
        found = await client(Purpose.RATELIMIT).get(_call_key(call_id))
    except UNAVAILABLE:
        return False
    if found is None:
        return False
    value = found.decode() if isinstance(found, bytes) else str(found)
    return value == _owner(application_id, customer)


@dataclass(slots=True)
class Held:
    id: uuid.UUID
    reason: str
    created_at: datetime


async def hold(call_id: uuid.UUID, reason: str) -> Held | None:
    """Hold a dispute for a call not yet written; None if one is already held."""
    held = Held(uuid.uuid4(), reason, datetime.now(UTC))
    value = jsonio.dumps(
        {"id": str(held.id), "reason": reason, "created_at": held.created_at.isoformat()}
    )
    stored = await client(Purpose.RATELIMIT).set(_held_key(call_id), value, ex=HOLD_S, nx=True)
    return held if stored else None


def _held(raw: bytes | str) -> Held:
    value = jsonio.loads(raw)
    return Held(
        uuid.UUID(value["id"]), str(value["reason"]), datetime.fromisoformat(value["created_at"])
    )


async def peek(call_id: uuid.UUID) -> Held | None:
    """A held dispute, or one being filed, left where it is. Held is read first:
    a claim between the two reads has already copied it to filing."""
    redis = client(Purpose.RATELIMIT)
    raw = await redis.get(_held_key(call_id))
    if raw is None:
        raw = await redis.get(_filing_key(call_id))
    return None if raw is None else _held(raw)


async def claim(call_id: uuid.UUID) -> Held | None:
    """Take a held dispute for filing; whoever claims it files it, once. Until the
    filing commits it still reads as open, so its status never answers 404."""
    async with client(Purpose.RATELIMIT).pipeline(transaction=True) as redis:
        redis.copy(_held_key(call_id), _filing_key(call_id), replace=True)
        redis.expire(_filing_key(call_id), FILING_S)
        redis.getdel(_held_key(call_id))
        *_, raw = await redis.execute()
    return None if raw is None else _held(raw)


def dispute_for(call: CallRecord, held: Held) -> Dispute:
    """The dispute a customer filed through the company's app, as it was held."""
    assert call.customer_id is not None
    return Dispute(
        id=held.id,
        organization_id=call.organization_id,
        application_id=call.application_id,
        call_id=call.call_id,
        customer_id=call.customer_id,
        reason=held.reason,
        is_test=call.is_test,
        demo=call.provider == DEMO.id,
        filed_by="customer",
        filed_by_member=None,
        created_at=held.created_at,
    )


async def attach(payloads: list[dict[str, Any]], *, accepted: set[uuid.UUID]) -> int:
    """The worker, after committing a batch: file the disputes held for its calls,
    with their review items. After the commit, never inside it: a dispute held
    before this looks is filed here, and one held after it finds the call written
    and is filed by the gateway; the claim is atomic, so never both."""
    from app.modules.review import service

    wanted = [
        uuid.UUID(str(p["call_id"]))
        for p in payloads
        if p.get("customer_id") and uuid.UUID(str(p["call_id"])) in accepted
    ]
    if not wanted:
        return 0
    try:
        async with client(Purpose.RATELIMIT).pipeline(transaction=False) as redis:
            for call_id in wanted:
                redis.exists(_held_key(call_id))
            present = await redis.execute()
    except UNAVAILABLE:
        logger.warning("held disputes unavailable; they expire unfiled")
        return 0
    filed = 0
    for call_id, exists in zip(wanted, present, strict=True):
        if not exists:
            continue
        claimed = await claim(call_id)
        if claimed is None:
            continue
        try:
            async with session_scope() as session:
                call = (
                    await session.execute(select(CallRecord).where(CallRecord.call_id == call_id))
                ).scalar_one()
                session.add(dispute_for(call, claimed))
                await session.flush()
                await service.queue(
                    session,
                    service.from_call(call, "dispute", dispute_id=claimed.id, raised_by=None),
                )
            filed += 1
        except IntegrityError:
            # A dispute is already open on the call (one per call).
            logger.info("a held dispute met an open one", extra={"call_id": str(call_id)})
        except Exception:
            logger.exception("could not file a held dispute", extra={"call_id": str(call_id)})
            await _put_back(call_id, claimed)
    return filed


async def _put_back(call_id: uuid.UUID, claimed: Held) -> None:
    """Hold it again for the next batch, so a database hiccup does not lose it."""
    value = jsonio.dumps(
        {
            "id": str(claimed.id),
            "reason": claimed.reason,
            "created_at": claimed.created_at.isoformat(),
        }
    )
    try:
        await client(Purpose.RATELIMIT).set(_held_key(call_id), value, ex=HOLD_S, nx=True)
    except UNAVAILABLE:
        logger.warning("a held dispute could not be put back", extra={"call_id": str(call_id)})
