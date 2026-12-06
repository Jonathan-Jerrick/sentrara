"""Turning queued calls into hash-chained rows.

There is one chain per organisation. Appending to it is a read-then-write: take
the head, link to it, insert. Two workers draining the same organisation at once
would both read the same head and claim the same sequence number, so the append
is serialised with a transaction-scoped advisory lock keyed on the organisation.
Busy organisations never wait on each other, and Postgres releases the lock at
commit whether that commit succeeds or fails.

A whole batch is chained under one lock and one transaction. Taking the lock per
record would multiply the round trips by the batch size for no extra safety.

Idempotency is enforced on `call_id`: a record redelivered after a crash does
nothing rather than adding a second link to the chain.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import signing
from app.core.config import get_settings
from app.core.hashing import CURRENT_HASH_VERSION, GENESIS, row_hash
from app.core.logging import get_logger
from app.db.models import CallRecord, Checkpoint

logger = get_logger(__name__)

# Numeric scales, read off the model so the hash and the column can never
# disagree about how many decimal places a value has.
SCALES: dict[str, int] = {
    column.name: scale
    for column in CallRecord.__table__.columns
    if isinstance(scale := getattr(column.type, "scale", None), int)
}

# An arbitrary namespace, so this lock cannot collide with an advisory lock
# taken anywhere else for an unrelated reason.
_LOCK_NAMESPACE = 4_919_001

# How often the chain head is signed. Frequent enough that a truncation loses
# little coverage, rare enough that it is not a write on every call.
CHECKPOINT_EVERY = 50


def lock_key(organization_id: uuid.UUID) -> int:
    """A signed 32-bit integer derived from the organisation id.

    Postgres advisory locks take int4 pairs. A collision between two
    organisations would only make one wait briefly for the other.
    """
    return (organization_id.int & 0x7FFF_FFFF) - 0x4000_0000


async def append_batch(
    session: AsyncSession, organization_id: uuid.UUID, payloads: list[dict[str, Any]]
) -> set[uuid.UUID]:
    """Chain and insert one organisation's records. Returns the call ids that were new.

    The ids rather than a count, because derived telemetry has to be written
    for exactly the records that were, and a redelivered record must produce no
    second row anywhere.
    """
    if not payloads:
        return set()

    await session.execute(
        text("SELECT pg_advisory_xact_lock(:namespace, :organization)"),
        {"namespace": _LOCK_NAMESPACE, "organization": lock_key(organization_id)},
    )

    head = (
        await session.execute(
            select(CallRecord.seq, CallRecord.row_hash)
            .where(CallRecord.organization_id == organization_id)
            .order_by(CallRecord.seq.desc())
            .limit(1)
        )
    ).first()

    seq = (head[0] if head else 0) + 1
    prev = head[1] if head else GENESIS

    rows: list[dict[str, Any]] = []
    for payload in payloads:
        row = to_row(payload, seq=seq, prev_hash=prev)
        rows.append(row)
        prev = row["row_hash"]
        seq += 1

    inserted = (
        await session.execute(
            insert(CallRecord)
            .on_conflict_do_nothing(index_elements=["call_id", "created_at"])
            .returning(CallRecord.seq, CallRecord.call_id),
            rows,
        )
    ).all()

    # A redelivered record consumed no sequence number, so it must not move the
    # checkpoint either. RETURNING yields nothing for the rows the conflict
    # clause swallowed, which is how a replay is recognised.
    sequences = {row[0] for row in inserted}
    for crossed in sorted(s for s in sequences if s % CHECKPOINT_EVERY == 0):
        head_hash = next(r["row_hash"] for r in rows if r["seq"] == crossed)
        _checkpoint(session, organization_id, seq=crossed, head_hash=head_hash)

    return {row[1] for row in inserted}


def _checkpoint(
    session: AsyncSession, organization_id: uuid.UUID, *, seq: int, head_hash: str
) -> None:
    """Sign the chain head with a key the database does not hold.

    The chain alone cannot detect a truncate-and-recompute, because whoever has
    write access can rebuild a consistent chain over whatever rows they left
    behind. They cannot rebuild these signatures without the signing key, so a
    rewritten chain stops matching the checkpoints already issued over it.
    """
    signature = signing.sign(
        get_settings().checkpoint_key, "ledger", str(organization_id), seq, head_hash
    )
    session.add(
        Checkpoint(
            organization_id=organization_id,
            seq=seq,
            head_hash=head_hash,
            record_count=seq,
            algorithm=signing.ALGORITHM,
            signature=signature,
            signed=signature is not None,
        )
    )


def to_row(payload: dict[str, Any], *, seq: int, prev_hash: str) -> dict[str, Any]:
    created_at = payload["created_at"]
    if isinstance(created_at, str):
        created_at = datetime.fromisoformat(created_at)
    cost = payload.get("cost_usd")

    row: dict[str, Any] = {
        "call_id": uuid.UUID(str(payload["call_id"])),
        "created_at": created_at,
        "organization_id": uuid.UUID(str(payload["organization_id"])),
        "application_id": uuid.UUID(str(payload["application_id"])),
        "api_key_id": uuid.UUID(str(payload["api_key_id"])) if payload.get("api_key_id") else None,
        "is_test": bool(payload.get("is_test") or False),
        "seq": seq,
        "route": payload.get("route") or "chat.completions",
        "provider": payload["provider"],
        "model": payload["model"],
        "status": payload.get("status") or "ok",
        "tokens_in": int(payload.get("tokens_in") or 0),
        "tokens_out": int(payload.get("tokens_out") or 0),
        "tokens_reasoning": int(payload.get("tokens_reasoning") or 0),
        # An unpriced model records zero cost and is distinguishable by
        # `signals.priced == false` rather than by a guessed number.
        "cost_usd": Decimal(str(cost)) if cost is not None else Decimal(0),
        "latency_ms": Decimal(str(payload.get("latency_ms") or 0)),
        "ttft_ms": (
            Decimal(str(payload["ttft_ms"])) if payload.get("ttft_ms") is not None else None
        ),
        "overhead_ms": Decimal(str(payload.get("overhead_ms") or 0)),
        "prompt_sha256": payload["prompt_sha256"],
        "response_sha256": payload.get("response_sha256") or "",
        "risk_score": Decimal(str(payload.get("risk_score") or 0)),
        "outcome": payload.get("outcome") or "allowed",
        "signals": payload.get("signals") or {},
        "policy_id": uuid.UUID(str(payload["policy_id"])) if payload.get("policy_id") else None,
        "policy_mode": payload.get("policy_mode"),
        "policy_version": (
            int(payload["policy_version"]) if payload.get("policy_version") is not None else None
        ),
        "shadow_outcome": payload.get("shadow_outcome"),
        "customer_id": payload.get("customer_id"),
        "session_id": payload.get("session_id"),
        "idempotency_key": payload.get("idempotency_key"),
        "error_code": payload.get("error_code"),
        "finish_reason": payload.get("finish_reason"),
        # This dict is an explicit field list: a column the model has but this
        # omits is not a write error, it is a row that quietly takes the column
        # default forever.
        "cache_hit": bool(payload.get("cache_hit") or False),
        "detectors": payload.get("detectors") or {},
        "redactions": int(payload.get("redactions") or 0),
        "consent_training": bool(payload.get("consent_training") or False),
        "usage_by_reason": payload.get("usage_by_reason") or {},
        "prev_hash": prev_hash,
        "hash_version": CURRENT_HASH_VERSION,
    }

    # The whole row: version 3 derives the findings digest from `signals`.
    row["row_hash"] = row_hash(row, prev_hash, scales=SCALES, version=row["hash_version"])
    return row
