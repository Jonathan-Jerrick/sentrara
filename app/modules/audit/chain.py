"""The audit log's hash chain: one per organisation, like the ledger's, built by
the worker a moment after each event commits, with an Ed25519 checkpoint every
50 events.

The hash covers who, what, which target, when, from where, and the values before
and after, but never a customer identifier: those are lifted into `subjects`
(outside the hash) when the event is written, so an erasure rewrites `subjects`
and the chain still verifies. Events written before the chain existed are
lifted the same way as they are chained.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import signing
from app.core.config import get_settings
from app.core.hashing import GENESIS
from app.core.logging import get_logger
from app.db.models import AuditCheckpoint, AuditEvent
from app.db.session import session_scope

logger = get_logger(__name__)

HASH_VERSION = 1
COVERED = (
    "id",
    "organization_id",
    "seq",
    "at",
    "member_id",
    "action",
    "target_type",
    "target_id",
    "before",
    "after",
    "ip",
)
CHECKPOINT_EVERY = 50
BATCH = 500
# Not the ledger's namespace: the two chains of one organisation never wait on each other.
_LOCK_NAMESPACE = 4_919_002

# Keys whose string value is a company's customer id, and lists of them.
_SUBJECT_KEYS = frozenset({"external_id", "customer_id", "customer"})
_SUBJECT_LISTS = frozenset({"customers"})


def lift(
    before: dict[str, Any] | None, after: dict[str, Any] | None, subjects: dict[str, Any] | None
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None]:
    """Customer ids out of `before`/`after` into `subjects`, as placeholders."""
    found: dict[str, Any] = dict(subjects or {})

    def placeholder(value: str) -> str:
        for name, known in found.items():
            if known == value:
                return name
        name = f"subject:{len(found) + 1}"
        found[name] = value
        return name

    def walk(value: Any, key: str | None = None) -> Any:
        if isinstance(value, dict):
            return {k: walk(v, k) for k, v in value.items()}
        if isinstance(value, list):
            if key in _SUBJECT_LISTS:
                return [
                    placeholder(v) if isinstance(v, str) and not v.startswith("subject:") else v
                    for v in value
                ]
            return [walk(v) for v in value]
        if key in _SUBJECT_KEYS and isinstance(value, str) and not value.startswith("subject:"):
            return placeholder(value)
        return value

    lifted_before = walk(before) if before is not None else None
    lifted_after = walk(after) if after is not None else None
    return lifted_before, lifted_after, found or None


def resolve(value: Any, subjects: dict[str, Any] | None) -> Any:
    """Placeholders back to the ids, for a member allowed to read the log."""
    if not subjects:
        return value
    if isinstance(value, dict):
        return {k: resolve(v, subjects) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve(v, subjects) for v in value]
    if isinstance(value, str) and value in subjects:
        return subjects[value]
    return value


def _json(value: Any) -> str:
    if value is None:
        return ""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical(row: dict[str, Any]) -> dict[str, str]:
    """The covered fields as the exact strings that are hashed; exports carry these."""
    at = row["at"]
    if isinstance(at, datetime):
        at = at.astimezone(UTC).isoformat()
    return {
        "id": str(row["id"]),
        "organization_id": str(row["organization_id"]),
        "seq": str(row["seq"]),
        "at": str(at),
        "member_id": str(row["member_id"]) if row.get("member_id") else "",
        "action": str(row["action"]),
        "target_type": str(row["target_type"]),
        "target_id": str(row["target_id"]) if row.get("target_id") is not None else "",
        "before": _json(row.get("before")),
        "after": _json(row.get("after")),
        "ip": str(row.get("ip") or ""),
    }


def hash_canonical(fields: dict[str, str], prev_hash: str, version: int = HASH_VERSION) -> str:
    body = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(f"a{version}|{prev_hash}|{body}".encode()).hexdigest()


def _lock_key(organization_id: uuid.UUID) -> int:
    return (organization_id.int & 0x7FFF_FFFF) - 0x4000_0000


def _as_row(event: AuditEvent) -> dict[str, Any]:
    return {field: getattr(event, field) for field in COVERED}


async def chain_organization(session: AsyncSession, organization_id: uuid.UUID) -> int:
    """Chain this organisation's unchained events in the order they were written."""
    await session.execute(
        text("SELECT pg_advisory_xact_lock(:namespace, :organization)"),
        {"namespace": _LOCK_NAMESPACE, "organization": _lock_key(organization_id)},
    )
    head = (
        await session.execute(
            select(AuditEvent.seq, AuditEvent.row_hash)
            .where(AuditEvent.organization_id == organization_id, AuditEvent.seq.is_not(None))
            .order_by(AuditEvent.seq.desc())
            .limit(1)
        )
    ).first()
    seq = int(head[0]) if head else 0
    prev = str(head[1]) if head else GENESIS
    pending = (
        (
            await session.execute(
                select(AuditEvent)
                .where(AuditEvent.organization_id == organization_id, AuditEvent.seq.is_(None))
                .order_by(AuditEvent.ingest)
                .limit(BATCH)
            )
        )
        .scalars()
        .all()
    )
    key = get_settings().checkpoint_key
    for event in pending:
        event.before, event.after, event.subjects = lift(event.before, event.after, event.subjects)
        seq += 1
        event.seq = seq
        event.prev_hash = prev
        event.hash_version = HASH_VERSION
        # Hashed as Postgres will hand it back: JSONB normalises what it stores,
        # so the values go through one round of JSON first.
        row = _as_row(event)
        row["before"] = json.loads(_json(row["before"])) if row["before"] is not None else None
        row["after"] = json.loads(_json(row["after"])) if row["after"] is not None else None
        event.row_hash = hash_canonical(canonical(row), prev)
        prev = event.row_hash
        if seq % CHECKPOINT_EVERY == 0:
            signature = signing.sign(key, "audit", str(organization_id), seq, prev)
            session.add(
                AuditCheckpoint(
                    organization_id=organization_id,
                    seq=seq,
                    head_hash=prev,
                    algorithm=signing.ALGORITHM,
                    signature=signature,
                )
            )
    return len(pending)


async def chain_all() -> int:
    """One pass over every organisation with unchained events, each in its own
    transaction."""
    async with session_scope() as session:
        organizations = list(
            (
                await session.execute(
                    select(AuditEvent.organization_id)
                    .where(AuditEvent.seq.is_(None))
                    .group_by(AuditEvent.organization_id)
                )
            ).scalars()
        )
    done = 0
    for organization_id in organizations:
        try:
            async with session_scope() as session:
                done += await chain_organization(session, organization_id)
        except Exception:
            logger.exception(
                "could not chain audit events", extra={"organization_id": str(organization_id)}
            )
    return done


async def verify(
    session: AsyncSession, organization_id: uuid.UUID, *, limit: int = 5000
) -> dict[str, Any]:
    """Recompute the chain from the stored values, then check the checkpoints."""
    events = (
        (
            await session.execute(
                select(AuditEvent)
                .where(AuditEvent.organization_id == organization_id, AuditEvent.seq.is_not(None))
                .order_by(AuditEvent.seq)
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    unchained = int(
        (
            await session.execute(
                text(
                    "SELECT count(*) FROM audit.events WHERE organization_id = :o AND seq IS NULL"
                ),
                {"o": organization_id},
            )
        ).scalar_one()
    )
    result: dict[str, Any] = {"valid": True, "checked": 0, "unchained": unchained}
    prev = GENESIS
    expected_seq = 1
    for event in events:
        if event.seq != expected_seq or event.prev_hash != prev:
            result.update(
                valid=False,
                broken_at=str(event.id),
                seq=event.seq,
                reason="An event before this one was edited, deleted or inserted.",
            )
            break
        recomputed = hash_canonical(canonical(_as_row(event)), prev, int(event.hash_version or 1))
        if recomputed != event.row_hash:
            result.update(
                valid=False,
                broken_at=str(event.id),
                seq=event.seq,
                reason="This event's contents no longer match its hash.",
            )
            break
        prev = recomputed
        expected_seq += 1
        result["checked"] += 1
    result["head"] = prev
    result["truncated"] = len(events) == limit
    by_seq = {e.seq: e.row_hash for e in events}
    marks = (
        (
            await session.execute(
                select(AuditCheckpoint)
                .where(AuditCheckpoint.organization_id == organization_id)
                .order_by(AuditCheckpoint.seq)
            )
        )
        .scalars()
        .all()
    )
    public = signing.public_key_hex(get_settings().checkpoint_key)
    checked = []
    for mark in marks:
        if result["truncated"] and mark.seq > int(events[-1].seq or 0):
            continue
        present = by_seq.get(mark.seq)
        checked.append(
            {
                "seq": mark.seq,
                "at": mark.at.isoformat(),
                "signature_valid": signing.verify(
                    public, mark.signature, "audit", str(organization_id), mark.seq, mark.head_hash
                ),
                "row_present": present is not None,
                "row_matches": present == mark.head_hash,
            }
        )
    result["checkpoints"] = checked
    result["checkpoints_valid"] = all(
        c["signature_valid"] and c["row_present"] and c["row_matches"] for c in checked
    )
    result["last_signed_seq"] = max(
        (int(str(c["seq"])) for c in checked if c["signature_valid"] and c["row_matches"]),
        default=None,
    )
    return result
