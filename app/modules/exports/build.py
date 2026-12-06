"""Exports of call records (metadata only) and audit events, with their proof.

A chain is per organisation, so an export is a contiguous run of one
organisation's chain: from the first record in the date range to the last, by
sequence number (a record can be written a moment after a later-numbered one
was made, so a few rows at the edges may sit just outside the range). Each row
carries its covered fields exactly as they were hashed, its previous hash and
its hash; the proof carries the hash the run starts from, its head, and every
checkpoint signature inside it, with the public key. `infra/verify_export.py`
checks all of it offline without trusting the website.
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import secrets
import uuid
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import orjson
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import csvsafe, signing
from app.core.config import get_settings
from app.core.hashing import (
    CURRENT_HASH_VERSION,
    canonical_fields,
    canonical_findings,
    covered_fields,
)
from app.db.models import AuditCheckpoint, AuditEvent, CallRecord, Checkpoint, Member
from app.modules.audit import chain as audit_chain
from app.modules.ledger.writer import SCALES

FORMAT = "sentrara-export/1"
# Built in the request up to this many rows; past it, by the worker.
INLINE_ROWS = 5_000
MAX_ROWS = 200_000

# Carried for reading, never message text. Under hash version 3 only the
# customer id and session id are outside the hash; `findings` is the canonical
# string whose SHA-256 version 3 covers, so the verifier can tie the two.
LEDGER_EXTRA = ("customer_id", "session_id", "findings")
AUDIT_EXTRA = ("member", "subjects")


@dataclass(slots=True)
class Built:
    content: bytes
    filename: str
    rows: int
    proof: dict[str, Any]


async def _seq_range(
    session: AsyncSession, model: Any, organization_id: uuid.UUID, since: datetime, until: datetime
) -> tuple[int | None, int | None]:
    at = model.created_at if model is CallRecord else model.at
    row = (
        await session.execute(
            select(func.min(model.seq), func.max(model.seq)).where(
                model.organization_id == organization_id,
                model.seq.is_not(None),
                at >= since,
                at < until,
            )
        )
    ).one()
    return row[0], row[1]


async def count_rows(
    session: AsyncSession, kind: str, organization_id: uuid.UUID, since: datetime, until: datetime
) -> int:
    model = CallRecord if kind == "calls" else AuditEvent
    first, last = await _seq_range(session, model, organization_id, since, until)
    return 0 if first is None or last is None else int(last - first + 1)


def _proof(
    chain: str,
    organization_id: uuid.UUID,
    since: datetime,
    until: datetime,
    rows: list[dict[str, Any]],
    marks: list[Any],
    covered: dict[str, list[str]],
) -> dict[str, Any]:
    key = get_settings().checkpoint_key
    public = signing.public_key_hex(key)
    exported_at = datetime.now(UTC).isoformat()
    head = (
        {
            "last_seq": rows[-1]["seq"],
            "head_hash": rows[-1]["row_hash"],
            "exported_at": exported_at,
            "algorithm": signing.ALGORITHM,
            "signature": signing.sign_bytes(
                key,
                signing.export_material(
                    chain, str(organization_id), rows[-1]["seq"], rows[-1]["row_hash"], exported_at
                ),
            ),
        }
        if rows
        else None
    )
    return {
        "format": FORMAT,
        "chain": chain,
        "organization_id": str(organization_id),
        "from": since.isoformat(),
        "to": until.isoformat(),
        "exported_at": exported_at,
        "rows": len(rows),
        "first_seq": rows[0]["seq"] if rows else None,
        "last_seq": rows[-1]["seq"] if rows else None,
        "start_hash": rows[0]["prev_hash"] if rows else None,
        "head_hash": rows[-1]["row_hash"] if rows else None,
        "covered_fields": covered,
        "hash_rule": (
            "sha256('v{version}|{prev_hash}|' + json of the covered fields, keys sorted, "
            "separators (',', ':'), not ASCII-escaped)"
            if chain == "ledger"
            else "sha256('a{version}|{prev_hash}|' + json of the covered fields, keys sorted, "
            "separators (',', ':'), not ASCII-escaped)"
        ),
        "signature_rule": "ed25519 over 'sentrara-checkpoint|{chain}|{organization_id}|{seq}|{head_hash}'",
        "export_signature_rule": (
            "ed25519 over "
            "'sentrara-export|{chain}|{organization_id}|{last_seq}|{head_hash}|{exported_at}'"
        ),
        # Signed now, over the last row: every export carries a signature over its
        # whole length, however short.
        "export_signature": head,
        "public_key": public,
        "checkpoints": [
            {
                "seq": mark.seq,
                "head_hash": mark.head_hash,
                "algorithm": mark.algorithm,
                "signature": mark.signature,
            }
            for mark in marks
        ],
    }


async def ledger_rows(
    session: AsyncSession, organization_id: uuid.UUID, since: datetime, until: datetime
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    first, last = await _seq_range(session, CallRecord, organization_id, since, until)
    records: list[CallRecord] = []
    marks: list[Any] = []
    if first is not None and last is not None:
        records = list(
            (
                await session.execute(
                    select(CallRecord)
                    .where(
                        CallRecord.organization_id == organization_id,
                        CallRecord.seq >= first,
                        CallRecord.seq <= last,
                    )
                    .order_by(CallRecord.seq)
                )
            ).scalars()
        )
        marks = list(
            (
                await session.execute(
                    select(Checkpoint)
                    .where(
                        Checkpoint.organization_id == organization_id,
                        Checkpoint.seq >= first,
                        Checkpoint.seq <= last,
                    )
                    .order_by(Checkpoint.seq)
                )
            ).scalars()
        )
    rows = []
    versions: set[int] = set()
    for record in records:
        values = {c.name: getattr(record, c.name) for c in CallRecord.__table__.columns}
        version = int(record.hash_version)
        versions.add(version)
        hashed = canonical_fields(values, SCALES, version)
        extra: dict[str, Any] = {
            "customer_id": record.customer_id,
            "session_id": record.session_id,
            "findings": canonical_findings(record.signals),
        }
        rows.append(
            {
                "seq": record.seq,
                "hash_version": version,
                "prev_hash": record.prev_hash,
                "row_hash": record.row_hash,
                "covered": hashed,
                "extra": extra,
            }
        )
    covered = {str(v): list(covered_fields(v)) for v in sorted(versions or {CURRENT_HASH_VERSION})}
    return rows, _proof("ledger", organization_id, since, until, rows, marks, covered)


async def audit_rows(
    session: AsyncSession, organization_id: uuid.UUID, since: datetime, until: datetime
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    first, last = await _seq_range(session, AuditEvent, organization_id, since, until)
    events: list[tuple[AuditEvent, str | None]] = []
    marks: list[Any] = []
    if first is not None and last is not None:
        events = [
            (event, username)
            for event, username in (
                await session.execute(
                    select(AuditEvent, Member.username)
                    .outerjoin(Member, Member.id == AuditEvent.member_id)
                    .where(
                        AuditEvent.organization_id == organization_id,
                        AuditEvent.seq >= first,
                        AuditEvent.seq <= last,
                    )
                    .order_by(AuditEvent.seq)
                )
            ).all()
        ]
        marks = list(
            (
                await session.execute(
                    select(AuditCheckpoint)
                    .where(
                        AuditCheckpoint.organization_id == organization_id,
                        AuditCheckpoint.seq >= first,
                        AuditCheckpoint.seq <= last,
                    )
                    .order_by(AuditCheckpoint.seq)
                )
            ).scalars()
        )
    rows = [
        {
            "seq": event.seq,
            "hash_version": int(event.hash_version or audit_chain.HASH_VERSION),
            "prev_hash": event.prev_hash,
            "row_hash": event.row_hash,
            "covered": audit_chain.canonical(
                {field: getattr(event, field) for field in audit_chain.COVERED}
            ),
            "extra": {
                "member": username,
                "subjects": orjson.dumps(event.subjects).decode() if event.subjects else "",
            },
        }
        for event, username in events
    ]
    covered = {str(audit_chain.HASH_VERSION): list(audit_chain.COVERED)}
    return rows, _proof("audit", organization_id, since, until, rows, marks, covered)


def pseudonymise(rows: list[dict[str, Any]]) -> None:
    """Customer ids as pseudonyms: the same customer reads the same throughout one
    file, and the HMAC key is random and dropped, so two files cannot be joined.
    The id sits outside the row hash, so the proof still verifies."""
    key = secrets.token_bytes(32)
    for row in rows:
        real = row["extra"].get("customer_id")
        if real:
            digest = hmac.new(key, str(real).encode(), hashlib.sha256).hexdigest()
            row["extra"]["customer_id"] = f"customer-{digest[:12]}"
    del key


def _csv(rows: list[dict[str, Any]], covered: list[str], extra: tuple[str, ...]) -> bytes:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["seq", "hash_version", "prev_hash", "row_hash", *covered, *extra])
    for row in rows:
        writer.writerow(
            csvsafe.row(
                [
                    row["seq"],
                    row["hash_version"],
                    row["prev_hash"],
                    row["row_hash"],
                    *(
                        row["covered"][field]
                        if field in row["covered"]
                        else ("" if row["extra"].get(field) is None else row["extra"][field])
                        for field in covered
                    ),
                    *(
                        "" if row["extra"].get(field) is None else row["extra"][field]
                        for field in extra
                    ),
                ]
            )
        )
    return out.getvalue().encode()


def package(kind: str, fmt: str, rows: list[dict[str, Any]], proof: dict[str, Any]) -> Built:
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    name = "call-records" if kind == "calls" else "audit-events"
    if fmt == "json":
        content = orjson.dumps({"proof": proof, "rows": rows}, option=orjson.OPT_INDENT_2)
        return Built(content, f"{name}-{stamp}.json", len(rows), proof)
    fields = sorted(
        {f for fields in proof["covered_fields"].values() for f in fields}, key=_order(proof)
    )
    extra: tuple[str, ...] = AUDIT_EXTRA
    if kind == "calls":
        extra = LEDGER_EXTRA
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(f"{name}.csv", _csv(rows, fields, extra))
        archive.writestr("proof.json", orjson.dumps(proof, option=orjson.OPT_INDENT_2))
    return Built(buffer.getvalue(), f"{name}-{stamp}.zip", len(rows), proof)


def _order(proof: dict[str, Any]) -> Any:
    first: list[str] = next(iter(proof["covered_fields"].values()), [])

    def key(field: str) -> tuple[int, str]:
        return (first.index(field) if field in first else len(first), field)

    return key


async def build(
    session: AsyncSession,
    kind: str,
    fmt: str,
    organization_id: uuid.UUID,
    since: datetime,
    until: datetime,
) -> Built:
    if kind == "calls":
        rows, proof = await ledger_rows(session, organization_id, since, until)
    else:
        rows, proof = await audit_rows(session, organization_id, since, until)
    return package(kind, fmt, rows, proof)


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()
