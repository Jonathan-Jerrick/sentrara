"""Storing groundedness results, in the worker.

The gateway sends them on the record stream as their own records (type
`grounding`), after the call record they belong to. Each carries scores and
counts only. A redelivered one writes nothing twice.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.db.models import GROUNDING_STATUSES, GroundingCheck
from app.modules.grounding.check import RECORD_TYPE

logger = get_logger(__name__)


def is_grounding(record: dict[str, Any]) -> bool:
    return record.get("type") == RECORD_TYPE


def _row(record: dict[str, Any]) -> dict[str, Any]:
    status = str(record["status"])
    if status not in GROUNDING_STATUSES:
        raise ValueError(f"unknown status {status!r}")
    score = record.get("score")
    policy = record.get("policy_id")
    return {
        "call_id": uuid.UUID(str(record["call_id"])),
        "organization_id": uuid.UUID(str(record["organization_id"])),
        "application_id": uuid.UUID(str(record["application_id"])),
        "at": datetime.fromisoformat(str(record["at"])),
        "is_test": bool(record.get("is_test")),
        "status": status,
        "score": Decimal(str(score)) if score is not None else None,
        "sentences_checked": int(record.get("sentences_checked") or 0),
        "unsupported_sentences": int(record.get("unsupported_sentences") or 0),
        "model_version": str(record["model_version"])[:128],
        "outcome": str(record.get("outcome") or "allowed")[:16],
        "shadow_outcome": str(record["shadow_outcome"])[:16]
        if record.get("shadow_outcome")
        else None,
        "policy_id": uuid.UUID(str(policy)) if policy else None,
    }


async def record_grounding(session: AsyncSession, records: list[dict[str, Any]]) -> int:
    """Insert grounding results. Returns how many were new."""
    rows = []
    for record in records:
        try:
            row = _row(record)
        except Exception:
            logger.exception(
                "unreadable grounding record", extra={"call_id": record.get("call_id")}
            )
            continue
        rows.append(row)
    if not rows:
        return 0
    # In a savepoint, like the other derived telemetry: a failure here must
    # not cost the batch its call records.
    try:
        async with session.begin_nested():
            inserted = await session.execute(
                insert(GroundingCheck)
                .values(rows)
                .on_conflict_do_nothing(index_elements=["call_id"])
                .returning(GroundingCheck.call_id)
            )
            return len(inserted.all())
    except Exception:
        logger.exception("could not store grounding results", extra={"count": len(rows)})
        return 0
