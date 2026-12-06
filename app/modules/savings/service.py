"""Savings events: written beside the call record, read back as totals.

The gateway decides what each call saved and puts it on the record payload.
The worker writes it here in the same transaction as the record, for accepted
records only, so a redelivered record adds nothing twice.

A refusal is the one figure the gateway cannot finish: it knows the prompt but
not the answer that was never asked for. The worker prices it at the prompt plus
the application's recent average answer, and the event says it is an estimate.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy import func, insert, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.db.models import SAVINGS_MECHANISMS, CallRecord, SavingsEvent
from app.providers.pricing import cost_usd

logger = get_logger(__name__)

BASES = ("measured", "estimated", "applied")
# How far back "the application's average answer" looks.
AVERAGE_WINDOW = timedelta(days=30)


async def average_answer(
    session: AsyncSession, organization_id: uuid.UUID, application_id: uuid.UUID, *, is_test: bool
) -> int:
    """Mean output tokens of the application's recent answered calls."""
    value = (
        await session.execute(
            select(func.coalesce(func.avg(CallRecord.tokens_out), 0)).where(
                CallRecord.organization_id == organization_id,
                CallRecord.application_id == application_id,
                CallRecord.is_test.is_(is_test),
                CallRecord.status == "ok",
                CallRecord.cache_hit.is_(False),
                CallRecord.created_at >= datetime.now(UTC) - AVERAGE_WINDOW,
            )
        )
    ).scalar_one()
    return round(float(value))


async def record_savings(
    session: AsyncSession, payloads: list[dict[str, Any]], *, accepted: set[uuid.UUID]
) -> int:
    """Write the savings events of the accepted records.

    In a savepoint, like the other derived telemetry: the events can be rebuilt
    from the ledger, so a failure here must not cost the ledger its records.
    """
    averages: dict[tuple[uuid.UUID, bool], int] = {}
    rows: list[dict[str, Any]] = []
    try:
        async with session.begin_nested():
            for payload in payloads:
                call_id = uuid.UUID(str(payload["call_id"]))
                events = payload.get("savings") or []
                if call_id not in accepted or not isinstance(events, list):
                    continue
                organization_id = uuid.UUID(str(payload["organization_id"]))
                application_id = uuid.UUID(str(payload["application_id"]))
                is_test = bool(payload.get("is_test"))
                at = payload["created_at"]
                at = datetime.fromisoformat(at) if isinstance(at, str) else at
                for event in events:
                    if not isinstance(event, dict):
                        continue
                    mechanism, basis = event.get("mechanism"), event.get("basis")
                    if mechanism not in SAVINGS_MECHANISMS or basis not in BASES:
                        continue
                    if mechanism == "refusal":
                        key = (application_id, is_test)
                        if key not in averages:
                            averages[key] = await average_answer(
                                session, organization_id, application_id, is_test=is_test
                            )
                        prompt = int(event.get("prompt_tokens") or 0)
                        answer = averages[key]
                        tokens = prompt + answer
                        priced = cost_usd(payload["provider"], payload["model"], prompt, answer)
                        cost = priced if priced is not None else Decimal(0)
                    else:
                        tokens = int(event.get("tokens") or 0)
                        cost = Decimal(str(event.get("cost_usd") or 0))
                    rows.append(
                        {
                            "id": uuid.uuid4(),
                            "organization_id": organization_id,
                            "application_id": application_id,
                            "call_id": call_id,
                            "at": at,
                            "is_test": is_test,
                            "mechanism": mechanism,
                            "basis": basis,
                            "tokens": max(0, tokens),
                            "cost_usd": max(Decimal(0), cost),
                        }
                    )
            if rows:
                await session.execute(insert(SavingsEvent), rows)
    except Exception:
        logger.exception("could not write savings", extra={"events": len(rows)})
        return 0
    return len(rows)
