"""Per-call detector evidence as rows (`telemetry.detector_runs`), for questions
asked across all traffic. Derived, unhashed and rebuildable from the ledger."""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.db.models import DetectorRun

logger = get_logger(__name__)

_SIDES = ("prompt", "response")


def _rows_for(payload: dict[str, Any]) -> list[dict[str, Any]]:
    evidence = payload.get("detectors") or {}
    if not isinstance(evidence, dict):
        return []

    call_id = uuid.UUID(str(payload["call_id"]))
    organization_id = uuid.UUID(str(payload["organization_id"]))
    application_id = uuid.UUID(str(payload["application_id"]))
    at = payload["created_at"]
    if isinstance(at, str):
        at = datetime.fromisoformat(at)

    rows: list[dict[str, Any]] = []
    for side in _SIDES:
        per_detector = evidence.get(side) or {}
        if not isinstance(per_detector, dict):
            continue
        for name, body in per_detector.items():
            # A detector no rule needed did not run, and is not down either.
            if not isinstance(body, dict) or body.get("skipped"):
                continue
            signals = body.get("signals") or {}
            degraded = bool(body.get("degraded"))
            rows.append(
                {
                    "organization_id": organization_id,
                    "application_id": application_id,
                    "call_id": call_id,
                    "at": at,
                    "detector": str(name)[:64],
                    "version": str(body.get("version") or "")[:128],
                    "tier": int(body.get("tier") or 0),
                    "side": side,
                    "latency_ms": Decimal(str(body.get("ms") or 0)),
                    # Null when the detector did not run, zero when it ran and
                    # found nothing. Collapsing the two is what makes an outage
                    # read as a clean bill of health.
                    "score": None if degraded else Decimal(str(round(_peak(signals), 4))),
                    "signals": 0 if degraded else len(signals),
                    "degraded": degraded,
                    "reason": (str(body.get("reason"))[:400] if body.get("reason") else None),
                }
            )
    return rows


def _peak(signals: Any) -> float:
    if not isinstance(signals, dict) or not signals:
        return 0.0
    return max(
        (float(score) for score in signals.values() if isinstance(score, int | float)), default=0.0
    )


async def record_runs(
    session: AsyncSession, payloads: list[dict[str, Any]], *, accepted: set[uuid.UUID]
) -> int:
    """One row per detector per side for accepted records, in a savepoint: losing
    derived rows must never cost the ledger the record. Never raises."""
    rows: list[dict[str, Any]] = []
    for payload in payloads:
        try:
            if uuid.UUID(str(payload["call_id"])) not in accepted:
                continue
            rows.extend(_rows_for(payload))
        except Exception:
            logger.exception(
                "could not derive detector telemetry",
                extra={"call_id": str(payload.get("call_id"))},
            )

    if not rows:
        return 0

    try:
        async with session.begin_nested():
            await session.execute(insert(DetectorRun), rows)
    except Exception:
        logger.exception("could not write detector telemetry", extra={"rows": len(rows)})
        return 0
    return len(rows)
