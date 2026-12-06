"""Opening and moving incidents. An alert that fires opens one, or adds to the
open one for the same rule; an Owner or Admin opens a security incident; the
system opens one when it disables a webhook endpoint. Each opening goes out as
`incident.opened` to the company's webhooks."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Incident, IncidentEvent
from app.modules.webhooks import service as webhooks


def timeline(
    session: AsyncSession,
    incident: Incident,
    kind: str,
    *,
    member_id: uuid.UUID | None = None,
    detail: dict[str, Any] | None = None,
    at: datetime | None = None,
) -> None:
    session.add(
        IncidentEvent(
            organization_id=incident.organization_id,
            incident_id=incident.id,
            kind=kind,
            member_id=member_id,
            detail=detail or {},
            at=at or datetime.now(UTC),
        )
    )


def webhook_data(incident: Incident) -> dict[str, Any]:
    """What a receiver learns: kind, severity, title and the figures. No customer ids."""
    detail = incident.detail or {}
    return {
        "incident_id": str(incident.id),
        "kind": incident.kind,
        "severity": incident.severity,
        "title": incident.title,
        "metric": detail.get("metric"),
        "value": detail.get("value"),
        "threshold": detail.get("threshold"),
        "affected": detail.get("affected"),
    }


async def open_incident(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    kind: str,
    title: str,
    detail: dict[str, Any],
    severity: str = "warning",
    application_id: uuid.UUID | None = None,
    rule_id: uuid.UUID | None = None,
    opened_by: uuid.UUID | None = None,
) -> Incident:
    now = datetime.now(UTC)
    incident = Incident(
        id=uuid.uuid4(),
        organization_id=organization_id,
        application_id=application_id,
        rule_id=rule_id,
        kind=kind,
        title=title[:200],
        severity=severity,
        status="open",
        opened_at=now,
        opened_by=opened_by,
        last_fired_at=now,
        fires=1,
        detail=detail,
    )
    session.add(incident)
    await session.flush()
    timeline(session, incident, "opened", member_id=opened_by, detail=detail, at=now)
    await webhooks.enqueue(
        session,
        organization_id=organization_id,
        application_id=application_id,
        kind="incident.opened",
        data=webhook_data(incident),
    )
    return incident
