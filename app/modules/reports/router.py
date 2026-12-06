"""The monthly report and the controls map (Owner, Admin, Privacy officer, Viewer).
Savings appear only for a role that may see them. The evidence pack is built
through /api/v1/exports with kind "evidence"."""

from __future__ import annotations

import re
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Query

from app.core.errors import NotFound
from app.db.models import Application
from app.deps import SessionDep
from app.modules.identity.deps import Actor, require
from app.modules.identity.permissions import Permission, allows
from app.modules.reports import controls, monthly

router = APIRouter(prefix="/api/v1/reports", tags=["reports"])

READ = require(Permission.REPORTS_READ)
# This century only: a year-0 month underflowed the IST shift, and year 9999 overflows.
_MONTH = re.compile(r"^20\d{2}-(0[1-9]|1[0-2])$")


@router.get("/monthly", summary="The monthly report")
async def monthly_report(
    actor: Annotated[Actor, READ],
    session: SessionDep,
    month: Annotated[str, Query(min_length=7, max_length=7, pattern=_MONTH.pattern)],
    application_id: uuid.UUID | None = None,
) -> dict[str, Any]:
    if application_id is not None:
        application = await session.get(Application, application_id)
        if application is None or application.organization_id != actor.organization_id:
            raise NotFound("No such application.")
    since, until = monthly.month_range(month)
    report = await monthly.build(
        session,
        actor.organization_id,
        since,
        until,
        application_id=application_id,
        savings=allows(actor.member.role, Permission.SAVINGS_READ),
    )
    return {**report, "month": month}


@router.get("/controls", summary="Controls mapped to DPDP, the RBI directions and OWASP")
async def control_map(actor: Annotated[Actor, READ], session: SessionDep) -> dict[str, Any]:
    mapped = await controls.mappings(session, actor.organization_id)
    return {
        "disclaimer": "Evidence for the company's own assessment, not legal advice.",
        "mappings": [
            {
                "control": m.control,
                "what": m.what,
                "evidence": m.evidence,
                "framework": m.framework,
                "reference": m.reference,
                "status": m.status,
            }
            for m in mapped
        ],
    }
