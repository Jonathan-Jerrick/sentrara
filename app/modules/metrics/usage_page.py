"""Usage and savings (Owner, Admin, Viewer): allowances this month, customers near
their cap, usage by reason, top-ups, savings by mechanism with measured and
estimated apart, and cost by model, application and customer. The company's
view only; nothing here reaches a customer. The Viewer gets pseudonyms."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Query
from sqlalchemy import text

from app.db.models import Organization
from app.deps import SessionDep
from app.modules.identity.deps import Actor, require
from app.modules.identity.permissions import Permission, sees_customers
from app.modules.metrics import dashboard
from app.modules.metrics import window as windows

router = APIRouter(prefix="/api/v1/usage", tags=["metrics"])


@router.get("", summary="Usage and savings")
async def usage_and_savings(
    actor: Annotated[Actor, require(Permission.SAVINGS_READ)],
    session: SessionDep,
    application_id: uuid.UUID | None = None,
    span: Annotated[windows.Range, Query(alias="range")] = "30d",
    since: datetime | None = None,
    until: datetime | None = None,
) -> dict[str, Any]:
    s = await windows.scope(session, actor, application_id)
    w = windows.window(span, since, until)
    label = windows.Pseudonyms(sees_customers(actor.member.role))
    organization = await session.get(Organization, actor.organization_id)
    assert organization is not None
    head = await dashboard.headline(session, s, w)
    near = (
        await session.execute(
            text(f"""
                SELECT e.external_id, a.name AS application,
                       coalesce(u.tokens_in + u.tokens_out, 0) AS used,
                       coalesce(e.allowance_override, a.default_monthly_allowance_tokens) AS lim
                FROM identity.end_users e
                JOIN identity.applications a ON a.id = e.application_id
                JOIN telemetry.customer_usage u
                  ON u.end_user_id = e.id AND u.month = :month AND NOT u.is_test
                WHERE {s.where("e")}
                  AND coalesce(e.allowance_override, a.default_monthly_allowance_tokens) > 0
                  AND u.tokens_in + u.tokens_out >= 0.8 *
                      coalesce(e.allowance_override, a.default_monthly_allowance_tokens)
                ORDER BY (u.tokens_in + u.tokens_out) * 1.0 /
                      coalesce(e.allowance_override, a.default_monthly_allowance_tokens) DESC,
                      e.external_id
                LIMIT 25
            """),
            {**s.params(), "month": dashboard.month_of(datetime.now(UTC))},
        )
    ).all()
    return {
        "window": w.as_json(),
        "customers_shown": label.shown,
        "usage": await dashboard.usage(session, s),
        "near_cap": [
            {
                "customer_id": label(r.external_id),
                "application": r.application,
                "used": int(r.used),
                "limit": int(r.lim),
                "share": round(int(r.used) / int(r.lim), 4),
            }
            for r in near
        ],
        "savings": await dashboard.savings(session, s, w, head),
        "cost": await dashboard.cost(session, s, w, head, organization, label),
    }
