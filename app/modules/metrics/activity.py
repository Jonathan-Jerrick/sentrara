"""Activity: calls across the organisation as metadata, searched by application,
customer id, outcome, rule, finding category and date, newest first and paged by
cursor. A role with no customer lookup sees no customer ids and cannot search
by one."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query
from pydantic import BaseModel
from sqlalchemy import text

from app.core.errors import BadRequest, Forbidden
from app.deps import SessionDep
from app.modules.identity.deps import Actor, require
from app.modules.identity.permissions import Permission, sees_customers
from app.modules.ledger.router import Traffic
from app.modules.metrics import window as windows
from app.modules.metrics.dashboard import CATEGORY_SQL

router = APIRouter(prefix="/api/v1/activity", tags=["metrics"])

Category = Literal[
    "secrets", "indian_identifiers", "personal_data", "injection", "toxicity", "off_topic"
]


class ActivityRow(BaseModel):
    call_id: str
    created_at: str
    application_id: str
    application: str
    customer_id: str | None
    outcome: str
    status: str
    policy: str | None
    rules: list[str]
    # Flagged by the detectors' score with no enforcing rule behind it.
    risk_flag: bool = False
    findings: list[str]
    tokens: int
    cost_usd: float
    latency_ms: float
    overhead_ms: float
    partially_checked: bool
    demo: bool
    # Answered from the cache: no provider call, so no tokens and no cost.
    cached: bool


class ActivityPage(BaseModel):
    items: list[ActivityRow]
    # Pass back as `before` for the next page; null on the last.
    next: str | None


def _cursor(value: str | None) -> tuple[datetime, uuid.UUID] | None:
    if not value:
        return None
    try:
        at, call = value.split("|", 1)
        return datetime.fromisoformat(at), uuid.UUID(call)
    except ValueError:
        raise BadRequest("That page cursor is not one this API gave out.", param="before") from None


@router.get("", response_model=ActivityPage, summary="Calls across the organisation")
async def activity(
    actor: Annotated[Actor, require(Permission.DASHBOARDS_READ)],
    session: SessionDep,
    application_id: uuid.UUID | None = None,
    customer: Annotated[str | None, Query(max_length=200)] = None,
    outcome: Literal["allowed", "redacted", "flagged", "blocked", "refused"] | None = None,
    policy_id: uuid.UUID | None = None,
    rule: Annotated[str | None, Query(max_length=120)] = None,
    category: Category | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    traffic: Traffic = "all",
    before: Annotated[str | None, Query(max_length=120)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> ActivityPage:
    shown = sees_customers(actor.member.role)
    if customer and not shown:
        raise Forbidden("Your role cannot look customers up.")
    s = await windows.scope(session, actor, application_id, traffic)
    bound: dict[str, Any] = {**s.params(), "limit": limit + 1}
    where = [s.calls("c")]
    if customer:
        where.append("c.customer_id = :customer")
        bound["customer"] = customer
    if outcome:
        where.append("c.outcome = :outcome")
        bound["outcome"] = outcome
    if policy_id:
        where.append("c.policy_id = :policy")
        bound["policy"] = policy_id
    if rule:
        where.append("coalesce(c.signals -> 'decided_by' -> 'rules', '[]'::jsonb) ? :rule")
        bound["rule"] = rule
    if category:
        where.append(
            "EXISTS (SELECT 1 FROM jsonb_object_keys(coalesce(c.signals -> 'findings', "
            f"'{{}}'::jsonb)) AS k WHERE {CATEGORY_SQL} = :category)"
        )
        bound["category"] = category
    if since:
        where.append("c.created_at >= :since")
        bound["since"] = since
    if until:
        where.append("c.created_at < :until")
        bound["until"] = until
    cursor = _cursor(before)
    if cursor:
        where.append("(c.created_at, c.call_id) < (:cursor_at, :cursor_id)")
        bound["cursor_at"], bound["cursor_id"] = cursor
    rows = (
        await session.execute(
            text(
                "SELECT c.*, a.name AS application_name, p.display_name AS policy_name "
                "FROM ledger.call_records c "
                "JOIN identity.applications a ON a.id = c.application_id "
                "LEFT JOIN governance.policies p ON p.id = c.policy_id "
                "WHERE " + " AND ".join(where) + " "
                "ORDER BY c.created_at DESC, c.call_id DESC LIMIT :limit"
            ),
            bound,
        )
    ).all()
    page = rows[:limit]
    items = [
        ActivityRow(
            call_id=str(r.call_id),
            created_at=r.created_at.isoformat(),
            application_id=str(r.application_id),
            application=r.application_name,
            customer_id=r.customer_id if shown else None,
            outcome=r.outcome,
            status=r.status,
            # Only a policy that enforced decided the call; a shadow one only watched.
            policy=r.policy_name if r.policy_mode == "enforce" else None,
            rules=list(((r.signals or {}).get("decided_by") or {}).get("rules") or []),
            risk_flag=(r.signals or {}).get("flagged_by") == "risk_score",
            findings=sorted(((r.signals or {}).get("findings") or {}).keys()),
            tokens=int(r.tokens_in) + int(r.tokens_out),
            cost_usd=float(r.cost_usd),
            latency_ms=float(r.latency_ms),
            overhead_ms=float(r.overhead_ms),
            partially_checked="partially_checked" in (r.signals or {}),
            demo=r.provider == "demo",
            cached=bool(r.cache_hit),
        )
        for r in page
    ]
    last = page[-1] if len(rows) > limit else None
    return ActivityPage(
        # UTC with a Z, so the cursor survives a URL without encoding.
        items=items,
        next=f"{last.created_at.astimezone(UTC):%Y-%m-%dT%H:%M:%S.%fZ}|{last.call_id}"
        if last
        else None,
    )
