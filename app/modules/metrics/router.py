"""The dashboard in one request, so a page never renders half of it."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Query
from pydantic import BaseModel

from app.core.logging import get_logger
from app.deps import SessionDep
from app.modules.identity.deps import Scoped, application_scope
from app.modules.identity.permissions import Permission
from app.modules.ledger.router import Traffic
from app.modules.metrics import queries

logger = get_logger(__name__)

router = APIRouter(prefix="/api/v1/applications/{application_id}/metrics", tags=["metrics"])


class Spend(BaseModel):
    month_to_date_usd: float
    cap_usd: float
    # Null when no cap is set, rather than 0, which would read as "all of it".
    used_fraction: float | None


class Dashboard(BaseModel):
    window_days: int
    calls: int
    tokens_in: int
    tokens_out: int
    cost_usd: float
    errors: int
    cache_hits: int
    # Of `calls`, how many the demo model answered.
    demo_calls: int
    anonymous_calls: int
    # Calls that were scanned (refusals are not), and how many only in part.
    checked_calls: int
    partially_checked: int
    traffic: str
    would_block: int
    outcomes: dict[str, int]
    latency: dict[str, float | None]
    spend: Spend
    daily: list[dict[str, Any]]
    by_model: list[dict[str, Any]]
    signals: list[dict[str, Any]]
    policies: list[dict[str, Any]]
    risk: list[dict[str, Any]]
    detectors: list[dict[str, Any]]
    coverage: dict[str, float]
    # Answers checked against the request's documents, and how many were not supported.
    grounding: dict[str, int]


@router.get("", response_model=Dashboard, summary="Everything the dashboard shows")
async def dashboard(
    app_scope: Annotated[Scoped, application_scope(Permission.DASHBOARDS_READ)],
    session: SessionDep,
    days: Annotated[int, Query(ge=1, le=365)] = 7,
    traffic: Traffic = "all",
) -> Dashboard:
    """Run the aggregates sequentially on one session: an AsyncSession is not safe to
    use concurrently."""
    application = app_scope.application
    scope = queries.Scope(application.organization_id, application.id, traffic)
    head = await queries.headline(session, scope, days)
    # Against the budget, so every call counts whatever the filter.
    spent = await queries.month_to_date(session, scope)
    cap = float(application.monthly_budget_usd)

    return Dashboard(
        window_days=days,
        calls=head["calls"],
        tokens_in=head["tokens_in"],
        tokens_out=head["tokens_out"],
        cost_usd=head["cost_usd"],
        errors=head["errors"],
        cache_hits=head["cache_hits"],
        demo_calls=head["demo_calls"],
        anonymous_calls=head["anonymous_calls"],
        checked_calls=head["checked_calls"],
        partially_checked=head["partially_checked"],
        traffic=traffic,
        would_block=head["would_block"],
        outcomes=head["outcomes"],
        latency=head["latency"],
        spend=Spend(
            month_to_date_usd=float(spent),
            cap_usd=cap,
            # Zero means no ceiling, which is a deliberate setting rather than
            # a limit of nothing.
            used_fraction=(float(spent) / cap) if cap > 0 else None,
        ),
        daily=await queries.daily(session, scope, days),
        by_model=await queries.by_model(session, scope, days),
        signals=await queries.signals(session, scope, days),
        policies=await queries.policies(session, scope, days),
        risk=await queries.risk_histogram(session, scope, days),
        detectors=await queries.detectors(session, scope, days),
        coverage=await queries.coverage(session, scope, days),
        grounding=await queries.grounding(session, scope, days),
    )
