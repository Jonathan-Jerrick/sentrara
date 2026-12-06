"""What Sentrara saved, for the company. Never shown to its customers.

Measured, estimated and applied are kept apart in every figure: a measured
saving is tokens the provider would have counted, an estimated one is a guess
at an answer that was never asked for, and an applied one is a setting that
changed with nothing to count. Adding them together would make the estimate
look like a measurement.

Test-key traffic is left out, like everywhere else on the dashboards.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Query
from pydantic import BaseModel
from sqlalchemy import and_, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import NotFound
from app.db.models import (
    AllowanceTopUp,
    Application,
    CallRecord,
    CustomerUsage,
    EndUser,
    SavingsEvent,
)
from app.deps import SessionDep
from app.modules.customers.service import WARN_AT, month_of
from app.modules.identity.deps import Actor, Scoped, application_scope, require
from app.modules.identity.permissions import Permission

router = APIRouter(tags=["savings"])


class Amount(BaseModel):
    tokens: int = 0
    cost_usd: float = 0.0


class MechanismRow(BaseModel):
    mechanism: str
    basis: str
    events: int
    tokens: int
    cost_usd: float


class ApplicationRow(BaseModel):
    application_id: str
    name: str
    measured: Amount
    estimated: Amount
    applied: int


class Savings(BaseModel):
    window_days: int
    measured: Amount
    estimated: Amount
    # Settings applied to calls, counted; their effect is not measured.
    applied: int
    by_mechanism: list[MechanismRow]
    by_application: list[ApplicationRow]


class Allowances(BaseModel):
    # Customers with an allowance, at or above the warning share but not out.
    near_limit: int
    at_limit: int


class ApplicationSavings(BaseModel):
    window_days: int
    measured: Amount
    estimated: Amount
    applied: int
    by_mechanism: list[MechanismRow]
    answered: int
    cache_hits: int
    # Null with no answered calls: 0% would read as "the cache never hits".
    cache_hit_rate: float | None
    # Answers that stopped at the length ceiling (`finish_reason: length`).
    cut_off: int
    cut_off_rate: float | None
    customers: Allowances


def _since(days: int) -> datetime:
    return datetime.now(UTC) - timedelta(days=days)


async def _by_mechanism(
    session: AsyncSession, organization_id: uuid.UUID, application_id: uuid.UUID | None, days: int
) -> list[MechanismRow]:
    filters = [
        SavingsEvent.organization_id == organization_id,
        SavingsEvent.is_test.is_(False),
        SavingsEvent.at >= _since(days),
    ]
    if application_id is not None:
        filters.append(SavingsEvent.application_id == application_id)
    rows = await session.execute(
        select(
            SavingsEvent.mechanism,
            SavingsEvent.basis,
            func.count(),
            func.coalesce(func.sum(SavingsEvent.tokens), 0),
            func.coalesce(func.sum(SavingsEvent.cost_usd), 0),
        )
        .where(*filters)
        .group_by(SavingsEvent.mechanism, SavingsEvent.basis)
        .order_by(SavingsEvent.mechanism, SavingsEvent.basis)
    )
    return [
        MechanismRow(
            mechanism=mechanism,
            basis=basis,
            events=events,
            tokens=int(tokens),
            cost_usd=float(cost),
        )
        for mechanism, basis, events, tokens, cost in rows
    ]


def _totals(rows: list[MechanismRow]) -> tuple[Amount, Amount, int]:
    measured, estimated, applied = Amount(), Amount(), 0
    for row in rows:
        if row.basis == "applied":
            applied += row.events
            continue
        amount = measured if row.basis == "measured" else estimated
        amount.tokens += row.tokens
        amount.cost_usd += row.cost_usd
    return measured, estimated, applied


@router.get("/api/v1/savings", response_model=Savings, summary="Savings across the organisation")
async def organization_savings(
    session: SessionDep,
    actor: Annotated[Actor, require(Permission.SAVINGS_READ)],
    days: Annotated[int, Query(ge=1, le=365)] = 30,
    application_id: uuid.UUID | None = None,
) -> Savings:
    applications = {
        a.id: a.name
        for a in (
            await session.scalars(
                select(Application).where(Application.organization_id == actor.organization_id)
            )
        ).all()
    }
    if application_id is not None and application_id not in applications:
        raise NotFound("No such application.")

    rows = await _by_mechanism(session, actor.organization_id, application_id, days)
    measured, estimated, applied = _totals(rows)

    per_app: dict[uuid.UUID, ApplicationRow] = {}
    grouped = await session.execute(
        select(
            SavingsEvent.application_id,
            SavingsEvent.basis,
            func.count(),
            func.coalesce(func.sum(SavingsEvent.tokens), 0),
            func.coalesce(func.sum(SavingsEvent.cost_usd), 0),
        )
        .where(
            SavingsEvent.organization_id == actor.organization_id,
            SavingsEvent.is_test.is_(False),
            SavingsEvent.at >= _since(days),
            *([SavingsEvent.application_id == application_id] if application_id else []),
        )
        .group_by(SavingsEvent.application_id, SavingsEvent.basis)
    )
    for app_id, basis, events, tokens, cost in grouped:
        if app_id not in applications:
            continue
        row = per_app.setdefault(
            app_id,
            ApplicationRow(
                application_id=str(app_id),
                name=applications[app_id],
                measured=Amount(),
                estimated=Amount(),
                applied=0,
            ),
        )
        if basis == "applied":
            row.applied += events
        else:
            amount = row.measured if basis == "measured" else row.estimated
            amount.tokens += int(tokens)
            amount.cost_usd += float(cost)

    return Savings(
        window_days=days,
        measured=measured,
        estimated=estimated,
        applied=applied,
        by_mechanism=rows,
        by_application=sorted(per_app.values(), key=lambda r: -r.measured.tokens),
    )


async def _allowances(session: AsyncSession, application: Application) -> Allowances:
    """Customers of this application by how much of this month's allowance is used."""
    month = month_of(datetime.now(UTC))
    top_ups = (
        select(AllowanceTopUp.end_user_id, func.sum(AllowanceTopUp.tokens).label("tokens"))
        .where(
            AllowanceTopUp.organization_id == application.organization_id,
            AllowanceTopUp.application_id == application.id,
            AllowanceTopUp.month == month,
        )
        .group_by(AllowanceTopUp.end_user_id)
        .subquery()
    )
    limit = func.coalesce(EndUser.allowance_override, application.default_monthly_allowance_tokens)
    total = limit + func.coalesce(top_ups.c.tokens, 0)
    used = func.coalesce(CustomerUsage.tokens_in + CustomerUsage.tokens_out, 0)
    row = (
        await session.execute(
            select(
                func.count().filter(and_(used >= WARN_AT * total, used < total)),
                func.count().filter(used >= total),
            )
            .select_from(EndUser)
            .outerjoin(
                CustomerUsage,
                and_(
                    CustomerUsage.end_user_id == EndUser.id,
                    CustomerUsage.month == month,
                    CustomerUsage.is_test.is_(False),
                ),
            )
            .outerjoin(top_ups, top_ups.c.end_user_id == EndUser.id)
            .where(
                EndUser.organization_id == application.organization_id,
                EndUser.application_id == application.id,
                # Zero is "no allowance", which no customer can be near.
                limit > 0,
            )
        )
    ).one()
    return Allowances(near_limit=int(row[0]), at_limit=int(row[1]))


@router.get(
    "/api/v1/applications/{application_id}/savings",
    response_model=ApplicationSavings,
    summary="Usage and savings for one application",
)
async def application_savings(
    app_scope: Annotated[Scoped, application_scope(Permission.SAVINGS_READ)],
    session: SessionDep,
    days: Annotated[int, Query(ge=1, le=365)] = 30,
) -> ApplicationSavings:
    application = app_scope.application
    rows = await _by_mechanism(session, application.organization_id, application.id, days)
    measured, estimated, applied = _totals(rows)
    calls: Any = (
        await session.execute(
            select(
                func.count().filter(CallRecord.status == "ok"),
                func.count().filter(and_(CallRecord.status == "ok", CallRecord.cache_hit)),
                func.count().filter(
                    and_(CallRecord.status == "ok", CallRecord.finish_reason == "length")
                ),
            ).where(
                CallRecord.organization_id == application.organization_id,
                CallRecord.application_id == application.id,
                CallRecord.is_test.is_(False),
                CallRecord.created_at >= _since(days),
            )
        )
    ).one()
    answered, hits, cut_off = int(calls[0]), int(calls[1]), int(calls[2])
    return ApplicationSavings(
        window_days=days,
        measured=measured,
        estimated=estimated,
        applied=applied,
        by_mechanism=rows,
        answered=answered,
        cache_hits=hits,
        cache_hit_rate=round(hits / answered, 4) if answered else None,
        cut_off=cut_off,
        cut_off_rate=round(cut_off / answered, 4) if answered else None,
        customers=await _allowances(session, application),
    )
