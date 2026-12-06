"""One application's customers, metadata only. Lookup: Owner, Admin, Security,
Privacy, Support; suspend: Owner, Admin; lift, top up, and confirm or dismiss a
suspension a policy proposed: Owner, Admin, and Support for its applications
(top-ups within the application's limit). Reasons are codes, never text."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import Conflict, Forbidden, NotFound
from app.db.models import (
    CallRecord,
    CustomerUsage,
    DataRequest,
    Dispute,
    EndUser,
    Policy,
    ReviewItem,
)
from app.deps import SessionDep, client_ip
from app.modules.audit.events import record
from app.modules.customers import history, service
from app.modules.identity.deps import Scoped, application_scope
from app.modules.identity.permissions import Capability, Permission, limited
from app.modules.review import service as review
from app.modules.webhooks import service as webhooks

router = APIRouter(prefix="/api/v1/applications/{application_id}/customers", tags=["customers"])


class UsageOut(BaseModel):
    tokens_in: int
    tokens_out: int
    tokens_reasoning: int
    calls: int


class CustomerOut(BaseModel):
    id: str
    external_id: str
    consent_training: bool
    first_seen_at: str
    last_seen_at: str
    allowance_override: int | None
    suspended_until: str | None
    suspension_reason: str | None
    allowance: dict[str, Any]
    usage: UsageOut
    # The last 30 days, for the ranked list: blocked calls, spend, and risk (the
    # sum of the scores of calls at or over the flag line).
    blocks_30d: int = 0
    spend_30d: float = 0.0
    risk_30d: float = 0.0


class CustomerPage(BaseModel):
    items: list[CustomerOut]
    total: int
    limit: int
    offset: int


class AllowanceOverride(BaseModel):
    # Null returns the customer to the application default; 0 means no allowance.
    model_config = {"extra": "forbid"}

    override: int | None = Field(default=None, ge=0, le=100_000_000)


# The flag line: a call scored at or over it counts toward a customer's risk.
RISK_LINE = 0.35

SuspendReason = Literal["repeated_abuse", "fraud_suspected", "customer_request", "other"]
LiftReason = Literal["account_holds_up", "false_positive", "set_in_error", "goodwill", "other"]
TopUpReason = Literal["long_conversations", "service_issue", "goodwill", "other"]
DismissReason = Literal["ordinary_complaint", "blocks_were_mistakes", "already_resolved", "other"]


class Suspension(BaseModel):
    model_config = {"extra": "forbid"}

    hours: int = Field(ge=1, le=24 * 90)
    reason: SuspendReason


class Lift(BaseModel):
    model_config = {"extra": "forbid"}

    reason: LiftReason


class TopUp(BaseModel):
    model_config = {"extra": "forbid"}

    tokens: int = Field(ge=1, le=100_000_000)
    reason: TopUpReason


class Dismiss(BaseModel):
    model_config = {"extra": "forbid"}

    reason: DismissReason


class ProposalOut(BaseModel):
    """A suspension a policy proposed and nobody has decided yet."""

    id: str
    policy_id: str | None
    policy: str | None
    hours: int
    at_least: int
    # None for a suspend rule that does not count history: one call reaches it.
    within_hours: int | None
    blocks: int
    created_at: str


class DisputeRow(BaseModel):
    id: str
    call_id: str
    reason: str
    status: str
    filed_by: str
    created_at: str
    resolved_at: str | None


class CustomerDetail(CustomerOut):
    # Active only: until when, why, and the policy or member that set it.
    suspension: dict[str, Any] | None
    top_up_limit_tokens: int
    top_up_this_month: int
    # Null when the member may top up any amount.
    top_up_left: int | None
    disputes: list[DisputeRow]
    # Type, status and dates only.
    data_requests: list[dict[str, Any]]
    consent_withdrawn_at: str | None
    proposals: list[ProposalOut] = []


class TimelineRow(BaseModel):
    call_id: str
    created_at: str
    outcome: str
    status: str
    error_code: str | None
    findings: list[str]
    rule: str | None
    # The wording the customer was shown: the rule's message or the refusal's.
    customer_message: str | None
    tokens_in: int
    tokens_out: int
    suspended_here: bool
    is_test: bool


# What the customer's app was told on a refusal, without its dates.
async def _view(session: AsyncSession, scope: Scoped, customer: EndUser) -> CustomerOut:
    position = await service.allowance(session, scope.application, customer, is_test=False)
    month = service.month_of(datetime.now(UTC))
    row = await service.usage(session, customer, month, is_test=False)
    until = service.suspended_until(customer)
    return CustomerOut(
        id=str(customer.id),
        external_id=customer.external_id,
        consent_training=customer.consent_training,
        first_seen_at=customer.first_seen_at.isoformat(),
        last_seen_at=customer.last_seen_at.isoformat(),
        allowance_override=customer.allowance_override,
        suspended_until=until.isoformat() if until else None,
        suspension_reason=customer.suspension_reason if until else None,
        allowance=position.as_json(),
        usage=UsageOut(
            tokens_in=int(row.tokens_in) if row else 0,
            tokens_out=int(row.tokens_out) if row else 0,
            tokens_reasoning=int(row.tokens_reasoning) if row else 0,
            calls=row.calls if row else 0,
        ),
    )


async def _customer(session: AsyncSession, scope: Scoped, customer_id: uuid.UUID) -> EndUser:
    customer = (
        await session.execute(
            select(EndUser).where(
                EndUser.id == customer_id,
                EndUser.application_id == scope.application.id,
                EndUser.organization_id == scope.application.organization_id,
            )
        )
    ).scalar_one_or_none()
    if customer is None:
        raise NotFound("No such customer.")
    return customer


def _audit(
    session: AsyncSession,
    request: Request,
    scope: Scoped,
    customer: EndUser,
    action: str,
    before: dict[str, Any] | None,
    after: dict[str, Any],
) -> None:
    record(
        session,
        organization_id=scope.application.organization_id,
        member_id=scope.actor.member.id,
        action=action,
        target_type="customer",
        target_id=customer.id,
        before=before,
        # The internal id only: an audit row must not carry the company's customer id.
        after=after,
        ip=client_ip(request),
    )


@router.get("", response_model=CustomerPage, summary="Customers")
async def list_customers(
    scope: Annotated[Scoped, application_scope(Permission.CUSTOMERS_READ)],
    session: SessionDep,
    q: Annotated[str | None, Query(max_length=200)] = None,
    sort: Literal["recent", "risk", "blocks", "spend", "allowance"] = "recent",
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=1_000_000)] = 0,
) -> CustomerPage:
    where = [
        EndUser.organization_id == scope.application.organization_id,
        EndUser.application_id == scope.application.id,
    ]
    if q:
        escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        where.append(EndUser.external_id.like(f"{escaped}%", escape="\\"))
    total = (
        await session.execute(select(func.count()).select_from(EndUser).where(*where))
    ).scalar_one()
    since = datetime.now(UTC) - timedelta(days=30)
    stats = (
        select(
            CallRecord.customer_id.label("customer_id"),
            func.count().filter(CallRecord.outcome == "blocked").label("blocks"),
            func.coalesce(func.sum(CallRecord.cost_usd), 0).label("spend"),
            func.coalesce(
                func.sum(CallRecord.risk_score).filter(CallRecord.risk_score >= RISK_LINE), 0
            ).label("risk"),
        )
        .where(
            CallRecord.organization_id == scope.application.organization_id,
            CallRecord.application_id == scope.application.id,
            CallRecord.is_test.is_(False),
            CallRecord.created_at >= since,
        )
        .group_by(CallRecord.customer_id)
        .subquery()
    )
    usage = (
        select(
            CustomerUsage.end_user_id,
            (CustomerUsage.tokens_in + CustomerUsage.tokens_out).label("used"),
        )
        .where(
            CustomerUsage.month == service.month_of(datetime.now(UTC)),
            CustomerUsage.is_test.is_(False),
        )
        .subquery()
    )
    limit_of = func.nullif(
        func.coalesce(
            EndUser.allowance_override, scope.application.default_monthly_allowance_tokens
        ),
        0,
    )
    order = {
        "recent": [EndUser.last_seen_at.desc()],
        "risk": [stats.c.risk.desc().nulls_last(), stats.c.blocks.desc().nulls_last()],
        "blocks": [stats.c.blocks.desc().nulls_last(), stats.c.risk.desc().nulls_last()],
        "spend": [stats.c.spend.desc().nulls_last()],
        "allowance": [(func.coalesce(usage.c.used, 0) * 1.0 / limit_of).desc().nulls_last()],
    }[sort]
    rows = (
        await session.execute(
            select(EndUser, stats.c.blocks, stats.c.spend, stats.c.risk)
            .outerjoin(stats, stats.c.customer_id == EndUser.external_id)
            .outerjoin(usage, usage.c.end_user_id == EndUser.id)
            .where(*where)
            .order_by(*order, EndUser.id)
            .limit(limit)
            .offset(offset)
        )
    ).all()
    items = []
    for row, blocks, spend, risk in rows:
        view = await _view(session, scope, row)
        view.blocks_30d = int(blocks or 0)
        view.spend_30d = float(spend or 0)
        view.risk_30d = round(float(risk or 0), 4)
        items.append(view)
    return CustomerPage(items=items, total=total, limit=limit, offset=offset)


async def _detail(session: AsyncSession, scope: Scoped, customer: EndUser) -> CustomerDetail:
    view = await _view(session, scope, customer)
    already = await service.top_ups(session, customer, service.month_of(datetime.now(UTC)))
    ceiling = scope.application.top_up_limit_tokens
    disputes = (
        (
            await session.execute(
                select(Dispute)
                .where(
                    Dispute.organization_id == customer.organization_id,
                    Dispute.application_id == customer.application_id,
                    Dispute.customer_id == customer.external_id,
                )
                .order_by(Dispute.created_at.desc())
                .limit(20)
            )
        )
        .scalars()
        .all()
    )
    requests = (
        (
            await session.execute(
                select(DataRequest)
                .where(
                    DataRequest.organization_id == customer.organization_id,
                    DataRequest.end_user_id == customer.id,
                )
                .order_by(DataRequest.created_at.desc())
                .limit(20)
            )
        )
        .scalars()
        .all()
    )
    proposals = (
        await session.execute(
            select(ReviewItem, Policy.display_name)
            .outerjoin(Policy, Policy.id == ReviewItem.policy_id)
            .where(*_open_proposals(customer))
            .order_by(ReviewItem.created_at)
        )
    ).all()
    return CustomerDetail(
        **view.model_dump(),
        proposals=[
            ProposalOut(
                id=str(item.id),
                policy_id=str(item.policy_id) if item.policy_id else None,
                policy=name,
                hours=int((item.proposal or {}).get("hours") or 0),
                at_least=int((item.proposal or {}).get("at_least") or 0),
                within_hours=(item.proposal or {}).get("within_hours"),
                blocks=len((item.proposal or {}).get("calls") or []),
                created_at=item.created_at.isoformat(),
            )
            for item, name in proposals
        ],
        data_requests=[
            {
                "id": str(r.id),
                "type": r.type,
                "status": r.status,
                "created_at": r.created_at.isoformat(),
                "completed_at": r.completed_at.isoformat() if r.completed_at else None,
            }
            for r in requests
        ],
        consent_withdrawn_at=customer.consent_withdrawn_at.isoformat()
        if customer.consent_withdrawn_at
        else None,
        suspension=await review.describe_suspension(session, customer),
        top_up_limit_tokens=ceiling,
        top_up_this_month=already,
        top_up_left=max(0, ceiling - already)
        if limited(scope.actor.member.role, Capability.TOP_UP)
        else None,
        disputes=[
            DisputeRow(
                id=str(d.id),
                call_id=str(d.call_id),
                reason=d.reason,
                status=d.status,
                filed_by=d.filed_by,
                created_at=d.created_at.isoformat(),
                resolved_at=d.resolved_at.isoformat() if d.resolved_at else None,
            )
            for d in disputes
        ],
    )


def _open_proposals(customer: EndUser) -> list[Any]:
    return [
        ReviewItem.organization_id == customer.organization_id,
        ReviewItem.application_id == customer.application_id,
        ReviewItem.customer_id == customer.external_id,
        ReviewItem.source == "suspension",
        ReviewItem.status == "open",
    ]


@router.get("/{customer_id}", response_model=CustomerDetail, summary="One customer")
async def get_customer(
    customer_id: uuid.UUID,
    scope: Annotated[Scoped, application_scope(Permission.CUSTOMERS_READ)],
    session: SessionDep,
) -> CustomerDetail:
    return await _detail(session, scope, await _customer(session, scope, customer_id))


@router.get(
    "/{customer_id}/timeline", response_model=list[TimelineRow], summary="The last 50 calls"
)
async def timeline(
    customer_id: uuid.UUID,
    scope: Annotated[Scoped, application_scope(Permission.CUSTOMERS_READ)],
    session: SessionDep,
) -> list[TimelineRow]:
    customer = await _customer(session, scope, customer_id)
    calls = (
        (
            await session.execute(
                select(CallRecord)
                .where(
                    CallRecord.organization_id == customer.organization_id,
                    CallRecord.application_id == customer.application_id,
                    CallRecord.customer_id == customer.external_id,
                )
                .order_by(CallRecord.created_at.desc())
                .limit(50)
            )
        )
        .scalars()
        .all()
    )
    names, messages = await service.rule_messages(session, customer.organization_id, calls)
    return [_row(call, names, messages) for call in calls]


def _row(
    call: CallRecord,
    names: dict[uuid.UUID, str],
    messages: dict[tuple[uuid.UUID, int, str], str],
) -> TimelineRow:
    signals = call.signals or {}
    acted = call.policy_mode == "enforce" and call.outcome != "allowed"
    message = service.shown_message(call, messages)
    return TimelineRow(
        call_id=str(call.call_id),
        created_at=call.created_at.isoformat(),
        outcome=call.outcome,
        status=call.status,
        error_code=call.error_code,
        findings=sorted(signals.get("findings") or {}),
        rule=names.get(call.policy_id) if acted and call.policy_id else None,
        customer_message=message,
        tokens_in=call.tokens_in,
        tokens_out=call.tokens_out,
        suspended_here=call.error_code == "suspended_by_policy",
        is_test=call.is_test,
    )


@router.put(
    "/{customer_id}/allowance", response_model=CustomerOut, summary="Override the allowance"
)
async def set_allowance(
    customer_id: uuid.UUID,
    body: AllowanceOverride,
    request: Request,
    scope: Annotated[Scoped, application_scope(Permission.APPLICATIONS_WRITE)],
    session: SessionDep,
) -> CustomerOut:
    customer = await _customer(session, scope, customer_id)
    before = {"allowance_override": customer.allowance_override}
    customer.allowance_override = body.override
    _audit(
        session,
        request,
        scope,
        customer,
        "customer.allowance_set",
        before,
        {"allowance_override": body.override},
    )
    return await _view(session, scope, customer)


@router.post("/{customer_id}/suspend", response_model=CustomerDetail, summary="Suspend")
async def suspend(
    customer_id: uuid.UUID,
    body: Suspension,
    request: Request,
    scope: Annotated[Scoped, application_scope(Permission.CUSTOMERS_SUSPEND)],
    session: SessionDep,
) -> CustomerDetail:
    customer = await _customer(session, scope, customer_id)
    before = {
        "suspended_until": customer.suspended_until.isoformat()
        if customer.suspended_until
        else None
    }
    customer.suspended_until = datetime.now(UTC) + timedelta(hours=body.hours)
    customer.suspension_reason = body.reason
    customer.suspended_by_member_id = scope.actor.member.id
    customer.suspended_by_policy_id = None
    _audit(
        session,
        request,
        scope,
        customer,
        "customer.suspended",
        before,
        {
            "suspended_until": customer.suspended_until.isoformat(),
            "reason": customer.suspension_reason,
        },
    )
    await webhooks.enqueue(
        session,
        organization_id=customer.organization_id,
        application_id=customer.application_id,
        kind="customer.suspended",
        data={
            "customer_id": customer.external_id,
            "until": customer.suspended_until.isoformat(),
            "reason_code": "staff",
            "rule": None,
        },
    )
    return await _detail(session, scope, customer)


@router.post("/{customer_id}/unsuspend", response_model=CustomerDetail, summary="Lift a suspension")
async def unsuspend(
    customer_id: uuid.UUID,
    body: Lift,
    request: Request,
    scope: Annotated[Scoped, application_scope(Permission.CUSTOMERS_TOP_UP)],
    session: SessionDep,
) -> CustomerDetail:
    customer = await _customer(session, scope, customer_id)
    before = service.lift(customer)
    if before["by_policy"]:
        await history.restart(customer.id, str(before["by_policy"]), datetime.now(UTC))
    _audit(
        session,
        request,
        scope,
        customer,
        "customer.unsuspended",
        before,
        {"reason": body.reason},
    )
    return await _detail(session, scope, customer)


async def _proposal(session: AsyncSession, customer: EndUser, item_id: uuid.UUID) -> ReviewItem:
    item = (
        await session.execute(
            select(ReviewItem)
            .where(
                ReviewItem.id == item_id,
                ReviewItem.organization_id == customer.organization_id,
                ReviewItem.application_id == customer.application_id,
                ReviewItem.customer_id == customer.external_id,
                ReviewItem.source == "suspension",
            )
            .with_for_update()
        )
    ).scalar_one_or_none()
    if item is None:
        raise NotFound("No such proposed suspension.")
    if item.status != "open":
        raise Conflict("This proposed suspension has already been decided.")
    return item


@router.post(
    "/{customer_id}/proposals/{item_id}/confirm",
    response_model=CustomerDetail,
    summary="Confirm a suspension a policy proposed",
)
async def confirm_proposal(
    customer_id: uuid.UUID,
    item_id: uuid.UUID,
    request: Request,
    scope: Annotated[Scoped, application_scope(Permission.SUSPENSIONS_DECIDE)],
    session: SessionDep,
) -> CustomerDetail:
    """Suspends for the rule's hours from now. Refused if blocks behind it were
    overturned since and too few are left to reach the count."""
    customer = await _customer(session, scope, customer_id)
    item = await _proposal(session, customer, item_id)
    proposal = item.proposal or {}
    blocks = await review.proposed_calls(session, item)
    standing = sum(1 for block in blocks if not block["overturned"])
    if standing < int(proposal.get("at_least") or 0):
        raise Conflict(
            f"Only {standing} of these blocks stand; the others were overturned. "
            "Dismiss the proposal instead."
        )
    now = datetime.now(UTC)
    until = now + timedelta(hours=int(proposal.get("hours") or 24))
    before = {
        "suspended_until": customer.suspended_until.isoformat()
        if customer.suspended_until
        else None
    }
    policy = await session.get(Policy, item.policy_id) if item.policy_id else None
    name = policy.display_name if policy else "a policy"
    # Never shortens a suspension already in place.
    if customer.suspended_until is None or customer.suspended_until < until:
        customer.suspended_until = until
        customer.suspension_reason = f"Policy: {name}, confirmed"[:200]
        customer.suspended_by_policy_id = item.policy_id
        customer.suspended_by_member_id = scope.actor.member.id
    item.status = "confirmed"
    item.reviewer_id = scope.actor.member.id
    item.decided_at = now
    _audit(
        session,
        request,
        scope,
        customer,
        "customer.suspended",
        before,
        {
            "suspended_until": customer.suspended_until.isoformat(),
            "by_policy": str(item.policy_id) if item.policy_id else None,
            "proposal": str(item.id),
            "hours": proposal.get("hours"),
        },
    )
    await webhooks.enqueue(
        session,
        organization_id=customer.organization_id,
        application_id=customer.application_id,
        kind="customer.suspended",
        is_test=item.is_test,
        data={
            "customer_id": customer.external_id,
            "call_id": str(item.call_id),
            "until": customer.suspended_until.isoformat(),
            "reason_code": "policy",
            "rule": name,
        },
    )
    await session.flush()
    return await _detail(session, scope, customer)


@router.post(
    "/{customer_id}/proposals/{item_id}/dismiss",
    response_model=CustomerDetail,
    summary="Dismiss a suspension a policy proposed",
)
async def dismiss_proposal(
    customer_id: uuid.UUID,
    item_id: uuid.UUID,
    body: Dismiss,
    request: Request,
    scope: Annotated[Scoped, application_scope(Permission.SUSPENSIONS_DECIDE)],
    session: SessionDep,
) -> CustomerDetail:
    """The customer is not suspended, and the policy's count restarts now, so
    the same blocks never propose again."""
    customer = await _customer(session, scope, customer_id)
    item = await _proposal(session, customer, item_id)
    now = datetime.now(UTC)
    item.status = "dismissed"
    item.reason = body.reason
    item.reviewer_id = scope.actor.member.id
    item.decided_at = now
    if item.policy_id is not None:
        service.restart_history(customer, str(item.policy_id), now)
        await history.restart(customer.id, str(item.policy_id), now)
    _audit(
        session,
        request,
        scope,
        customer,
        "customer.suspension_dismissed",
        {"proposal": str(item.id)},
        {"reason": body.reason, "by_policy": str(item.policy_id) if item.policy_id else None},
    )
    await session.flush()
    return await _detail(session, scope, customer)


@router.post(
    "/{customer_id}/top-ups", response_model=CustomerDetail, status_code=201, summary="Top up"
)
async def top_up(
    customer_id: uuid.UUID,
    body: TopUp,
    request: Request,
    scope: Annotated[Scoped, application_scope(Permission.CUSTOMERS_TOP_UP)],
    session: SessionDep,
) -> CustomerDetail:
    """Support agents may grant at most the application's top-up limit per
    customer per month, counting every top-up that month; Owner and Admin may
    grant any amount."""
    customer = await _customer(session, scope, customer_id)
    month = service.month_of(datetime.now(UTC))
    already = await service.top_ups(session, customer, month)
    if limited(scope.actor.member.role, Capability.TOP_UP):
        ceiling = scope.application.top_up_limit_tokens
        if already + body.tokens > ceiling:
            raise Forbidden(
                f"Top-ups for this customer this month are capped at {ceiling} tokens; "
                f"{max(0, ceiling - already)} remain. Ask an Admin for more.",
                param="tokens",
            )
    await service.grant_top_up(
        session,
        customer,
        tokens=body.tokens,
        reason=body.reason,
        granted_by=scope.actor.member.id,
    )
    _audit(
        session,
        request,
        scope,
        customer,
        "customer.topped_up",
        {"top_up_this_month": already},
        {
            "tokens": body.tokens,
            "top_up_this_month": already + body.tokens,
            "reason": body.reason,
        },
    )
    return await _detail(session, scope, customer)
